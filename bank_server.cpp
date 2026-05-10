// bank_server.cpp – Secure Multi-threaded Banking System – Server (Linux)
//
// OS Concepts applied (Ch.5 & Ch.6):
//   std::thread per client        → multi-threading
//   std::mutex per account        → mutual exclusion / critical sections
//   Atomic check-then-write       → no TOCTOU race condition (Ch.5 §5.1)
//   Resource Ordering in transfer → deadlock prevention (Ch.6 §6.3)
//   AES-256-CBC via OpenSSL EVP   → encryption at rest
//   SHA-256 + salt via OpenSSL    → secure password hashing
//
// Build (Linux):
//   g++ -std=c++17 -Wall -pthread -lssl -lcrypto -o bank_server bank_server.cpp
// Install deps (Ubuntu/Debian):
//   sudo apt install libssl-dev

#include "smbs.hpp"

#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <unordered_map>
#include <mutex>
#include <thread>
#include <stdexcept>
#include <cstring>
#include <cstdio>

#include <unistd.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/rand.h>

using namespace smbs;

// ── Section 1: Per-account lock table ────────────────────────────────────
// Fine-grained locking: one std::mutex per account_id.
// The table itself is protected by a single coarse-grained tableMutex.

static std::unordered_map<int, std::mutex*> lockTable;
static std::mutex tableMutex;

static std::mutex* getAccountLock(int accountId) {
    std::lock_guard<std::mutex> g(tableMutex);
    auto it = lockTable.find(accountId);
    if (it != lockTable.end()) return it->second;
    auto* m = new std::mutex();
    lockTable[accountId] = m;
    return m;
}

// ── Section 2: Cryptographic helpers (OpenSSL) ────────────────────────────

static std::string hashPassword(const std::string& salt, const std::string& password) {
    std::string combined = salt + password;
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(combined.c_str()),
           combined.size(), digest);
    char hex[SHA256_DIGEST_LENGTH * 2 + 1];
    for (int i = 0; i < SHA256_DIGEST_LENGTH; ++i)
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    return std::string(hex);
}

// File layout: [16-byte IV][ciphertext]
// Written atomically via temp file + POSIX rename().
static void encryptBalanceFile(const std::string& path, int64_t balance) {
    unsigned char iv[16];
    if (RAND_bytes(iv, sizeof(iv)) != 1)
        throw std::runtime_error("RAND_bytes failed");

    // Serialize balance to 8 bytes big-endian
    unsigned char plain[8];
    int64_t tmp = balance;
    for (int i = 7; i >= 0; --i) {
        plain[i] = tmp & 0xFF;
        tmp >>= 8;
    }

    unsigned char ciphertext[32]; // AES block-padded max for 8 bytes input
    int ct_len = 0, final_len = 0;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr,
            reinterpret_cast<const unsigned char*>(MASTER_KEY), iv) != 1 ||
        EVP_EncryptUpdate(ctx, ciphertext, &ct_len, plain, sizeof(plain)) != 1 ||
        EVP_EncryptFinal_ex(ctx, ciphertext + ct_len, &final_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Encryption failed");
    }
    EVP_CIPHER_CTX_free(ctx);
    ct_len += final_len;

    std::string tmp_path = path + ".tmp";
    FILE* fp = fopen(tmp_path.c_str(), "wb");
    if (!fp) throw std::runtime_error("fopen failed: " + tmp_path);
    fwrite(iv, 1, sizeof(iv), fp);
    fwrite(ciphertext, 1, (size_t)ct_len, fp);
    fclose(fp);

    if (rename(tmp_path.c_str(), path.c_str()) != 0) // POSIX atomic rename
        throw std::runtime_error("rename failed");
}

static int64_t decryptBalanceFile(const std::string& path) {
    FILE* fp = fopen(path.c_str(), "rb");
    if (!fp) throw std::runtime_error("fopen failed: " + path);

    unsigned char iv[16];
    if (fread(iv, 1, sizeof(iv), fp) != sizeof(iv)) {
        fclose(fp);
        throw std::runtime_error("Short IV read");
    }

    unsigned char ciphertext[32];
    size_t ct_len = fread(ciphertext, 1, sizeof(ciphertext), fp);
    fclose(fp);

    unsigned char plaintext[32];
    int pt_len = 0, final_len = 0;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr,
            reinterpret_cast<const unsigned char*>(MASTER_KEY), iv) != 1 ||
        EVP_DecryptUpdate(ctx, plaintext, &pt_len, ciphertext, (int)ct_len) != 1 ||
        EVP_DecryptFinal_ex(ctx, plaintext + pt_len, &final_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Decryption failed");
    }
    EVP_CIPHER_CTX_free(ctx);

    int64_t balance = 0;
    for (int i = 0; i < 8; ++i)
        balance = (balance << 8) | plaintext[i];
    return balance;
}

// ── Section 3: Authentication ─────────────────────────────────────────────
// users.auth format:  username:salt:sha256hex

static bool authenticate(const std::string& username, const std::string& password) {
    std::ifstream f(AUTH_FILE);
    if (!f) { std::cerr << "[server] Cannot open " << AUTH_FILE << "\n"; return false; }
    std::string line;
    while (std::getline(f, line)) {
        std::istringstream ss(line);
        std::string u, salt, stored;
        if (!std::getline(ss, u, ':') ||
            !std::getline(ss, salt, ':') ||
            !std::getline(ss, stored)) continue;
        if (u != username) continue;
        return hashPassword(salt, password) == stored;
    }
    return false;
}

// ── Section 4: Account file helpers ──────────────────────────────────────

static std::string accountPath(int id) {
    return std::string(ACCT_DIR) + "acc_" + std::to_string(id) + ".enc";
}

static int64_t readBalance(int id) {
    std::string path = accountPath(id);
    struct stat st;
    if (stat(path.c_str(), &st) != 0)
        encryptBalanceFile(path, 0LL); // new account starts at zero
    return decryptBalanceFile(path);
}

static void writeBalance(int id, int64_t bal) {
    encryptBalanceFile(accountPath(id), bal);
}

// ── Section 5: Transaction handlers ──────────────────────────────────────

static Response handleBalance(const Request& req) {
    Response resp;
    std::mutex* m = getAccountLock(req.accountId);
    std::unique_lock<std::mutex> lock(*m);       // ← critical section entry
    try {
        int64_t bal  = readBalance(req.accountId);
        resp.status  = STATUS_OK;
        resp.balance = bal;
        snprintf(resp.message, sizeof(resp.message),
                 "Balance: $%.2f", bal / 100.0);
    } catch (const std::exception& e) {
        resp.status = STATUS_ERROR;
        snprintf(resp.message, sizeof(resp.message), "Error: %s", e.what());
    }
    return resp;                                  // ← lock released by RAII destructor
}

static Response handleDeposit(const Request& req) {
    Response resp;
    if (req.amount <= 0) {
        resp.status = STATUS_ERROR;
        snprintf(resp.message, sizeof(resp.message), "Amount must be positive.");
        return resp;
    }
    std::mutex* m = getAccountLock(req.accountId);
    std::unique_lock<std::mutex> lock(*m);
    try {
        int64_t bal = readBalance(req.accountId) + req.amount;
        writeBalance(req.accountId, bal);
        resp.status  = STATUS_OK;
        resp.balance = bal;
        snprintf(resp.message, sizeof(resp.message),
                 "Deposited $%.2f. New balance: $%.2f",
                 req.amount / 100.0, bal / 100.0);
    } catch (const std::exception& e) {
        resp.status = STATUS_ERROR;
        snprintf(resp.message, sizeof(resp.message), "Error: %s", e.what());
    }
    return resp;
}

static Response handleWithdraw(const Request& req) {
    Response resp;
    if (req.amount <= 0) {
        resp.status = STATUS_ERROR;
        snprintf(resp.message, sizeof(resp.message), "Amount must be positive.");
        return resp;
    }
    std::mutex* m = getAccountLock(req.accountId);
    std::unique_lock<std::mutex> lock(*m);
    // Atomic: check AND deduct happen inside the same lock.
    // No other thread can read or write this balance in between.
    // This eliminates the TOCTOU race described in Ch.5 §5.1.
    try {
        int64_t bal = readBalance(req.accountId);
        if (bal < req.amount) {
            resp.status = STATUS_INSUF_FUNDS;
            snprintf(resp.message, sizeof(resp.message), "Insufficient funds.");
            return resp;
        }
        bal -= req.amount;
        writeBalance(req.accountId, bal);
        resp.status  = STATUS_OK;
        resp.balance = bal;
        snprintf(resp.message, sizeof(resp.message),
                 "Withdrew $%.2f. New balance: $%.2f",
                 req.amount / 100.0, bal / 100.0);
    } catch (const std::exception& e) {
        resp.status = STATUS_ERROR;
        snprintf(resp.message, sizeof(resp.message), "Error: %s", e.what());
    }
    return resp;
}

/*
 * handleTransfer – Deadlock Prevention via Resource Ordering (Ch.6 §6.3)
 *
 * Without ordering: Thread A locks acc_3 then waits for acc_7;
 *                   Thread B locks acc_7 then waits for acc_3 → circular wait → deadlock.
 *
 * Fix: always acquire the mutex with the LOWER accountId first.
 * Enforces a strict total order → circular waits become impossible.
 * This eliminates Coffman's 4th necessary condition for deadlock.
 */
static Response handleTransfer(const Request& req) {
    Response resp;
    if (req.amount <= 0 || req.accountId == req.targetId) {
        resp.status = STATUS_ERROR;
        snprintf(resp.message, sizeof(resp.message), "Invalid transfer parameters.");
        return resp;
    }

    int firstId  = std::min(req.accountId, req.targetId);
    int secondId = std::max(req.accountId, req.targetId);

    std::mutex* mFirst  = getAccountLock(firstId);
    std::mutex* mSecond = getAccountLock(secondId);

    std::unique_lock<std::mutex> lockFirst(*mFirst);    // ← lower ID first
    std::unique_lock<std::mutex> lockSecond(*mSecond);  // ← then higher ID

    try {
        int64_t srcBal = readBalance(req.accountId);
        int64_t dstBal = readBalance(req.targetId);
        if (srcBal < req.amount) {
            resp.status = STATUS_INSUF_FUNDS;
            snprintf(resp.message, sizeof(resp.message), "Insufficient funds for transfer.");
            return resp;
        }
        writeBalance(req.accountId, srcBal - req.amount);
        writeBalance(req.targetId,  dstBal + req.amount);
        resp.status  = STATUS_OK;
        resp.balance = srcBal - req.amount;
        snprintf(resp.message, sizeof(resp.message),
                 "Transferred $%.2f to account %d. Your balance: $%.2f",
                 req.amount / 100.0, req.targetId, resp.balance / 100.0);
    } catch (const std::exception& e) {
        resp.status = STATUS_ERROR;
        snprintf(resp.message, sizeof(resp.message), "Error: %s", e.what());
    }
    return resp;
}

// ── Section 6: Client handler thread ─────────────────────────────────────

static void sendAll(int fd, const void* buf, size_t len) {
    const char* p = reinterpret_cast<const char*>(buf);
    while (len > 0) {
        ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
        if (n <= 0) throw std::runtime_error("send failed");
        p += n; len -= (size_t)n;
    }
}

static void recvAll(int fd, void* buf, size_t len) {
    char* p = reinterpret_cast<char*>(buf);
    while (len > 0) {
        ssize_t n = recv(fd, p, len, 0);
        if (n <= 0) throw std::runtime_error("client disconnected");
        p += n; len -= (size_t)n;
    }
}

static void clientHandler(int clientFd) {
    try {
        Request  req;
        Response resp;

        recvAll(clientFd, &req, sizeof(req));
        req.username[sizeof(req.username)-1] = '\0';
        req.password[sizeof(req.password)-1] = '\0';

        if (req.op != OP_LOGIN || !authenticate(req.username, req.password)) {
            resp.status = STATUS_AUTH_FAIL;
            snprintf(resp.message, sizeof(resp.message), "Authentication failed.");
            sendAll(clientFd, &resp, sizeof(resp));
            close(clientFd);
            return;
        }

        std::string authedUser = req.username;
        resp = Response{};
        resp.status = STATUS_OK;
        snprintf(resp.message, sizeof(resp.message), "Welcome, %s.", authedUser.c_str());
        sendAll(clientFd, &resp, sizeof(resp));

        while (true) {
            recvAll(clientFd, &req, sizeof(req));
            req.username[sizeof(req.username)-1] = '\0';

            switch (req.op) {
                case OP_BALANCE:  resp = handleBalance(req);  break;
                case OP_DEPOSIT:  resp = handleDeposit(req);  break;
                case OP_WITHDRAW: resp = handleWithdraw(req); break;
                case OP_TRANSFER: resp = handleTransfer(req); break;
                case OP_QUIT:
                    resp = Response{};
                    resp.status = STATUS_OK;
                    snprintf(resp.message, sizeof(resp.message), "Goodbye.");
                    sendAll(clientFd, &resp, sizeof(resp));
                    close(clientFd);
                    return;
                default:
                    resp = Response{};
                    resp.status = STATUS_ERROR;
                    snprintf(resp.message, sizeof(resp.message), "Unknown operation.");
            }
            sendAll(clientFd, &resp, sizeof(resp));
        }
    } catch (const std::exception&) {}
    close(clientFd);
}

// ── Section 7: Bootstrap & main accept loop ───────────────────────────────

static void createAuthFile() {
    std::ifstream check(AUTH_FILE);
    if (check.good()) return;
    std::ofstream f(AUTH_FILE);
    f << "alice:DEADBEEF12345678:" << hashPassword("DEADBEEF12345678", "password123") << "\n";
    f << "bob:CAFEBABE87654321:"   << hashPassword("CAFEBABE87654321", "secret456")   << "\n";
    std::cout << "[server] Created " << AUTH_FILE
              << " (alice/password123, bob/secret456)\n";
}

int main() {
    mkdir(ACCT_DIR, 0700);
    createAuthFile();

    int serverFd = socket(AF_INET, SOCK_STREAM, 0);
    if (serverFd < 0) { perror("socket"); return 1; }

    int opt = 1;
    setsockopt(serverFd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(SERVER_PORT);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1"); // loopback only — fully local

    if (bind(serverFd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        perror("bind"); return 1;
    }
    if (listen(serverFd, 50) < 0) { perror("listen"); return 1; }

    std::cout << "[server] Listening on localhost:" << SERVER_PORT << "\n";

    while (true) {
        int clientFd = accept(serverFd, nullptr, nullptr);
        if (clientFd < 0) continue;
        std::thread(clientHandler, clientFd).detach(); // one thread per client
    }
}
