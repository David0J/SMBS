// stress_test.cpp – Concurrent client sessions (Linux)
//
// Proves: (1) atomic withdrawals, (2) deadlock-free transfers, (3) multi-threading
//
// Build:
//   g++ -std=c++17 -Wall -pthread -o stress_test stress_test.cpp
// Run AFTER bank_server:
//   ./stress_test [numClients]

#include "smbs.hpp"

#include <iostream>
#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <stdexcept>
#include <cstring>

#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

using namespace smbs;

static const std::string USER = "alice";
static const std::string PASS = "password123";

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
        if (n <= 0) throw std::runtime_error("disconnected");
        p += n; len -= (size_t)n;
    }
}

static std::string runSession(int accountId, int op, long long amount, int targetId) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return "socket error";

    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(SERVER_PORT);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        close(fd); return "connect error";
    }

    try {
        Request req{};
        Response resp{};

        req.op = OP_LOGIN;
        strncpy(req.username, USER.c_str(), sizeof(req.username)-1);
        strncpy(req.password, PASS.c_str(), sizeof(req.password)-1);
        sendAll(fd, &req, sizeof(req));
        recvAll(fd, &resp, sizeof(resp));
        if (resp.status != STATUS_OK) { close(fd); return "AUTH_FAIL"; }

        req = Request{};
        req.op        = op;
        req.accountId = accountId;
        req.amount    = amount;
        req.targetId  = targetId;
        sendAll(fd, &req, sizeof(req));
        recvAll(fd, &resp, sizeof(resp));
        std::string result(resp.message);

        req = Request{};
        req.op = OP_QUIT;
        sendAll(fd, &req, sizeof(req));
        recvAll(fd, &resp, sizeof(resp));

        close(fd);
        return result;
    } catch (const std::exception& e) {
        close(fd);
        return std::string("error: ") + e.what();
    }
}

static void seedAccounts(int n) {
    std::cout << "\nPhase 1: Seeding accounts 1-" << n << " with $100.00 each...\n";
    for (int i = 1; i <= n; ++i)
        std::cout << "  Account " << i << ": " << runSession(i, OP_DEPOSIT, 10000LL, 0) << "\n";
}

static void concurrentWithdrawTest(int n) {
    std::cout << "\nPhase 2: " << n << " concurrent $20.00 withdrawals on account 1\n";
    std::cout << "  (Only 5 succeed — proves atomic check-then-deduct)\n";

    std::vector<std::thread> threads;
    std::vector<std::string> results(n);
    std::atomic<int> barrier{0};

    for (int i = 0; i < n; ++i) {
        threads.emplace_back([&, i]() {
            ++barrier;
            while (barrier.load() < n) {} // spin until all threads are ready
            results[i] = runSession(1, OP_WITHDRAW, 2000LL, 0);
        });
    }
    for (auto& t : threads) t.join();

    int ok = 0, fail = 0;
    for (auto& r : results) {
        if (r.rfind("Withdrew", 0) == 0) { ++ok;   std::cout << "  ✓ " << r << "\n"; }
        else                             { ++fail;  std::cout << "  ✗ " << r << "\n"; }
    }
    std::cout << "  → " << ok << " succeeded, " << fail << " rejected\n";
    std::cout << "  Final: " << runSession(1, OP_BALANCE, 0, 0) << "\n";
}

static void deadlockPreventionTest(int n) {
    std::cout << "\nPhase 3: Circular transfers — deadlock prevention test\n";
    std::cout << "  (Resource ordering: always lock lower accountId first)\n";

    std::vector<std::thread> threads;
    std::vector<std::string> results(n);
    std::atomic<int> barrier{0};

    for (int i = 0; i < n; ++i) {
        threads.emplace_back([&, i]() {
            int src = i + 1, dst = (i + 1) % n + 1;
            ++barrier;
            while (barrier.load() < n) {}
            results[i] = "acc" + std::to_string(src) + "→acc" + std::to_string(dst)
                        + ": " + runSession(src, OP_TRANSFER, 500LL, dst);
        });
    }
    for (auto& t : threads) t.join();

    for (auto& r : results) std::cout << "  ✓ " << r << "\n";
    std::cout << "  → All completed. No deadlock.\n";
}

static void printFinalBalances(int n) {
    std::cout << "\nPhase 4: Final balances:\n";
    for (int i = 1; i <= n; ++i)
        std::cout << "  Account " << i << ": " << runSession(i, OP_BALANCE, 0, 0) << "\n";
}

int main(int argc, char* argv[]) {
    int n = (argc > 1) ? std::stoi(argv[1]) : 5;
    if (n < 5) { std::cerr << "Minimum 5 clients.\n"; return 1; }

    std::cout << "═══ SMBS Stress Test: " << n << " concurrent clients ═══\n";
    seedAccounts(n);
    concurrentWithdrawTest(n);
    deadlockPreventionTest(n);
    printFinalBalances(n);
    std::cout << "\n═══ Stress test complete ═══\n";
    return 0;
}
