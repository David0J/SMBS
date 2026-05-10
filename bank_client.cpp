// bank_client.cpp – Secure Multi-threaded Banking System – Client (Linux)
//
// Build:
//   g++ -std=c++17 -Wall -o bank_client bank_client.cpp

#include "smbs.hpp"

#include <iostream>
#include <string>
#include <cstring>
#include <stdexcept>

#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <termios.h>

using namespace smbs;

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
        if (n <= 0) throw std::runtime_error("server disconnected");
        p += n; len -= (size_t)n;
    }
}

static std::string readPassword(const std::string& prompt) {
    std::cout << prompt << std::flush;
    termios old{}, noecho{};
    tcgetattr(STDIN_FILENO, &old);
    noecho = old;
    noecho.c_lflag &= ~(tcflag_t)ECHO;
    tcsetattr(STDIN_FILENO, TCSANOW, &noecho);
    std::string pw;
    std::getline(std::cin, pw);
    tcsetattr(STDIN_FILENO, TCSANOW, &old);
    std::cout << "\n";
    return pw;
}

static void printMenu() {
    std::cout << "\n╔══════════════════════════════╗\n"
              << "║       SMBS Banking Menu      ║\n"
              << "╠══════════════════════════════╣\n"
              << "║  1) Check Balance            ║\n"
              << "║  2) Deposit                  ║\n"
              << "║  3) Withdraw                 ║\n"
              << "║  4) Transfer                 ║\n"
              << "║  5) Quit                     ║\n"
              << "╚══════════════════════════════╝\n"
              << "Choice: " << std::flush;
}

int main() {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return 1; }

    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(SERVER_PORT);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        std::cerr << "ERROR: Cannot connect — is bank_server running?\n";
        return 1;
    }

    try {
        std::cout << "═══ SMBS Login ═══\n";
        std::cout << "Username: ";
        std::string username;
        std::getline(std::cin, username);
        std::string password = readPassword("Password: ");

        Request req{};
        req.op = OP_LOGIN;
        strncpy(req.username, username.c_str(), sizeof(req.username) - 1);
        strncpy(req.password, password.c_str(), sizeof(req.password) - 1);
        sendAll(fd, &req, sizeof(req));

        Response resp{};
        recvAll(fd, &resp, sizeof(resp));
        resp.message[sizeof(resp.message)-1] = '\0';

        std::cout << (resp.status == STATUS_OK ? "✓ " : "✗ ") << resp.message << "\n";
        if (resp.status != STATUS_OK) { close(fd); return 1; }

        std::cout << "Account ID: ";
        int accountId = 0;
        std::cin >> accountId;
        std::cin.ignore();

        int choice;
        while (true) {
            printMenu();
            std::cin >> choice;
            std::cin.ignore();

            req = Request{};
            req.accountId = accountId;

            switch (choice) {
                case 1: req.op = OP_BALANCE; break;
                case 2:
                    req.op = OP_DEPOSIT;
                    std::cout << "Amount in cents (e.g. 1000 = $10.00): ";
                    std::cin >> req.amount; std::cin.ignore();
                    break;
                case 3:
                    req.op = OP_WITHDRAW;
                    std::cout << "Amount in cents: ";
                    std::cin >> req.amount; std::cin.ignore();
                    break;
                case 4:
                    req.op = OP_TRANSFER;
                    std::cout << "Target account ID: ";
                    std::cin >> req.targetId; std::cin.ignore();
                    std::cout << "Amount in cents: ";
                    std::cin >> req.amount; std::cin.ignore();
                    break;
                case 5:
                    req.op = OP_QUIT;
                    sendAll(fd, &req, sizeof(req));
                    recvAll(fd, &resp, sizeof(resp));
                    resp.message[sizeof(resp.message)-1] = '\0';
                    std::cout << "✓ " << resp.message << "\n";
                    close(fd);
                    return 0;
                default:
                    std::cout << "Invalid choice.\n";
                    continue;
            }

            sendAll(fd, &req, sizeof(req));
            recvAll(fd, &resp, sizeof(resp));
            resp.message[sizeof(resp.message)-1] = '\0';
            std::cout << (resp.status == STATUS_OK ? "✓ " : "✗ ") << resp.message << "\n";
        }

    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        close(fd);
        return 1;
    }
}
