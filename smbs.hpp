// smbs.hpp – Shared constants and message structs for SMBS (Linux/OpenSSL)
#pragma once

#include <cstdint>

namespace smbs {

constexpr int         SERVER_PORT = 9090;
constexpr const char* AUTH_FILE   = "users.auth";
constexpr const char* ACCT_DIR    = "accounts/";
constexpr const char* MASTER_KEY  = "SMBS_MASTER_KEY_32BYTES_PAD!!!!"; // exactly 32 bytes

// Opcodes
constexpr int OP_LOGIN    = 1;
constexpr int OP_BALANCE  = 2;
constexpr int OP_DEPOSIT  = 3;
constexpr int OP_WITHDRAW = 4;
constexpr int OP_TRANSFER = 5;
constexpr int OP_QUIT     = 6;

// Status codes
constexpr int STATUS_OK          = 0;
constexpr int STATUS_AUTH_FAIL   = 1;
constexpr int STATUS_INSUF_FUNDS = 2;
constexpr int STATUS_ERROR       = 3;

// Fixed-size wire structs – safe for socket I/O
struct Request {
    int32_t op        = 0;
    int32_t accountId = 0;
    int32_t targetId  = 0;    // OP_TRANSFER only
    int64_t amount    = 0;    // in cents — avoids floating-point race conditions
    char    username[64]  = {};
    char    password[128] = {};
};

struct Response {
    int32_t status  = STATUS_ERROR;
    int64_t balance = 0;      // in cents
    char    message[256] = {};
};

} // namespace smbs
