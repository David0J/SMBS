# SMBS — Secure Multi-threaded Banking System
**CSIS 221 Final Project | C++17 | Linux | OpenSSL**

---

## What This Is

A client-server banking system built in C++ that handles multiple concurrent clients simultaneously without race conditions, deadlocks, or data corruption. All communication is local (no internet required).

---

## Files

| File | Purpose |
|---|---|
| `smbs.hpp` | Shared constants, opcodes, and wire structs |
| `bank_server.cpp` | Server: threading, locks, crypto, authentication |
| `bank_client.cpp` | Interactive CLI client |
| `stress_test.cpp` | Automated concurrent demo (5+ clients) |
| `Makefile` | One-command build |

Auto-created on first run:
| Path | Purpose |
|---|---|
| `users.auth` | Hashed password file (alice/password123, bob/secret456) |
| `accounts/` | Encrypted balance files (one per account) |

---

## Requirements

Ubuntu/Debian Linux with:
```bash
sudo apt install g++ libssl-dev make
```

---

## Build

```bash
make
```

Produces three executables: `bank_server`, `bank_client`, `stress_test`.

---

## Run

**Step 1 — Terminal 1: start the server**
```bash
./bank_server
```
You will see:
```
[server] Created users.auth (alice/password123, bob/secret456)
[server] Listening on localhost:9090
```

**Step 2 — Terminal 2: run the stress test (classroom demo)**
```bash
./stress_test 5
```

Or log in manually as a real user:
```bash
./bank_client
# Username: alice
# Password: password123
# Account ID: 1
```

---

## What the Stress Test Proves

| Phase | What happens | What it proves |
|---|---|---|
| 1 — Seed | Deposits $100 into accounts 1–5 | Server handles sequential writes |
| 2 — Concurrent Withdraw | 5 threads withdraw $20 from account 1 at the same time | Only 5 succeed; balance never goes negative (atomic mutex) |
| 3 — Circular Transfer | 1→2, 2→3, 3→4, 4→5, 5→1 simultaneously | No deadlock (resource ordering) |
| 4 — Final Balances | Reads all 5 accounts | No ghost money, no corruption |

---

## OS Concepts Applied

### Mutual Exclusion (Ch.5)
One `std::mutex` per account, stored in a global lock table. All balance operations (read-check-write) happen inside a single `unique_lock` — no thread can interrupt in between.

```cpp
std::unique_lock<std::mutex> lock(*getAccountLock(req.accountId));
int64_t bal = readBalance(req.accountId);  // critical section
bal -= req.amount;
writeBalance(req.accountId, bal);
// lock released automatically by RAII
```

### Deadlock Prevention (Ch.6 §6.3)
Transfers need two locks. Without ordering, Thread A (acc3→acc7) and Thread B (acc7→acc3) create a circular wait. Fix: always lock the **lower account ID first**.

```cpp
int firstId  = std::min(req.accountId, req.targetId);
int secondId = std::max(req.accountId, req.targetId);
std::unique_lock<std::mutex> lockFirst (*getAccountLock(firstId));   // lower first
std::unique_lock<std::mutex> lockSecond(*getAccountLock(secondId));  // then higher
```

This removes Coffman's 4th condition (circular wait) — deadlock becomes mathematically impossible.

### Multi-threading
One detached `std::thread` per client connection. The server's main loop never blocks.

```cpp
std::thread(clientHandler, clientFd).detach();
```

### Password Hashing
SHA-256 via OpenSSL. Each user has a unique random salt stored alongside their hash in `users.auth`. Rainbow table attacks are useless.

```
users.auth format:  username:salt:sha256hex
alice:DEADBEEF12345678:3a7bd3e2...
```

### Encryption at Rest
AES-256-CBC via OpenSSL EVP. Every account balance is stored as an encrypted file. A new random IV is generated on every write. File layout: `[16-byte IV][ciphertext]`. Written atomically via `rename()` — a killed server leaves no partial files.

---

## Balances Are Stored in Cents

All amounts are `int64_t` representing cents (e.g. `10000` = $100.00). This avoids floating-point race conditions entirely.

---

## Default Test Users

| Username | Password |
|---|---|
| alice | password123 |
| bob | secret456 |

---

## Clean Up

```bash
make clean
```

Removes binaries, `users.auth`, and the `accounts/` directory.
