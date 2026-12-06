# Timestamping Service (TSS)

A C++17 / OpenSSL client-server **Time Stamping Authority (TSA)** built with a custom encrypted communication protocol providing **Perfect Forward Secrecy (PFS)**, **authenticated encryption (AEAD)**, **anti-replay protection**, and **offline timestamp verification**.

---

## Features

- **Custom Secure Channel**
  - **Key Exchange (PFS):** Ephemeral ECDH over NIST P-256 (`prime256v1`) per TCP connection, with immediate cleanup of ephemeral keys and shared secrets (`EVP_PKEY_free`, `OPENSSL_cleanse`).
  - **Server Authentication:** ECDSA-SHA256 signature over the full handshake transcript $(N_c \parallel N_s \parallel Pub_{E,c} \parallel Pub_{E,s})$ verified against a pinned server public key (`keys/server_pub_kc.pem`).
  - **Independent Session Keys:** HKDF-SHA256 derives separate `Client_Write_Key` and `Server_Write_Key` (256-bit each) to prevent reflection attacks.
  - **Confidentiality, Integrity & No-Replay:** AES-256-GCM with random 12-byte IVs, 16-byte authentication tags, and strictly incremental 32-bit sequence numbers bound as AAD.
  - **Client Authentication:** Credentials sent over the established encrypted channel and verified server-side against salted **PBKDF2-HMAC-SHA256** (100,000 iterations) hashes using constant-time comparison (`CRYPTO_memcmp`).
- **Timestamping Operations**
  - **Issue Timestamp:** Client hashes files locally with SHA-256 (chunked 4 KB reads), sends only the 32-byte digest, verifies the TSA's ECDSA-SHA256 signature over `(hash || unix_time)` using `keys/server_pub_kts.pem`, and saves the receipt as `<file>.tsr`.
  - **Offline Verification:** Verify any local file against a previously saved `.tsr` receipt without contacting the server.
  - **Balance Tracking:** Query consumed (`nc`) and remaining (`nr`) timestamp credits, persisted in `data/users_db.txt`.
- **Multi-Client Server:** Single-process TCP server using `select()` to handle concurrent client sessions, with immediate key zeroization on disconnect.

---

## Project Structure

```text
Timestamping-Service/
├── Makefile
├── README.md
├── .gitignore
├── include/
│   ├── common/
│   │   ├── config.hpp              # Centralized default host, port, key, and DB paths
│   │   ├── crypto_utils.hpp        # ECDH, HKDF, ECDSA, AES-256-GCM, SHA-256, PBKDF2
│   │   ├── network_utils.hpp       # Length-prefixed TCP framing and optional DEBUG hex dumps
│   │   ├── protocol_types.hpp      # Protocol constants, CommandType enum, SecureMessageHeader
│   │   └── secure_channel.hpp      # Session state, handshake APIs, send/receive secure messages
│   ├── client/
│   │   └── client_app.hpp          # Client CLI handlers
│   └── server/
│       └── server_app.hpp          # Server command dispatcher
├── src/
│   ├── common/
│   │   ├── crypto_utils.cpp
│   │   ├── network_utils.cpp
│   │   └── secure_channel.cpp
│   ├── client/
│   │   ├── main.cpp                # Client entry point, TCP connect, handshake
│   │   └── client_app.cpp          # Interactive CLI (timestamp, offline verify, balance, exit)
│   └── server/
│       ├── main.cpp                # Server entry point, DB load, select() event loop
│       └── server_app.cpp          # Balance & timestamp request handlers, DB persistence
├── keys/
│   ├── server_priv_kc.pem          # Server long-term private key (channel auth)
│   ├── server_pub_kc.pem           # Server long-term public key (channel auth, pinned by client)
│   ├── server_priv_kts.pem         # TSA private key (timestamp token signing)
│   └── server_pub_kts.pem          # TSA public key (timestamp verification)
├── data/
│   └── users_db.txt                # Pre-configured user credentials (PBKDF2) and balances
├── scripts/
│   └── generate_keys.sh            # Regenerates both EC P-256 key pairs into keys/
└── docs/
    ├── protocol.md                 # Protocol phases and replay-protection overview
    ├── protocol-sequence-diagram.html  # Interactive Mermaid sequence diagram
    ├── requirements-mapping.md     # Security requirements to implementation mapping
    ├── crypto-tradeoffs.md         # ECC vs RSA and AES-GCM vs AES-CBC+HMAC analysis
    ├── session-pfs-notes.md        # Session management & PFS comparison with TLS 1.3
    ├── project-requirements.pdf    # Original project specification
    └── time-stamping-service.pdf   # Project report
```

---

## Prerequisites

- **C++17 compiler** (`g++` or `clang++`)
- **OpenSSL development libraries** (`libssl`, `libcrypto`) and `openssl` CLI (for key regeneration)
- **GNU Make** (`make`)
- `pkg-config` (recommended, especially on macOS with Homebrew OpenSSL)

### Installing Dependencies

- **Ubuntu / Debian:**
  ```bash
  sudo apt update && sudo apt install -y build-essential libssl-dev pkg-config
  ```
- **macOS (Homebrew):**
  ```bash
  brew install openssl pkg-config
  ```

---

## Build

All build artifacts are placed under `build/`.

```bash
# Standard build (produces build/tss_server and build/tss_client)
make

# Debug build (enables raw handshake and AEAD packet hex dumps)
make debug

# Remove build artifacts
make clean
```

---

## Usage

Run both binaries from the **repository root** so relative paths to `keys/` and `data/` resolve automatically.

### 1. (Optional) Regenerate Server Keys

Demo P-256 keys are included in `keys/` for local testing. To generate fresh key pairs:

```bash
make keys
# or directly:
./scripts/generate_keys.sh
```

> **Note:** Private keys in `keys/` are included solely for local academic/demo execution. Never reuse demo keys in production environments.

### 2. Start the Server

```bash
./build/tss_server [port]
# Default port: 8080 (or use: make run-server)
```

### 3. Run the Client

In another terminal:

```bash
./build/tss_client [server_ip] [port]
# Default: 127.0.0.1 8080 (or use: make run-client)
```

After authenticating, the interactive CLI provides:

1. **Request file timestamp** — computes local SHA-256, receives & verifies the signed token, and saves `<filepath>.tsr`.
2. **Verify existing timestamp (Offline)** — verifies a local file against its `.tsr` receipt using `keys/server_pub_kts.pem`.
3. **Check available balance** — displays consumed (`nc`) and remaining (`nr`) timestamp credits.
4. **Exit** — sends `CMD_DISCONNECT`, wipes session keys from RAM, and closes the socket.

---

## Demo Accounts

The pre-configured `data/users_db.txt` contains three test accounts (passwords stored as `salt:pbkdf2_sha256_hash`):

| Username | Password   | Initial Consumed (`nc`) | Initial Remaining (`nr`) | Notes |
| :---     | :---       | :---:                   | :---:                    | :---  |
| `matteo` | `1234`     | 2                       | 8                        | Standard test user |
| `admin`  | `0000`     | 5                       | 5                        | Standard test user |
| `guest`  | `password` | 2                       | 0                        | Exhausted balance (tests `CMD_ERROR` rejection) |

---

## Protocol & Packet Format

### Application Commands (`CommandType`, 1 byte)

| Command          | Value  | Direction          |
| :---             | :---:  | :---               |
| `CMD_AUTH`       | `0x01` | Client -> Server   |
| `CMD_TIMESTAMP`  | `0x02` | Client -> Server   |
| `CMD_BALANCE`    | `0x03` | Client -> Server   |
| `CMD_DISCONNECT` | `0x04` | Client -> Server   |
| `CMD_OK`         | `0x10` | Server -> Client   |
| `CMD_ERROR`      | `0xFF` | Server -> Client   |

### Encrypted Packet Framing (TCP)

```text
+------------------+------------------------------------------------------------------+
|   TCP FRAMING    |                    ENCRYPTED PAYLOAD (AEAD)                      |
+------------------+------------+-------------+------------------+--------------------+
|  Payload Length  |     IV     |   GCM Tag   |  AAD (Seq Num)   |  Ciphertext Data   |
|  4 B (big-endian)|   12 B     |    16 B     |  4 B (big-endian)|       N B          |
+------------------+------------+-------------+------------------+--------------------+
```

Inside the decrypted payload:

```text
+------------------+----------------------------------+
|     Command      |       Parameters (Optional)      |
|      1 B         |              N B                 |
+------------------+----------------------------------+
```

---

## Documentation

Detailed architectural and cryptographic documentation is available in [`docs/`](docs/):

- [Protocol Specification](docs/protocol.md)
- [Interactive Sequence Diagram (HTML)](docs/protocol-sequence-diagram.html)
- [Security Requirements Mapping](docs/requirements-mapping.md)
- [Cryptographic Trade-offs Analysis](docs/crypto-tradeoffs.md)
- [Session Management & PFS Notes](docs/session-pfs-notes.md)
- [Project Requirements (PDF)](docs/project-requirements.pdf)
- [Project Report (PDF)](docs/time-stamping-service.pdf)
