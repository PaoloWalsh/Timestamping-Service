#ifndef PROTOCOL_TYPES_HPP
#define PROTOCOL_TYPES_HPP

#include <cstdint>

// ==========================================
// 1. COSTANTI CRITTOGRAFICHE E DI RETE
// ==========================================
constexpr size_t GCM_IV_SIZE = 12;
constexpr size_t GCM_TAG_SIZE = 16;
constexpr size_t NONCE_SIZE = 16;       // Per N_c e N_s nell'handshake
constexpr size_t ECDH_PUBKEY_SIZE = 32; // Dimensione standard per X25519
constexpr size_t HASH_SIZE = 32;        // Dimensione di SHA-256

// ==========================================
// 2. COMANDI APPLICATIVI (1 Byte)
// ==========================================
enum CommandType : uint8_t {
    // Richieste (Client -> Server)
    CMD_AUTH       = 0x01,
    CMD_TIMESTAMP  = 0x02,
    CMD_BALANCE    = 0x03,
    CMD_DISCONNECT = 0x04,

    // Risposte (Server -> Client)
    CMD_OK         = 0x10,
    CMD_ERROR      = 0xFF
};


// ==========================================
// 3. HEADER DEL CANALE SICURO
// ==========================================
// Disabilitiamo il padding automatico del compilatore per 
// evitare byte spazzatura quando spediamo la struct sulla rete.
#pragma pack(push, 1)

struct SecureMessageHeader {
    uint8_t  iv[GCM_IV_SIZE];
    uint8_t  tag[GCM_TAG_SIZE];
    uint32_t sequence_number; // Ricordarsi di usare htonl/ntohl!
};

#pragma pack(pop)

#endif // PROTOCOL_TYPES_HPP