#ifndef CRYPTO_UTILS_HPP
#define CRYPTO_UTILS_HPP

#include <vector>
#include <string>
#include <cstdint>
#include <openssl/evp.h>

//Uso di uint8_t per avere unsigned int a 8 bits forzatamente indipendentemente dall' architettura

// ==========================================
// 1. GESTIONE CHIAVI E ECDH (Scambio)
// ==========================================

// Genera una coppia di chiavi effimere P-256. 
// Ritorna la chiave privata (EVP_PKEY*) e popola il vector con i byte della pubblica da inviare.
EVP_PKEY* generate_ephemeral_key(std::vector<uint8_t>& public_key_bytes_out);

// Prende la propria chiave privata e i byte della chiave pubblica ricevuta,
// calcola e ritorna il segreto condiviso.
std::vector<uint8_t> derive_shared_secret(EVP_PKEY* my_private_key, const std::vector<uint8_t>& peer_public_key_bytes);

// Usa HKDF-SHA256 per trasformare il segreto condiviso in due chiavi AES a 256 bit.
bool derive_symmetric_keys(const std::vector<uint8_t>& shared_secret, 
                           std::vector<uint8_t>& client_write_key_out, 
                           std::vector<uint8_t>& server_write_key_out);

// ==========================================
// 2. FIRME DIGITALI (ECDSA)
// ==========================================

// Carica una chiave pubblica o privata da un file .pem (per il Pinning e il TSA)
EVP_PKEY* load_key_from_pem(const std::string& filename, bool is_public);

// Genera la firma ECDSA su un dato payload.
std::vector<uint8_t> ecdsa_sign(EVP_PKEY* private_key, const std::vector<uint8_t>& data_to_sign);

// Verifica la firma ECDSA. Ritorna true se valida, false altrimenti.
bool ecdsa_verify(EVP_PKEY* public_key, const std::vector<uint8_t>& data, const std::vector<uint8_t>& signature);

// ==========================================
// 3. CIFRATURA AEAD (AES-256-GCM)
// ==========================================

// Cifra il plaintext. Popola il vector ciphertext e il buffer tag.
bool aes_gcm_encrypt(const std::vector<uint8_t>& plaintext, 
                     const std::vector<uint8_t>& key, 
                     const uint8_t* iv, 
                     const uint32_t aad_sequence, 
                     std::vector<uint8_t>& ciphertext_out, 
                     uint8_t* tag_out);

// Decifra e autentica. Ritorna true se il TAG e l'AAD sono validi, decifrando nel vector plaintext_out.
bool aes_gcm_decrypt(const std::vector<uint8_t>& ciphertext, 
                     const std::vector<uint8_t>& key, 
                     const uint8_t* iv, 
                     const uint8_t* tag, 
                     const uint32_t aad_sequence, 
                     std::vector<uint8_t>& plaintext_out);

// ==========================================
// 4. UTILITIES
// ==========================================

// Calcola l'hash SHA-256 di un file (per il client) o di un buffer in memoria.
std::vector<uint8_t> calculate_file_sha256(const std::string& filepath);

// Calcola l'hash SHA-256 di un vettore di byte in memoria
std::vector<uint8_t> calculate_sha256(const std::vector<uint8_t>& data);

// Genera un salt casuale e calcola l'hash PBKDF2. Ritorna la stringa "salt:hash"
std::string hash_password_pbkdf2(const std::string& password);

// Estrae il salt dalla stringa salvata e verifica la password
bool verify_password_pbkdf2(const std::string& password, const std::string& stored_str);

#endif // CRYPTO_UTILS_HPP