#include "common/crypto_utils.hpp"
#include "common/protocol_types.hpp"

#include <iostream>
#include <stdexcept>
#include <cstring>

// Include di OpenSSL necessari
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>


#include <openssl/crypto.h> // Per CRYPTO_memcmp
#include <sstream>
#include <iomanip>

// ==========================================
// UTILITY LOCALE (Non esposta nell'header)
// ==========================================

// Usala ogni volta che una funzione OpenSSL ritorna un errore (es. <= 0)
// per stampare il motivo esatto del fallimento e lanciare un'eccezione.
static void handle_openssl_error() {
    ERR_print_errors_fp(stderr);
    throw std::runtime_error("Errore fatale OpenSSL. Controlla lo standard error.");
}

// ==========================================
// 1. GESTIONE CHIAVI E ECDH (Scambio)
// ==========================================

//I parametri degli algoritmi come la scelta di quale usare è fatta tramite EVP_PKEY_CTX_new_id(id, Engine) inserendo il corretto ID

EVP_PKEY* generate_ephemeral_key(std::vector<uint8_t>& public_key_bytes_out) {

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!ctx) handle_openssl_error();

    EVP_PKEY* pkey = nullptr;

    // Inizializza il contesto per la generazione della chiave
    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        handle_openssl_error();
    }

    // Imposta la curva ellittica P-256 (NID_X9_62_prime256v1)
    if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        handle_openssl_error();
    }

    // Genera la coppia di chiavi
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        handle_openssl_error();
    }

    // TRAPPOLA OPENSSL: Se passiamo un puntatore a NULL a i2d_PUBKEY, 
    // OpenSSL alloca la memoria per noi. DOVREMO liberarla.
    unsigned char* pub_der = nullptr;
    //i2d_PUBKEY permette di estrarre la chiave pubblica da pkey in modo da poterla trattare in modo a se stante
    //estraendo i byte grezzi
    int pub_len = i2d_PUBKEY(pkey, &pub_der);
    if (pub_len <= 0) {
        EVP_PKEY_free(pkey);
        EVP_PKEY_CTX_free(ctx);
        handle_openssl_error();
    }

    // Copia i byte nel nostro vector C++ sicuro
    public_key_bytes_out.assign(pub_der, pub_der + pub_len);

    // Pulizia della memoria
    OPENSSL_free(pub_der); // Fondamentale per evitare memory leak!
    EVP_PKEY_CTX_free(ctx);

    //Nota: pkey contiene informazioni sia sulla chiave privata che sulla chiave pubblica
    return pkey;
}

std::vector<uint8_t> derive_shared_secret(EVP_PKEY* my_private_key, const std::vector<uint8_t>& peer_public_key_bytes) {
    // 1. Convertiamo i byte grezzi del peer in un oggetto EVP_PKEY
    const unsigned char* p = peer_public_key_bytes.data();
    //utilizzando d2i_PUBKEY facciamo l'operazione opposta di i2d_PUBKEY ovvero da byte grezzi ricaviamo l' oggetto EVP della pubkey
    //La libreria grazie a PUBKEY come suffisso sa che l' oggetto che deve generare contiene solo la chiave pubblica e non quella privata
    EVP_PKEY* peer_pkey = d2i_PUBKEY(NULL, &p, peer_public_key_bytes.size());
    if (!peer_pkey) handle_openssl_error();

    // 2. Prepariamo il contesto di derivazione usando la NOSTRA chiave privata
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(my_private_key, NULL);
    if (!ctx) {
        EVP_PKEY_free(peer_pkey);
        handle_openssl_error();
    }

    if (EVP_PKEY_derive_init(ctx) <= 0 || EVP_PKEY_derive_set_peer(ctx, peer_pkey) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(peer_pkey);
        handle_openssl_error();
    }

    // 3. Calcoliamo la lunghezza necessaria per il segreto
    size_t secret_len = 0;
    if (EVP_PKEY_derive(ctx, NULL, &secret_len) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(peer_pkey);
        handle_openssl_error();
    }

    // 4. Allochiamo il vector e calcoliamo il segreto reale
    std::vector<uint8_t> shared_secret(secret_len);
    if (EVP_PKEY_derive(ctx, shared_secret.data(), &secret_len) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(peer_pkey);
        handle_openssl_error();
    }
    
    // Tronchiamo il vector alla lunghezza esatta (in caso OpenSSL abbia sovrastimato)
    shared_secret.resize(secret_len);

    // Pulizia
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer_pkey);

    return shared_secret;
}

bool derive_symmetric_keys(const std::vector<uint8_t>& shared_secret, 
                           std::vector<uint8_t>& client_write_key_out, 
                           std::vector<uint8_t>& server_write_key_out) {
    
    // AES-256 richiede chiavi da 32 byte (256 bit)
    client_write_key_out.resize(32);
    server_write_key_out.resize(32);

    // TRAPPOLA HKDF: Non puoi riutilizzare lo stesso contesto cambiando solo le "info". 
    // OpenSSL concatena le info se lo fai. Dobbiamo creare due contesti separati o ricrearlo.
    
    auto derive_single_key = [&](const std::string& info, std::vector<uint8_t>& out_key) -> bool {
        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
        if (!ctx) return false;

/*
        [ Segreto Condiviso (IKM) ] ---> ( Fase di Estrazione / Extract )
                                              │
                                              ▼
                                        [ Chiave Pseudocasuale ]
                                              │
        [ Stringa di Contesto (Info) ] -> ( Fase di Espansione / Expand )
                                              │
                                              ▼
                                        [ Chiave Finale Derivata ]

Nella fase di espansione viene usato anche un contatore che garantisce chiavi diverse
*/
        bool success = true;
        if (EVP_PKEY_derive_init(ctx) <= 0 ||
            EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) <= 0 ||
            EVP_PKEY_CTX_set1_hkdf_key(ctx, shared_secret.data(), shared_secret.size()) <= 0 ||
            EVP_PKEY_CTX_add1_hkdf_info(ctx, reinterpret_cast<const unsigned char*>(info.data()), info.size()) <= 0) {
            success = false;
        }

        size_t out_len = out_key.size();
        if (success && EVP_PKEY_derive(ctx, out_key.data(), &out_len) <= 0) {
            success = false;
        }

        EVP_PKEY_CTX_free(ctx);
        return success;
    };

    // Deriviamo le due chiavi usando etichette diverse ("info")
    // Questo garantisce matematicamente che client_key e server_key siano completamente diverse
    if (!derive_single_key("CLIENT_WRITE_KEY_TSS", client_write_key_out)) {
        handle_openssl_error();
    }
    
    if (!derive_single_key("SERVER_WRITE_KEY_TSS", server_write_key_out)) {
        handle_openssl_error();
    }

    return true;
}

// ==========================================
// 2. FIRME DIGITALI (ECDSA)
// ==========================================


//Se la chiave è protetta da password va passato la password come parametro, problema nel server perchè va salvato da qualche parte/hardcoded
EVP_PKEY* load_key_from_pem(const std::string& filename, bool is_public) {
    // OpenSSL usa le vecchie API del C per la gestione file
    FILE* file = fopen(filename.c_str(), "r");
    if (!file) {
        throw std::runtime_error("Errore fatale: impossibile aprire il file " + filename);
    }

    EVP_PKEY* pkey = nullptr;

    if (is_public) {
        // Legge la chiave pubblica. I tre nullptr servono per callback di password (che non ci sono)
        pkey = PEM_read_PUBKEY(file, nullptr, nullptr, nullptr);
    } else {
        // Legge la chiave privata. 
        // Nota: Assumiamo che il file della chiave privata NON sia protetto da password.
        // Se lo fosse, la funzione si bloccherebbe in attesa di input da terminale o fallirebbe.
        pkey = PEM_read_PrivateKey(file, nullptr, nullptr, nullptr);
    }

    fclose(file); // Fondamentale chiudere il file descriptor

    if (!pkey) {
        handle_openssl_error();
    }

    return pkey;
}

std::vector<uint8_t> ecdsa_sign(EVP_PKEY* private_key, const std::vector<uint8_t>& data_to_sign) {
    // Crea il contesto per l'operazione di digest e firma
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) handle_openssl_error();

    // Inizializza con SHA-256 e la chiave privata
    if (EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, private_key) <= 0) {
        EVP_MD_CTX_free(ctx);
        handle_openssl_error();
    }

    // Inserisce i dati da firmare
    if (EVP_DigestSignUpdate(ctx, data_to_sign.data(), data_to_sign.size()) <= 0) {
        EVP_MD_CTX_free(ctx);
        handle_openssl_error();
    }

    // L'estrazione della firma è a due passaggi.
    // 1. Chiamiamo Final passando un buffer NULL per calcolare la lunghezza.
    size_t sig_len = 0;
    if (EVP_DigestSignFinal(ctx, nullptr, &sig_len) <= 0) {
        EVP_MD_CTX_free(ctx);
        handle_openssl_error();
    }

    // Alloca il vector con la capacità richiesta
    std::vector<uint8_t> signature(sig_len);

    // 2. Chiamiamo Final per scrivere effettivamente la firma nel buffer
    if (EVP_DigestSignFinal(ctx, signature.data(), &sig_len) <= 0) {
        EVP_MD_CTX_free(ctx);
        handle_openssl_error();
    }

    // Le firme ECDSA in formato DER variano leggermente in lunghezza a causa del padding
    // dei numeri interi. Quindi la lunghezza reale (aggiornata al passo 2) potrebbe 
    // essere leggermente inferiore alla capacità allocata al passo 1. Tronchiamo l'eccesso.
    signature.resize(sig_len);

    EVP_MD_CTX_free(ctx);
    return signature;
}

bool ecdsa_verify(EVP_PKEY* public_key, const std::vector<uint8_t>& data, const std::vector<uint8_t>& signature) {
    // Crea il contesto
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return false;

    // Inizializza con SHA-256 e la chiave pubblica
    if (EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, public_key) <= 0) {
        EVP_MD_CTX_free(ctx);
        return false;
    }

    // Inserisce i dati originali
    if (EVP_DigestVerifyUpdate(ctx, data.data(), data.size()) <= 0) {
        EVP_MD_CTX_free(ctx);
        return false;
    }

    // Verifica la firma.
    // EVP_DigestVerifyFinal ritorna:
    //  1 se la firma è valida
    //  0 se la firma non corrisponde (manomissione o chiave sbagliata)
    // -1 (o altri negativi) se c'è un errore interno di formattazione
    int ret = EVP_DigestVerifyFinal(ctx, signature.data(), signature.size());
    
    EVP_MD_CTX_free(ctx);
    
    return (ret == 1);
}

// ==========================================
// 3. CIFRATURA AEAD (AES-256-GCM)
// ==========================================

bool aes_gcm_encrypt(const std::vector<uint8_t>& plaintext, 
                     const std::vector<uint8_t>& key, 
                     const uint8_t* iv, 
                     const uint32_t aad_sequence, 
                     std::vector<uint8_t>& ciphertext_out, 
                     uint8_t* tag_out) {
    
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    int len;
    int ciphertext_len = 0;

    // 1. Inizializza il cifrario per AES-256-GCM
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    // 2. Specifica la lunghezza dell'IV (12 byte è lo standard, ma va esplicitato per sicurezza)
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, GCM_IV_SIZE, nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    // 3. Inizializza chiave e IV reali
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    // 4. Inserisce l'AAD (Associated Data) -> Il nostro Sequence Number anti-replay
    // Questo dato NON viene cifrato, ma viene inglobato nel calcolo del Tag (Autenticato).

    //Poiché il nostro protocollo impone strutturalmente la presenza di un Sequence Number di 4 byte come AAD per garantire la protezione contro i Replay Attack, 
    //possiamo omettere l'if e risparmiare un ciclo di clock.
    // La chiamata sarà sempre sicura e definita.
    if (EVP_EncryptUpdate(ctx, nullptr, &len, reinterpret_cast<const uint8_t*>(&aad_sequence), sizeof(aad_sequence)) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    // 5. Cifra il payload (se esiste)
    ciphertext_out.resize(plaintext.size()); // Il ciphertext in GCM ha la stessa lunghezza del plaintext
    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(ctx, ciphertext_out.data(), &len, plaintext.data(), plaintext.size()) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }
        ciphertext_len = len;
    }

    // 6. Finalizza la cifratura
    if (EVP_EncryptFinal_ex(ctx, ciphertext_out.data() + ciphertext_len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    ciphertext_len += len;
    ciphertext_out.resize(ciphertext_len); // Tronca eventuali byte in eccesso

    // 7. Estrae il Tag generato a fine operazione (questo blinda il pacchetto)
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, GCM_TAG_SIZE, tag_out) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    EVP_CIPHER_CTX_free(ctx);
    return true;
}

bool aes_gcm_decrypt(const std::vector<uint8_t>& ciphertext, 
                     const std::vector<uint8_t>& key, 
                     const uint8_t* iv, 
                     const uint8_t* tag, 
                     const uint32_t aad_sequence, 
                     std::vector<uint8_t>& plaintext_out) {
    
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    int len;
    int plaintext_len = 0;

    // 1. Inizializza la decifratura AES-256-GCM
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    // 2. Specifica la lunghezza dell'IV
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, GCM_IV_SIZE, nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    // 3. Inizializza chiave e IV
    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    // 4. Inserisce l'AAD atteso (Il Sequence Number del pacchetto ricevuto)
    if (EVP_DecryptUpdate(ctx, nullptr, &len, reinterpret_cast<const uint8_t*>(&aad_sequence), sizeof(aad_sequence)) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    // 5. Decifra il payload
    plaintext_out.resize(ciphertext.size());
    if (!ciphertext.empty()) {
        if (EVP_DecryptUpdate(ctx, plaintext_out.data(), &len, ciphertext.data(), ciphertext.size()) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }
        plaintext_len = len;
    }

    // 6. TRAPPOLA OPENSSL: Il Tag va impostato PRIMA di chiamare Final!
    // OpenSSL storicamente prende un void* per il SET_TAG, quindi usiamo const_cast
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, GCM_TAG_SIZE, const_cast<uint8_t*>(tag)) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    // 7. Autenticazione e Verifica Finale
    // Se la chiave è sbagliata, l'IV è ripetuto, il ciphertext è stato modificato, 
    // o l'AAD non combacia, DecryptFinal_ex ritornerà <= 0.
    int ret = EVP_DecryptFinal_ex(ctx, plaintext_out.data() + plaintext_len, &len);
    
    EVP_CIPHER_CTX_free(ctx);

    if (ret > 0) {
        // Autenticazione riuscita
        plaintext_len += len;
        plaintext_out.resize(plaintext_len);
        return true;
    } else {
        // FALLIMENTO CRITTOGRAFICO (Manomissione in corso o errore di rete)
        plaintext_out.clear(); // Mai lasciare dati non autenticati in RAM!
        return false;
    }
}

// ==========================================
// 4. UTILITIES
// ==========================================

std::vector<uint8_t> calculate_file_sha256(const std::string& filepath) {
    FILE* file = fopen(filepath.c_str(), "rb"); // "rb" = read binary
    if (!file) throw std::runtime_error("Impossibile aprire il file per l'hash");

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        fclose(file);
        handle_openssl_error();
    }

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) <= 0) {
        EVP_MD_CTX_free(ctx);
        fclose(file);
        handle_openssl_error();
    }

    // Lettura a blocchi (Chunking) per non saturare la RAM
    const size_t buffer_size = 4096; // 4 KB alla volta
    std::vector<uint8_t> buffer(buffer_size);
    size_t bytes_read;

    // Ciclo finché ci sono dati nel file
    while ((bytes_read = fread(buffer.data(), 1, buffer_size, file)) > 0) {
        if (EVP_DigestUpdate(ctx, buffer.data(), bytes_read) <= 0) {
            EVP_MD_CTX_free(ctx);
            fclose(file);
            handle_openssl_error();
        }
    }

    // Finalizza l'hash
    std::vector<uint8_t> hash(HASH_SIZE);
    unsigned int hash_len = 0;
    if (EVP_DigestFinal_ex(ctx, hash.data(), &hash_len) <= 0) {
        EVP_MD_CTX_free(ctx);
        fclose(file);
        handle_openssl_error();
    }

    EVP_MD_CTX_free(ctx);
    fclose(file);
    return hash;
}


std::vector<uint8_t> calculate_sha256(const std::vector<uint8_t>& data) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) throw std::runtime_error("Errore allocazione contesto EVP_MD_CTX");

    std::vector<uint8_t> hash(EVP_MD_size(EVP_sha256()));
    unsigned int hash_len = 0;

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(ctx, data.data(), data.size()) != 1 ||
        EVP_DigestFinal_ex(ctx, hash.data(), &hash_len) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("Errore durante il calcolo dell'hash SHA-256");
    }

    EVP_MD_CTX_free(ctx);
    hash.resize(hash_len);
    return hash;
}

// --- Helper interni per formattazione esadecimale ---
static std::string to_hex(const std::vector<uint8_t>& data) {
    std::stringstream ss;
    for(auto b : data) ss << std::hex << std::setw(2) << std::setfill('0') << (int)b;
    return ss.str();
}

static std::vector<uint8_t> from_hex(const std::string& hex) {
    std::vector<uint8_t> bytes;
    for (size_t i = 0; i < hex.length(); i += 2) {
        std::string byteString = hex.substr(i, 2);
        char byte = (char) strtol(byteString.c_str(), nullptr, 16);
        bytes.push_back(byte);
    }
    return bytes;
}

// --- Implementazione PBKDF2 ---
std::string hash_password_pbkdf2(const std::string& password) {
    // 1. Genera un salt casuale di 16 byte
    std::vector<uint8_t> salt(16);
    RAND_bytes(salt.data(), salt.size());

    // 2. Calcola l'hash PBKDF2 (SHA-256)
    std::vector<uint8_t> hash(32);
    PKCS5_PBKDF2_HMAC(password.c_str(), password.length(),
                      salt.data(), salt.size(),
                      100000, EVP_sha256(),
                      hash.size(), hash.data());

    // 3. Ritorna il formato "salt_esadecimale:hash_esadecimale"
    return to_hex(salt) + ":" + to_hex(hash);
}

bool verify_password_pbkdf2(const std::string& password, const std::string& stored_str) {
    // 1. Separa il salt dall'hash usando i due punti ':'
    size_t colon_pos = stored_str.find(':');
    if (colon_pos == std::string::npos) return false;

    std::vector<uint8_t> salt = from_hex(stored_str.substr(0, colon_pos));
    std::vector<uint8_t> expected_hash = from_hex(stored_str.substr(colon_pos + 1));

    // 2. Ricalcola l'hash con la password fornita e il salt appena estratto
    std::vector<uint8_t> computed_hash(32);
    PKCS5_PBKDF2_HMAC(password.c_str(), password.length(),
                      salt.data(), salt.size(),
                      100000, EVP_sha256(),
                      computed_hash.size(), computed_hash.data());

    // 3. Confronto in "constant time" per prevenire timing attacks
    return CRYPTO_memcmp(expected_hash.data(), computed_hash.data(), expected_hash.size()) == 0;
}