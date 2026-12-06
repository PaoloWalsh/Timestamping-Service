#include <iostream>
#include <string>
#include <vector>
#include <fstream>
#include <unistd.h>
#include <arpa/inet.h>
#include <cstring>

#include "client/client_app.hpp"
#include "common/config.hpp"
#include "common/secure_channel.hpp"
#include "common/crypto_utils.hpp"
#include "common/protocol_types.hpp"

// ==========================================
// 1. SOTTO-MODULI SPECIALIZZATI (Privati/Invisibili al main)
// ==========================================

/**
 * @brief Gestisce lo scambio di rete per la richiesta del timestamp.
 */
static bool exchange_timestamp_data(int sockfd, Session& session, const std::vector<uint8_t>& file_hash, std::vector<uint8_t>& rx_payload_out) {
    if (!send_secure_message(sockfd, session, CMD_TIMESTAMP, file_hash)) {
        std::cerr << "[Client] Errore di rete durante l'invio dell'hash." << std::endl;
        return false;
    }

    uint8_t rx_cmd;
    if (!receive_secure_message(sockfd, session, rx_cmd, rx_payload_out)) {
        std::cerr << "[Client] Errore di ricezione o pacchetto manomesso dal canale." << std::endl;
        return false;
    }

    if (rx_cmd == CMD_ERROR) {
        std::cerr << "\n❌ Errore Server: Volume di timestamp esaurito o crediti insufficienti.\n" << std::endl;
        return false;
    }

    return true;
}

/**
 * @brief Esegue il parsing del payload grezzo e valida la firma della TSA.
 */
static bool verify_timestamp_payload(const std::vector<uint8_t>& rx_payload, const std::vector<uint8_t>& expected_hash, uint32_t& verified_time_out) {
    const size_t TIME_SIZE = 4;
    if (rx_payload.size() < HASH_SIZE + TIME_SIZE) {
        std::cerr << "[Client] Risposta del server troppo corta per contenere il token." << std::endl;
        return false;
    }

    // Estrazione e validazione immediata dell'hash restituito
    std::vector<uint8_t> srv_hash(rx_payload.begin(), rx_payload.begin() + HASH_SIZE);
    if (srv_hash != expected_hash) {
        std::cerr << "❌ ALLARME SICUREZZA: L'hash firmato dal server non coincide con il file inviato!" << std::endl;
        return false;
    }

    // Estrazione del tempo (4 byte) in Network Order
    uint32_t net_time;
    std::memcpy(&net_time, rx_payload.data() + HASH_SIZE, TIME_SIZE);
    verified_time_out = ntohl(net_time);

    // Estrazione della firma ECDSA (dal byte 36 alla fine)
    std::vector<uint8_t> signature(rx_payload.begin() + HASH_SIZE + TIME_SIZE, rx_payload.end());

    // Ricostruzione del transcript originale di verifica: (hash || net_time)
    std::vector<uint8_t> ts_transcript(srv_hash.begin(), srv_hash.end());
    uint8_t* time_bytes = reinterpret_cast<uint8_t*>(&net_time);
    ts_transcript.insert(ts_transcript.end(), time_bytes, time_bytes + TIME_SIZE);

    // Caricamento chiave pubblica e verifica asimmetrica
    EVP_PKEY* ts_pubkey = load_key_from_pem(tss::SERVER_PUB_KTS_PATH, true);
    if (!ts_pubkey) {
        std::cerr << "[Client] Impossibile caricare la chiave '" << tss::SERVER_PUB_KTS_PATH << "'." << std::endl;
        return false;
    }

    bool is_valid = ecdsa_verify(ts_pubkey, ts_transcript, signature);
    EVP_PKEY_free(ts_pubkey);

    if (!is_valid) {
        std::cerr << "❌ ERRORE CRITICO: La firma della TSA sul timestamp è FALSA o invalida!" << std::endl;
        return false;
    }

    return true;
}

/**
 * @brief Serializza e salva la ricevuta crittografica verificata su disco.
 */
static bool save_timestamp_token(const std::string& original_filepath, const std::vector<uint8_t>& token_bytes) {
    std::string out_filename = original_filepath + ".tsr";
    std::ofstream out_file(out_filename, std::ios::binary);
    if (!out_file) {
        std::cerr << "Errore: Impossibile scrivere la ricevuta in " << out_filename << std::endl;
        return false;
    }

    out_file.write(reinterpret_cast<const char*>(token_bytes.data()), token_bytes.size());
    out_file.close();
    
    std::cout << "💾 Ricevuta crittografica salvata in: " << out_filename << std::endl;
    return true;
}


/**
 * @brief Legge dal disco una ricevuta crittografica .tsr precedentemente salvata.
 */
static bool load_timestamp_token(const std::string& filepath, std::vector<uint8_t>& token_out) {
    std::ifstream in_file(filepath, std::ios::binary);
    if (!in_file) {
        std::cerr << "❌ Errore: Impossibile trovare o leggere il file token: " << filepath << std::endl;
        return false;
    }

    in_file.seekg(0, std::ios::end);
    size_t size = in_file.tellg();
    in_file.seekg(0, std::ios::beg);

    token_out.resize(size);
    in_file.read(reinterpret_cast<char*>(token_out.data()), size);
    in_file.close();
    
    return true;
}
// ==========================================
// 2. INTERFACCIA APPLICATIVA (Orchestratore)
// ==========================================

void handle_timestamp(int sockfd, Session& session) {
    std::string filepath;
    std::cout << "Inserisci il percorso del file da marcare: ";
    std::cin >> filepath;

    // Fase 1: Calcolo Hash Locale
    std::vector<uint8_t> file_hash;
    try {
        file_hash = calculate_file_sha256(filepath);
    } catch (const std::exception& e) {
        std::cerr << "❌ Errore lettura file: " << e.what() << std::endl;
        return;
    }

    // Fase 2: Scambio Dati via Rete
    std::vector<uint8_t> rx_payload;
    if (!exchange_timestamp_data(sockfd, session, file_hash, rx_payload)) {
        return; 
    }

    // Fase 3: Parsing e Validazione Crittografica della firma della TSA
    uint32_t verified_time = 0;
    if (!verify_timestamp_payload(rx_payload, file_hash, verified_time)) {
        return; 
    }

    // Fase 4: Archiviazione Locale della Ricevuta (.tsr)
    if (save_timestamp_token(filepath, rx_payload)) {
        std::cout << "✅ TIMESTAMP VERIFICATO CON SUCCESSO!" << std::endl;
        std::cout << "📅 Data Unix Validata: " << verified_time << "\n" << std::endl;
    }
}


void handle_balance(int sockfd, Session& session) {
    if (!send_secure_message(sockfd, session, CMD_BALANCE, {})) {
        std::cerr << "[Client] Errore di rete durante la richiesta del saldo." << std::endl;
        return;
    }

    uint8_t rx_cmd;
    std::vector<uint8_t> rx_payload;
    if (!receive_secure_message(sockfd, session, rx_cmd, rx_payload)) {
        std::cerr << "[Client] Errore crittografico nella ricezione del saldo." << std::endl;
        return;
    }

    // Il payload ora deve contenere DUE interi a 32 bit (8 byte totali)
    if (rx_cmd == CMD_OK && rx_payload.size() >= 2 * sizeof(uint32_t)) {
        uint32_t net_nc, net_nr;
        
        // Estrazione dei primi 4 byte (nc = consumati)
        std::memcpy(&net_nc, rx_payload.data(), sizeof(uint32_t));
        // Estrazione dei successivi 4 byte (nr = rimanenti)
        std::memcpy(&net_nr, rx_payload.data() + sizeof(uint32_t), sizeof(uint32_t));

        // Conversione da Network Order (Big Endian) a Host Order (Little Endian)
        uint32_t nc = ntohl(net_nc);
        uint32_t nr = ntohl(net_nr);

        std::cout << "\n📊 STATISTICHE ACCOUNT:" << std::endl;
        std::cout << " 🔹 Timestamp consumati (nc)  : " << nc << std::endl;
        std::cout << " 💰 Timestamp disponibili (nr): " << nr << "\n" << std::endl;
        
    } else {
        std::cout << "\n❌ Errore lato server durante la lettura del saldo o risposta malformata.\n" << std::endl;
    }
}

void handle_offline_verification() {
    std::string filepath, tokenpath;
    
    std::cout << "\n--- VERIFICA OFFLINE ---" << std::endl;
    std::cout << "Inserisci il percorso del file originale: ";
    std::cin >> filepath;
    std::cout << "Inserisci il percorso della ricevuta (.tsr): ";
    std::cin >> tokenpath;

    // 1. Calcolo hash del file originale
    std::vector<uint8_t> file_hash;
    try {
        file_hash = calculate_file_sha256(filepath);
    } catch (const std::exception& e) {
        std::cerr << "❌ Errore lettura file originale: " << e.what() << std::endl;
        return;
    }

    // 2. Lettura del token dal disco
    std::vector<uint8_t> rx_payload;
    if (!load_timestamp_token(tokenpath, rx_payload)) {
        return;
    }

    // 3. Validazione crittografica (usando la stessa funzione di prima)
    uint32_t verified_time = 0;
    std::cout << "🔍 Verifica crittografica in corso..." << std::endl;
    
    if (verify_timestamp_payload(rx_payload, file_hash, verified_time)) {
        std::cout << "✅ RICEVUTA VALIDA ED ESTREMAMENTE SICURA!" << std::endl;
        std::cout << "📅 Data Unix Validata: " << verified_time << "\n" << std::endl;
    } else {
        std::cout << "❌ RICEVUTA COMPROMESSA O FILE MODIFICATO!\n" << std::endl;
    }
}

void handle_disconnect(int sockfd, Session& session) {
    send_secure_message(sockfd, session, CMD_DISCONNECT, {});
    std::cout << "\n[Client] Disconnessione sicura in corso..." << std::endl;
    
    OPENSSL_cleanse(session.client_write_key.data(), session.client_write_key.size());
    OPENSSL_cleanse(session.server_write_key.data(), session.server_write_key.size());
    
    close(sockfd);
    std::cout << "[Client] Canale chiuso e memoria bonificata." << std::endl;
}

void run_client_app(int sockfd, Session& session) {
    bool running = true;
    while (running) {
        std::cout << "=================================" << std::endl;
        std::cout << "      TIME STAMPING SERVICE      " << std::endl;
        std::cout << "=================================" << std::endl;
        std::cout << " 1. Richiedi Timestamp di un file" << std::endl;
        std::cout << " 2. Verifica un Timestamp esistente (Offline)" << std::endl;
        std::cout << " 3. Controlla Saldo disponibile" << std::endl;
        std::cout << " 4. Esci" << std::endl;
        std::cout << "---------------------------------" << std::endl;
        std::cout << "Seleziona un'opzione (1-4): ";
        
        std::string input;
        std::cin >> input;

        if (input == "1") {
            handle_timestamp(sockfd, session);
        } else if (input == "2") {
            handle_offline_verification();
        } else if (input == "3") {
            handle_balance(sockfd, session);
        } else if (input == "4") {
            handle_disconnect(sockfd, session);
            running = false;
        } else {
            std::cout << "\n⚠️ Opzione non valida. Riprova.\n" << std::endl;
        }
    }
}