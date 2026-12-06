#include <iostream>
#include <vector>
#include <string>
#include <cstring>
#include <fstream>
#include <ctime>
#include <arpa/inet.h>

#include "server/server_app.hpp"
#include "common/config.hpp"
#include "common/secure_channel.hpp"
#include "common/crypto_utils.hpp"
#include "common/protocol_types.hpp"

// ==========================================
// FUNZIONI DI SUPPORTO (Database I/O)
// ==========================================

/**
 * @brief Salva il database in RAM su file di testo per garantire la persistenza.
 * Formato riga: username hash_password nc nr
 */
static void save_database_to_disk(const UserDatabase& db) {
    std::ofstream out_file(tss::USERS_DB_PATH, std::ios::trunc);
    if (!out_file) {
        std::cerr << "[Server] ALLARME: Impossibile sovrascrivere " << tss::USERS_DB_PATH << ". I dati non sono salvati!" << std::endl;
        return;
    }

    for (const auto& pair : db) {
        out_file << pair.first << " " 
                 << pair.second.pwd_hash << " " 
                 << pair.second.nc << " " 
                 << pair.second.nr << "\n";
    }
    out_file.close();
}

// ==========================================
// HANDLER SPECIALIZZATI (Logica di Business)
// ==========================================

static void handle_client_balance(int client_sock, Session& session, UserDatabase& db) {
    auto it = db.find(session.username);
    if (it == db.end()) {
        send_secure_message(client_sock, session, CMD_ERROR, {});
        return;
    }

    uint32_t nc = it->second.nc;
    uint32_t nr = it->second.nr;

    // Conversione in Network Byte Order (Big Endian)
    uint32_t net_nc = htonl(nc);
    uint32_t net_nr = htonl(nr);

    std::vector<uint8_t> payload;
    uint8_t* ptr_nc = reinterpret_cast<uint8_t*>(&net_nc);
    uint8_t* ptr_nr = reinterpret_cast<uint8_t*>(&net_nr);
    
    payload.insert(payload.end(), ptr_nc, ptr_nc + sizeof(uint32_t));
    payload.insert(payload.end(), ptr_nr, ptr_nr + sizeof(uint32_t));

    if (send_secure_message(client_sock, session, CMD_OK, payload)) {
        std::cout << "[Server] Inviato saldo a " << session.username 
                  << " (Consumati: " << nc << ", Rimanenti: " << nr << ")." << std::endl;
    }
}

static void handle_client_timestamp(int client_sock, Session& session, UserDatabase& db, const std::vector<uint8_t>& rx_payload) {
    std::cout << "[Server] Elaborazione richiesta Timestamp per: " << session.username << std::endl;

    // 1. Validazione input e controllo fondi
    if (rx_payload.size() != HASH_SIZE) {
        std::cerr << "[Server] Errore: l'hash ricevuto non è di 32 byte." << std::endl;
        send_secure_message(client_sock, session, CMD_ERROR, {});
        return;
    }

    auto it = db.find(session.username);
    if (it == db.end() || it->second.nr == 0) {
        std::cerr << "[Server] Richiesta rifiutata: l'utente " << session.username << " ha esaurito i timestamp." << std::endl;
        send_secure_message(client_sock, session, CMD_ERROR, {});
        return;
    }

    // 2. Generazione del Tempo e preparazione formati
    // Usiamo time(nullptr) che restituisce i secondi Unix Epoch, castato a uint32_t (fino al 2106 siamo salvi)
    uint32_t current_time = static_cast<uint32_t>(std::time(nullptr));
    uint32_t net_time = htonl(current_time);

    // 3. Costruzione del Transcript per la firma: (hash || time)
    std::vector<uint8_t> transcript;
    transcript.insert(transcript.end(), rx_payload.begin(), rx_payload.end()); // 32 byte hash
    
    uint8_t* time_bytes = reinterpret_cast<uint8_t*>(&net_time);
    transcript.insert(transcript.end(), time_bytes, time_bytes + sizeof(uint32_t)); // 4 byte tempo

    // 4. Firma Asimmetrica del Transcript
    EVP_PKEY* ts_privkey = load_key_from_pem(tss::SERVER_PRIV_KTS_PATH, false);
    if (!ts_privkey) {
        std::cerr << "[Server] Errore critico: impossibile caricare la chiave di firma TSA." << std::endl;
        send_secure_message(client_sock, session, CMD_ERROR, {});
        return;
    }

    std::vector<uint8_t> signature = ecdsa_sign(ts_privkey, transcript);
    EVP_PKEY_free(ts_privkey); // Bonifica RAM della chiave privata

    if (signature.empty()) {
        std::cerr << "[Server] Errore durante la generazione della firma ECDSA." << std::endl;
        send_secure_message(client_sock, session, CMD_ERROR, {});
        return;
    }

    // 5. Aggiornamento DB e persistenza (Transazione)
    it->second.nc++;
    it->second.nr--;
    save_database_to_disk(db);

    // 6. Costruzione del Payload di Risposta e invio
    // Formato: [HASH (32)] [TIME (4)] [SIGNATURE (var)]
    std::vector<uint8_t> tx_payload;
    tx_payload.insert(tx_payload.end(), rx_payload.begin(), rx_payload.end());
    tx_payload.insert(tx_payload.end(), time_bytes, time_bytes + sizeof(uint32_t));
    tx_payload.insert(tx_payload.end(), signature.begin(), signature.end());

    if (send_secure_message(client_sock, session, CMD_OK, tx_payload)) {
        std::cout << "[Server] Timestamp firmato e inviato con successo. Crediti residui: " << it->second.nr << std::endl;
    }
}

// ==========================================
// ORCHESTRATORE PRINCIPALE
// ==========================================

bool process_client_message(int client_sock, Session& session, UserDatabase& db) {
    uint8_t cmd;
    std::vector<uint8_t> payload;

    if (!receive_secure_message(client_sock, session, cmd, payload)) {
        return false; 
    }

    switch (cmd) {
        case CMD_BALANCE:
            handle_client_balance(client_sock, session, db);
            break;

        case CMD_TIMESTAMP:
            handle_client_timestamp(client_sock, session, db, payload);
            break;

        case CMD_DISCONNECT:
            send_secure_message(client_sock, session, CMD_OK, {});
            return false;

        default:
            std::cerr << "[Server] Ricevuto comando sconosciuto (" << (int)cmd << ")." << std::endl;
            send_secure_message(client_sock, session, CMD_ERROR, {});
            break;
    }

    return true; 
}