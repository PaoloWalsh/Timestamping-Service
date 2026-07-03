#include "secure_channel.hpp"
#include "crypto_utils.hpp"
#include "network_utils.hpp"
#include "protocol_types.hpp"

#include <iostream>
#include <cstring>
#include <openssl/rand.h>
#include <arpa/inet.h>


/**
 * Si potrebbe creare una funzione per ogni fase per rendere il tutto ancora più modulare
 */
/**
 * Nome dei file per le chiavi del server è hardcoded
 */


bool perform_client_handshake(int sockfd, 
                              const std::string& username, 
                              const std::string& password, 
                              Session& out_session) {
    
    // ==========================================
    // FASE 1: Inizializzazione (M1: Client -> Server)
    // ==========================================
    
    // 1. Genera Nonce del Client (Nc)
    std::vector<uint8_t> Nc(NONCE_SIZE);
    if (RAND_bytes(Nc.data(), Nc.size()) != 1) {
        std::cerr << "[Client] Errore critico: RAND_bytes fallito." << std::endl;
        return false;
    }

    // 2. Genera Chiave Effimera (Pub_E,c)
    std::vector<uint8_t> pub_Ec_bytes;
    EVP_PKEY* my_ephemeral = generate_ephemeral_key(pub_Ec_bytes);
    if (!my_ephemeral) return false;

    // 3. Costruisci e invia M1: [CMD_AUTH] [Nc] [Pub_Ec]
    std::vector<uint8_t> m1;
    m1.push_back(CMD_AUTH); // Diciamo al server che stiamo iniziando l'handshake
    m1.insert(m1.end(), Nc.begin(), Nc.end());
    m1.insert(m1.end(), pub_Ec_bytes.begin(), pub_Ec_bytes.end());

    if (!send_packet(sockfd, m1, false)) {
        EVP_PKEY_free(my_ephemeral);
        return false;
    }

    // ==========================================
    // FASE 3: Scambio e Derivazione (M2: Server -> Client)
    // ==========================================
    
    // 1. Ricevi M2
    std::vector<uint8_t> m2;
    if (!receive_packet(sockfd, m2, false)) {
        EVP_PKEY_free(my_ephemeral);
        return false;
    }

    // 2. Parsing di M2: [Ns (16)] [Pub_Es (91)] [Firma (variabile)]
    // Nota: 91 byte è la dimensione DER standard per la P-256 pubblica.
    const size_t P256_PUB_SIZE = 91; 
    if (m2.size() <= NONCE_SIZE + P256_PUB_SIZE) {
        std::cerr << "[Client] Pacchetto M2 malformato o troppo corto." << std::endl;
        EVP_PKEY_free(my_ephemeral);
        return false;
    }

    std::vector<uint8_t> Ns(m2.begin(), m2.begin() + NONCE_SIZE);
    std::vector<uint8_t> pub_Es_bytes(m2.begin() + NONCE_SIZE, m2.begin() + NONCE_SIZE + P256_PUB_SIZE);
    std::vector<uint8_t> signature(m2.begin() + NONCE_SIZE + P256_PUB_SIZE, m2.end());

    // 3. Ricostruisci il Transcript per verificare la firma: T = (Nc || Ns || Pub_Ec || Pub_Es)
    std::vector<uint8_t> transcript;
    transcript.insert(transcript.end(), Nc.begin(), Nc.end());
    transcript.insert(transcript.end(), Ns.begin(), Ns.end());
    transcript.insert(transcript.end(), pub_Ec_bytes.begin(), pub_Ec_bytes.end());
    transcript.insert(transcript.end(), pub_Es_bytes.begin(), pub_Es_bytes.end());

    // 4. Carica la chiave a lungo termine del Server (Pinning) e verifica
    EVP_PKEY* server_long_term_pub = load_key_from_pem("server_pubKc.pem", true);
    if (!server_long_term_pub) {
        EVP_PKEY_free(my_ephemeral);
        return false;
    }

    bool sig_ok = ecdsa_verify(server_long_term_pub, transcript, signature);
    EVP_PKEY_free(server_long_term_pub); // Non ci serve più in RAM

    if (!sig_ok) {
        std::cerr << "[Client] ERRORE DI SICUREZZA: Firma del server invalida (Possibile MitM)!" << std::endl;
        EVP_PKEY_free(my_ephemeral);
        return false;
    }

    // 5. Deriva il Segreto Condiviso
    std::vector<uint8_t> shared_secret = derive_shared_secret(my_ephemeral, pub_Es_bytes);
    
    // PFS CLEANUP 1: Distruggi la tua chiave privata effimera
    EVP_PKEY_free(my_ephemeral); 

    // 6. Deriva le Chiavi Simmetriche
    if (!derive_symmetric_keys(shared_secret, out_session.client_write_key, out_session.server_write_key)) {
        OPENSSL_cleanse(shared_secret.data(), shared_secret.size());
        return false;
    }

    // PFS CLEANUP 2: Distruggi il segreto condiviso
    OPENSSL_cleanse(shared_secret.data(), shared_secret.size());

    // Inizializza i Sequence Number della sessione
    out_session.seq_c = 0;
    out_session.seq_s = 0;
    out_session.username = username;

    // ==========================================
    // FASE 4: Autenticazione Utente (M3 -> Server)
    // ==========================================

    // 1. Prepara il payload in chiaro (username + ":" + password)
    std::string auth_string = username + ":" + password;
    std::vector<uint8_t> auth_payload(auth_string.begin(), auth_string.end());

    // CLEANUP CREDENZIALI: Pulizia immediata della variabile string locale
    OPENSSL_cleanse(auth_string.data(), auth_string.size());

    // 2. Prepara l'Header GCM e l'IV
    SecureMessageHeader header;
    header.sequence_number = htonl(out_session.seq_c);
    if (RAND_bytes(header.iv, GCM_IV_SIZE) != 1) return false;

    // 3. Cifra il payload
    std::vector<uint8_t> ciphertext;
    if (!aes_gcm_encrypt(auth_payload, out_session.client_write_key, header.iv, header.sequence_number, ciphertext, header.tag)) {
        OPENSSL_cleanse(auth_payload.data(), auth_payload.size());
        return false;
    }
    
    OPENSSL_cleanse(auth_payload.data(), auth_payload.size()); // Pulisci anche il vector

    // 4. Invia M3 (Header + Ciphertext)
    std::vector<uint8_t> m3;
    uint8_t* header_ptr = reinterpret_cast<uint8_t*>(&header);
    m3.insert(m3.end(), header_ptr, header_ptr + sizeof(SecureMessageHeader));
    m3.insert(m3.end(), ciphertext.begin(), ciphertext.end());

    if (!send_packet(sockfd, m3)) return false;
    out_session.seq_c++; // Incrementa il sequence number dopo l'invio

    // ==========================================
    // FASE 4b: Risposta Server (M4)
    // ==========================================

    std::vector<uint8_t> m4;
    if (!receive_packet(sockfd, m4) || m4.size() < sizeof(SecureMessageHeader)) {
        return false;
    }

    // Estrai header
    SecureMessageHeader srv_header;
    std::memcpy(&srv_header, m4.data(), sizeof(SecureMessageHeader));
    
    // Estrai ciphertext
    std::vector<uint8_t> m4_ciphertext(m4.begin() + sizeof(SecureMessageHeader), m4.end());

    // Decifra
    std::vector<uint8_t> m4_plaintext;
    if (!aes_gcm_decrypt(m4_ciphertext, out_session.server_write_key, srv_header.iv, srv_header.tag, srv_header.sequence_number, m4_plaintext)) {
        std::cerr << "[Client] Errore di autenticazione GCM in ricezione M4." << std::endl;
        return false;
    }

    // Verifica Sequence Number
    if (ntohl(srv_header.sequence_number) != out_session.seq_s) {
        std::cerr << "[Client] Allarme Replay Attack: Sequence Number errato dal server." << std::endl;
        return false;
    }
    out_session.seq_s++; // Incrementa il counter atteso dal server

    // Verifica l'esito dell'autenticazione
    if (m4_plaintext.empty() || m4_plaintext[0] != CMD_OK) {
        std::cerr << "[Client] Autenticazione fallita. Credenziali errate." << std::endl;
        return false;
    }

    std::cout << "[Client] Handshake completato e Canale Sicuro stabilito con successo!" << std::endl;
    return true;
}


bool perform_server_handshake(int client_sockfd, 
                              const UserDatabase& db, 
                              Session& out_session) {
    
    const size_t P256_PUB_SIZE = 91;

    // ==========================================
    // FASE 2: Ricezione M1 e Invio M2
    // ==========================================
    
    // 1. Ricevi M1 dal client
    std::vector<uint8_t> m1;
    if (!receive_packet(client_sockfd, m1, false)) {
        return false;
    }

    // Validation e Parsing di M1: [CMD_AUTH (1)] [Nc (16)] [Pub_Ec (91)]
    if (m1.size() != 1 + NONCE_SIZE + P256_PUB_SIZE || m1[0] != CMD_AUTH) {
        std::cerr << "[Server] Errore: Pacchetto M1 malformato o comando non valido." << std::endl;
        return false;
    }

    std::vector<uint8_t> Nc(m1.begin() + 1, m1.begin() + 1 + NONCE_SIZE);
    std::vector<uint8_t> pub_Ec_bytes(m1.begin() + 1 + NONCE_SIZE, m1.end());

    // 2. Genera Nonce del Server (Ns)
    std::vector<uint8_t> Ns(NONCE_SIZE);
    if (RAND_bytes(Ns.data(), Ns.size()) != 1) {
        std::cerr << "[Server] Errore critico: RAND_bytes fallito." << std::endl;
        return false;
    }

    // 3. Genera Chiave Effimera del Server (Pub_E,s)
    std::vector<uint8_t> pub_Es_bytes;
    EVP_PKEY* my_ephemeral = generate_ephemeral_key(pub_Es_bytes);
    if (!my_ephemeral) return false;

    // 4. Calcola il Segreto Condiviso (operazione immediata per il transcript)
    std::vector<uint8_t> shared_secret = derive_shared_secret(my_ephemeral, pub_Ec_bytes);

    // 5. Costruisci il Transcript e firma: T = (Nc || Ns || Pub_Ec || Pub_Es)
    std::vector<uint8_t> transcript;
    transcript.insert(transcript.end(), Nc.begin(), Nc.end());
    transcript.insert(transcript.end(), Ns.begin(), Ns.end());
    transcript.insert(transcript.end(), pub_Ec_bytes.begin(), pub_Ec_bytes.end());
    transcript.insert(transcript.end(), pub_Es_bytes.begin(), pub_Es_bytes.end());

    // Carica la chiave privata a lungo termine del Server per firmare
    EVP_PKEY* server_private_key = load_key_from_pem("server_privKc.pem", false);
    if (!server_private_key) {
        EVP_PKEY_free(my_ephemeral);
        OPENSSL_cleanse(shared_secret.data(), shared_secret.size());
        return false;
    }

    std::vector<uint8_t> signature = ecdsa_sign(server_private_key, transcript);
    EVP_PKEY_free(server_private_key); // Rimosso subito dalla RAM dopo l'uso

    // 6. Costruisci e invia M2: [Ns (16)] [Pub_Es (91)] [Firma (variabile)]
    std::vector<uint8_t> m2;
    m2.insert(m2.end(), Ns.begin(), Ns.end());
    m2.insert(m2.end(), pub_Es_bytes.begin(), pub_Es_bytes.end());
    m2.insert(m2.end(), signature.begin(), signature.end());

    if (!send_packet(client_sockfd, m2, false)) {
        EVP_PKEY_free(my_ephemeral);
        OPENSSL_cleanse(shared_secret.data(), shared_secret.size());
        return false;
    }

    // ==========================================
    // FASE 3: Derivazione Chiavi Locali (PFS)
    // ==========================================
    
    if (!derive_symmetric_keys(shared_secret, out_session.client_write_key, out_session.server_write_key)) {
        EVP_PKEY_free(my_ephemeral);
        OPENSSL_cleanse(shared_secret.data(), shared_secret.size());
        return false;
    }

    // PFS CLEANUP: Distruzione immediata del materiale transitorio
    EVP_PKEY_free(my_ephemeral);
    OPENSSL_cleanse(shared_secret.data(), shared_secret.size());

    // Inizializza i Sequence Number simmetrici rispetto al client
    out_session.seq_c = 0;
    out_session.seq_s = 0;

    // ==========================================
    // FASE 4: Ricezione e Verifica Autenticazione (M3)
    // ==========================================
    
    std::vector<uint8_t> m3;
    if (!receive_packet(client_sockfd, m3) || m3.size() < sizeof(SecureMessageHeader)) {
        return false;
    }

    // Estrazione dell'header del canale sicuro
    SecureMessageHeader cli_header;
    std::memcpy(&cli_header, m3.data(), sizeof(SecureMessageHeader));

    // Controllo Sequence Number per prevenire Replay Attack
    if (ntohl(cli_header.sequence_number) != out_session.seq_c) {
        std::cerr << "[Server] Allarme Sicurezza: Sequence Number non coerente in M3." << std::endl;
        return false;
    }

    // Estrazione e decifratura del payload cifrato
    std::vector<uint8_t> m3_ciphertext(m3.begin() + sizeof(SecureMessageHeader), m3.end());
    std::vector<uint8_t> m3_plaintext;

    if (!aes_gcm_decrypt(m3_ciphertext, out_session.client_write_key, cli_header.iv, cli_header.tag, cli_header.sequence_number, m3_plaintext)) {
        std::cerr << "[Server] Decryption o autenticazione AES-GCM fallita per M3." << std::endl;
        return false;
    }
    out_session.seq_c++; // Incrementa dopo una ricezione autenticata con successo

    // Parsing delle credenziali: "username:password"
    std::string auth_string(m3_plaintext.begin(), m3_plaintext.end());
    OPENSSL_cleanse(m3_plaintext.data(), m3_plaintext.size()); // Svuota subito il buffer grezzo

    size_t colon_pos = auth_string.find(':');
    if (colon_pos == std::string::npos) {
        OPENSSL_cleanse(auth_string.data(), auth_string.size());
        return false;
    }

    std::string username = auth_string.substr(0, colon_pos);
    std::string password = auth_string.substr(colon_pos + 1);
    OPENSSL_cleanse(auth_string.data(), auth_string.size()); // Cancella la stringa combinata

    // Calcolo dell'hash della password per il confronto sul Database (usando SHA-256)
    std::vector<uint8_t> pass_bytes(password.begin(), password.end());
    std::vector<uint8_t> pass_hash = calculate_sha256(pass_bytes);
    
    // Pulizia immediata della password in chiaro in RAM
    OPENSSL_cleanse(password.data(), password.size());
    OPENSSL_cleanse(pass_bytes.data(), pass_bytes.size());

    // Conversione dell'hash in stringa esadecimale per il match testuale nel DB
    char hex_buf[65];
    for (size_t i = 0; i < pass_hash.size(); ++i) {
        sprintf(hex_buf + (i * 2), "%02x", pass_hash[i]);
    }
    std::string hashed_pass_str(hex_buf);

    // Controllo sul Database utenti in memoria
    auto it = db.find(username);
    bool auth_success = (it != db.end() && it->second.pwd_hash == hashed_pass_str);
    // ==========================================
    // FASE 4b: Invio Esito Autenticazione (M4)
    // ==========================================
    
    std::vector<uint8_t> m4_plaintext;
    if (auth_success) {
        m4_plaintext.push_back(CMD_OK);
        out_session.username = username; // Associa l'utente validato alla sessione di rete
        std::cout << "[Server] Utente '" << username << "' autenticato con successo." << std::endl;
    } else {
        m4_plaintext.push_back(CMD_ERROR);
        std::cerr << "[Server] Tentativo di autenticazione fallito per l'utente: " << username << std::endl;
    }

    // Prepara l'header e cifra la risposta M4
    SecureMessageHeader srv_header;
    srv_header.sequence_number = htonl(out_session.seq_s);
    if (RAND_bytes(srv_header.iv, GCM_IV_SIZE) != 1) return false;

    std::vector<uint8_t> m4_ciphertext;
    if (!aes_gcm_encrypt(m4_plaintext, out_session.server_write_key, srv_header.iv, srv_header.sequence_number, m4_ciphertext, srv_header.tag)) {
        return false;
    }

    // Assemblaggio del pacchetto finale M4
    std::vector<uint8_t> m4;
    uint8_t* h_ptr = reinterpret_cast<uint8_t*>(&srv_header);
    m4.insert(m4.end(), h_ptr, h_ptr + sizeof(SecureMessageHeader));
    m4.insert(m4.end(), m4_ciphertext.begin(), m4_ciphertext.end());

    if (!send_packet(client_sockfd, m4)) return false;
    out_session.seq_s++; // Incrementa il contatore dopo l'invio della risposta

    return auth_success; // Se l'autenticazione è fallita, ritorna false per chiudere il socket nel main
}


bool send_secure_message(int sockfd, Session& session, uint8_t cmd, const std::vector<uint8_t>& payload) {
    // 1. Determina quale chiave e contatore usare in base al nostro ruolo
    const std::vector<uint8_t>& my_key = session.is_client ? session.client_write_key : session.server_write_key;
    uint32_t& my_seq = session.is_client ? session.seq_c : session.seq_s;

    // 2. Prepara il Plaintext: [Comando (1 Byte)] [Payload Variabile]
    std::vector<uint8_t> plaintext;
    plaintext.push_back(cmd);
    plaintext.insert(plaintext.end(), payload.begin(), payload.end());

    // 3. Prepara l'Header GCM e cifra
    SecureMessageHeader header;
    header.sequence_number = htonl(my_seq);
    if (RAND_bytes(header.iv, GCM_IV_SIZE) != 1) return false;

    std::vector<uint8_t> ciphertext;
    if (!aes_gcm_encrypt(plaintext, my_key, header.iv, header.sequence_number, ciphertext, header.tag)) {
        std::cerr << "[SecureChannel] Errore critico durante la cifratura del messaggio." << std::endl;
        return false;
    }

    // 4. Assembla il pacchetto completo: [Header] [Ciphertext]
    std::vector<uint8_t> packet;
    uint8_t* h_ptr = reinterpret_cast<uint8_t*>(&header);
    packet.insert(packet.end(), h_ptr, h_ptr + sizeof(SecureMessageHeader));
    packet.insert(packet.end(), ciphertext.begin(), ciphertext.end());

    // 5. Invia tramite network_utils e incrementa il contatore
    if (!send_packet(sockfd, packet)) return false;
    my_seq++;

    return true;
}

bool receive_secure_message(int sockfd, Session& session, uint8_t& cmd_out, std::vector<uint8_t>& payload_out) {
    // 1. Determina la chiave di decifratura e il contatore atteso dal peer
    const std::vector<uint8_t>& peer_key = session.is_client ? session.server_write_key : session.client_write_key;
    uint32_t& peer_expected_seq = session.is_client ? session.seq_s : session.seq_c;

    // 2. Ricevi il pacchetto da network_utils
    std::vector<uint8_t> packet;
    if (!receive_packet(sockfd, packet) || packet.size() < sizeof(SecureMessageHeader)) {
        return false;
    }

    // 3. Estrai Header e Ciphertext
    SecureMessageHeader header;
    std::memcpy(&header, packet.data(), sizeof(SecureMessageHeader));
    std::vector<uint8_t> ciphertext(packet.begin() + sizeof(SecureMessageHeader), packet.end());

    // 4. Controllo anti-replay preventivo sul Sequence Number
    if (ntohl(header.sequence_number) != peer_expected_seq) {
        std::cerr << "[SecureChannel] Allarme Sicurezza: Sequence Number errato! Atteso: " 
                  << peer_expected_seq << " Ricevuto: " << ntohl(header.sequence_number) << std::endl;
        return false;
    }

    // 5. Decifra e autentica
    std::vector<uint8_t> plaintext;
    if (!aes_gcm_decrypt(ciphertext, peer_key, header.iv, header.tag, header.sequence_number, plaintext)) {
        std::cerr << "[SecureChannel] Allarme Sicurezza: Autenticazione GCM fallita (Manomissione)." << std::endl;
        return false;
    }

    // 6. Separa il Comando dal Payload e aggiorna il contatore
    if (plaintext.empty()) return false;
    
    cmd_out = plaintext[0];
    payload_out.assign(plaintext.begin() + 1, plaintext.end());
    
    peer_expected_seq++;

    return true;
}