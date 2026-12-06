#ifndef SECURE_CHANNEL_HPP
#define SECURE_CHANNEL_HPP

#include <string>
#include <vector>
#include <cstdint>
#include <unordered_map>

// ==========================================
// 1. STATO DELLA SESSIONE (Condiviso)
// ==========================================

// Questa struttura sopravvive in RAM per tutta la durata della connessione TCP.
// Nel Server, avremo una mappa <int_socket, Session> per gestire più client.
// Nel Client, ne basterà instanziare una singola.
struct Session {
    std::vector<uint8_t> client_write_key;
    std::vector<uint8_t> server_write_key;
    uint32_t seq_c = 0;
    uint32_t seq_s = 0;
    std::string username;
    bool is_client; // <-- NUOVO: ci dice chi siamo
};

// ==========================================
// 2. DATABASE UTENTI (Solo per il Server)
// ==========================================

// Mappa in memoria: Username -> Hash della Password
// Passata per riferimento al server_handshake per validare M3 in modo sicuro.
struct UserRecord {
    std::string pwd_hash;
    uint32_t nc; // Timestamp consumati
    uint32_t nr; // Timestamp rimanenti
};
using UserDatabase = std::unordered_map<std::string, UserRecord>;


// ==========================================
// 3. INTERFACCIA PUBBLICA DI RETE
// ==========================================

/**
 * @brief Esegue l'intero handshake lato Client (Fasi 1, 3, 4).
 * * @param sockfd Il file descriptor del socket TCP già connesso al server.
 * @param username L'username in chiaro inserito dall'utente.
 * @param password La password in chiaro inserita dall'utente (da pulire poi in RAM).
 * @param out_session Riferimento alla struttura che verrà popolata con chiavi e contatori.
 * @return true se l'handshake e l'autenticazione hanno successo, false altrimenti.
 */
bool perform_client_handshake(int sockfd, 
                              const std::string& username, 
                              const std::string& password, 
                              Session& out_session);

/**
 * @brief Esegue l'intero handshake lato Server (Fasi 2, 4).
 * * @param client_sockfd Il socket specifico appena accettato con accept().
 * @param db Riferimento al database utenti in RAM per validare le credenziali.
 * @param out_session Riferimento alla struttura che verrà popolata se l'utente è valido.
 * @return true se l'handshake e l'autenticazione hanno successo, false altrimenti.
 */
bool perform_server_handshake(int client_sockfd, 
                              const UserDatabase& db, 
                              Session& out_session);


// ==========================================
// 4. API APPLICATIVA DEL CANALE SICURO
// ==========================================

/**
 * @brief Formatta, cifra e invia un messaggio applicativo sul canale sicuro.
 * * Prende un comando e un payload in chiaro, costruisce l'intestazione sicura 
 * (generando un nuovo IV e inserendo il Sequence Number corrente come AAD), 
 * cifra il tutto con AES-256-GCM e lo trasmette sul socket. Incrementa 
 * automaticamente il Sequence Number di trasmissione in caso di successo.
 * * @param sockfd Il file descriptor del socket TCP connesso.
 * @param session Riferimento alla sessione corrente (contiene chiavi, ruolo e contatori).
 * @param cmd Il comando applicativo da inviare (es. CMD_BALANCE, CMD_OK).
 * @param payload I dati in chiaro da allegare (può essere un vector vuoto se non necessari).
 * @return true se la cifratura e l'invio sono andati a buon fine, false altrimenti.
 */
bool send_secure_message(int sockfd, 
                         Session& session, 
                         uint8_t cmd, 
                         const std::vector<uint8_t>& payload);

/**
 * @brief Riceve, autentica e decifra un messaggio dal canale sicuro.
 * * Legge un pacchetto dalla rete, verifica che il Sequence Number (AAD) corrisponda 
 * a quello atteso per prevenire Replay Attack, e decifra il payload verificando 
 * il Tag GCM. Se l'autenticazione ha successo, estrae il comando e il payload 
 * in chiaro e incrementa il Sequence Number atteso.
 * * @param sockfd Il file descriptor del socket TCP connesso.
 * @param session Riferimento alla sessione corrente per ottenere la chiave del peer e il contatore.
 * @param[out] cmd_out Variabile in cui verrà salvato il comando ricevuto.
 * @param[out] payload_out Vector che verrà popolato con i dati decifrati in chiaro.
 * @return true se il messaggio è autentico e decifrato con successo. false se 
 * la rete cade, il Sequence Number è errato o il Tag GCM è manomesso.
 */
bool receive_secure_message(int sockfd, 
                            Session& session, 
                            uint8_t& cmd_out, 
                            std::vector<uint8_t>& payload_out);                              

#endif // SECURE_CHANNEL_HPP