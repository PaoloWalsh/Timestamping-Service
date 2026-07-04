#include <iostream>
#include <vector>
#include <unordered_map>
#include <map>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/select.h>
#include <cstring>
#include <openssl/evp.h>

#include "secure_channel.hpp"
#include "protocol_types.hpp"
#include "crypto_utils.hpp"

// Prototipo dell'orchestratore applicativo (definito in server_app.cpp)
bool process_client_message(int client_sock, Session& session, UserDatabase& db);

// ==========================================
// 1. GESTIONE DATABASE
// ==========================================
#include <fstream>

UserDatabase load_database() {
    UserDatabase db;
    std::ifstream in_file("users_db.txt");
    
    if (!in_file) {
        std::cerr << "[Server] File users_db.txt non trovato. Generazione password sicure (PBKDF2) in corso..." << std::endl;
        
        // Creazione dinamica: ogni utente avrà un salt casuale unico
        db["matteo"] = {hash_password_pbkdf2("1234"), 0, 10};
        db["admin"]  = {hash_password_pbkdf2("0000"), 5, 5};
        db["guest"]  = {hash_password_pbkdf2("password"), 2, 0};
        
        return db;
    }

    std::string user, hash;
    uint32_t nc, nr;
    while (in_file >> user >> hash >> nc >> nr) {
        db[user] = {hash, nc, nr};
    }
    
    std::cout << "[Server] Database caricato. Utenti registrati: " << db.size() << std::endl;
    return db;
}

// ==========================================
// 2. MODULI DI RETE (Helper)
// ==========================================

int setup_master_socket(int port) {
    int master_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (master_sock < 0) return -1;

    int opt = 1;
    setsockopt(master_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in server_addr{};
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(port);

    if (bind(master_sock, reinterpret_cast<sockaddr*>(&server_addr), sizeof(server_addr)) < 0) {
        close(master_sock);
        return -1;
    }

    if (listen(master_sock, 10) < 0) {
        close(master_sock);
        return -1;
    }

    return master_sock;
}

void accept_new_client(int master_sock, UserDatabase& db, std::map<int, Session>& active_sessions, fd_set& master_set, int& max_sd) {
    sockaddr_in client_addr{};
    socklen_t client_len = sizeof(client_addr);
    int new_sock = accept(master_sock, reinterpret_cast<sockaddr*>(&client_addr), &client_len);
    
    if (new_sock < 0) return;

    std::cout << "[Server] Nuova connessione in ingresso accettata." << std::endl;
    
    Session new_session;
    new_session.is_client = false;

    // L'handshake crittografico è sincrono: se fallisce, tagliamo subito il ponte
    if (perform_server_handshake(new_sock, db, new_session)) {
        FD_SET(new_sock, &master_set);
        if (new_sock > max_sd) max_sd = new_sock;
        active_sessions[new_sock] = new_session;
        std::cout << "[Server] Canale sicuro stabilito per l'utente: " << new_session.username << std::endl;
    } else {
        std::cerr << "[Server] Handshake fallito o utente non autorizzato. Connessione chiusa." << std::endl;
        close(new_sock);
    }
}

void disconnect_client(int client_sock, std::map<int, Session>& active_sessions, fd_set& master_set) {
    auto it = active_sessions.find(client_sock);
    if (it != active_sessions.end()) {
        Session& current_session = it->second;
        std::cout << "[Server] Disconnessione e pulizia RAM per utente: " << current_session.username << std::endl;
        
        // PFS CLEANUP: Bonifica immediata del materiale crittografico
        OPENSSL_cleanse(current_session.client_write_key.data(), current_session.client_write_key.size());
        OPENSSL_cleanse(current_session.server_write_key.data(), current_session.server_write_key.size());
        
        active_sessions.erase(it);
    }

    // Rimozione dal set di monitoraggio e chiusura fisica del socket
    close(client_sock);
    FD_CLR(client_sock, &master_set);
}

// ==========================================
// 3. EVENT LOOP PRINCIPALE
// ==========================================

int main(int argc, char* argv[]) {
    int port = 8080;
    if (argc > 1) port = std::stoi(argv[1]);

    UserDatabase db = load_database();
    std::map<int, Session> active_sessions;

    int master_sock = setup_master_socket(port);
    if (master_sock < 0) {
        std::cerr << "[Server] Errore critico nel setup del Master Socket." << std::endl;
        return 1;
    }

    std::cout << "[Server] Online e in ascolto sulla porta " << port << "..." << std::endl;

    fd_set master_set, read_fds;
    FD_ZERO(&master_set);
    FD_SET(master_sock, &master_set);
    int max_sd = master_sock;

    while (true) {
        read_fds = master_set; 
        
        if (select(max_sd + 1, &read_fds, nullptr, nullptr, nullptr) < 0) {
            std::cerr << "[Server] Errore critico nella select(). Chiusura." << std::endl;
            break;
        }

        for (int i = 0; i <= max_sd; ++i) {
            if (FD_ISSET(i, &read_fds)) {
                
                if (i == master_sock) {
                    // Modulo 1: Accettazione nuovo utente
                    accept_new_client(master_sock, db, active_sessions, master_set, max_sd);
                } 
                else {
                    // Modulo 2: Servizio utente esistente
                    Session& current_session = active_sessions[i];
                    bool keep_alive = process_client_message(i, current_session, db);

                    if (!keep_alive) {
                        // Modulo 3: Chiusura sicura
                        disconnect_client(i, active_sessions, master_set);
                    }
                }
            }
        }
    }

    close(master_sock);
    return 0;
}