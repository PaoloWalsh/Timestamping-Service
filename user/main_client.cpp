#include <iostream>
#include <string>
#include <vector>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <openssl/evp.h>

#include "secure_channel.hpp"
#include "crypto_utils.hpp"

// Dichiarazione della funzione principale della CLI (definita in client_app.cpp)
void run_client_app(int sockfd, Session& session);

int main(int argc, char* argv[]) {
    // 1. CONFIGURAZIONE CON VALORI DI DEFAULT
    // Se l'utente non passa argomenti, il programma usa questi parametri standard
    std::string server_ip = "127.0.0.1";
    int server_port = 8080;
    
    // Gestione dinamica degli argomenti da riga di comando
    if (argc > 1) {
        server_ip = argv[1];
    }
    if (argc > 2) {
        try {
            server_port = std::stoi(argv[2]);
        } catch (...) {
            std::cerr << "[Client] Errore: Porta non valida. Uso il default: 8080" << std::endl;
        }
    }

    std::cout << "[Client] Configurazione di rete impostata su " << server_ip << ":" << server_port << std::endl;

    // 2. ACQUISIZIONE SICURA DELLE CREDENZIALI
    std::string username;
    std::string password;

    std::cout << "Inserisci l'username: ";
    std::getline(std::cin, username);
    
    std::cout << "Inserisci la password: ";
    // Nota didattica: per una sicurezza assoluta in produzione si dovrebbe disattivare 
    // l'echo del terminale prima di leggere la password, ma std::getline è sufficiente per il laboratorio.
    std::getline(std::cin, password); 

    if (username.empty() || password.empty()) {
        std::cerr << "[Client] Errore: Username e password non possono essere vuoti." << std::endl;
        // Bonifica immediata anche in caso di uscita anticipata
        OPENSSL_cleanse(&password[0], password.size());
        return 1;
    }

    // 3. SETUP DELLA CONNESSIONE TCP
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        std::cerr << "[Client] Impossibile creare il socket." << std::endl;
        OPENSSL_cleanse(&password[0], password.size());
        return 1;
    }

    sockaddr_in server_addr{};
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(server_port);
    
    if (inet_pton(AF_INET, server_ip.c_str(), &server_addr.sin_addr) <= 0) {
        std::cerr << "[Client] Indirizzo IP non valido o non supportato." << std::endl;
        close(sockfd);
        OPENSSL_cleanse(&password[0], password.size());
        return 1;
    }

    std::cout << "[Client] Connessione al server in corso..." << std::endl;
    if (connect(sockfd, reinterpret_cast<sockaddr*>(&server_addr), sizeof(server_addr)) < 0) {
        std::cerr << "[Client] Errore di connessione TCP. Il server è attivo?" << std::endl;
        close(sockfd);
        OPENSSL_cleanse(&password[0], password.size());
        return 1;
    }

    // 4. INVOCAZIONE HANDSHAKE SICURO (Fasi 1, 3, 4)
    Session session;
    // Questa variabile deve tracciare che siamo il client per orientare le funzioni di cifratura applicativa
    session.is_client = true; 

    std::cout << "[Client] Avvio dell'Handshake crittografico..." << std::endl;
    bool handshake_ok = perform_client_handshake(sockfd, username, password, session);

    // PULIZIA OBBLIGATORIA: La password in chiaro viene distrutta SUBITO dopo l'handshake.
    // Non deve rimanere in RAM un secondo di più.
    OPENSSL_cleanse(&password[0], password.size());

    if (!handshake_ok) {
        std::cerr << "[Client] Impossibile stabilire il Canale Sicuro. Abortito." << std::endl;
        close(sockfd);
        return 1;
    }

    // 5. DELEGA ALLA LOGICA APPLICATIVA
    // Se l'autenticazione ha successo, entriamo nel loop interattivo delle funzionalità reali
    run_client_app(sockfd, session);

    return 0;
}