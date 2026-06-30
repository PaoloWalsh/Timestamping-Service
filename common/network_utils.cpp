#include "network_utils.hpp"
#include <sys/socket.h>
#include <arpa/inet.h> // Per htonl e ntohl
#include <iostream>

bool send_all(int sockfd, const uint8_t* buffer, size_t len) {
    size_t total_sent = 0;
    while (total_sent < len) {
        // MSG_NOSIGNAL evita che il programma crashi con SIGPIPE se il client si disconnette
        ssize_t bytes = send(sockfd, buffer + total_sent, len - total_sent, MSG_NOSIGNAL);
        
        if (bytes <= 0) {
            // Errore di rete o disconnessione
            return false; 
        }
        total_sent += bytes;
    }
    return true;
}

bool recv_all(int sockfd, uint8_t* buffer, size_t len) {
    size_t total_received = 0;
    while (total_received < len) {
        ssize_t bytes = recv(sockfd, buffer + total_received, len - total_received, 0);
        
        if (bytes <= 0) {
            // Se ritorna 0, il peer ha chiuso la connessione. Se < 0, è un errore.
            return false; 
        }
        total_received += bytes;
    }
    return true;
}


// La lunghezza viene inviata in chiaro non essendo un informazione confidenziale, se modificata AES-GCM si accorgerà che il pacchetto ricevuto non corrisponde
// al tag che è calcolato su un numero diverso di byteS
bool send_packet(int sockfd, const std::vector<uint8_t>& payload) {
    // 1. Calcola e converti la lunghezza in Network Byte Order (Big-Endian)
    uint32_t payload_len = payload.size();
    uint32_t net_len = htonl(payload_len);

    // 2. Invia l'header (i 4 byte della lunghezza)
    if (!send_all(sockfd, reinterpret_cast<const uint8_t*>(&net_len), sizeof(net_len))) {
        return false;
    }

    // 3. Invia il payload vero e proprio
    if (payload_len > 0) {
        if (!send_all(sockfd, payload.data(), payload_len)) {
            return false;
        }
    }

    return true;
}

bool receive_packet(int sockfd, std::vector<uint8_t>& payload_out) {
    // 1. Leggi l'header (esattamente 4 byte)
    uint32_t net_len;
    if (!recv_all(sockfd, reinterpret_cast<uint8_t*>(&net_len), sizeof(net_len))) {
        return false;
    }

    // 2. Riconverti in Host Byte Order (Little-Endian per x86)
    uint32_t payload_len = ntohl(net_len);

    // Prevenzione base contro attacchi di esaurimento memoria (es. client invia lunghezza = 4GB)
    // Se il pacchetto è palesemente troppo grosso per il nostro protocollo, abortiamo.
    const uint32_t MAX_PACKET_SIZE = 10 * 1024 * 1024; // 10 MB limit
    if (payload_len > MAX_PACKET_SIZE) {
        std::cerr << "[Network] Errore: Pacchetto troppo grande rifiutato." << std::endl;
        return false;
    }

    // 3. Alloca la memoria esatta e ricevi il payload
    payload_out.resize(payload_len);
    if (payload_len > 0) {
        if (!recv_all(sockfd, payload_out.data(), payload_len)) {
            return false;
        }
    }

    return true;
}   