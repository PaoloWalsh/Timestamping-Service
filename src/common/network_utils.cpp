#include "common/network_utils.hpp"
#include <sys/socket.h>
#include <arpa/inet.h> // Per htonl e ntohl
#include <cstdio>
#include <iostream>
#include <iomanip>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif



#ifdef DEBUG


void print_raw_traffic(const std::string& step_name, const std::vector<uint8_t>& packet) {
    std::cout << "\n---------------- " << step_name << " ----------------" << std::endl;
    std::cout << "RAW PAYLOAD / HANDSHAKE (length = " << packet.size() << "): \n    0x";
    for (auto b : packet) printf("%02x", b);
    std::cout << "\n--------------------------------------------------\n" << std::endl;
}

void print_aead_traffic(const std::string& direction, const std::vector<uint8_t>& packet) {
    if (packet.size() < 32) {
        print_raw_traffic(direction + " [UNENCRYPTED/ERROR]", packet);
        return;
    }

    std::cout << "\n---------------- " << direction << " ----------------" << std::endl;
    
    // Bytes 0-11: IV
    std::cout << "IV (length = 12): \n    0x";
    for(int i=0; i<12; i++) printf("%02x", packet[i]);
    
    // Bytes 12-27: TAG
    std::cout << "\nTAG (length = 16): \n    0x";
    for(int i=12; i<28; i++) printf("%02x", packet[i]);

    // Bytes 28-31: AAD / Sequence Number
    std::cout << "\nAAD / SEQ (length = 4): \n    ";
    for(int i=28; i<32; i++) printf("%02x", packet[i]);
    
    // Bytes 32+: Ciphertext
    std::cout << "\nCIPHERTEXT (length = " << packet.size() - 32 << "): \n    0x";
    for(size_t i=32; i<packet.size(); i++) printf("%02x", packet[i]);
    
    std::cout << "\n--------------------------------------------------\n" << std::endl;
}
#endif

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
bool send_packet(int sockfd, const std::vector<uint8_t>& payload, bool is_aead) {
    // 1. Calcola e converti la lunghezza in Network Byte Order (Big-Endian)
    uint32_t payload_len = payload.size();
    uint32_t net_len = htonl(payload_len);

    #ifdef DEBUG
        if (is_aead) {
            print_aead_traffic("OUTGOING AEAD MSG", payload);
        } else {
            print_raw_traffic("OUTGOING RAW HANDSHAKE", payload);
        }
    #else
        (void)is_aead;
    #endif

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

bool receive_packet(int sockfd, std::vector<uint8_t>& payload_out, bool is_aead) {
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

    #ifdef DEBUG
        if (is_aead) {
            print_aead_traffic("INCOMING AEAD MSG", payload_out);
        } else {
            print_raw_traffic("INCOMING RAW HANDSHAKE", payload_out);
        }
    #else
        (void)is_aead;
    #endif

    return true;
}   
