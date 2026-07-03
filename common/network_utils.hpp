#ifndef NETWORK_UTILS_HPP
#define NETWORK_UTILS_HPP

#include <vector>
#include <cstdint>
#include <cstddef>
#include <string>

// ==========================================
// FUNZIONI DI BASSO LIVELLO (Stream TCP)
// ==========================================

// Invia ESATTAMENTE 'len' byte sul socket. Ritorna false se la connessione cade.
bool send_all(int sockfd, const uint8_t* buffer, size_t len);

// Riceve ESATTAMENTE 'len' byte dal socket. Ritorna false se la connessione cade.
bool recv_all(int sockfd, uint8_t* buffer, size_t len);

// ==========================================
// FUNZIONI DI ALTO LIVELLO (Framing del Pacchetto)
// ==========================================

// Invia un pacchetto completo anteponendo automaticamente i 4 byte della lunghezza (in formato Network).
bool send_packet(int sockfd, const std::vector<uint8_t>& payload, bool is_aead = true);

// Riceve un pacchetto completo. Legge prima i 4 byte della lunghezza, alloca il vector, e poi legge il payload.
bool receive_packet(int sockfd, std::vector<uint8_t>& payload_out, bool is_aead = true);

#endif // NETWORK_UTILS_HPP


// ==========================================
// FUNZIONI PER LA STAMPA
// ==========================================

#ifdef DEBUG
void print_aead_traffic(const std::string& direction, const std::vector<uint8_t>& packet);
void print_raw_traffic(const std::string& step_name, const std::vector<uint8_t>& packet);
#endif