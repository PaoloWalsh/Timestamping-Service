#ifndef TSS_COMMON_CONFIG_HPP
#define TSS_COMMON_CONFIG_HPP

namespace tss {

// Default network configuration
constexpr const char* DEFAULT_SERVER_HOST = "127.0.0.1";
constexpr int DEFAULT_SERVER_PORT = 8080;

// Default cryptographic key paths (relative to project root)
constexpr const char* SERVER_PRIV_KC_PATH  = "keys/server_priv_kc.pem";
constexpr const char* SERVER_PUB_KC_PATH   = "keys/server_pub_kc.pem";
constexpr const char* SERVER_PRIV_KTS_PATH = "keys/server_priv_kts.pem";
constexpr const char* SERVER_PUB_KTS_PATH  = "keys/server_pub_kts.pem";

// Default user database path (relative to project root)
constexpr const char* USERS_DB_PATH = "data/users_db.txt";

} // namespace tss

#endif // TSS_COMMON_CONFIG_HPP
