#ifndef TSS_SERVER_APP_HPP
#define TSS_SERVER_APP_HPP

#include "common/secure_channel.hpp"

bool process_client_message(int client_sock, Session& session, UserDatabase& db);

#endif // TSS_SERVER_APP_HPP
