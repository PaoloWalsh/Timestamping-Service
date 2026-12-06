#ifndef TSS_CLIENT_APP_HPP
#define TSS_CLIENT_APP_HPP

#include "common/secure_channel.hpp"

void handle_timestamp(int sockfd, Session& session);
void handle_balance(int sockfd, Session& session);
void handle_offline_verification();
void handle_disconnect(int sockfd, Session& session);
void run_client_app(int sockfd, Session& session);

#endif // TSS_CLIENT_APP_HPP
