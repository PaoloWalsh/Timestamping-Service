# ==========================================
# Makefile per Timestamping Service (C++)
# ==========================================

# Compilatore e flag
CXX = g++
CXXFLAGS = -Wall -Wextra -std=c++17 -I./common -g
LDFLAGS = -lssl -lcrypto

# Directory
CLIENT_DIR = user
SERVER_DIR = TSS
COMMON_DIR = common

# File sorgenti (AGGIUNTO network_utils.cpp)
COMMON_SRCS = $(COMMON_DIR)/secure_channel.cpp $(COMMON_DIR)/crypto_utils.cpp $(COMMON_DIR)/network_utils.cpp
CLIENT_SRCS = $(CLIENT_DIR)/main_client.cpp $(CLIENT_DIR)/client_app.cpp
SERVER_SRCS = $(SERVER_DIR)/main_server.cpp $(SERVER_DIR)/server_app.cpp

# File oggetto (sostituisce .cpp con .o)
COMMON_OBJS = $(COMMON_SRCS:.cpp=.o)
CLIENT_OBJS = $(CLIENT_SRCS:.cpp=.o)
SERVER_OBJS = $(SERVER_SRCS:.cpp=.o)

# Eseguibili finali
CLIENT_EXEC = user/client
SERVER_EXEC = TSS/server

# ==========================================
# Regole di compilazione
# ==========================================

# Regola di default: compila sia client che server
all: $(CLIENT_EXEC) $(SERVER_EXEC)

# Compilazione del Client
$(CLIENT_EXEC): $(CLIENT_OBJS) $(COMMON_OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $(CLIENT_OBJS) $(COMMON_OBJS) $(LDFLAGS)

# Compilazione del Server
$(SERVER_EXEC): $(SERVER_OBJS) $(COMMON_OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $(SERVER_OBJS) $(COMMON_OBJS) $(LDFLAGS)

# Regola generica per compilare i file .cpp in file .o
%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

# Pulizia dei file generati
clean:
	rm -f $(COMMON_OBJS) $(CLIENT_OBJS) $(SERVER_OBJS) $(CLIENT_EXEC) $(SERVER_EXEC)

# Phony targets
.PHONY: all clean

# Target speciale per l'analisi del traffico
debug: CXXFLAGS += -DDEBUG
debug: clean all