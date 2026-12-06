# ==========================================
# Makefile for Timestamping Service (TSS)
# ==========================================

CXX            := g++
OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
OPENSSL_LIBS   := $(shell pkg-config --libs openssl 2>/dev/null || echo "-lssl -lcrypto")

# macOS SDK C++ header fallback (fixes systems with stale CommandLineTools headers)
UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
    MACOS_SDK := $(shell xcrun --show-sdk-path 2>/dev/null)
    ifneq ($(MACOS_SDK),)
        PLATFORM_CXXFLAGS := -isystem $(MACOS_SDK)/usr/include/c++/v1
    endif
endif

CXXFLAGS       := -Wall -Wextra -std=c++17 -Iinclude $(PLATFORM_CXXFLAGS) $(OPENSSL_CFLAGS) -g -MMD -MP
LDFLAGS        := $(OPENSSL_LIBS)

# Directories
SRC_DIR        := src
BUILD_DIR      := build
OBJ_DIR        := $(BUILD_DIR)/obj

# Source files
COMMON_SRCS    := $(SRC_DIR)/common/crypto_utils.cpp \
                  $(SRC_DIR)/common/network_utils.cpp \
                  $(SRC_DIR)/common/secure_channel.cpp
CLIENT_SRCS    := $(SRC_DIR)/client/main.cpp \
                  $(SRC_DIR)/client/client_app.cpp
SERVER_SRCS    := $(SRC_DIR)/server/main.cpp \
                  $(SRC_DIR)/server/server_app.cpp

# Object and dependency files
COMMON_OBJS    := $(patsubst $(SRC_DIR)/%.cpp,$(OBJ_DIR)/%.o,$(COMMON_SRCS))
CLIENT_OBJS    := $(patsubst $(SRC_DIR)/%.cpp,$(OBJ_DIR)/%.o,$(CLIENT_SRCS))
SERVER_OBJS    := $(patsubst $(SRC_DIR)/%.cpp,$(OBJ_DIR)/%.o,$(SERVER_SRCS))
DEPS           := $(COMMON_OBJS:.o=.d) $(CLIENT_OBJS:.o=.d) $(SERVER_OBJS:.o=.d)

# Executables
CLIENT_EXEC    := $(BUILD_DIR)/tss_client
SERVER_EXEC    := $(BUILD_DIR)/tss_server

# ==========================================
# Targets
# ==========================================

.PHONY: all debug clean keys run-server run-client

all: $(CLIENT_EXEC) $(SERVER_EXEC)

$(CLIENT_EXEC): $(CLIENT_OBJS) $(COMMON_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

$(SERVER_EXEC): $(SERVER_OBJS) $(COMMON_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

$(OBJ_DIR)/%.o: $(SRC_DIR)/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

# Build with verbose packet/traffic debug output
debug: CXXFLAGS += -DDEBUG
debug: clean all

# Regenerate EC P-256 server key pairs
keys:
	./scripts/generate_keys.sh

run-server: $(SERVER_EXEC)
	./$(SERVER_EXEC)

run-client: $(CLIENT_EXEC)
	./$(CLIENT_EXEC)

clean:
	rm -rf $(BUILD_DIR)

-include $(DEPS)
