#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
KEYS_DIR="${PROJECT_ROOT}/keys"

mkdir -p "${KEYS_DIR}"

echo "[TSS] Generating EC P-256 key pair for Secure Channel authentication (Kc)..."
openssl ecparam -name prime256v1 -genkey -noout -out "${KEYS_DIR}/server_priv_kc.pem"
openssl ec -in "${KEYS_DIR}/server_priv_kc.pem" -pubout -out "${KEYS_DIR}/server_pub_kc.pem" 2>/dev/null

echo "[TSS] Generating EC P-256 key pair for Timestamp signing (Kts)..."
openssl ecparam -name prime256v1 -genkey -noout -out "${KEYS_DIR}/server_priv_kts.pem"
openssl ec -in "${KEYS_DIR}/server_priv_kts.pem" -pubout -out "${KEYS_DIR}/server_pub_kts.pem" 2>/dev/null

chmod 600 "${KEYS_DIR}/server_priv_kc.pem" "${KEYS_DIR}/server_priv_kts.pem"

echo "[TSS] Keys successfully generated in ${KEYS_DIR}/"
