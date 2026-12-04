#!/usr/bin/env bash
set -euo pipefail
API="${API:-http://localhost:8200}"
EMAIL="${EMAIL:-demo@encrypted.local}"
PASS="${PASS:-demo-passphrase}"

echo "== health =="
curl -s "$API/health" | python -m json.tool

echo "== login =="
TOKEN=$(curl -s -X POST "$API/v1/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASS\"}" | python -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

echo "== attestation =="
curl -s "$API/v1/enclave/attestation" | python -m json.tool

echo "== query =="
curl -s -X POST "$API/v1/query" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"question\":\"How long is parental leave?\",\"password\":\"$PASS\"}" \
  | python -m json.tool
