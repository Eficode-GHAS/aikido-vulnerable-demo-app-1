#!/usr/bin/env bash
# Download Aikido SAST issues for this repository via the Aikido public REST API.
# Requires AIKIDO_CLIENT_ID and AIKIDO_CLIENT_SECRET (Aikido: Settings > Integrations > REST API).
# Usage: tools/sast-benchmark/fetch_aikido.sh [aikido-repo-name]
set -euo pipefail

: "${AIKIDO_CLIENT_ID:?Set AIKIDO_CLIENT_ID}"
: "${AIKIDO_CLIENT_SECRET:?Set AIKIDO_CLIENT_SECRET}"

ROOT="$(git rev-parse --show-toplevel)"
REPO_NAME="${1:-$(basename "$ROOT")}"
API_BASE="${AIKIDO_API_BASE:-https://app.aikido.dev/api/public/v1}"
TOKEN_URL="${AIKIDO_TOKEN_URL:-https://app.aikido.io/api/oauth/token}"
OUT_DIR="${ROOT}/results"
mkdir -p "$OUT_DIR"

# Credentials and token are passed to curl via stdin config so they never appear in the process list.
TOKEN="$(
  printf 'user = "%s:%s"\n' "$AIKIDO_CLIENT_ID" "$AIKIDO_CLIENT_SECRET" |
    curl --fail --silent --show-error -K - \
      -H "Content-Type: application/json" \
      -d '{"grant_type":"client_credentials"}' \
      "$TOKEN_URL" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
)"

printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" |
  curl --fail --silent --show-error -K - -G \
    --data-urlencode "format=json" \
    --data-urlencode "filter_status=all" \
    --data-urlencode "filter_issue_type=sast" \
    --data-urlencode "filter_code_repo_name=${REPO_NAME}" \
    "${API_BASE}/issues/export" \
    > "${OUT_DIR}/aikido-issues.json"

echo "Wrote ${OUT_DIR}/aikido-issues.json"
