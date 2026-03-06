#!/bin/bash

set -euo pipefail

DATA_DIR="${DATA_DIR:-/app/data}"
PYTHON="${PYTHON:-python}"
OPA_URL="${OPA_URL:-http://opa:8181}"
TELEMETRY_URL="${TELEMETRY_URL:-}"
FEDERATION_CONFIG="${FEDERATION_CONFIG:-/app/federation.json}"
CADDYFILE="${CADDYFILE:-/app/Caddyfile}"

mkdir -p "${DATA_DIR}"

emit_event() {
    if [ -n "${TELEMETRY_URL}" ]; then
        curl -sf -X POST "${TELEMETRY_URL}/events" \
            -H "Content-Type: application/json" \
            -d "{\"event_type\":\"$1\",\"source\":\"$2\",\"phase\":\"startup\",\"status\":\"success\",\"data\":$3}" \
            2>/dev/null || true
    fi
}

emit_event "demo_phase_started" "start.sh" '{"phase":"startup","message":"Federation stack starting"}'

${PYTHON} -um federation.bootstrap \
    --config "${FEDERATION_CONFIG}" \
    --data-dir "${DATA_DIR}" \
    --caddyfile "${CADDYFILE}"

emit_event "subordinates_initialized" "start.sh" '{"message":"Federation bootstrapped from config"}'

echo "Waiting for OPA..."
until curl -sf "${OPA_URL}/health" > /dev/null 2>&1; do
    sleep 0.5
done
echo "OPA is ready."

emit_event "caddy_started" "start.sh" '{"message":"Starting Caddy"}'

exec caddy run --config "${CADDYFILE}"
