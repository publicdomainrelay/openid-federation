#!/usr/bin/env bash

set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost}"
API_URL="${API_URL:-http://localhost}"

echo "Waiting for Caddy routes to become reachable..."
for _ in $(seq 1 40); do
  if curl -fsS -H "Host: trust-anchor-1.federation.chadig.com" \
    "${BASE_URL}/.well-known/openid-federation" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

echo "== Phase 1: Static federation entities =="

for host in trust-anchor-1.federation.chadig.com alice.federation.chadig.com bob.federation.chadig.com; do
  echo "-- Fetching entity configuration for ${host}"
  curl -fsS -D /tmp/headers.txt -H "Host: ${host}" "${BASE_URL}/.well-known/openid-federation" -o /tmp/body.txt
  grep -qi "Content-Type: application/entity-statement+jwt" /tmp/headers.txt
done

echo "-- Fetching subordinate lists"
curl -fsS -H "Host: trust-anchor-1.federation.chadig.com" "${BASE_URL}/list" >/tmp/ta_list.json
curl -fsS -H "Host: alice.federation.chadig.com" "${BASE_URL}/list" >/tmp/alice_list.json
curl -fsS -H "Host: bob.federation.chadig.com" "${BASE_URL}/list" >/tmp/bob_list.json

echo "-- Fetching subordinate statements"
curl -fsS -H "Host: trust-anchor-1.federation.chadig.com" \
  "${BASE_URL}/fetch?sub=https%3A%2F%2Falice.federation.chadig.com" >/tmp/ta_alice.jwt
curl -fsS -H "Host: trust-anchor-1.federation.chadig.com" \
  "${BASE_URL}/fetch?sub=https%3A%2F%2Fbob.federation.chadig.com" >/tmp/ta_bob.jwt
curl -fsS -H "Host: alice.federation.chadig.com" \
  "${BASE_URL}/fetch?sub=https%3A%2F%2Fregistry.alice.federation.chadig.com" \
  || true

echo "-- Verifying unknown subordinate returns not_found"
curl -sS -D /tmp/headers.txt -H "Host: trust-anchor-1.federation.chadig.com" \
  "${BASE_URL}/fetch?sub=https%3A%2F%2Funknown.federation.chadig.com" -o /tmp/error.json || true
python - <<'PY'
import json, pathlib
payload = json.loads(pathlib.Path("/tmp/error.json").read_text())
assert payload["error"] == "not_found", payload
PY

echo "== Phase 2: Dynamic leaf provisioning =="

python -um federation.client \
  --action provision \
  --requester https://alice.federation.chadig.com \
  --leaf-hostname registry.alice \
  --entity-types federation_entity,oauth_resource \
  --api-url "${API_URL}" \
  --api-host api.federation.chadig.com \
  --federation-url "${BASE_URL}"

python -um federation.client \
  --action provision \
  --requester https://bob.federation.chadig.com \
  --leaf-hostname builders.bob \
  --entity-types federation_entity,openid_relying_party \
  --api-url "${API_URL}" \
  --api-host api.federation.chadig.com \
  --federation-url "${BASE_URL}"

echo "-- Verifying new leaves serve entity configuration"
for host in registry.alice.federation.chadig.com builders.bob.federation.chadig.com; do
  curl -fsS -D /tmp/headers.txt -H "Host: ${host}" "${BASE_URL}/.well-known/openid-federation" -o /tmp/body.txt
  grep -qi "Content-Type: application/entity-statement+jwt" /tmp/headers.txt
done

echo "-- Verifying parent subordinate lists include new leaves"
curl -fsS -H "Host: alice.federation.chadig.com" "${BASE_URL}/list" >/tmp/alice_list_after.json
curl -fsS -H "Host: bob.federation.chadig.com" "${BASE_URL}/list" >/tmp/bob_list_after.json
python - <<'PY'
import json, pathlib
alice = json.loads(pathlib.Path("/tmp/alice_list_after.json").read_text())
bob = json.loads(pathlib.Path("/tmp/bob_list_after.json").read_text())
assert "https://registry.alice.federation.chadig.com" in alice, alice
assert "https://builders.bob.federation.chadig.com" in bob, bob
PY

echo "== Phase 3: Cross-organizational push =="

python -um federation.client \
  --action push \
  --builder https://builders.bob.federation.chadig.com \
  --registry https://registry.alice.federation.chadig.com \
  --artifact demo-package \
  --version 1.0.0 \
  --registry-url "${BASE_URL}" \
  --registry-host registry.alice.federation.chadig.com \
  --federation-url "${BASE_URL}"

echo "-- Verifying wrong organization push is denied"
if python -um federation.client \
  --action push \
  --builder https://registry.alice.federation.chadig.com \
  --registry https://registry.alice.federation.chadig.com \
  --artifact denied-package \
  --version 1.0.0 \
  --registry-url "${BASE_URL}" \
  --registry-host registry.alice.federation.chadig.com \
  --federation-url "${BASE_URL}"; then
  echo "Expected deny-path push to fail but it succeeded"
  exit 1
fi

echo "Demo completed successfully."
