#!/usr/bin/env bash

set -euo pipefail

docker compose up -d --build

echo "Waiting for federation endpoint..."
until docker compose exec federation curl -fsS -H "Host: trust-anchor-1.federation.chadig.com" \
  http://localhost/.well-known/openid-federation >/dev/null 2>&1; do
  sleep 1
done

docker compose exec federation bash /app/demo.sh
