# API Reference

This document describes the HTTP interfaces exposed by the POC.

Base URL for local testing:
- `http://localhost` (Caddy public)
- `http://localhost:2019` (Caddy admin API)

Use `Host` headers to select entities without DNS setup.

## 1) GET `/.well-known/openid-federation`

Retrieve an entity's Entity Configuration as a signed JWT.

- URL pattern: `http://localhost/.well-known/openid-federation`
- Method: `GET`
- Required headers: `Host: <entity-host>`
- Response:
  - Status: `200 OK`
  - Content-Type: `application/entity-statement+jwt`
  - Body: compact signed JWT

### Example

```bash
curl -sS \
  -H "Host: trust-anchor-1.federation.chadig.com" \
  http://localhost/.well-known/openid-federation
```

### Decoded payload shape

```json
{
  "iss": "https://trust-anchor-1.federation.chadig.com",
  "sub": "https://trust-anchor-1.federation.chadig.com",
  "iat": 1740000000,
  "exp": 1740086400,
  "jwks": { "keys": [ { "kty": "RSA", "kid": "..." } ] },
  "metadata": {
    "federation_entity": {
      "federation_fetch_endpoint": "https://trust-anchor-1.federation.chadig.com/fetch",
      "federation_list_endpoint": "https://trust-anchor-1.federation.chadig.com/list",
      "organization_name": "Trust Anchor 1"
    }
  }
}
```

### Errors

`not_found` if `ENTITY_ID` is unknown in static/dynamic config.

## 2) GET `/fetch?sub={entity_id}`

Fetch a Subordinate Statement JWT from a trust anchor or intermediate.

- URL pattern: `http://localhost/fetch?sub=<url-encoded-entity-id>`
- Method: `GET`
- Required headers: `Host: <issuer-host>`
- Query params:
  - `sub` (required): subject entity identifier
- Response:
  - Status: `200 OK`
  - Content-Type: `application/entity-statement+jwt`
  - Body: compact signed JWT

### Example

```bash
curl -sS \
  -H "Host: trust-anchor-1.federation.chadig.com" \
  "http://localhost/fetch?sub=https%3A%2F%2Falice.federation.chadig.com"
```

### Error responses

- `400 invalid_request`:
  - missing `sub`
  - `sub` equals issuer
- `404 not_found`:
  - unknown subordinate

Error body format:

```json
{
  "error": "not_found",
  "error_description": "Unknown subordinate: https://example..."
}
```

## 3) GET `/list`

List immediate subordinates of the issuer.

- URL pattern: `http://localhost/list`
- Method: `GET`
- Required headers: `Host: <issuer-host>`
- Optional query params:
  - `entity_type`: filter by subordinate entity type
- Response:
  - Status: `200 OK`
  - Content-Type: `application/json`
  - Body: JSON array of entity identifiers

### Examples

List all:

```bash
curl -sS \
  -H "Host: trust-anchor-1.federation.chadig.com" \
  http://localhost/list
```

Filter:

```bash
curl -sS \
  -H "Host: bob.federation.chadig.com" \
  "http://localhost/list?entity_type=openid_relying_party"
```

## 4) POST `/provision`

Provision a new leaf entity under an intermediate.

- URL pattern: `http://localhost/provision`
- Method: `POST`
- Required headers:
  - `Host: api.federation.chadig.com`
  - `Content-Type: application/jwt` (or any body type accepted by your client)
- Body: signed JWT (compact serialization), with:
  - Header:
    - `typ: provision-request+jwt`
    - `kid`
    - `trust_chain: [ES0, ES1, ...]`
  - Claims:
    - `iss` requester entity ID
    - `aud` must be `https://api.federation.chadig.com`
    - `jti`, `iat`, `exp`
    - `leaf_hostname`
    - `entity_types` (non-empty array)

### Successful response

- Status: `200 OK`
- Content-Type: `application/json`

```json
{
  "entity_id": "https://registry.alice.federation.chadig.com",
  "status": "provisioned",
  "public_jwk": {
    "kty": "RSA",
    "n": "...",
    "e": "AQAB",
    "kid": "..."
  }
}
```

### Error responses

- `400 invalid_request`: malformed JWT, missing claims, invalid leaf hostname
- `403 invalid_trust_chain`: chain verification failed
- `403 invalid_request`: OPA denied provisioning
- `502 server_error`: OPA query failed
- `500 server_error`: internal failures (missing trust anchor key, Caddy update error, etc.)

### Example (inline JWT construction + curl)

```bash
REQUEST_JWT="$(
uv run python - <<'PY'
import time, uuid, jwt as pyjwt
from federation.jwt_helper import load_or_create_entity_key

requester = "https://alice.federation.chadig.com"
aud = "https://api.federation.chadig.com"
leaf_hostname = "registry.alice"
entity_types = ["federation_entity", "oauth_resource"]

priv, _, kid, _ = load_or_create_entity_key("alice", "/data")
now = int(time.time())
token = pyjwt.encode(
    {
        "iss": requester,
        "aud": aud,
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": now + 300,
        "leaf_hostname": leaf_hostname,
        "entity_types": entity_types,
    },
    priv,
    algorithm="RS256",
    headers={"typ": "provision-request+jwt", "kid": kid, "trust_chain": []},
)
print(token)
PY
)"

curl -sS \
  -H "Host: api.federation.chadig.com" \
  -H "Content-Type: application/jwt" \
  --data "$REQUEST_JWT" \
  http://localhost/provision
```

Note: the `trust_chain` header must contain a valid chain in real requests. The example shows token shape only; use a fully valid chain for successful provisioning.

## 5) POST `/artifacts`

Cross-org artifact push endpoint on a registry leaf.

- URL pattern: `http://localhost/artifacts`
- Method: `POST`
- Required headers:
  - `Host: registry.alice.federation.chadig.com`
  - `Authorization: Bearer <access-token-jwt>`
  - `Content-Type: application/json`
- Body (JSON object):
  - `artifact` (string)
  - `version` (string)

Bearer token requirements:
- Header:
  - `typ: at+jwt`
  - `kid`
  - `trust_chain` (array of entity statement JWTs)
- Claims:
  - `iss`, `aud`, `client_id`, `jti`, `iat`, `exp`
  - `client_id` must equal `iss`

### Example (CLI client)

```bash
uv run python -m federation.client \
  --builder https://builders.bob.federation.chadig.com \
  --registry https://registry.alice.federation.chadig.com \
  --artifact my-package \
  --version 1.0.0
```

### Success response

- Status: `201 Created`
- Content-Type: `application/json`

```json
{
  "status": "created",
  "message": "Artifact accepted",
  "artifact": "my-package",
  "version": "1.0.0",
  "requester": "https://builders.bob.federation.chadig.com"
}
```

### Error responses

- `401 invalid_client`: missing/invalid bearer token or signature
- `401 invalid_trust_chain`: no usable `trust_chain` in token header
- `403 invalid_trust_chain`: chain verification failed
- `403 invalid_metadata`: metadata policy application failed
- `403 invalid_request`: OPA denied action
- `400 invalid_request`: malformed artifact JSON

## 6) GET `/config/` (Caddy Admin API, internal)

Inspect active Caddy JSON config.

- URL pattern: `http://localhost:2019/config/`
- Method: `GET`
- Intended audience: internal tooling (`federation.caddy_admin`)

### Example

```bash
curl -sS http://localhost:2019/config/
```

### Related mutation endpoint

Route updates are applied through:
- `POST http://localhost:2019/load` with full JSON config body.

This is used by provisioning flow to add newly provisioned leaf host routes dynamically.

## Common Error Format

Federation CGI errors use:

```json
{
  "error": "invalid_request",
  "error_description": "human-readable explanation"
}
```

`error` values follow OpenID Federation conventions (`invalid_request`, `invalid_trust_chain`, `invalid_metadata`, `not_found`, `server_error`, etc.).
