# Architecture

## System Overview

The POC has two runtime services:
- `federation`: Caddy (edge + reverse proxy + CGI runner) and Python federation logic.
- `opa`: Open Policy Agent with Rego policies for provisioning and registry access.

Request flow:
1. Client sends HTTP request with a `Host` header.
2. Caddy host matcher selects a route.
3. Caddy invokes a Python CGI module.
4. CGI handler performs federation crypto and trust logic.
5. Handler may query OPA (`/v1/data/...`) for authorization decisions.
6. CGI prints HTTP status headers and payload to stdout.

## CGI Execution Model

Caddy uses `caddy-cgi` with route-specific handlers that execute modules such as:
- `federation.cgi.well_known.openid_federation`
- `federation.cgi.fetch`
- `federation.cgi.list`
- `federation.cgi.api.provision`
- `federation.cgi.registry.push`

Environment passing model:
- `script_env`: static per-route variables (for example `ENTITY_ID=https://alice.federation.chadig.com`).
- `pass_env`: selected process variables from container environment (for example `DATABASE_URI`, `OPA_URL`, `CADDY_ADMIN_URL`).

CGI response protocol:
1. `Status: <code> <phrase>`
2. `Content-Type: ...`
3. blank line
4. response body

Federation JWT responses use `application/entity-statement+jwt`; list and error responses use `application/json`.

## Key Management

Key lifecycle is managed by `federation.jwt_helper` and initialized in `start.sh`:
- Base entities (`trust-anchor-1`, `alice`, `bob`) generate RSA keys at startup if absent.
- Keys are persisted under the data directory (`DATA_DIR`, default `/data`).
- JWK thumbprint (RFC 7638) is used as `kid`.

The implementation uses the same key material for federation statements and request-token signatures in the POC, while still modeling the federation statement `jwks` as required by OpenID Federation.

## Entity Statement JWT Format

Entity statements are signed with:
- Header: `typ=entity-statement+jwt`, `alg=RS256`, `kid=<thumbprint>`
- Core claims: `iss`, `sub`, `iat`, `exp`, `jwks`

Entity Configuration (`iss == sub`) includes:
- `metadata`
- `authority_hints` for non-anchor entities

Subordinate Statement (`iss != sub`) may include:
- `metadata_policy`
- `constraints`
- `source_endpoint`

Endpoints:
- `GET /.well-known/openid-federation` -> Entity Configuration JWT
- `GET /fetch?sub=<entity_id>` -> Subordinate Statement JWT
- `GET /list` -> immediate subordinate IDs

## Trust Chain Verification Algorithm

Verification is implemented in `federation/trust_chain.py` (`verify_trust_chain`):
1. Decode all statements without verification for structural checks.
2. Validate `ES[0]` is an Entity Configuration (`iss == sub`).
3. Verify `ES[0]` with a key from `ES[0].jwks`.
4. For each chain link `j`, require `ES[j].iss == ES[j+1].sub`.
5. Verify `ES[j]` signature using keys from `ES[j+1].jwks`.
6. Verify final trust anchor statement with pre-trusted anchor keys.
7. Validate temporal claims (`iat` past, `exp` future) for all statements.
8. Return verified leaf claims for downstream checks.

Trust chain assembly (`assemble_trust_chain`) follows authority hints bottom-up:
- Fetch leaf entity configuration.
- Follow first `authority_hints` value upward.
- Fetch subordinate statement from superior `federation_fetch_endpoint`.
- Continue until trusted anchor is reached.

## Dynamic Route Provisioning

Dynamic Caddy update lives in `federation/caddy_admin.py`:
1. Poll `/config/` until admin API is ready.
2. Read full config with `GET /config/`.
3. Locate template route containing host marker `__TEMPLATE__`.
4. Skip if target host route already exists.
5. Clone template route via JSON serialization and string replacement.
6. Append cloned route.
7. Apply full config using `POST /load`.

Provision flow uses this after OPA approval:
- `federation.cgi.api.provision` registers the subordinate and then calls `caddy_config_update`.

## OPA Integration

Two policy entrypoints are used:
- `provisioning/allow`
- `registry/allow`

Decision flow:
1. CGI builds structured `input`.
2. POST to `http://opa:8181/v1/data/<package>/allow`.
3. Require response `{"result": true}`; otherwise reject.

Policy layout:
- `policies/provisioning.rego`: restricts provisioning to authorized org/namespace.
- `policies/registry.rego`: allows artifact pushes from valid Bob-org identities.
- `policies/*_test.rego`: OPA policy unit tests.

## Automatic Registration Flow

The cross-org flow validates federation trust inline at request time:

```mermaid
sequenceDiagram
    participant Builder as builders.bob
    participant Bob as bob (Intermediate)
    participant TA as trust-anchor-1
    participant Registry as registry.alice
    participant OPA as OPA

    Builder->>Builder: Fetch own Entity Configuration
    Builder->>Bob: GET /fetch?sub=builders.bob
    Bob-->>Builder: Subordinate Statement (ES[1])
    Builder->>TA: GET /fetch?sub=bob
    TA-->>Builder: Subordinate Statement (ES[2])
    Builder->>TA: GET /.well-known/openid-federation
    TA-->>Builder: Entity Configuration (ES[3])
    Builder->>Builder: Build request JWT with trust_chain header
    Builder->>Registry: POST /artifacts (Bearer JWT)
    Registry->>Registry: Extract trust_chain from JWT header
    Registry->>Registry: verify_trust_chain([ES[0]..ES[3]])
    Registry->>Registry: Verify request JWT signature
    Registry->>OPA: POST /v1/data/registry/allow
    OPA-->>Registry: {"result": true}
    Registry-->>Builder: 201 Created
```

In this model, registration is implicit: if trust chain + signature + policy checks pass, the request is accepted.
