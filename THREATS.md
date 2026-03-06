# Threat Model

This document describes threats and mitigations for the OpenID Federation
proof-of-concept. Threats are grouped by the system component or flow they
target. Each entry notes whether a mitigation is **implemented**, is a **known
gap** in the current POC, or requires **operational controls** outside the
application.

---

## 1. Trust Chain Verification

### T1.1 — Forged Entity Statement

| | |
|---|---|
| **Threat** | An attacker crafts a fake entity statement and injects it into a trust chain to impersonate a legitimate entity. |
| **Impact** | Unauthorized access to protected resources; trust hierarchy bypass. |
| **Mitigation** | **Implemented.** Every entity statement in the chain is cryptographically verified using RS256. Each statement is verified against the JWKS published by its parent. The trust anchor statement is verified against a pre-trusted key loaded from local storage. |
| **References** | `trust_chain.py:verify_trust_chain`, `_verify_token`, `_select_verification_key` |

### T1.2 — Algorithm Downgrade (`alg=none`)

| | |
|---|---|
| **Threat** | An attacker submits an entity statement with `alg=none` to bypass signature verification. |
| **Impact** | Complete trust chain bypass. |
| **Mitigation** | **Implemented.** `_validate_entity_statement_header` explicitly rejects `alg=none` and only permits `RS256`. The `pyjwt.decode` calls also restrict `algorithms=["RS256"]`. |
| **References** | `trust_chain.py:208-211` |

### T1.3 — Expired or Future-Dated Entity Statements

| | |
|---|---|
| **Threat** | An attacker replays an expired entity statement, or injects one with `iat` set in the future to pre-stage an attack. |
| **Impact** | Use of revoked or not-yet-valid trust relationships. |
| **Mitigation** | **Implemented.** `verify_trust_chain` validates that `iat <= now` and `exp > now` for every statement in the chain. |
| **References** | `trust_chain.py:339-347` |

### T1.4 — Trust Chain Loop Injection

| | |
|---|---|
| **Threat** | An attacker manipulates `authority_hints` to create a cycle, causing infinite traversal during chain assembly. |
| **Impact** | Denial of service during trust chain resolution. |
| **Mitigation** | **Implemented.** `assemble_trust_chain` maintains a `visited` set and raises `TrustChainError` when a loop is detected. |
| **References** | `trust_chain.py:101-102` |

### T1.5 — `trust_chain` Header in Entity Statements

| | |
|---|---|
| **Threat** | An attacker embeds a `trust_chain` header parameter inside an entity statement JWT to confuse processing logic or create ambiguity about which chain to verify. |
| **Impact** | Potential chain confusion or verification bypass. |
| **Mitigation** | **Implemented.** `_validate_entity_statement_header` rejects any entity statement whose JOSE header contains a `trust_chain` parameter. |
| **References** | `trust_chain.py:205-206` |

### T1.6 — KID Mismatch / Key Confusion

| | |
|---|---|
| **Threat** | An attacker presents an entity configuration where the signing key's `kid` does not match any key in the entity's own `jwks` claim. |
| **Impact** | Verification against an unintended key; potential impersonation. |
| **Mitigation** | **Implemented.** For entity configurations (`iss == sub`), the validator enforces that the `kid` in the JOSE header is present in the entity's own `jwks` claim. |
| **References** | `trust_chain.py:217-222` |

### T1.7 — Trust Anchor Key Compromise

| | |
|---|---|
| **Threat** | The trust anchor's private key is extracted from the data volume or container filesystem. |
| **Impact** | Complete federation compromise — attacker can sign arbitrary entity statements and subordinate statements for any entity. |
| **Mitigation** | **Known gap.** The POC stores trust anchor keys as unencrypted PEM files in a Docker volume (`/data`). Production deployments should use an HSM or a secrets manager with access controls, key rotation, and audit logging. |
| **References** | `jwt_helper.py:save_private_key_pem`, `docker-compose.yml:federation-data` |

### T1.8 — No Key Rotation

| | |
|---|---|
| **Threat** | Long-lived keys increase the window of exposure if a key is compromised. |
| **Impact** | Extended attacker access after compromise. |
| **Mitigation** | **Known gap.** The POC generates keys once and reuses them indefinitely. A production system should implement key rotation with overlapping validity periods and `jwks` containing both old and new keys during transition. |

---

## 2. Provisioning (`POST /provision`)

### T2.1 — Unauthorized Leaf Provisioning

| | |
|---|---|
| **Threat** | An attacker without a valid trust chain attempts to provision a new leaf entity. |
| **Impact** | Rogue entity injected into the federation hierarchy. |
| **Mitigation** | **Implemented.** The provisioning endpoint verifies the full trust chain, validates the request JWT signature against the leaf entity's JWKS, and checks `typ=provision-request+jwt`, audience, issuer match, and required claims (`jti`, `iat`, `exp`, `leaf_hostname`, `entity_types`). |
| **References** | `provision.py:_validate_request`, `trust_chain.py:verify_trust_chain` |

### T2.2 — Namespace Squatting

| | |
|---|---|
| **Threat** | A legitimate intermediate from organization A provisions a leaf under organization B's namespace (e.g., Alice provisions `evil.bob.federation.chadig.com`). |
| **Impact** | Impersonation of another organization's entities. |
| **Mitigation** | **Implemented.** OPA policy `provisioning.rego` extracts the requester's organization from its entity identifier and enforces that the leaf hostname belongs to the same organization. Additionally, `_normalize_leaf_fqdn` validates hostname format. |
| **References** | `provisioning.rego:leaf_in_org`, `provision.py:_normalize_leaf_fqdn` |

### T2.3 — Leaf Hostname Injection

| | |
|---|---|
| **Threat** | An attacker supplies a malformed `leaf_hostname` containing path traversal characters, special characters, or overly long values to exploit downstream route creation. |
| **Impact** | Caddy configuration corruption; potential routing hijack. |
| **Mitigation** | **Implemented.** `_normalize_leaf_fqdn` validates the hostname against a strict regex (`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$`) and appends the fixed domain suffix. |
| **References** | `provision.py:LEAF_HOSTNAME_RE`, `provision.py:_normalize_leaf_fqdn` |

### T2.4 — Provisioning Request Replay

| | |
|---|---|
| **Threat** | An attacker intercepts a valid provisioning request and replays it. |
| **Impact** | Duplicate entity creation or re-provisioning of an already-provisioned leaf. |
| **Mitigation** | **Partial.** The provisioning JWT requires a `jti` claim and has `iat`/`exp` temporal bounds. However, unlike the registry push endpoint, provisioning does not maintain a seen-JTI set. The Caddy route-clone logic does check for existing routes and skips duplicates. |
| **References** | `provision.py:_validate_request` (requires `jti`), `caddy_admin.py:caddy_config_update` (duplicate route check) |

---

## 3. Registry Artifact Push (`POST /artifacts`)

### T3.1 — Token Replay

| | |
|---|---|
| **Threat** | An attacker captures a valid Bearer token and replays it to push unauthorized artifacts. |
| **Impact** | Unauthorized artifact injection. |
| **Mitigation** | **Implemented (with caveats).** The `_SEEN_JTIS` set tracks previously used `jti` values and rejects duplicates. Temporal bounds (`iat`/`exp`) limit the replay window. **Caveat:** The JTI set is in-memory, has no TTL-based eviction (grows unbounded), and is lost on process restart (CGI model means each request is a new process unless the module is cached). |
| **References** | `push.py:_SEEN_JTIS`, `push.py:92-97` |

### T3.2 — Cross-Audience Token Use

| | |
|---|---|
| **Threat** | A token issued for one registry entity is used against a different registry entity. |
| **Impact** | Unauthorized cross-entity access. |
| **Mitigation** | **Implemented.** The request JWT's `aud` claim is verified against the target entity's `ENTITY_ID`. `pyjwt.decode` enforces audience matching. |
| **References** | `push.py:67-72` |

### T3.3 — Issuer / Client ID Mismatch

| | |
|---|---|
| **Threat** | An attacker crafts a token where `iss` and `client_id` differ, or where `iss` does not match the trust chain leaf entity. |
| **Impact** | Identity confusion; authorization decisions applied to the wrong principal. |
| **Mitigation** | **Implemented.** The handler verifies that `iss == leaf_claims["iss"]` and `client_id == iss`. |
| **References** | `push.py:77-80` |

### T3.4 — Malicious Artifact Payload

| | |
|---|---|
| **Threat** | An attacker submits an artifact payload containing excessively large data, deeply nested JSON, or injection payloads. |
| **Impact** | Denial of service, potential downstream processing vulnerabilities. |
| **Mitigation** | **Partial.** The payload is parsed as JSON and type-checked as a dict. No size limits or depth limits are enforced at the application layer. Caddy's default request body limits provide some protection. |
| **References** | `push.py:_read_artifact_payload` |

---

## 4. Metadata Policy

### T4.1 — Policy Relaxation by Lower Authority

| | |
|---|---|
| **Threat** | A lower-level intermediate attempts to weaken a restriction set by a higher authority (e.g., broadening `one_of`, `subset_of`, or downgrading `essential` from `true` to `false`). |
| **Impact** | Entities gain permissions beyond what the trust anchor or higher intermediates intended. |
| **Mitigation** | **Implemented.** The metadata policy engine tracks effective operator state across the policy chain and raises `MetadataPolicyError` when an operator becomes less restrictive than a previously applied value. |
| **References** | `metadata_policy.py:_apply_ops` (checks for `one_of`, `subset_of`, `superset_of`, `essential` monotonicity) |

### T4.2 — Conflicting `value` or `default` Operators

| | |
|---|---|
| **Threat** | Two policies in the chain set different forced values for the same metadata parameter. |
| **Impact** | Ambiguous metadata resolution; potential for inconsistent authorization decisions. |
| **Mitigation** | **Implemented.** `_apply_ops` detects conflicting `value` and `default` operators and raises `MetadataPolicyError`. |
| **References** | `metadata_policy.py:36-38`, `metadata_policy.py:43-44` |

---

## 5. Constraints Enforcement

### T5.1 — Path Length Violation

| | |
|---|---|
| **Threat** | An attacker constructs a trust chain with more intermediates than the trust anchor permits, potentially introducing weakly controlled entities. |
| **Impact** | Unauthorized delegation depth; dilution of trust anchor control. |
| **Mitigation** | **Implemented.** `_enforce_constraints` checks `max_path_length` against the number of intermediates below the constraining entity. |
| **References** | `trust_chain.py:260-266` |

### T5.2 — Naming Constraint Bypass

| | |
|---|---|
| **Threat** | An intermediate issues a subordinate statement for an entity outside its permitted DNS namespace. |
| **Impact** | Cross-organization impersonation through namespace escape. |
| **Mitigation** | **Implemented.** `_enforce_constraints` evaluates `permitted` and `excluded` naming constraints using DNS suffix matching. Entity identifiers are required to use HTTPS and are parsed to extract the hostname. |
| **References** | `trust_chain.py:268-280`, `trust_chain.py:_entity_host` |

### T5.3 — Entity Type Constraint Violation

| | |
|---|---|
| **Threat** | A leaf entity claims metadata types (e.g., `federation_entity` with a fetch endpoint) that it should not be allowed to have, effectively escalating its role. |
| **Impact** | Privilege escalation within the federation hierarchy. |
| **Mitigation** | **Implemented.** `_enforce_constraints` checks `allowed_entity_types` against the leaf's actual metadata keys. |
| **References** | `trust_chain.py:282-289` |

---

## 6. OPA Policy Engine

### T6.1 — OPA Bypass via Direct Access

| | |
|---|---|
| **Threat** | An attacker reaches the OPA REST API directly (port 8181) and queries or manipulates policies. |
| **Impact** | Policy introspection; potential data exfiltration of policy inputs. |
| **Mitigation** | **Known gap (POC).** OPA is exposed on port 8181 in `docker-compose.yml`. In production, OPA should not be reachable from outside the container network. Use Docker network isolation or a service mesh, and enable OPA authentication/authorization. |
| **References** | `docker-compose.yml:ports 8181:8181` |

### T6.2 — OPA Unavailability

| | |
|---|---|
| **Threat** | OPA becomes unreachable. The federation service cannot make authorization decisions. |
| **Impact** | Denial of service for provisioning and registry push. |
| **Mitigation** | **Implemented (fail-closed).** `query_opa` raises `APIError(502)` when OPA is unreachable. The caller treats any non-`True` OPA result as a denial. The system never falls back to permissive behavior. |
| **References** | `api_common.py:query_opa` |

### T6.3 — Policy Tampering

| | |
|---|---|
| **Threat** | An attacker modifies `.rego` policy files on the OPA container's mounted volume. |
| **Impact** | Authorization bypass for provisioning or registry access. |
| **Mitigation** | **Partial.** The policies volume is mounted read-only (`:ro`). File integrity monitoring and signed policy bundles (OPA bundles with signatures) are not implemented. |
| **References** | `docker-compose.yml:volumes ./policies:/policies:ro` |

---

## 7. Caddy Admin API

### T7.1 — Unauthenticated Route Injection

| | |
|---|---|
| **Threat** | An attacker accesses the Caddy Admin API (port 2019) and injects arbitrary routes or modifies existing configuration. |
| **Impact** | Traffic interception; routing hijack; arbitrary backend exposure. |
| **Mitigation** | **Known gap (POC).** The Caddy Admin API is bound to `0.0.0.0:2019` with no authentication and is mapped to the host. In production, bind the admin listener to `127.0.0.1` or a Unix socket, and restrict access to the federation service only. |
| **References** | `Caddyfile:3 (admin 0.0.0.0:2019)`, `docker-compose.yml:ports 2019:2019` |

### T7.2 — Template Route Abuse

| | |
|---|---|
| **Threat** | An attacker triggers the template-clone logic with a crafted hostname to create routes that shadow existing ones or inject unexpected Caddy directives via the hostname string. |
| **Impact** | Route shadowing; configuration injection. |
| **Mitigation** | **Implemented.** The hostname is validated by `_normalize_leaf_fqdn` before reaching `caddy_config_update`. The clone operation uses `re.sub` on the fixed `__TEMPLATE__` marker and the route is appended (not prepended), so it cannot shadow existing routes in Caddy's first-match evaluation. |
| **References** | `caddy_admin.py:caddy_config_update`, `provision.py:_normalize_leaf_fqdn` |

---

## 8. Transport Security

### T8.1 — Cleartext HTTP

| | |
|---|---|
| **Threat** | All federation endpoints serve over HTTP. An on-path attacker can intercept, modify, or replay entity statements, tokens, and provisioning requests. |
| **Impact** | Credential theft; trust chain tampering in transit; man-in-the-middle attacks. |
| **Mitigation** | **Known gap (POC).** The Caddyfile sets `auto_https off` and all virtual hosts use `http://`. The OpenID Federation spec requires HTTPS entity identifiers, and the code enforces `https://` in entity identifier parsing — but the actual transport is HTTP. Production deployments must enable TLS. |
| **References** | `Caddyfile:4 (auto_https off)`, `trust_chain.py:_entity_host` (requires `https` scheme) |

### T8.2 — SSRF via Entity Identifier Fetch

| | |
|---|---|
| **Threat** | An attacker provides an `authority_hints` value or entity identifier pointing to an internal service (e.g., `https://169.254.169.254/...` or `https://localhost:2019/...`), causing the federation service to make requests to internal endpoints. |
| **Impact** | Internal service probing; metadata endpoint access on cloud providers; Caddy admin API access. |
| **Mitigation** | **Partial.** Entity identifiers must use HTTPS and have a valid hostname. However, no allowlist or blocklist of internal IP ranges or hostnames is enforced. The HTTP client (`httpx`) follows the URL as-is. |
| **References** | `trust_chain.py:fetch_entity_configuration`, `trust_chain.py:fetch_subordinate_statement` |

---

## 9. CGI Execution Model

### T9.1 — Process-Per-Request Resource Exhaustion

| | |
|---|---|
| **Threat** | An attacker sends a high volume of requests, each spawning a new Python process via the CGI model. |
| **Impact** | Denial of service through CPU, memory, or process table exhaustion. |
| **Mitigation** | **Known gap.** No rate limiting is implemented at the application layer. Caddy does not have rate-limiting configured in the Caddyfile. Production deployments should add rate limiting (e.g., Caddy `rate_limit` module or an upstream load balancer) and resource limits on the container. |

### T9.2 — Environment Variable Leakage

| | |
|---|---|
| **Threat** | The CGI model passes environment variables to child processes. Sensitive values (OPA URL, Caddy admin URL, data directory paths) could leak through error messages or logs. |
| **Impact** | Information disclosure aiding further attacks. |
| **Mitigation** | **Partial.** The Caddyfile uses `pass_env` to limit which variables are forwarded. Error responses use structured `APIError` messages. However, the catch-all exception handler (`except Exception`) includes `str(exc)`, which may expose internal details. |
| **References** | `Caddyfile (pass_env directives)`, `push.py:207-208`, `provision.py:169-170` |

---

## 10. Data Persistence

### T10.1 — Subordinate Registry Tampering

| | |
|---|---|
| **Threat** | An attacker with access to the Docker volume modifies `subordinates.json` to inject or remove subordinate relationships. |
| **Impact** | Unauthorized entities served via `/fetch` and `/list`; removal of legitimate entities. |
| **Mitigation** | **Known gap.** The subordinate registry is a plain JSON file on a Docker volume with no integrity protection or access controls beyond filesystem permissions. Production systems should use a database with authentication, audit logging, and integrity checks. |

### T10.2 — Key Material on Shared Volume

| | |
|---|---|
| **Threat** | Private keys for all entities (trust anchor, intermediates, leaves) are stored as plaintext PEM files on the same Docker volume. |
| **Impact** | Compromise of one entity's container access yields keys for all entities. |
| **Mitigation** | **Known gap (POC).** Keys should be isolated per entity, stored encrypted, or managed through an HSM/secrets manager with per-entity access policies. |
| **References** | `jwt_helper.py:save_private_key_pem`, `jwt_helper.py:load_private_key` |

---

## 11. Dependency and Supply Chain

### T11.1 — Vulnerable Dependencies

| | |
|---|---|
| **Threat** | A vulnerability in `pyjwt`, `jwcrypto`, `httpx`, or another dependency is exploited. |
| **Impact** | Varies — could range from signature bypass to remote code execution. |
| **Mitigation** | **Operational.** Pin dependency versions in `pyproject.toml`. Run dependency scanning (e.g., `pip-audit`, Dependabot, Snyk) in CI. The POC uses well-maintained libraries (`pyjwt`, `jwcrypto`, `httpx`), but ongoing monitoring is required. |

### T11.2 — Caddy Plugin Supply Chain

| | |
|---|---|
| **Threat** | The `caddy-cgi` plugin (built via `xcaddy`) introduces a vulnerability or is compromised at the source. |
| **Impact** | Arbitrary code execution in the Caddy process with access to all federation traffic. |
| **Mitigation** | **Operational.** Pin the `caddy-cgi` module version. Verify the module source and consider vendoring it. Use container image signing and attestation. |

### T11.3 — OPA Container Image

| | |
|---|---|
| **Threat** | The `openpolicyagent/opa:latest` tag is mutable and could be replaced with a compromised image. |
| **Impact** | Policy engine compromise; arbitrary authorization decisions. |
| **Mitigation** | **Operational.** Pin the OPA image to a specific digest (`openpolicyagent/opa@sha256:...`). Verify image signatures. |
| **References** | `docker-compose.yml:image openpolicyagent/opa:latest` |

---

## Summary Matrix

| ID | Threat | Severity | Status |
|----|--------|----------|--------|
| T1.1 | Forged entity statement | Critical | Mitigated |
| T1.2 | Algorithm downgrade | Critical | Mitigated |
| T1.3 | Expired/future statements | High | Mitigated |
| T1.4 | Trust chain loop | Medium | Mitigated |
| T1.5 | trust_chain in entity statement | Medium | Mitigated |
| T1.6 | KID mismatch | High | Mitigated |
| T1.7 | Trust anchor key compromise | Critical | Known gap |
| T1.8 | No key rotation | High | Known gap |
| T2.1 | Unauthorized provisioning | Critical | Mitigated |
| T2.2 | Namespace squatting | High | Mitigated |
| T2.3 | Leaf hostname injection | High | Mitigated |
| T2.4 | Provisioning replay | Medium | Partial |
| T3.1 | Token replay | High | Partial (CGI caveat) |
| T3.2 | Cross-audience token | High | Mitigated |
| T3.3 | Issuer/client_id mismatch | High | Mitigated |
| T3.4 | Malicious artifact payload | Medium | Partial |
| T4.1 | Policy relaxation | High | Mitigated |
| T4.2 | Conflicting operators | Medium | Mitigated |
| T5.1 | Path length violation | Medium | Mitigated |
| T5.2 | Naming constraint bypass | High | Mitigated |
| T5.3 | Entity type escalation | High | Mitigated |
| T6.1 | OPA direct access | High | Known gap |
| T6.2 | OPA unavailability | Medium | Mitigated (fail-closed) |
| T6.3 | Policy tampering | High | Partial |
| T7.1 | Caddy admin unauthenticated | Critical | Known gap |
| T7.2 | Template route abuse | Medium | Mitigated |
| T8.1 | Cleartext HTTP | Critical | Known gap |
| T8.2 | SSRF via entity fetch | High | Partial |
| T9.1 | CGI resource exhaustion | Medium | Known gap |
| T9.2 | Environment variable leakage | Low | Partial |
| T10.1 | Subordinate registry tampering | High | Known gap |
| T10.2 | Shared key material volume | Critical | Known gap |
| T11.1 | Vulnerable dependencies | Varies | Operational |
| T11.2 | Caddy plugin supply chain | High | Operational |
| T11.3 | OPA image tag mutability | High | Operational |
