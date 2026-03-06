# OpenID Federation POC

This project demonstrates cross-organizational workload identity using [OpenID Federation](https://openid.net/specs/openid-federation-1_0-final.html). Two organizations establish trust dynamically through signed entity statements and trust chains — without pre-shared secrets — then enforce authorization decisions at runtime using [OPA](https://www.openpolicyagent.org/) policy.

## Spec References

- [OpenID Federation 1.0 (Final, Feb 2026)](https://openid.net/specs/openid-federation-1_0-final.html)
- [OpenID Federation 1.1 (draft 04)](https://openid.net/specs/openid-federation-1_1.html)
- [OpenID Federation for OpenID Connect 1.1 (draft 04)](https://openid.net/specs/openid-federation-connect-1_1-04.html)

## Architecture

The stack runs in Docker Compose with three services: `federation`, `opa`, and `telemetry`. Caddy receives HTTP traffic and dispatches requests to Python CGI modules for federation endpoints (`/.well-known/openid-federation`, `/fetch`, `/list`, `/provision`, `/artifacts`). OPA handles policy decisions for provisioning and registry access. The telemetry service captures events for the dashboard UI.

```mermaid
graph TB
    subgraph compose["Docker Compose"]
        subgraph fed["federation container"]
            caddy["Caddy<br/>:80 HTTP | :2019 Admin API"]
            cgi["Python CGI Modules<br/>jwt_helper · trust_chain<br/>entity_config · subordinates<br/>metadata_policy · caddy_admin"]
            caddy -- "CGI exec" --> cgi
        end

        subgraph opa_svc["opa container :8181"]
            opa["Open Policy Agent"]
            prov_rego["provisioning.rego"]
            reg_rego["registry.rego"]
        end

        subgraph tel_svc["telemetry container :8080"]
            tel["Telemetry Server"]
            tel_ui["Dashboard UI"]
        end

        cgi -- "POST /v1/data/.../allow" --> opa
        cgi -- "POST /events" --> tel
    end

    client(["HTTP Client"]) -- "Host-routed requests<br/>:9000 → :80" --> caddy
    browser(["Browser"]) -- ":8080" --> tel_ui
```

## Federation Topology

```mermaid
graph TD
    TA["🔑 trust-anchor-1.federation.chadig.com<br/><i>Trust Anchor</i>"]
    Alice["🏢 alice.federation.chadig.com<br/><i>Intermediate</i>"]
    Bob["🏢 bob.federation.chadig.com<br/><i>Intermediate</i>"]
    Registry["📦 registry.alice.federation.chadig.com<br/><i>Leaf — OAuth Resource Server</i>"]
    Builders["🔧 builders.bob.federation.chadig.com<br/><i>Leaf — OpenID Relying Party</i>"]

    TA --> Alice
    TA --> Bob
    Alice --> Registry
    Bob --> Builders
```

## How It Works

### Phase 1: Static Federation Entities

Trust Anchor, Alice, and Bob are configured at startup via [`federation.json`](https://openid.net/specs/openid-federation-1_0-final.html#section-3). Each serves its [Entity Configuration](https://openid.net/specs/openid-federation-1_0-final.html#section-5.1) at `/.well-known/openid-federation` as `application/entity-statement+jwt`. Trust Anchor and intermediates expose the [Fetch](https://openid.net/specs/openid-federation-1_0-final.html#section-8.1.1) and [List](https://openid.net/specs/openid-federation-1_0-final.html#section-8.1.2) endpoints.

### Phase 2: Dynamic Leaf Provisioning

A trusted intermediate requests a new leaf through `POST /provision`. The request includes a signed JWT with a `trust_chain` header. OPA enforces namespace and organization policy. On allow, the service registers the subordinate, generates a signing key, and updates Caddy routes through the Admin API.

```mermaid
sequenceDiagram
    participant Int as Intermediate<br/>(alice / bob)
    participant API as POST /provision<br/>(federation)
    participant OPA as OPA
    participant Caddy as Caddy Admin API

    Int->>Int: Build provision-request JWT<br/>with trust_chain header
    Int->>API: POST /provision (Bearer JWT)
    API->>API: Extract & verify trust_chain
    API->>API: Verify request JWT signature
    API->>OPA: POST /v1/data/provisioning/allow
    OPA-->>API: {"result": true}
    API->>API: register_subordinate()<br/>persist to subordinates.json
    API->>API: load_or_create_entity_key()<br/>generate leaf RSA key
    API->>Caddy: GET /config/ → clone template route
    API->>Caddy: POST /load (updated config)
    Caddy-->>API: OK
    API-->>Int: 201 Created (leaf entity_id)
```

### Phase 3: Cross-Organizational Authentication

A builder workload assembles its [trust chain](https://openid.net/specs/openid-federation-1_0-final.html#section-4) bottom-up, signs a request JWT, and sends it to the registry. The registry verifies the entire chain, applies [metadata policy](https://openid.net/specs/openid-federation-1_0-final.html#section-6.1) operators, and checks OPA authorization — no pre-shared secret is needed.

```mermaid
sequenceDiagram
    participant Builder as builders.bob
    participant Bob as bob<br/>(Intermediate)
    participant TA as trust-anchor-1
    participant Registry as registry.alice
    participant OPA as OPA

    Note over Builder,TA: Trust chain assembly (bottom-up)
    Builder->>Builder: Fetch own Entity Configuration (ES[0])
    Builder->>Bob: GET /fetch?sub=builders.bob
    Bob-->>Builder: Subordinate Statement (ES[1])
    Builder->>TA: GET /fetch?sub=bob
    TA-->>Builder: Subordinate Statement (ES[2])
    Builder->>TA: GET /.well-known/openid-federation
    TA-->>Builder: Entity Configuration (ES[3])

    Note over Builder,Registry: Authenticated request
    Builder->>Builder: Sign request JWT (at+jwt)<br/>embed trust_chain in header
    Builder->>Registry: POST /artifacts (Authorization: Bearer JWT)

    Note over Registry,OPA: Verification pipeline
    Registry->>Registry: Extract trust_chain from JWT header
    Registry->>Registry: verify_trust_chain([ES[0]..ES[3]])
    Registry->>Registry: Apply metadata_policy operators
    Registry->>Registry: Verify request JWT signature
    Registry->>OPA: POST /v1/data/registry/allow
    OPA-->>Registry: {"result": true}
    Registry-->>Builder: 201 Created
```

### Trust Chain Verification

The `verify_trust_chain` function validates the cryptographic chain from leaf to [trust anchor](https://openid.net/specs/openid-federation-1_0-final.html#section-3.1), enforcing [constraints](https://openid.net/specs/openid-federation-1_0-final.html#section-5.2.2) at each step.

```mermaid
flowchart TD
    A["Decode all statements<br/>without verification"] --> B{"ES[0]: iss == sub?"}
    B -- No --> FAIL["❌ Reject"]
    B -- Yes --> C["Verify ES[0] signature<br/>with ES[0].jwks"]
    C --> D["For each link j in chain"]
    D --> E{"ES[j].iss == ES[j+1].sub?"}
    E -- No --> FAIL
    E -- Yes --> F["Verify ES[j] signature<br/>with ES[j+1].jwks"]
    F --> G{"More links?"}
    G -- Yes --> D
    G -- No --> H["Verify anchor ES[n]<br/>with pre-trusted keys"]
    H --> I["Validate iat / exp<br/>for all statements"]
    I --> J["Enforce constraints<br/>max_path_length · naming_constraints<br/>allowed_entity_types"]
    J --> K["✅ Return verified leaf claims"]
```

## Key Design Decisions

- **CGI over ASGI/WSGI**: fewer moving parts, aligns with the Caddy [`caddy-cgi`](https://github.com/aksdb/caddy-cgi) execution model.
- **Caddy Admin API for dynamic routing**: no process restarts when provisioning new leaves.
- **OPA for authorization policy**: separates cryptographic trust verification from policy logic.
- **Single `federation` container**: Caddy executes Python CGI modules directly per request.
- **`federation.json` bootstrap**: all entity configuration is data-driven, not hardcoded in source.
