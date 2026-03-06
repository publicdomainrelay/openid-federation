"""JWT and key-management helpers for OpenID Federation entity statements."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import jwt as pyjwt
from jwcrypto import jwk


ENTITY_STATEMENT_REQUIRED_CLAIMS = {"iss", "sub", "iat", "exp", "jwks"}


def key_path(data_dir: str | Path, entity_name: str) -> Path:
    return Path(data_dir) / f"{entity_name}.pem"


def generate_rsa_private_key() -> jwk.JWK:
    return jwk.JWK.generate(kty="RSA", size=4096)


def save_private_key_pem(key: jwk.JWK, path: str | Path) -> bytes:
    pem = key.export_to_pem(private_key=True, password=None)
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(pem)
    return pem


def load_private_key(path: str | Path) -> jwk.JWK:
    pem = Path(path).read_bytes()
    return jwk.JWK.from_pem(pem)


def get_public_jwk_dict(key: jwk.JWK) -> dict[str, Any]:
    return json.loads(key.export(private_key=False))


def get_kid_thumbprint(key: jwk.JWK) -> str:
    return key.thumbprint()


def load_or_create_entity_key(entity_name: str, data_dir: str | Path) -> tuple[bytes, dict[str, Any], str, bool]:
    """Load an existing entity key or create a new one.

    Returns: (private_key_pem, public_jwk, kid, created)
    """
    path = key_path(data_dir, entity_name)
    if path.exists():
        key = load_private_key(path)
        private_key_pem = path.read_bytes()
        return private_key_pem, get_public_jwk_dict(key), get_kid_thumbprint(key), False

    key = generate_rsa_private_key()
    private_key_pem = save_private_key_pem(key, path)
    return private_key_pem, get_public_jwk_dict(key), get_kid_thumbprint(key), True


def sign_entity_statement(claims: dict[str, Any], private_key_pem: bytes, kid: str) -> str:
    missing = ENTITY_STATEMENT_REQUIRED_CLAIMS.difference(claims.keys())
    if missing:
        raise ValueError(f"Missing required entity statement claims: {sorted(missing)}")

    return pyjwt.encode(
        claims,
        private_key_pem,
        algorithm="RS256",
        headers={
            "typ": "entity-statement+jwt",
            "kid": kid,
            "alg": "RS256",
        },
    )


def build_entity_configuration(
    entity_id: str,
    private_key_pem: bytes,
    kid: str,
    public_jwk: dict[str, Any],
    metadata: dict[str, Any],
    authority_hints: list[str] | None = None,
) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": entity_id,
        "sub": entity_id,
        "iat": now,
        "exp": now + 86400,
        "jwks": {"keys": [{**public_jwk, "kid": kid}]},
        "metadata": metadata,
    }
    if authority_hints:
        claims["authority_hints"] = authority_hints

    return sign_entity_statement(claims, private_key_pem, kid)


def build_subordinate_statement(
    issuer_id: str,
    subject_id: str,
    subject_jwks: dict[str, Any],
    issuer_private_key_pem: bytes,
    issuer_kid: str,
    metadata_policy: dict[str, Any] | None = None,
    constraints: dict[str, Any] | None = None,
    source_endpoint: str | None = None,
) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": issuer_id,
        "sub": subject_id,
        "iat": now,
        "exp": now + 86400,
        "jwks": subject_jwks,
    }
    if metadata_policy is not None:
        claims["metadata_policy"] = metadata_policy
    if constraints is not None:
        claims["constraints"] = constraints
    if source_endpoint is not None:
        claims["source_endpoint"] = source_endpoint

    return sign_entity_statement(claims, issuer_private_key_pem, issuer_kid)

