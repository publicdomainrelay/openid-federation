"""CGI endpoint for POST /provision."""

from __future__ import annotations

import os
import re
import sys
from http import HTTPStatus
from typing import Any

import jwt as pyjwt

from federation.api_common import APIError, json_success, load_trust_anchor_keys, query_opa, select_request_key
from federation.caddy_admin import caddy_config_update
from federation.cgi_helper import error_response
from federation.jwt_helper import load_or_create_entity_key
from federation.subordinates import register_subordinate, resolve_data_dir
from federation.telemetry.client import emit
from federation.telemetry.events import (
    CADDY_ROUTE_ADDED,
    KEY_GENERATED,
    LEAF_PROVISIONED,
    OPA_POLICY_EVALUATED,
    TRUST_CHAIN_VERIFIED,
)
from federation.trust_chain import TrustChainError, verify_trust_chain


LEAF_HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$")


def _normalize_leaf_fqdn(leaf_hostname: str) -> str:
    host = leaf_hostname.strip().lower()
    if host.endswith(".federation.chadig.com"):
        host = host.removesuffix(".federation.chadig.com")
    if not LEAF_HOSTNAME_RE.fullmatch(host):
        raise APIError(HTTPStatus.BAD_REQUEST, "invalid_request", "Invalid leaf_hostname format")
    return f"{host}.federation.chadig.com"


def _validate_request(token: str, leaf_claims: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    header = pyjwt.get_unverified_header(token)
    if header.get("typ") != "provision-request+jwt":
        raise APIError(HTTPStatus.BAD_REQUEST, "invalid_request", "Invalid JWT typ for provisioning request")

    verification_key = select_request_key(
        leaf_claims.get("jwks", {}),
        token,
        status=HTTPStatus.BAD_REQUEST,
        error_code="invalid_request",
        missing_keys_message="Requester JWKS is missing keys",
        missing_kid_message_prefix="Request JWT kid=",
    )

    try:
        claims = pyjwt.decode(
            token,
            key=verification_key,
            algorithms=["RS256"],
            audience="https://api.federation.chadig.com",
            options={"require": ["iss", "aud", "iat", "exp", "jti", "leaf_hostname", "entity_types"]},
        )
    except pyjwt.PyJWTError as exc:
        raise APIError(HTTPStatus.FORBIDDEN, "invalid_request", f"Invalid provisioning JWT: {exc}") from exc

    if claims.get("iss") != leaf_claims.get("iss"):
        raise APIError(
            HTTPStatus.FORBIDDEN,
            "invalid_request",
            "Provisioning JWT issuer does not match trust-chain leaf entity",
        )

    entity_types = claims.get("entity_types")
    if not isinstance(entity_types, list) or not entity_types or not all(
        isinstance(entity_type, str) and entity_type for entity_type in entity_types
    ):
        raise APIError(HTTPStatus.BAD_REQUEST, "invalid_request", "entity_types must be a non-empty string array")

    return header, claims


def _provision() -> dict[str, Any]:
    request_body = sys.stdin.read().strip()
    if not request_body:
        raise APIError(HTTPStatus.BAD_REQUEST, "invalid_request", "Request body must contain a signed JWT")

    try:
        header = pyjwt.get_unverified_header(request_body)
    except pyjwt.PyJWTError as exc:
        raise APIError(HTTPStatus.BAD_REQUEST, "invalid_request", f"Malformed JWT header: {exc}") from exc

    trust_chain = header.get("trust_chain")
    if not isinstance(trust_chain, list) or not trust_chain:
        raise APIError(HTTPStatus.BAD_REQUEST, "invalid_request", "No trust_chain in JWT header")
    if not all(isinstance(statement, str) and statement for statement in trust_chain):
        raise APIError(HTTPStatus.BAD_REQUEST, "invalid_request", "trust_chain must contain JWT strings")

    ta_keys = load_trust_anchor_keys()
    try:
        verified_claims = verify_trust_chain(trust_chain, ta_keys)
    except TrustChainError as exc:
        raise APIError(HTTPStatus.FORBIDDEN, "invalid_trust_chain", str(exc)) from exc
    verified_leaf = verified_claims.get("iss", "unknown")
    emit(
        TRUST_CHAIN_VERIFIED,
        verified_leaf,
        phase="phase2",
        data={"chain_length": len(trust_chain), "leaf": verified_leaf},
    )

    _, claims = _validate_request(request_body, verified_claims)
    leaf_fqdn = _normalize_leaf_fqdn(claims["leaf_hostname"])
    leaf_entity_id = f"https://{leaf_fqdn}"

    opa_input = {
        "requester": claims["iss"],
        "leaf_hostname": claims["leaf_hostname"],
        "entity_types": claims["entity_types"],
        "trust_chain_claims": verified_claims,
    }
    opa_result = query_opa("provisioning/allow", opa_input)
    emit(
        OPA_POLICY_EVALUATED,
        "provisioning/allow",
        phase="phase2",
        data={
            "requester": claims["iss"],
            "leaf": claims["leaf_hostname"],
            "allowed": opa_result.get("result") is True,
        },
    )
    if opa_result.get("result") is not True:
        raise APIError(HTTPStatus.FORBIDDEN, "invalid_request", "Policy denied provisioning")

    data_dir = resolve_data_dir()
    _, public_jwk, leaf_kid, _ = load_or_create_entity_key(leaf_fqdn, data_dir)
    emit(KEY_GENERATED, leaf_fqdn, phase="phase2")

    register_subordinate(
        claims["iss"],
        leaf_entity_id,
        subject_jwks={"keys": [{**public_jwk, "kid": leaf_kid}]},
        entity_types=claims["entity_types"],
        data_dir=data_dir,
    )
    emit(
        LEAF_PROVISIONED,
        leaf_entity_id,
        phase="phase2",
        data={"parent": claims["iss"], "entity_types": claims["entity_types"]},
    )

    caddy_admin_url = os.environ.get("CADDY_ADMIN_URL", "http://localhost:2019")
    caddy_config_update(caddy_admin_url, leaf_fqdn)
    emit(CADDY_ROUTE_ADDED, leaf_fqdn, phase="phase2")

    return {
        "entity_id": leaf_entity_id,
        "status": "provisioned",
        "public_jwk": public_jwk,
    }


def main() -> None:
    try:
        json_success(_provision())
    except APIError as exc:
        error_response(exc.status, exc.error_code, exc.description)
    except Exception as exc:  # pragma: no cover - defensive CGI fallback
        error_response(HTTPStatus.INTERNAL_SERVER_ERROR, "server_error", str(exc) or "Unexpected error")


if __name__ == "__main__":
    main()
