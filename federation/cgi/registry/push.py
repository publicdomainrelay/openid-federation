"""CGI endpoint for registry artifact push (`POST /artifacts`)."""

from __future__ import annotations

import json
import os
import sys
import time
from http import HTTPStatus
from typing import Any

import jwt as pyjwt

from federation.api_common import APIError, json_response, load_trust_anchor_keys, query_opa, select_request_key
from federation.cgi_helper import error_response
from federation.metadata_policy import MetadataPolicyError, apply_metadata_policy
from federation.telemetry.client import emit
from federation.telemetry.events import (
    ARTIFACT_PUSH_COMPLETED,
    ARTIFACT_PUSH_DENIED,
    METADATA_POLICY_APPLIED,
    OPA_POLICY_EVALUATED,
    TRUST_CHAIN_VERIFIED,
)
from federation.trust_chain import TrustChainError, decode_unverified, verify_trust_chain

_SEEN_JTIS: set[str] = set()


def _extract_bearer_token() -> str:
    auth_header = os.environ.get("HTTP_AUTHORIZATION", "")
    if not auth_header.startswith("Bearer "):
        raise APIError(HTTPStatus.UNAUTHORIZED, "invalid_client", "Missing Bearer token")
    token = auth_header[7:].strip()
    if not token:
        raise APIError(HTTPStatus.UNAUTHORIZED, "invalid_client", "Bearer token is empty")
    return token


def _collect_metadata_policies(chain: list[str]) -> list[dict[str, Any]]:
    policies: list[dict[str, Any]] = []
    for statement in reversed(chain[1:-1]):
        claims = decode_unverified(statement)
        policy = claims.get("metadata_policy")
        if isinstance(policy, dict):
            policies.append(policy)
    return policies


def _verify_request_token(token: str, audience: str, leaf_claims: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        header = pyjwt.get_unverified_header(token)
    except pyjwt.PyJWTError as exc:
        raise APIError(HTTPStatus.UNAUTHORIZED, "invalid_client", f"Malformed JWT header: {exc}") from exc
    if header.get("typ") != "at+jwt":
        raise APIError(HTTPStatus.UNAUTHORIZED, "invalid_client", "Invalid JWT typ")

    verification_key = select_request_key(
        leaf_claims.get("jwks", {}),
        token,
        status=HTTPStatus.UNAUTHORIZED,
        error_code="invalid_client",
        missing_keys_message="Requester JWKS is missing keys",
        missing_kid_message_prefix="Request JWT kid=",
    )
    try:
        claims = pyjwt.decode(
            token,
            key=verification_key,
            algorithms=["RS256"],
            audience=audience,
            options={"require": ["iss", "aud", "client_id", "jti", "iat", "exp"]},
        )
    except pyjwt.PyJWTError as exc:
        raise APIError(HTTPStatus.UNAUTHORIZED, "invalid_client", f"Invalid request JWT: {exc}") from exc

    if claims.get("iss") != leaf_claims.get("iss"):
        raise APIError(HTTPStatus.UNAUTHORIZED, "invalid_client", "Request issuer does not match trust-chain leaf")
    if claims.get("client_id") != claims.get("iss"):
        raise APIError(HTTPStatus.UNAUTHORIZED, "invalid_client", "client_id must match issuer")

    now = int(time.time())
    iat = claims.get("iat")
    exp = claims.get("exp")
    if not isinstance(iat, int) or not isinstance(exp, int):
        raise APIError(HTTPStatus.UNAUTHORIZED, "invalid_client", "Invalid iat/exp claims")
    if iat > now:
        raise APIError(HTTPStatus.UNAUTHORIZED, "invalid_client", "JWT iat is in the future")
    if exp <= now:
        raise APIError(HTTPStatus.UNAUTHORIZED, "invalid_client", "JWT is expired")

    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti:
        raise APIError(HTTPStatus.UNAUTHORIZED, "invalid_client", "JWT jti is invalid")
    if jti in _SEEN_JTIS:
        raise APIError(HTTPStatus.UNAUTHORIZED, "invalid_request", "JWT jti has already been used")
    _SEEN_JTIS.add(jti)

    return header, claims


def _read_artifact_payload() -> dict[str, Any]:
    raw = sys.stdin.read().strip()
    if not raw:
        return {}
    try:
        payload = json.loads(raw)
    except ValueError as exc:
        raise APIError(HTTPStatus.BAD_REQUEST, "invalid_request", f"Invalid JSON payload: {exc}") from exc
    if not isinstance(payload, dict):
        raise APIError(HTTPStatus.BAD_REQUEST, "invalid_request", "Artifact payload must be a JSON object")
    return payload


def _push_artifact() -> dict[str, Any]:
    entity_id = os.environ.get("ENTITY_ID")
    if not entity_id:
        raise APIError(HTTPStatus.INTERNAL_SERVER_ERROR, "server_error", "Missing ENTITY_ID")

    token = _extract_bearer_token()
    try:
        header = pyjwt.get_unverified_header(token)
    except pyjwt.PyJWTError as exc:
        raise APIError(HTTPStatus.UNAUTHORIZED, "invalid_client", f"Malformed JWT header: {exc}") from exc
    trust_chain = header.get("trust_chain")
    if not isinstance(trust_chain, list) or not trust_chain:
        raise APIError(HTTPStatus.UNAUTHORIZED, "invalid_trust_chain", "No trust_chain in JWT header")
    if not all(isinstance(statement, str) and statement for statement in trust_chain):
        raise APIError(HTTPStatus.UNAUTHORIZED, "invalid_trust_chain", "trust_chain must contain JWT strings")

    ta_keys = load_trust_anchor_keys()
    try:
        leaf_claims = verify_trust_chain(trust_chain, ta_keys)
    except TrustChainError as exc:
        raise APIError(HTTPStatus.FORBIDDEN, "invalid_trust_chain", str(exc)) from exc
    emit(
        TRUST_CHAIN_VERIFIED,
        entity_id,
        phase="phase3",
        data={"chain_length": len(trust_chain), "leaf": leaf_claims.get("iss")},
    )

    metadata_policies = _collect_metadata_policies(trust_chain)
    try:
        resolved_metadata = apply_metadata_policy(
            leaf_claims.get("metadata", {}),
            metadata_policies,
        )
    except MetadataPolicyError as exc:
        raise APIError(HTTPStatus.FORBIDDEN, "invalid_metadata", str(exc)) from exc
    emit(
        METADATA_POLICY_APPLIED,
        entity_id,
        phase="phase3",
        data={"policies_count": len(metadata_policies)},
    )

    _, claims = _verify_request_token(token, entity_id, leaf_claims)
    artifact_payload = _read_artifact_payload()

    opa_input = {
        "requester": claims["iss"],
        "audience": claims["aud"],
        "trust_chain_subject": {**leaf_claims, "metadata": resolved_metadata},
        "claims": claims,
        "action": "push_artifact",
    }
    opa_result = query_opa("registry/allow", opa_input)
    opa_allowed = opa_result.get("result") is True
    emit(
        OPA_POLICY_EVALUATED,
        "registry/allow",
        phase="phase3",
        data={"requester": claims["iss"], "allowed": opa_allowed},
    )
    if not opa_allowed:
        emit(
            ARTIFACT_PUSH_DENIED,
            entity_id,
            phase="phase3",
            status="error",
            data={"requester": claims["iss"]},
        )
        raise APIError(HTTPStatus.FORBIDDEN, "invalid_request", "Access denied by policy")

    emit(
        ARTIFACT_PUSH_COMPLETED,
        entity_id,
        phase="phase3",
        data={"requester": claims["iss"], "artifact": artifact_payload.get("artifact")},
    )
    return {
        "status": "created",
        "message": "Artifact accepted",
        "artifact": artifact_payload.get("artifact"),
        "version": artifact_payload.get("version"),
        "requester": claims["iss"],
    }


def main() -> None:
    try:
        payload = _push_artifact()
        json_response(HTTPStatus.CREATED, payload)
    except APIError as exc:
        error_response(exc.status, exc.error_code, exc.description)
    except Exception as exc:  # pragma: no cover - defensive CGI fallback
        error_response(HTTPStatus.INTERNAL_SERVER_ERROR, "server_error", str(exc) or "Unexpected error")


if __name__ == "__main__":
    main()
