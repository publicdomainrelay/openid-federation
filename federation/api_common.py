"""Shared helpers for CGI JSON APIs."""

from __future__ import annotations

import json
import os
from http import HTTPStatus
from typing import Any

import httpx
import jwt as pyjwt

from federation.jwt_helper import get_public_jwk_dict, key_path, load_private_key
from federation.subordinates import resolve_data_dir


class APIError(Exception):
    """Structured API error for consistent CGI responses."""

    def __init__(self, status: HTTPStatus, error_code: str, description: str):
        super().__init__(description)
        self.status = status
        self.error_code = error_code
        self.description = description


def json_response(status: HTTPStatus, payload: dict[str, Any]) -> None:
    print(f"Status: {status.value} {status.phrase}")
    print("Content-Type: application/json")
    print()
    print(json.dumps(payload))


def json_success(payload: dict[str, Any]) -> None:
    json_response(HTTPStatus.OK, payload)


def load_trust_anchor_keys() -> dict[str, Any]:
    """Load pre-trusted trust anchor keys from local key material."""
    data_dir = resolve_data_dir()
    anchor_key_name = os.environ.get("TRUST_ANCHOR_KEY_NAME", "trust-anchor-1")
    anchor_entity_id = os.environ.get(
        "TRUST_ANCHOR_ENTITY_ID", "https://trust-anchor-1.federation.chadig.com",
    )
    pem_path = key_path(data_dir, anchor_key_name)
    if not pem_path.exists():
        raise APIError(
            HTTPStatus.INTERNAL_SERVER_ERROR,
            "server_error",
            f"Trust anchor key not found at {pem_path}",
        )
    key = load_private_key(pem_path)
    return {anchor_entity_id: {"keys": [get_public_jwk_dict(key)]}}


def select_request_key(
    jwks: dict[str, Any],
    token: str,
    *,
    status: HTTPStatus,
    error_code: str,
    missing_keys_message: str,
    missing_kid_message_prefix: str,
) -> Any:
    """Resolve verification key from a requester JWKS using token `kid` when present."""
    keys = jwks.get("keys", [])
    if not isinstance(keys, list) or not keys:
        raise APIError(status, error_code, missing_keys_message)

    token_kid = pyjwt.get_unverified_header(token).get("kid")
    if token_kid:
        for jwk_dict in keys:
            if jwk_dict.get("kid") == token_kid:
                return pyjwt.PyJWK.from_dict(jwk_dict).key
        raise APIError(
            status,
            error_code,
            f"{missing_kid_message_prefix}{token_kid} not found in requester JWKS",
        )

    return pyjwt.PyJWK.from_dict(keys[0]).key


def query_opa(policy_path: str, input_data: dict[str, Any]) -> dict[str, Any]:
    opa_url = os.environ.get("OPA_URL", "http://opa:8181").rstrip("/")
    try:
        response = httpx.post(f"{opa_url}/v1/data/{policy_path}", json={"input": input_data}, timeout=5.0)
        response.raise_for_status()
        payload = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise APIError(HTTPStatus.BAD_GATEWAY, "server_error", f"OPA query failed: {exc}") from exc
    if not isinstance(payload, dict):
        raise APIError(HTTPStatus.BAD_GATEWAY, "server_error", "OPA response is not a JSON object")
    return payload
