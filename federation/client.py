"""CLI client for provisioning and cross-organizational artifact push."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import httpx
import jwt as pyjwt

from federation.jwt_helper import load_or_create_entity_key
from federation.subordinates import resolve_data_dir
from federation.telemetry.client import emit
from federation.telemetry.events import ARTIFACT_PUSH_COMPLETED, ARTIFACT_PUSH_DENIED, ARTIFACT_PUSH_REQUESTED
from federation.trust_chain import TrustChainError, decode_unverified


def _entity_key_name(entity_id: str) -> str:
    from federation.entity_config import get_entity_config

    try:
        config = get_entity_config(entity_id)
        return config["key_name"]
    except KeyError:
        hostname = urlparse(entity_id).hostname
        if not hostname:
            raise ValueError(f"Invalid entity identifier: {entity_id}")
        return hostname


def _entity_host(entity_id: str) -> str:
    host = urlparse(entity_id).hostname
    if not host:
        raise ValueError(f"Invalid entity identifier: {entity_id}")
    return host


def _entity_path(entity_url: str) -> str:
    parsed = urlparse(entity_url)
    return parsed.path or "/"


def _request(
    method: str,
    url: str,
    *,
    host_header: str | None = None,
    json_body: dict[str, Any] | None = None,
    content: str | None = None,
) -> httpx.Response:
    headers: dict[str, str] = {}
    if host_header:
        headers["Host"] = host_header
    response = httpx.request(method, url, headers=headers, json=json_body, content=content, timeout=10.0)
    response.raise_for_status()
    return response


def assemble_trust_chain_for_demo(
    subject_entity_id: str,
    trusted_anchors: list[str],
    *,
    federation_url: str | None = None,
) -> list[str]:
    """Assemble a trust chain with optional host-header routing via a shared gateway URL."""
    if not trusted_anchors:
        raise TrustChainError("trusted_anchors must not be empty")

    trusted_anchor_set = set(trusted_anchors)
    visited: set[str] = set()
    config_cache: dict[str, tuple[str, dict[str, Any]]] = {}
    chain: list[str] = []

    def fetch_entity_configuration(entity_id: str) -> str:
        if federation_url:
            response = _request(
                "GET",
                f"{federation_url.rstrip('/')}/.well-known/openid-federation",
                host_header=_entity_host(entity_id),
            )
            return response.text.strip()
        response = _request("GET", f"{entity_id.rstrip('/')}/.well-known/openid-federation")
        return response.text.strip()

    def fetch_subordinate_statement(fetch_endpoint: str, subject_id: str) -> str:
        encoded_subject = quote(subject_id, safe="")
        if federation_url:
            response = _request(
                "GET",
                f"{federation_url.rstrip('/')}{_entity_path(fetch_endpoint)}?sub={encoded_subject}",
                host_header=urlparse(fetch_endpoint).hostname,
            )
            return response.text.strip()
        separator = "&" if "?" in fetch_endpoint else "?"
        response = _request("GET", f"{fetch_endpoint}{separator}sub={encoded_subject}")
        return response.text.strip()

    leaf_config_jwt = fetch_entity_configuration(subject_entity_id)
    leaf_claims = decode_unverified(leaf_config_jwt)
    config_cache[subject_entity_id] = (leaf_config_jwt, leaf_claims)
    chain.append(leaf_config_jwt)

    current_id = subject_entity_id
    current_claims = leaf_claims

    while current_id not in trusted_anchor_set:
        if current_id in visited:
            raise TrustChainError("Loop detected while traversing authority_hints")
        visited.add(current_id)

        authority_hints = current_claims.get("authority_hints")
        if not isinstance(authority_hints, list) or not authority_hints:
            raise TrustChainError(f"No authority_hints available for {current_id}")
        superior_id = authority_hints[0]
        if not isinstance(superior_id, str) or not superior_id:
            raise TrustChainError(f"Invalid authority_hints for {current_id}")

        if superior_id in config_cache:
            superior_config_jwt, superior_claims = config_cache[superior_id]
        else:
            superior_config_jwt = fetch_entity_configuration(superior_id)
            superior_claims = decode_unverified(superior_config_jwt)
            config_cache[superior_id] = (superior_config_jwt, superior_claims)

        fetch_endpoint = (
            superior_claims.get("metadata", {})
            .get("federation_entity", {})
            .get("federation_fetch_endpoint")
        )
        if not isinstance(fetch_endpoint, str) or not fetch_endpoint:
            raise TrustChainError(f"Missing federation_fetch_endpoint for superior {superior_id}")

        subordinate_statement_jwt = fetch_subordinate_statement(fetch_endpoint, current_id)
        chain.append(subordinate_statement_jwt)
        current_id = superior_id
        current_claims = superior_claims

    if current_id not in config_cache:
        ta_config_jwt = fetch_entity_configuration(current_id)
    else:
        ta_config_jwt = config_cache[current_id][0]
    if chain[-1] != ta_config_jwt:
        chain.append(ta_config_jwt)
    return chain


def build_request_jwt(
    builder_entity_id: str,
    registry_entity_id: str,
    builder_private_key: bytes | str,
    builder_kid: str,
    trust_chain: list[str],
) -> str:
    """Build a signed access token JWT with embedded federation trust chain."""
    now = int(time.time())
    return pyjwt.encode(
        {
            "iss": builder_entity_id,
            "aud": registry_entity_id,
            "client_id": builder_entity_id,
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + 300,
        },
        builder_private_key,
        algorithm="RS256",
        headers={
            "typ": "at+jwt",
            "kid": builder_kid,
            "trust_chain": trust_chain,
        },
    )


def build_provision_request_jwt(
    requester_entity_id: str,
    private_key: bytes | str,
    kid: str,
    trust_chain: list[str],
    leaf_hostname: str,
    entity_types: list[str],
    api_entity_id: str = "https://api.federation.chadig.com",
) -> str:
    """Build a signed provisioning request JWT with embedded trust chain."""
    now = int(time.time())
    return pyjwt.encode(
        {
            "iss": requester_entity_id,
            "aud": api_entity_id,
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + 300,
            "leaf_hostname": leaf_hostname,
            "entity_types": entity_types,
        },
        private_key,
        algorithm="RS256",
        headers={
            "typ": "provision-request+jwt",
            "kid": kid,
            "trust_chain": trust_chain,
        },
    )


def send_artifact_push(
    registry_entity_id: str,
    request_jwt: str,
    artifact: str,
    version: str,
    *,
    registry_url: str | None = None,
    registry_host: str | None = None,
) -> httpx.Response:
    """POST an artifact push request to the registry."""
    target_url = (
        f"{registry_url.rstrip('/')}/artifacts"
        if registry_url
        else f"{registry_entity_id.rstrip('/')}/artifacts"
    )
    headers = {"Authorization": f"Bearer {request_jwt}"}
    if registry_host:
        headers["Host"] = registry_host
    return httpx.post(
        target_url,
        headers=headers,
        json={"artifact": artifact, "version": version},
        timeout=10.0,
    )


def send_provision_request(
    request_jwt: str,
    *,
    api_url: str,
    api_host: str | None = None,
) -> httpx.Response:
    """POST a provisioning JWT to the federation API."""
    headers: dict[str, str] = {"Content-Type": "application/jwt"}
    if api_host:
        headers["Host"] = api_host
    return httpx.post(f"{api_url.rstrip('/')}/provision", headers=headers, content=request_jwt, timeout=10.0)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="OpenID Federation demo client")
    parser.add_argument(
        "--action",
        choices=["push", "provision"],
        default="push",
        help="Operation mode (default: push)",
    )
    parser.add_argument("--data-dir", default=None, help="Directory holding key material")
    parser.add_argument(
        "--trust-anchor",
        action="append",
        default=[],
        help="Trusted anchor entity identifier (repeatable)",
    )

    # Push options
    parser.add_argument("--builder", help="Builder entity identifier (push)")
    parser.add_argument("--registry", help="Registry entity identifier (push)")
    parser.add_argument("--artifact", default="my-package", help="Artifact name")
    parser.add_argument("--version", default="1.0.0", help="Artifact version")

    # Provision options
    parser.add_argument("--requester", help="Requester entity identifier (provision)")
    parser.add_argument("--leaf-hostname", help="Leaf hostname to provision, e.g. registry.alice")
    parser.add_argument(
        "--entity-types",
        default="",
        help="Comma-separated entity types for provisioned leaf",
    )
    parser.add_argument("--api-url", default="http://localhost", help="Provisioning API base URL")
    parser.add_argument("--api-host", default="api.federation.chadig.com", help="Provisioning API Host header")

    # Network overrides
    parser.add_argument("--federation-url", default=None, help="Base URL for trust-chain HTTP fetches")
    parser.add_argument("--registry-url", default=None, help="Registry HTTP base URL override")
    parser.add_argument("--registry-host", default=None, help="Registry Host header override")
    return parser


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()
    data_dir: Path = resolve_data_dir(args.data_dir)
    default_anchor = os.environ.get(
        "TRUST_ANCHOR_ENTITY_ID", "https://trust-anchor-1.federation.chadig.com",
    )
    trust_anchors = args.trust_anchor or [default_anchor]

    try:
        if args.action == "push":
            if not args.builder or not args.registry:
                raise ValueError("--builder and --registry are required for --action push")
            emit(
                ARTIFACT_PUSH_REQUESTED,
                args.builder,
                phase="phase3",
                data={"registry": args.registry, "artifact": args.artifact},
            )
            builder_private_key, _, builder_kid, _ = load_or_create_entity_key(
                _entity_key_name(args.builder), data_dir
            )
            chain = assemble_trust_chain_for_demo(
                args.builder,
                trust_anchors,
                federation_url=args.federation_url or args.registry_url,
            )
            token = build_request_jwt(args.builder, args.registry, builder_private_key, builder_kid, chain)
            response = send_artifact_push(
                args.registry,
                token,
                args.artifact,
                args.version,
                registry_url=args.registry_url,
                registry_host=args.registry_host,
            )
            if response.status_code < 400:
                emit(
                    ARTIFACT_PUSH_COMPLETED,
                    args.builder,
                    phase="phase3",
                    data={"registry": args.registry, "status_code": response.status_code},
                )
            else:
                emit(
                    ARTIFACT_PUSH_DENIED,
                    args.builder,
                    phase="phase3",
                    status="error",
                    data={"registry": args.registry, "status_code": response.status_code},
                )
        else:
            if not args.requester or not args.leaf_hostname or not args.entity_types:
                raise ValueError(
                    "--requester, --leaf-hostname, and --entity-types are required for --action provision"
                )
            requester_private_key, _, requester_kid, _ = load_or_create_entity_key(
                _entity_key_name(args.requester),
                data_dir,
            )
            entity_types = [part.strip() for part in args.entity_types.split(",") if part.strip()]
            if not entity_types:
                raise ValueError("--entity-types must contain at least one value")
            chain = assemble_trust_chain_for_demo(
                args.requester,
                trust_anchors,
                federation_url=args.federation_url or args.api_url,
            )
            token = build_provision_request_jwt(
                args.requester,
                requester_private_key,
                requester_kid,
                chain,
                args.leaf_hostname,
                entity_types,
            )
            response = send_provision_request(token, api_url=args.api_url, api_host=args.api_host)
    except (ValueError, TrustChainError, httpx.HTTPError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)

    payload: dict[str, object]
    try:
        payload = response.json()
    except ValueError:
        payload = {"raw": response.text}

    print(
        json.dumps(
            {"status_code": response.status_code, "reason": response.reason_phrase, "body": payload}, indent=2
        )
    )

    if response.status_code >= 400:
        sys.exit(1)


if __name__ == "__main__":
    main()
