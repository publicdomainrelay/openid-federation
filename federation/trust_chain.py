"""Trust chain assembly and verification utilities."""

from __future__ import annotations

import json
import time
from typing import Any
from urllib.parse import quote
from urllib.parse import urlparse

import httpx
import jwt as pyjwt

from federation.telemetry.client import emit
from federation.telemetry.events import TRUST_CHAIN_ASSEMBLED, TRUST_CHAIN_FAILED, TRUST_CHAIN_VERIFIED


class TrustChainError(Exception):
    """Raised when trust chain validation fails."""


def _decode_unverified(token: str) -> dict[str, Any]:
    return pyjwt.decode(
        token,
        options={
            "verify_signature": False,
            "verify_exp": False,
            "verify_iat": False,
            "verify_nbf": False,
            "verify_aud": False,
            "verify_iss": False,
        },
        algorithms=["RS256"],
    )


def decode_unverified(token: str) -> dict[str, Any]:
    """Decode a JWT without signature/claim verification."""
    return _decode_unverified(token)


def fetch_entity_configuration(entity_id: str, client: httpx.Client | None = None) -> str:
    """Fetch an entity configuration JWT from `/.well-known/openid-federation`."""
    url = f"{entity_id.rstrip('/')}/.well-known/openid-federation"
    try:
        if client is not None:
            response = client.get(url, timeout=5.0)
        else:
            response = httpx.get(url, timeout=5.0)
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise TrustChainError(f"Failed to fetch entity configuration for {entity_id}: {exc}") from exc
    return response.text.strip()


def fetch_subordinate_statement(
    fetch_endpoint: str, subject_entity_id: str, client: httpx.Client | None = None
) -> str:
    """Fetch a subordinate statement JWT from a federation fetch endpoint."""
    subject_param = quote(subject_entity_id, safe="")
    separator = "&" if "?" in fetch_endpoint else "?"
    url = f"{fetch_endpoint}{separator}sub={subject_param}"
    try:
        if client is not None:
            response = client.get(url, timeout=5.0)
        else:
            response = httpx.get(url, timeout=5.0)
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise TrustChainError(
            f"Failed to fetch subordinate statement for {subject_entity_id} from {fetch_endpoint}: {exc}"
        ) from exc
    return response.text.strip()


def assemble_trust_chain(subject_entity_id: str, trusted_anchors: list[str]) -> list[str]:
    """
    Assemble a Trust Chain from a subject entity up to a trusted Trust Anchor.

    Returns an ordered list of JWT strings: [ES[0], ES[1], ..., ES[i]].
    """
    start = time.monotonic()
    if not trusted_anchors:
        raise TrustChainError("trusted_anchors must not be empty")

    trusted_anchor_set = set(trusted_anchors)
    visited: set[str] = set()
    config_cache: dict[str, tuple[str, dict[str, Any]]] = {}
    chain: list[str] = []

    with httpx.Client() as client:
        leaf_config_jwt = fetch_entity_configuration(subject_entity_id, client=client)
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
                superior_config_jwt = fetch_entity_configuration(superior_id, client=client)
                superior_claims = decode_unverified(superior_config_jwt)
                config_cache[superior_id] = (superior_config_jwt, superior_claims)

            fetch_endpoint = (
                superior_claims.get("metadata", {})
                .get("federation_entity", {})
                .get("federation_fetch_endpoint")
            )
            if not isinstance(fetch_endpoint, str) or not fetch_endpoint:
                raise TrustChainError(f"Missing federation_fetch_endpoint for superior {superior_id}")

            subordinate_statement_jwt = fetch_subordinate_statement(fetch_endpoint, current_id, client=client)
            chain.append(subordinate_statement_jwt)

            current_id = superior_id
            current_claims = superior_claims

    if current_id not in config_cache:
        ta_config_jwt = fetch_entity_configuration(current_id)
    else:
        ta_config_jwt = config_cache[current_id][0]
    if not chain or chain[-1] != ta_config_jwt:
        chain.append(ta_config_jwt)
    elapsed = int((time.monotonic() - start) * 1000)
    emit(
        TRUST_CHAIN_ASSEMBLED,
        subject_entity_id,
        phase="phase1",
        data={"chain_length": len(chain), "anchor": current_id},
        duration_ms=elapsed,
    )
    return chain


def _select_verification_key(jwks: dict[str, Any], token: str) -> Any:
    keys = jwks.get("keys", [])
    if not keys:
        raise TrustChainError("JWKS is missing keys")

    header = pyjwt.get_unverified_header(token)
    token_kid = header.get("kid")
    if token_kid:
        for jwk_dict in keys:
            if jwk_dict.get("kid") == token_kid:
                return pyjwt.PyJWK.from_dict(jwk_dict).key
        raise TrustChainError(f"No matching verification key for kid={token_kid}")

    return pyjwt.PyJWK.from_dict(keys[0]).key


def _verify_token(token: str, key: Any) -> dict[str, Any]:
    return pyjwt.decode(
        token,
        key=key,
        algorithms=["RS256"],
        options={"require": ["iss", "sub", "iat", "exp", "jwks"], "verify_exp": False, "verify_iat": False},
    )


def _parse_trusted_anchor_key(anchor_material: Any) -> Any:
    if isinstance(anchor_material, dict):
        if "keys" in anchor_material:
            keys = anchor_material.get("keys", [])
            if not keys:
                raise TrustChainError("Trusted anchor JWKS has no keys")
            return pyjwt.PyJWK.from_dict(keys[0]).key
        return pyjwt.PyJWK.from_dict(anchor_material).key

    if isinstance(anchor_material, bytes):
        return anchor_material

    if isinstance(anchor_material, str):
        if anchor_material.strip().startswith("{"):
            as_json = json.loads(anchor_material)
            return _parse_trusted_anchor_key(as_json)
        return anchor_material

    raise TrustChainError("Unsupported trusted anchor key format")


def _validate_entity_statement_header(token: str, claims: dict[str, Any], index: int) -> None:
    try:
        header = pyjwt.get_unverified_header(token)
    except pyjwt.PyJWTError as exc:
        raise TrustChainError(f"Malformed entity statement header at index {index}: {exc}") from exc

    if header.get("typ") != "entity-statement+jwt":
        raise TrustChainError(f"Invalid typ for entity statement at index {index}")
    if "trust_chain" in header:
        raise TrustChainError(f"Entity statement at index {index} must not contain trust_chain header parameter")
    alg = header.get("alg")
    if alg == "none":
        raise TrustChainError(f"Entity statement at index {index} uses forbidden alg=none")
    if alg != "RS256":
        raise TrustChainError(f"Unsupported entity statement algorithm at index {index}: {alg}")

    token_kid = header.get("kid")
    if not token_kid:
        raise TrustChainError(f"Missing kid header in entity statement at index {index}")
    # For Entity Configurations (iss == sub), enforce kid linkage against own jwks claim.
    if claims.get("iss") == claims.get("sub"):
        keys = claims.get("jwks", {}).get("keys", [])
        if not isinstance(keys, list) or not keys:
            raise TrustChainError(f"Issuer JWKS missing keys for entity statement at index {index}")
        if not any(jwk_dict.get("kid") == token_kid for jwk_dict in keys):
            raise TrustChainError(f"Entity statement at index {index} has kid not present in issuer jwks")


def _entity_host(entity_id: str) -> str:
    parsed = urlparse(entity_id)
    if parsed.scheme != "https" or not parsed.hostname:
        raise TrustChainError(f"Invalid Entity Identifier format: {entity_id}")
    return parsed.hostname.lower()


def _matches_dns_constraint(hostname: str, constraint: str) -> bool:
    if constraint.startswith("."):
        suffix = constraint[1:].lower()
        return hostname.endswith(f".{suffix}")
    return hostname == constraint.lower()


def _enforce_constraints(unverified_claims: list[dict[str, Any]]) -> None:
    leaf_claims = unverified_claims[0]
    leaf_iss = leaf_claims.get("iss")
    if not isinstance(leaf_iss, str):
        raise TrustChainError("Leaf entity statement missing issuer")
    leaf_host = _entity_host(leaf_iss)
    leaf_metadata = leaf_claims.get("metadata", {})
    leaf_entity_types = set(leaf_metadata.keys()) if isinstance(leaf_metadata, dict) else set()
    leaf_federation_meta = leaf_metadata.get("federation_entity", {}) if isinstance(leaf_metadata, dict) else {}
    leaf_is_terminal = not (
        isinstance(leaf_federation_meta, dict) and leaf_federation_meta.get("federation_fetch_endpoint")
    )

    for idx, claims in enumerate(unverified_claims[1:-1], start=1):
        constraints = claims.get("constraints")
        if not isinstance(constraints, dict):
            continue
        # Constraints on statements for intermediates scope their descendants.
        if claims.get("sub") == leaf_iss and not leaf_is_terminal:
            continue

        max_path_length = constraints.get("max_path_length")
        if max_path_length is not None:
            if not isinstance(max_path_length, int) or max_path_length < 0:
                raise TrustChainError(f"Invalid max_path_length at index {idx}")
            intermediates_below = idx - 1
            if intermediates_below > max_path_length:
                raise TrustChainError(f"max_path_length constraint violation at index {idx}")

        naming_constraints = constraints.get("naming_constraints")
        if isinstance(naming_constraints, dict):
            permitted = naming_constraints.get("permitted", [])
            excluded = naming_constraints.get("excluded", [])
            if not isinstance(permitted, list) or not isinstance(excluded, list):
                raise TrustChainError(f"Invalid naming_constraints at index {idx}")

            if any(isinstance(item, str) and _matches_dns_constraint(leaf_host, item) for item in excluded):
                raise TrustChainError(f"naming_constraints excluded violation at index {idx}")
            if permitted and not any(
                isinstance(item, str) and _matches_dns_constraint(leaf_host, item) for item in permitted
            ):
                raise TrustChainError(f"naming_constraints permitted violation at index {idx}")

        allowed_entity_types = constraints.get("allowed_entity_types")
        if allowed_entity_types is not None:
            if not isinstance(allowed_entity_types, list) or not all(
                isinstance(entity_type, str) for entity_type in allowed_entity_types
            ):
                raise TrustChainError(f"Invalid allowed_entity_types at index {idx}")
            if not leaf_entity_types.issubset(set(allowed_entity_types)):
                raise TrustChainError(f"allowed_entity_types constraint violation at index {idx}")


def verify_trust_chain(chain: list[str], trusted_anchor_keys: dict[str, Any]) -> dict[str, Any]:
    start = time.monotonic()
    if not chain:
        raise TrustChainError("Trust chain is empty")
    try:
        unverified_claims = [_decode_unverified(statement) for statement in chain]
        now = int(time.time())

        leaf_claims = unverified_claims[0]
        if leaf_claims.get("iss") != leaf_claims.get("sub"):
            raise TrustChainError("ES[0] is not an Entity Configuration (iss != sub)")

        _validate_entity_statement_header(chain[0], leaf_claims, 0)
        leaf_key = _select_verification_key(leaf_claims.get("jwks", {}), chain[0])
        try:
            _verify_token(chain[0], leaf_key)
        except pyjwt.PyJWTError as exc:
            raise TrustChainError(f"Failed to verify ES[0]: {exc}") from exc

        for j in range(0, len(chain) - 1):
            current = unverified_claims[j]
            parent = unverified_claims[j + 1]

            if current.get("iss") != parent.get("sub"):
                raise TrustChainError(
                    f"Chain link mismatch at index {j}: {current.get('iss')} != {parent.get('sub')}"
                )

            _validate_entity_statement_header(chain[j], current, j)
            parent_key = _select_verification_key(parent.get("jwks", {}), chain[j])
            try:
                _verify_token(chain[j], parent_key)
            except pyjwt.PyJWTError as exc:
                raise TrustChainError(f"Failed to verify ES[{j}]: {exc}") from exc

        anchor_claims = unverified_claims[-1]
        anchor_iss = anchor_claims.get("iss")
        if anchor_iss not in trusted_anchor_keys:
            raise TrustChainError(f"Untrusted anchor issuer: {anchor_iss}")

        _validate_entity_statement_header(chain[-1], anchor_claims, len(chain) - 1)
        trusted_anchor_key = _parse_trusted_anchor_key(trusted_anchor_keys[anchor_iss])
        try:
            _verify_token(chain[-1], trusted_anchor_key)
        except pyjwt.PyJWTError as exc:
            raise TrustChainError(f"Failed to verify trust anchor statement: {exc}") from exc

        for idx, claims in enumerate(unverified_claims):
            iat = claims.get("iat")
            exp = claims.get("exp")
            if not isinstance(iat, int) or not isinstance(exp, int):
                raise TrustChainError(f"Invalid temporal claims at index {idx}")
            if iat > now:
                raise TrustChainError(f"Entity statement at index {idx} has iat in the future")
            if exp <= now:
                raise TrustChainError(f"Entity statement at index {idx} is expired")

        _enforce_constraints(unverified_claims)

        elapsed = int((time.monotonic() - start) * 1000)
        emit(
            TRUST_CHAIN_VERIFIED,
            leaf_claims.get("iss", "unknown"),
            phase="phase1",
            data={"chain_length": len(chain)},
            duration_ms=elapsed,
        )
        return leaf_claims
    except TrustChainError:
        elapsed = int((time.monotonic() - start) * 1000)
        emit(
            TRUST_CHAIN_FAILED,
            "unknown",
            phase="phase1",
            status="error",
            data={"chain_length": len(chain)},
            duration_ms=elapsed,
        )
        raise


def chain_expiration(chain: list[str]) -> int:
    if not chain:
        raise TrustChainError("Trust chain is empty")
    claims = [_decode_unverified(statement) for statement in chain]
    try:
        return min(int(c["exp"]) for c in claims)
    except (KeyError, TypeError, ValueError) as exc:
        raise TrustChainError("One or more entity statements are missing valid exp claims") from exc

