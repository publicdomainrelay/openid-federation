"""Subordinate registry for federation fetch/list endpoints."""

from __future__ import annotations

import json
import os
from copy import deepcopy
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from federation.jwt_helper import get_kid_thumbprint, get_public_jwk_dict, key_path, load_private_key


def resolve_data_dir(explicit_data_dir: str | Path | None = None) -> Path:
    if explicit_data_dir:
        return Path(explicit_data_dir)
    data_dir = os.environ.get("DATA_DIR")
    if data_dir:
        return Path(data_dir)
    database_uri = os.environ.get("DATABASE_URI")
    if database_uri:
        if database_uri.startswith("sqlite:///"):
            return Path(database_uri.removeprefix("sqlite:///")).parent
        return Path(database_uri)
    return Path("/data")


def _registry_path(data_dir: str | Path | None = None) -> Path:
    return resolve_data_dir(data_dir) / "subordinates.json"


def load_registry(data_dir: str | Path | None = None) -> dict[str, dict[str, Any]]:
    path = _registry_path(data_dir)
    if not path.exists():
        return {}
    payload = json.loads(path.read_text())
    if not isinstance(payload, dict):
        return {}
    result: dict[str, dict[str, Any]] = {}
    for issuer, entries in payload.items():
        if isinstance(entries, dict):
            result[issuer] = {
                sub: (val if isinstance(val, dict) else {})
                for sub, val in entries.items()
            }
        else:
            result[issuer] = {}
    return result


def save_registry(registry: dict[str, dict[str, Any]], data_dir: str | Path | None = None) -> None:
    path = _registry_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(registry, indent=2, sort_keys=True))


def list_subordinates(issuer_id: str, data_dir: str | Path | None = None) -> list[str]:
    registry = load_registry(data_dir)
    return sorted(registry.get(issuer_id, {}).keys())


def get_subordinate_record(
    issuer_id: str,
    subject_id: str,
    data_dir: str | Path | None = None,
) -> dict[str, Any] | None:
    registry = load_registry(data_dir)
    return registry.get(issuer_id, {}).get(subject_id)


def register_subordinate(
    issuer_id: str,
    subject_id: str,
    *,
    subject_jwks: dict[str, Any] | None = None,
    metadata_policy: dict[str, Any] | None = None,
    constraints: dict[str, Any] | None = None,
    entity_types: list[str] | None = None,
    data_dir: str | Path | None = None,
) -> None:
    registry = load_registry(data_dir)
    registry.setdefault(issuer_id, {})
    entry: dict[str, Any] = registry[issuer_id].get(subject_id, {})
    if subject_jwks is not None:
        entry["jwks"] = subject_jwks
    if metadata_policy is not None:
        entry["metadata_policy"] = metadata_policy
    if constraints is not None:
        entry["constraints"] = constraints
    if entity_types is not None:
        entry["entity_types"] = entity_types
    registry[issuer_id][subject_id] = entry
    save_registry(registry, data_dir)


def _default_key_name_from_entity_id(entity_id: str) -> str:
    hostname = urlparse(entity_id).hostname
    if not hostname:
        raise ValueError(f"Invalid entity identifier: {entity_id}")
    return hostname


def load_subject_jwks(
    issuer_id: str,
    subject_id: str,
    data_dir: str | Path | None = None,
) -> dict[str, Any]:
    record = get_subordinate_record(issuer_id, subject_id, data_dir) or {}
    stored_jwks = record.get("jwks")
    if isinstance(stored_jwks, dict):
        return stored_jwks
    key_name = record.get("key_name", _default_key_name_from_entity_id(subject_id))
    pem_path = key_path(resolve_data_dir(data_dir), key_name)
    if not pem_path.exists():
        raise FileNotFoundError(f"No key material for subordinate: {subject_id}")
    key = load_private_key(pem_path)
    return {"keys": [{**get_public_jwk_dict(key), "kid": get_kid_thumbprint(key)}]}


def subordinate_statement_overrides(
    issuer_id: str,
    subject_id: str,
    data_dir: str | Path | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    from federation.entity_config import get_subordinate_defaults

    record = get_subordinate_record(issuer_id, subject_id, data_dir) or {}
    metadata_policy = record.get("metadata_policy")
    constraints = record.get("constraints")
    if constraints is None:
        defaults = get_subordinate_defaults(issuer_id, subject_id, data_dir)
        constraints = defaults.get("constraints")
        if metadata_policy is None:
            metadata_policy = defaults.get("metadata_policy")
    return metadata_policy, constraints
