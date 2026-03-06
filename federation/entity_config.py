"""Dynamic federation entity configuration loaded from data directory."""

from __future__ import annotations

import json
import os
from copy import deepcopy
from typing import Any
from urllib.parse import urlparse

from federation.subordinates import resolve_data_dir


def _entities_dir(data_dir=None):
    return resolve_data_dir(data_dir) / "entities"


def _load_entity_file(entity_id: str, data_dir=None) -> dict[str, Any] | None:
    hostname = urlparse(entity_id).hostname
    if not hostname:
        return None
    path = _entities_dir(data_dir) / f"{hostname}.json"
    if not path.exists():
        return None
    return json.loads(path.read_text())


def get_entity_config(entity_id: str, data_dir=None) -> dict[str, Any]:
    """Return entity config by loading from the data directory."""
    config = _load_entity_file(entity_id, data_dir)
    if config is not None:
        return deepcopy(config)

    dynamic_config = _dynamic_leaf_entity_config(entity_id)
    if dynamic_config is not None:
        return dynamic_config

    raise KeyError(f"Unknown entity_id: {entity_id}")


def get_subordinate_defaults(issuer_id: str, subject_id: str, data_dir=None) -> dict[str, Any]:
    """Return default subordinate statement content for issuer->subject."""
    issuer_cfg = get_entity_config(issuer_id, data_dir)
    defaults = issuer_cfg.get("subordinate_statement_defaults", {})
    subject_specific = defaults.get(subject_id)
    if subject_specific is not None:
        return deepcopy(subject_specific)
    wildcard_default = defaults.get("*", {})
    return deepcopy(wildcard_default)


def _dynamic_leaf_entity_config(entity_id: str) -> dict[str, Any] | None:
    """Construct a minimal config for a leaf entity from its subordinate record."""
    parsed = urlparse(entity_id)
    if parsed.scheme != "https" or not parsed.hostname:
        return None

    host_parts = parsed.hostname.split(".")
    if len(host_parts) < 5:
        return None

    base_domain = os.environ.get("ENTITY_BASE_DOMAIN", "federation.chadig.com")
    base_parts = base_domain.split(".")
    if host_parts[-len(base_parts):] != base_parts:
        return None

    parent_slug = host_parts[-(len(base_parts) + 1)]
    parent_entity_id = f"https://{parent_slug}.{base_domain}"

    from federation.subordinates import get_subordinate_record

    record = get_subordinate_record(parent_entity_id, entity_id, resolve_data_dir())
    if record is None:
        return None

    metadata: dict[str, Any] = {
        "federation_entity": {
            "organization_name": parsed.hostname,
        }
    }
    for entity_type in record.get("entity_types", []):
        if entity_type != "federation_entity":
            metadata.setdefault(entity_type, {})

    return {
        "entity_id": entity_id,
        "key_name": parsed.hostname,
        "authority_hints": [parent_entity_id],
        "metadata": metadata,
    }
