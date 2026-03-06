"""Metadata policy application for OpenID Federation."""

from __future__ import annotations

import copy
from typing import Any


class MetadataPolicyError(Exception):
    """Raised when metadata policy validation or merge fails."""


def _as_set(value: Any) -> set[Any]:
    if isinstance(value, list):
        return set(value)
    return {value}


def _ensure_entity_param(result: dict[str, Any], entity_type: str, param: str) -> None:
    result.setdefault(entity_type, {})
    result[entity_type].setdefault(param, None)


def _apply_ops(
    entity_type: str,
    param: str,
    current_value: Any,
    ops: dict[str, Any],
    effective: dict[tuple[str, str], dict[str, Any]],
) -> Any:
    state = effective.setdefault((entity_type, param), {})
    value = current_value

    if "value" in ops:
        forced = ops["value"]
        previous = state.get("value")
        if previous is not None and previous != forced:
            raise MetadataPolicyError(f"Conflicting value operator for {entity_type}.{param}")
        state["value"] = forced
        value = forced

    if "default" in ops and value is None:
        if "default" in state and state["default"] != ops["default"]:
            raise MetadataPolicyError(f"Conflicting default operator for {entity_type}.{param}")
        state["default"] = ops["default"]
        value = ops["default"]

    if "add" in ops:
        additions = list(ops["add"])
        if value is None:
            value = []
        if not isinstance(value, list):
            raise MetadataPolicyError(f"add operator requires list value for {entity_type}.{param}")
        for item in additions:
            if item not in value:
                value.append(item)

    if "one_of" in ops:
        allowed = set(ops["one_of"])
        previous = state.get("one_of")
        if previous is not None and not allowed.issubset(previous):
            raise MetadataPolicyError(f"one_of became less restrictive for {entity_type}.{param}")
        state["one_of"] = allowed
        if value is not None and not _as_set(value).issubset(allowed):
            raise MetadataPolicyError(f"{entity_type}.{param} violates one_of policy")

    if "subset_of" in ops:
        allowed_superset = set(ops["subset_of"])
        previous = state.get("subset_of")
        if previous is not None and not allowed_superset.issubset(previous):
            raise MetadataPolicyError(f"subset_of became less restrictive for {entity_type}.{param}")
        state["subset_of"] = allowed_superset
        if value is not None and not _as_set(value).issubset(allowed_superset):
            raise MetadataPolicyError(f"{entity_type}.{param} violates subset_of policy")

    if "superset_of" in ops:
        required_subset = set(ops["superset_of"])
        previous = state.get("superset_of")
        if previous is not None and not required_subset.issuperset(previous):
            raise MetadataPolicyError(f"superset_of became less restrictive for {entity_type}.{param}")
        state["superset_of"] = required_subset
        if value is not None and not _as_set(value).issuperset(required_subset):
            raise MetadataPolicyError(f"{entity_type}.{param} violates superset_of policy")

    if "essential" in ops:
        essential = bool(ops["essential"])
        previous = state.get("essential")
        if previous is True and essential is False:
            raise MetadataPolicyError(f"essential became less restrictive for {entity_type}.{param}")
        state["essential"] = essential or bool(previous)
        if state["essential"] and value is None:
            raise MetadataPolicyError(f"{entity_type}.{param} is required by essential policy")

    return value


def apply_metadata_policy(metadata: dict[str, Any], policies: list[dict[str, Any]]) -> dict[str, Any]:
    result = copy.deepcopy(metadata)
    effective: dict[tuple[str, str], dict[str, Any]] = {}

    for policy in policies:
        for entity_type, param_policies in policy.items():
            result.setdefault(entity_type, {})
            if not isinstance(param_policies, dict):
                raise MetadataPolicyError(f"Invalid policy format for entity type: {entity_type}")

            for param, ops in param_policies.items():
                if not isinstance(ops, dict):
                    raise MetadataPolicyError(f"Invalid operator block for {entity_type}.{param}")
                _ensure_entity_param(result, entity_type, param)
                current_value = result[entity_type].get(param)
                result[entity_type][param] = _apply_ops(entity_type, param, current_value, ops, effective)

    return result

