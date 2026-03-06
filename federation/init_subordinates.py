"""Initialize subordinate registry entries for federation bootstrap."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

INITIAL_SUBORDINATES: dict[str, list[str]] = {
    "https://trust-anchor-1.federation.chadig.com": [
        "https://alice.federation.chadig.com",
        "https://bob.federation.chadig.com",
    ],
    "https://alice.federation.chadig.com": [],
    "https://bob.federation.chadig.com": [],
}


def _registry_path(data_dir: str | Path) -> Path:
    return Path(data_dir) / "subordinates.json"


def _load_registry(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        payload = json.loads(path.read_text())
    except json.JSONDecodeError:
        return {}
    return payload if isinstance(payload, dict) else {}


def _to_subject_set(entries: Any) -> set[str]:
    if isinstance(entries, list):
        return {item for item in entries if isinstance(item, str)}
    if isinstance(entries, dict):
        return {key for key in entries if isinstance(key, str)}
    return set()


def merge_registry(existing: dict[str, Any]) -> dict[str, list[str]]:
    merged: dict[str, list[str]] = {}
    all_issuers = set(existing) | set(INITIAL_SUBORDINATES)
    for issuer in sorted(all_issuers):
        subjects = _to_subject_set(existing.get(issuer))
        subjects.update(INITIAL_SUBORDINATES.get(issuer, []))
        merged[issuer] = sorted(subjects)
    return merged


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Initialize subordinates.json with federation defaults.")
    parser.add_argument("--data-dir", required=True, help="Directory containing subordinate/key data.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    path = _registry_path(args.data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    merged = merge_registry(_load_registry(path))
    path.write_text(json.dumps(merged, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
