from __future__ import annotations

from pathlib import Path

from federation.subordinates import (
    get_subordinate_record,
    list_subordinates,
    load_registry,
    register_subordinate,
    subordinate_statement_overrides,
)

from conftest import ALICE_ID, TRUST_ANCHOR_ID


def test_load_empty_registry(tmp_path: Path) -> None:
    registry = load_registry(tmp_path)
    assert registry == {}


def test_register_and_list(tmp_data_dir: Path) -> None:
    issuer_id = ALICE_ID
    subject_id = "https://registry.alice.federation.chadig.com"
    register_subordinate(issuer_id, subject_id, data_dir=tmp_data_dir)
    assert subject_id in list_subordinates(issuer_id, tmp_data_dir)


def test_register_idempotent(tmp_data_dir: Path) -> None:
    issuer_id = ALICE_ID
    subject_id = "https://registry.alice.federation.chadig.com"
    register_subordinate(issuer_id, subject_id, data_dir=tmp_data_dir)
    register_subordinate(issuer_id, subject_id, data_dir=tmp_data_dir)
    subordinates = list_subordinates(issuer_id, tmp_data_dir)
    assert subordinates.count(subject_id) == 1


def test_register_multiple_parents(tmp_data_dir: Path) -> None:
    alice_leaf = "https://registry.alice.federation.chadig.com"
    bob_leaf = "https://builders.bob.federation.chadig.com"
    register_subordinate(ALICE_ID, alice_leaf, data_dir=tmp_data_dir)
    register_subordinate("https://bob.federation.chadig.com", bob_leaf, data_dir=tmp_data_dir)
    assert list_subordinates(ALICE_ID, tmp_data_dir) == [alice_leaf]
    assert list_subordinates("https://bob.federation.chadig.com", tmp_data_dir) == [bob_leaf]


def test_get_subordinate_record(tmp_data_dir: Path) -> None:
    issuer_id = ALICE_ID
    subject_id = "https://registry.alice.federation.chadig.com"
    subject_jwks = {"keys": [{"kty": "RSA", "kid": "example"}]}
    register_subordinate(
        issuer_id,
        subject_id,
        subject_jwks=subject_jwks,
        data_dir=tmp_data_dir,
    )
    record = get_subordinate_record(issuer_id, subject_id, tmp_data_dir)
    assert record is not None
    assert record["jwks"] == subject_jwks


def test_get_subordinate_record_not_found(tmp_data_dir: Path) -> None:
    record = get_subordinate_record(
        ALICE_ID,
        "https://missing.alice.federation.chadig.com",
        tmp_data_dir,
    )
    assert record is None


def test_subordinate_statement_overrides(tmp_data_dir: Path) -> None:
    metadata_policy, constraints = subordinate_statement_overrides(
        TRUST_ANCHOR_ID,
        ALICE_ID,
        tmp_data_dir,
    )
    assert metadata_policy is None
    assert constraints is not None
    assert constraints["max_path_length"] == 1
    assert ".alice.federation.chadig.com" in constraints["naming_constraints"]["permitted"]
