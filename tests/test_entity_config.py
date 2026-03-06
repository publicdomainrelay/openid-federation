from __future__ import annotations

from pathlib import Path

from federation.entity_config import get_entity_config, get_subordinate_defaults
from federation.subordinates import register_subordinate

from conftest import ALICE_ID, BOB_ID, TRUST_ANCHOR_ID


def test_get_entity_config_trust_anchor(tmp_data_dir: Path) -> None:
    cfg = get_entity_config(TRUST_ANCHOR_ID, tmp_data_dir)
    assert "authority_hints" not in cfg
    fed_meta = cfg["metadata"]["federation_entity"]
    assert fed_meta["federation_fetch_endpoint"] == f"{TRUST_ANCHOR_ID}/fetch"
    assert fed_meta["federation_list_endpoint"] == f"{TRUST_ANCHOR_ID}/list"
    assert "organization_name" in fed_meta


def test_get_entity_config_alice(tmp_data_dir: Path) -> None:
    cfg = get_entity_config(ALICE_ID, tmp_data_dir)
    assert cfg["authority_hints"] == [TRUST_ANCHOR_ID]
    fed_meta = cfg["metadata"]["federation_entity"]
    assert fed_meta["federation_fetch_endpoint"] == f"{ALICE_ID}/fetch"
    assert fed_meta["federation_list_endpoint"] == f"{ALICE_ID}/list"


def test_get_entity_config_bob(tmp_data_dir: Path) -> None:
    cfg = get_entity_config(BOB_ID, tmp_data_dir)
    assert cfg["authority_hints"] == [TRUST_ANCHOR_ID]
    fed_meta = cfg["metadata"]["federation_entity"]
    assert fed_meta["federation_fetch_endpoint"] == f"{BOB_ID}/fetch"
    assert fed_meta["federation_list_endpoint"] == f"{BOB_ID}/list"


def test_get_entity_config_dynamic_leaf(monkeypatch, tmp_data_dir: Path) -> None:
    leaf_id = "https://registry.alice.federation.chadig.com"
    parent_id = ALICE_ID
    register_subordinate(
        parent_id,
        leaf_id,
        entity_types=["federation_entity", "oauth_resource"],
        data_dir=tmp_data_dir,
    )
    monkeypatch.setenv("DATA_DIR", str(tmp_data_dir))
    cfg = get_entity_config(leaf_id)
    assert cfg["authority_hints"] == [parent_id]
    assert "federation_fetch_endpoint" not in cfg["metadata"]["federation_entity"]


def test_get_subordinate_defaults_ta_to_alice(tmp_data_dir: Path) -> None:
    defaults = get_subordinate_defaults(TRUST_ANCHOR_ID, ALICE_ID, tmp_data_dir)
    constraints = defaults["constraints"]
    assert "max_path_length" in constraints
    assert ".alice.federation.chadig.com" in constraints["naming_constraints"]["permitted"]


def test_get_subordinate_defaults_alice_to_leaf(tmp_data_dir: Path) -> None:
    defaults = get_subordinate_defaults(ALICE_ID, "https://registry.alice.federation.chadig.com", tmp_data_dir)
    assert defaults["constraints"]["max_path_length"] == 0
