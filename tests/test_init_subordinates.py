from __future__ import annotations

import json
from pathlib import Path

from federation import bootstrap


FEDERATION_CONFIG = {
    "base_domain": "federation.chadig.com",
    "trust_anchor": "https://trust-anchor-1.federation.chadig.com",
    "entities": {
        "https://trust-anchor-1.federation.chadig.com": {
            "key_name": "trust-anchor-1",
            "metadata": {
                "federation_entity": {
                    "organization_name": "Trust Anchor 1",
                }
            },
        },
        "https://alice.federation.chadig.com": {
            "key_name": "alice",
            "authority_hints": ["https://trust-anchor-1.federation.chadig.com"],
            "metadata": {
                "federation_entity": {
                    "organization_name": "Alice Organization",
                }
            },
        },
        "https://bob.federation.chadig.com": {
            "key_name": "bob",
            "authority_hints": ["https://trust-anchor-1.federation.chadig.com"],
            "metadata": {
                "federation_entity": {
                    "organization_name": "Bob Organization",
                }
            },
        },
    },
    "subordinates": {
        "https://trust-anchor-1.federation.chadig.com": [
            "https://alice.federation.chadig.com",
            "https://bob.federation.chadig.com",
        ],
        "https://alice.federation.chadig.com": [],
        "https://bob.federation.chadig.com": [],
    },
}


def _write_config(data_dir: Path) -> Path:
    config_path = data_dir / "federation.json"
    config_path.write_text(json.dumps(FEDERATION_CONFIG, indent=2))
    return config_path


def test_bootstrap_creates_entity_configs(tmp_data_dir: Path) -> None:
    config_path = _write_config(tmp_data_dir)
    bootstrap.bootstrap(config_path, tmp_data_dir)

    for hostname in [
        "trust-anchor-1.federation.chadig.com",
        "alice.federation.chadig.com",
        "bob.federation.chadig.com",
    ]:
        entity_file = tmp_data_dir / "entities" / f"{hostname}.json"
        assert entity_file.exists(), f"Missing entity config: {hostname}"
        config = json.loads(entity_file.read_text())
        assert "entity_id" in config
        assert "key_name" in config
        assert "metadata" in config


def test_bootstrap_generates_keys(tmp_data_dir: Path) -> None:
    config_path = _write_config(tmp_data_dir)
    bootstrap.bootstrap(config_path, tmp_data_dir)

    for key_name in ["trust-anchor-1", "alice", "bob"]:
        assert (tmp_data_dir / f"{key_name}.pem").exists()


def test_bootstrap_creates_subordinates(tmp_data_dir: Path) -> None:
    config_path = _write_config(tmp_data_dir)
    bootstrap.bootstrap(config_path, tmp_data_dir)

    registry_path = tmp_data_dir / "subordinates.json"
    assert registry_path.exists()
    payload = json.loads(registry_path.read_text())
    ta_subs = payload["https://trust-anchor-1.federation.chadig.com"]
    assert "https://alice.federation.chadig.com" in ta_subs
    assert "https://bob.federation.chadig.com" in ta_subs


def test_bootstrap_generates_caddyfile(tmp_data_dir: Path) -> None:
    config_path = _write_config(tmp_data_dir)
    caddyfile = tmp_data_dir / "Caddyfile"
    bootstrap.bootstrap(config_path, tmp_data_dir, caddyfile)

    content = caddyfile.read_text()
    assert "trust-anchor-1.federation.chadig.com" in content
    assert "alice.federation.chadig.com" in content
    assert "bob.federation.chadig.com" in content
    assert "__TEMPLATE__" in content
    assert "api.federation.chadig.com" in content


def test_bootstrap_idempotent(tmp_data_dir: Path) -> None:
    config_path = _write_config(tmp_data_dir)
    bootstrap.bootstrap(config_path, tmp_data_dir)
    bootstrap.bootstrap(config_path, tmp_data_dir)

    for key_name in ["trust-anchor-1", "alice", "bob"]:
        assert (tmp_data_dir / f"{key_name}.pem").exists()


def test_bootstrap_adds_federation_endpoints(tmp_data_dir: Path) -> None:
    config_path = _write_config(tmp_data_dir)
    bootstrap.bootstrap(config_path, tmp_data_dir)

    ta_config = json.loads(
        (tmp_data_dir / "entities" / "trust-anchor-1.federation.chadig.com.json").read_text()
    )
    fed_meta = ta_config["metadata"]["federation_entity"]
    assert fed_meta["federation_fetch_endpoint"] == "https://trust-anchor-1.federation.chadig.com/fetch"
    assert fed_meta["federation_list_endpoint"] == "https://trust-anchor-1.federation.chadig.com/list"


def test_bootstrap_cli(tmp_data_dir: Path) -> None:
    config_path = _write_config(tmp_data_dir)
    bootstrap.main(["--config", str(config_path), "--data-dir", str(tmp_data_dir)])

    assert (tmp_data_dir / "subordinates.json").exists()
    assert (tmp_data_dir / "entities" / "trust-anchor-1.federation.chadig.com.json").exists()
