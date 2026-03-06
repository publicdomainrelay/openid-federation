import io
import json
import os
import sys
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from federation import jwt_helper
from federation.jwt_helper import (
    generate_rsa_private_key,
    get_kid_thumbprint,
    get_public_jwk_dict,
    save_private_key_pem,
)

TRUST_ANCHOR_ID = "https://trust-anchor-1.federation.chadig.com"
ALICE_ID = "https://alice.federation.chadig.com"
BOB_ID = "https://bob.federation.chadig.com"

ENTITY_CONFIGS = {
    TRUST_ANCHOR_ID: {
        "entity_id": TRUST_ANCHOR_ID,
        "key_name": "trust-anchor-1",
        "metadata": {
            "federation_entity": {
                "federation_fetch_endpoint": f"{TRUST_ANCHOR_ID}/fetch",
                "federation_list_endpoint": f"{TRUST_ANCHOR_ID}/list",
                "organization_name": "Trust Anchor 1",
            }
        },
        "subordinate_statement_defaults": {
            ALICE_ID: {
                "constraints": {
                    "max_path_length": 1,
                    "naming_constraints": {
                        "permitted": [".alice.federation.chadig.com"],
                        "excluded": [],
                    },
                }
            },
            BOB_ID: {
                "constraints": {
                    "max_path_length": 1,
                    "naming_constraints": {
                        "permitted": [".bob.federation.chadig.com"],
                        "excluded": [],
                    },
                }
            },
        },
    },
    ALICE_ID: {
        "entity_id": ALICE_ID,
        "key_name": "alice",
        "authority_hints": [TRUST_ANCHOR_ID],
        "metadata": {
            "federation_entity": {
                "federation_fetch_endpoint": f"{ALICE_ID}/fetch",
                "federation_list_endpoint": f"{ALICE_ID}/list",
                "organization_name": "Alice Organization",
            }
        },
        "subordinate_statement_defaults": {
            "*": {
                "constraints": {
                    "max_path_length": 0,
                    "naming_constraints": {
                        "permitted": [".alice.federation.chadig.com"],
                        "excluded": [],
                    },
                }
            }
        },
    },
    BOB_ID: {
        "entity_id": BOB_ID,
        "key_name": "bob",
        "authority_hints": [TRUST_ANCHOR_ID],
        "metadata": {
            "federation_entity": {
                "federation_fetch_endpoint": f"{BOB_ID}/fetch",
                "federation_list_endpoint": f"{BOB_ID}/list",
                "organization_name": "Bob Organization",
            }
        },
        "subordinate_statement_defaults": {
            "*": {
                "constraints": {
                    "max_path_length": 0,
                    "naming_constraints": {
                        "permitted": [".bob.federation.chadig.com"],
                        "excluded": [],
                    },
                }
            }
        },
    },
}


def write_entity_configs(data_dir: Path) -> None:
    """Write entity config JSON files to {data_dir}/entities/."""
    from urllib.parse import urlparse

    entities_dir = data_dir / "entities"
    entities_dir.mkdir(parents=True, exist_ok=True)
    for entity_id, config in ENTITY_CONFIGS.items():
        hostname = urlparse(entity_id).hostname
        path = entities_dir / f"{hostname}.json"
        path.write_text(json.dumps(config, indent=2, sort_keys=True))


class CGIResult:
    def __init__(self, raw_output: str):
        normalized = raw_output.replace("\r\n", "\n")
        parts = normalized.split("\n\n", 1)
        self.headers_raw = parts[0]
        self.body = parts[1] if len(parts) > 1 else ""
        self.headers = {}
        for line in self.headers_raw.split("\n"):
            if ":" in line:
                key, value = line.split(":", 1)
                self.headers[key.strip()] = value.strip()

    @property
    def status(self) -> int:
        status_line = self.headers.get("Status", "")
        if not status_line:
            return 200
        return int(status_line.split()[0])

    @property
    def content_type(self) -> str:
        return self.headers.get("Content-Type", "")


def run_cgi(func, env_vars: dict) -> CGIResult:
    output = io.StringIO()
    with patch.dict(os.environ, env_vars, clear=False), patch("sys.stdout", output):
        func()
    return CGIResult(output.getvalue())


def _create_entity_key(data_dir: Path, name: str) -> dict[str, object]:
    key = generate_rsa_private_key()
    pem_path = data_dir / f"{name}.pem"
    private_key_pem = save_private_key_pem(key, pem_path)
    public_jwk = get_public_jwk_dict(key)
    kid = get_kid_thumbprint(key)
    return {
        "private_key_pem": private_key_pem,
        "public_jwk": public_jwk,
        "kid": kid,
    }


@pytest.fixture
def tmp_data_dir(tmp_path: Path) -> Path:
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    write_entity_configs(data_dir)
    return data_dir


@pytest.fixture
def ta_key(tmp_data_dir: Path) -> dict[str, object]:
    return _create_entity_key(tmp_data_dir, "trust-anchor-1")


@pytest.fixture
def alice_key(tmp_data_dir: Path) -> dict[str, object]:
    return _create_entity_key(tmp_data_dir, "alice")


@pytest.fixture
def bob_key(tmp_data_dir: Path) -> dict[str, object]:
    return _create_entity_key(tmp_data_dir, "bob")


@pytest.fixture
def entity_base_domain() -> str:
    return "federation.chadig.com"


@pytest.fixture
def leaf_key(tmp_data_dir: Path) -> dict[str, object]:
    return _create_entity_key(tmp_data_dir, "builders-bob")


@pytest.fixture
def valid_trust_chain(
    ta_key: dict[str, object],
    bob_key: dict[str, object],
    leaf_key: dict[str, object],
) -> list[str]:
    leaf_entity = "https://builders.bob.federation.chadig.com"
    bob_entity = BOB_ID
    ta_entity = TRUST_ANCHOR_ID
    now = int(time.time())

    leaf_pub = dict(leaf_key["public_jwk"])
    leaf_pub["kid"] = leaf_key["kid"]
    bob_pub = dict(bob_key["public_jwk"])
    bob_pub["kid"] = bob_key["kid"]
    ta_pub = dict(ta_key["public_jwk"])
    ta_pub["kid"] = ta_key["kid"]

    es0 = jwt_helper.sign_entity_statement(
        {
            "iss": leaf_entity,
            "sub": leaf_entity,
            "iat": now,
            "exp": now + 3600,
            "jwks": {"keys": [leaf_pub]},
            "authority_hints": [bob_entity],
            "metadata": {
                "federation_entity": {"organization_name": "Builders Bob"},
                "openid_relying_party": {"token_endpoint_auth_method": "private_key_jwt"},
            },
        },
        leaf_key["private_key_pem"],
        leaf_key["kid"],
    )

    es1 = jwt_helper.build_subordinate_statement(
        issuer_id=bob_entity,
        subject_id=leaf_entity,
        subject_jwks={"keys": [leaf_pub]},
        issuer_private_key_pem=bob_key["private_key_pem"],
        issuer_kid=bob_key["kid"],
        metadata_policy={
            "openid_relying_party": {
                "token_endpoint_auth_method": {"one_of": ["private_key_jwt"]}
            }
        },
        constraints={"max_path_length": 0},
        source_endpoint=f"{bob_entity}/fetch",
    )

    es2 = jwt_helper.build_subordinate_statement(
        issuer_id=ta_entity,
        subject_id=bob_entity,
        subject_jwks={"keys": [bob_pub]},
        issuer_private_key_pem=ta_key["private_key_pem"],
        issuer_kid=ta_key["kid"],
        constraints={
            "max_path_length": 1,
            "naming_constraints": {"permitted": [".bob.federation.chadig.com"], "excluded": []},
        },
        source_endpoint=f"{ta_entity}/fetch",
    )

    es3 = jwt_helper.build_entity_configuration(
        entity_id=ta_entity,
        private_key_pem=ta_key["private_key_pem"],
        kid=ta_key["kid"],
        public_jwk=ta_pub,
        metadata={
            "federation_entity": {
                "federation_fetch_endpoint": f"{ta_entity}/fetch",
                "federation_list_endpoint": f"{ta_entity}/list",
                "organization_name": "Trust Anchor 1",
            }
        },
    )

    return [es0, es1, es2, es3]


@pytest.fixture
def ta_trusted_keys(ta_key: dict[str, object]) -> dict[str, Any]:
    ta_pub = dict(ta_key["public_jwk"])
    ta_pub["kid"] = ta_key["kid"]
    return {
        TRUST_ANCHOR_ID: {
            "keys": [ta_pub],
        }
    }
