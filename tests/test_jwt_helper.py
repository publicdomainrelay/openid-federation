from __future__ import annotations

import json
import time
from pathlib import Path

import jwt as pyjwt
from jwcrypto import jwk

from federation import jwt_helper


def _public_key_pem(public_jwk: dict[str, object]) -> bytes:
    return jwk.JWK.from_json(json.dumps(public_jwk)).export_to_pem(private_key=False)


def _assert_public_jwk_matches(expected: dict[str, object], actual: dict[str, object]) -> None:
    assert actual["kty"] == expected["kty"]
    assert actual["n"] == expected["n"]
    assert actual["e"] == expected["e"]


def test_generate_rsa_private_key() -> None:
    key = jwt_helper.generate_rsa_private_key()
    assert isinstance(key, jwk.JWK)
    assert key.get("kty") == "RSA"


def test_save_and_load_private_key(tmp_data_dir: Path) -> None:
    key = jwt_helper.generate_rsa_private_key()
    pem_path = tmp_data_dir / "saved.pem"
    jwt_helper.save_private_key_pem(key, pem_path)
    loaded = jwt_helper.load_private_key(pem_path)
    assert loaded.thumbprint() == key.thumbprint()


def test_load_or_create_entity_key_creates(tmp_data_dir: Path) -> None:
    private_key_pem, public_jwk, kid, created = jwt_helper.load_or_create_entity_key("new-entity", tmp_data_dir)
    assert (tmp_data_dir / "new-entity.pem").exists()
    assert isinstance(private_key_pem, bytes)
    assert isinstance(public_jwk, dict)
    assert isinstance(kid, str) and kid
    assert created is True


def test_load_or_create_entity_key_loads_existing(tmp_data_dir: Path) -> None:
    _, _, first_kid, _ = jwt_helper.load_or_create_entity_key("stable-entity", tmp_data_dir)
    _, _, second_kid, created = jwt_helper.load_or_create_entity_key("stable-entity", tmp_data_dir)
    assert second_kid == first_kid
    assert created is False


def test_key_path(tmp_data_dir: Path) -> None:
    assert jwt_helper.key_path(tmp_data_dir, "alice") == tmp_data_dir / "alice.pem"


def test_sign_entity_statement_headers(tmp_data_dir: Path) -> None:
    private_key_pem, public_jwk, kid, _ = jwt_helper.load_or_create_entity_key("header-check", tmp_data_dir)
    claims = {
        "iss": "https://issuer.example",
        "sub": "https://issuer.example",
        "iat": int(time.time()) - 1,
        "exp": int(time.time()) + 60,
        "jwks": {"keys": [public_jwk]},
    }
    token = jwt_helper.sign_entity_statement(claims, private_key_pem, kid)
    header = pyjwt.get_unverified_header(token)
    assert header["typ"] == "entity-statement+jwt"
    assert header["kid"] == kid
    assert header["alg"] == "RS256"


def test_sign_entity_statement_roundtrip(tmp_data_dir: Path) -> None:
    private_key_pem, public_jwk, kid, _ = jwt_helper.load_or_create_entity_key("roundtrip", tmp_data_dir)
    claims = {
        "iss": "https://issuer.example",
        "sub": "https://issuer.example",
        "iat": int(time.time()) - 1,
        "exp": int(time.time()) + 60,
        "jwks": {"keys": [public_jwk]},
        "metadata": {"federation_entity": {"organization_name": "Issuer"}},
    }
    token = jwt_helper.sign_entity_statement(claims, private_key_pem, kid)
    decoded = pyjwt.decode(
        token,
        _public_key_pem(public_jwk),
        algorithms=["RS256"],
        options={"verify_aud": False},
    )
    assert decoded == claims


def test_build_entity_configuration_trust_anchor(tmp_data_dir: Path) -> None:
    entity_id = "https://trust-anchor-1.federation.chadig.com"
    private_key_pem, public_jwk, kid, _ = jwt_helper.load_or_create_entity_key("trust-anchor-1", tmp_data_dir)
    token = jwt_helper.build_entity_configuration(
        entity_id=entity_id,
        private_key_pem=private_key_pem,
        kid=kid,
        public_jwk=public_jwk,
        metadata={"federation_entity": {"organization_name": "Trust Anchor 1"}},
        authority_hints=None,
    )
    claims = pyjwt.decode(
        token,
        _public_key_pem(public_jwk),
        algorithms=["RS256"],
        options={"verify_aud": False},
    )
    assert claims["iss"] == entity_id
    assert claims["sub"] == entity_id
    assert "authority_hints" not in claims
    _assert_public_jwk_matches(public_jwk, claims["jwks"]["keys"][0])
    assert claims["iat"] <= int(time.time())
    assert claims["exp"] > int(time.time())
    assert "metadata" in claims


def test_build_entity_configuration_intermediate(tmp_data_dir: Path) -> None:
    entity_id = "https://alice.federation.chadig.com"
    ta_id = "https://trust-anchor-1.federation.chadig.com"
    private_key_pem, public_jwk, kid, _ = jwt_helper.load_or_create_entity_key("alice", tmp_data_dir)
    token = jwt_helper.build_entity_configuration(
        entity_id=entity_id,
        private_key_pem=private_key_pem,
        kid=kid,
        public_jwk=public_jwk,
        metadata={"federation_entity": {"organization_name": "Alice"}},
        authority_hints=[ta_id],
    )
    claims = pyjwt.decode(
        token,
        _public_key_pem(public_jwk),
        algorithms=["RS256"],
        options={"verify_aud": False},
    )
    assert claims["authority_hints"] == [ta_id]


def test_build_subordinate_statement(tmp_data_dir: Path) -> None:
    ta_pem, _, ta_kid, _ = jwt_helper.load_or_create_entity_key("trust-anchor-1", tmp_data_dir)
    _, alice_public_jwk, _, _ = jwt_helper.load_or_create_entity_key("alice", tmp_data_dir)
    token = jwt_helper.build_subordinate_statement(
        issuer_id="https://trust-anchor-1.federation.chadig.com",
        subject_id="https://alice.federation.chadig.com",
        subject_jwks={"keys": [alice_public_jwk]},
        issuer_private_key_pem=ta_pem,
        issuer_kid=ta_kid,
        metadata_policy={"openid_relying_party": {"grant_types": {"subset_of": ["authorization_code"]}}},
        constraints={"max_path_length": 1},
        source_endpoint="https://trust-anchor-1.federation.chadig.com/fetch",
    )
    claims = pyjwt.decode(
        token,
        _public_key_pem(jwt_helper.get_public_jwk_dict(jwt_helper.load_private_key(tmp_data_dir / "trust-anchor-1.pem"))),
        algorithms=["RS256"],
        options={"verify_aud": False},
    )
    assert claims["iss"] == "https://trust-anchor-1.federation.chadig.com"
    assert claims["sub"] == "https://alice.federation.chadig.com"
    _assert_public_jwk_matches(alice_public_jwk, claims["jwks"]["keys"][0])
    assert "constraints" in claims
    assert "metadata_policy" in claims
    assert claims["source_endpoint"] == "https://trust-anchor-1.federation.chadig.com/fetch"


def test_build_subordinate_statement_minimal(tmp_data_dir: Path) -> None:
    ta_pem, _, ta_kid, _ = jwt_helper.load_or_create_entity_key("trust-anchor-1", tmp_data_dir)
    _, bob_public_jwk, _, _ = jwt_helper.load_or_create_entity_key("bob", tmp_data_dir)
    token = jwt_helper.build_subordinate_statement(
        issuer_id="https://trust-anchor-1.federation.chadig.com",
        subject_id="https://bob.federation.chadig.com",
        subject_jwks={"keys": [bob_public_jwk]},
        issuer_private_key_pem=ta_pem,
        issuer_kid=ta_kid,
    )
    claims = pyjwt.decode(
        token,
        _public_key_pem(jwt_helper.get_public_jwk_dict(jwt_helper.load_private_key(tmp_data_dir / "trust-anchor-1.pem"))),
        algorithms=["RS256"],
        options={"verify_aud": False},
    )
    assert set(claims.keys()) == {"iss", "sub", "iat", "exp", "jwks"}
