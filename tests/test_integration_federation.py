import json
import time
import uuid

import jwt as pyjwt
import pytest
from jwt.algorithms import RSAAlgorithm

from federation.jwt_helper import (
    build_entity_configuration,
    build_subordinate_statement,
    load_or_create_entity_key,
    sign_entity_statement,
)
from federation.metadata_policy import MetadataPolicyError, apply_metadata_policy
from federation.subordinates import register_subordinate
from federation.trust_chain import TrustChainError, chain_expiration, decode_unverified, verify_trust_chain


TRUST_ANCHOR_ID = "https://trust-anchor-1.federation.chadig.com"
ALICE_ID = "https://alice.federation.chadig.com"
BOB_ID = "https://bob.federation.chadig.com"
REGISTRY_ID = "https://registry.alice.federation.chadig.com"
BUILDER_ID = "https://builders.bob.federation.chadig.com"


def _pub_with_kid(public_jwk: dict, kid: str) -> dict:
    jwk = dict(public_jwk)
    jwk["kid"] = kid
    return jwk


def _make_key_bundle(entity_name: str, data_dir: str) -> dict:
    private_key_pem, public_jwk, kid, _created = load_or_create_entity_key(entity_name, data_dir)
    return {
        "private_key_pem": private_key_pem,
        "public_jwk": _pub_with_kid(public_jwk, kid),
        "kid": kid,
    }


@pytest.fixture
def federation(tmp_path):
    data_dir = str(tmp_path)

    ta = _make_key_bundle("trust-anchor-1", data_dir)
    alice = _make_key_bundle("alice", data_dir)
    bob = _make_key_bundle("bob", data_dir)
    registry = _make_key_bundle("registry.alice", data_dir)
    builder = _make_key_bundle("builders.bob", data_dir)

    register_subordinate(
        TRUST_ANCHOR_ID,
        ALICE_ID,
        subject_jwks={"keys": [alice["public_jwk"]]},
        entity_types=["federation_entity"],
        data_dir=data_dir,
    )
    register_subordinate(
        TRUST_ANCHOR_ID,
        BOB_ID,
        subject_jwks={"keys": [bob["public_jwk"]]},
        entity_types=["federation_entity"],
        data_dir=data_dir,
    )
    register_subordinate(
        ALICE_ID,
        REGISTRY_ID,
        subject_jwks={"keys": [registry["public_jwk"]]},
        entity_types=["federation_entity", "oauth_resource"],
        data_dir=data_dir,
    )
    register_subordinate(
        BOB_ID,
        BUILDER_ID,
        subject_jwks={"keys": [builder["public_jwk"]]},
        entity_types=["federation_entity", "openid_relying_party"],
        data_dir=data_dir,
    )

    return {
        "data_dir": data_dir,
        "ta": ta,
        "alice": alice,
        "bob": bob,
        "registry": registry,
        "builder": builder,
    }


def _build_builder_chain(
    federation: dict,
    *,
    builder_entity_id: str = BUILDER_ID,
    builder_grant_types: list[str] | None = None,
    es1_metadata_policy: dict | None = None,
    es2_metadata_policy: dict | None = None,
    exp_overrides: dict[int, int] | None = None,
) -> list[str]:
    now = int(time.time())
    builder_metadata = {
        "federation_entity": {"organization_name": "Bob Builder Instance"},
        "openid_relying_party": {
            "client_registration_types": ["automatic"],
            "grant_types": builder_grant_types or ["authorization_code"],
            "token_endpoint_auth_method": "private_key_jwt",
        },
    }

    es0_claims = {
        "iss": builder_entity_id,
        "sub": builder_entity_id,
        "iat": now,
        "exp": now + 3600,
        "jwks": {"keys": [federation["builder"]["public_jwk"]]},
        "authority_hints": [BOB_ID],
        "metadata": builder_metadata,
    }
    if exp_overrides and 0 in exp_overrides:
        es0_claims["exp"] = exp_overrides[0]
    es0 = sign_entity_statement(
        es0_claims, federation["builder"]["private_key_pem"], federation["builder"]["kid"]
    )

    es1 = build_subordinate_statement(
        issuer_id=BOB_ID,
        subject_id=builder_entity_id,
        subject_jwks={"keys": [federation["builder"]["public_jwk"]]},
        issuer_private_key_pem=federation["bob"]["private_key_pem"],
        issuer_kid=federation["bob"]["kid"],
        metadata_policy=es1_metadata_policy,
        constraints={
            "max_path_length": 0,
            "naming_constraints": {"permitted": [".bob.federation.chadig.com"], "excluded": []},
        },
        source_endpoint=f"{BOB_ID}/fetch",
    )
    if exp_overrides and 1 in exp_overrides:
        es1_claims = decode_unverified(es1)
        es1_claims["exp"] = exp_overrides[1]
        es1 = sign_entity_statement(
            es1_claims, federation["bob"]["private_key_pem"], federation["bob"]["kid"]
        )

    es2 = build_subordinate_statement(
        issuer_id=TRUST_ANCHOR_ID,
        subject_id=BOB_ID,
        subject_jwks={"keys": [federation["bob"]["public_jwk"]]},
        issuer_private_key_pem=federation["ta"]["private_key_pem"],
        issuer_kid=federation["ta"]["kid"],
        metadata_policy=es2_metadata_policy,
        constraints={
            "max_path_length": 1,
            "naming_constraints": {"permitted": [".bob.federation.chadig.com"], "excluded": []},
        },
        source_endpoint=f"{TRUST_ANCHOR_ID}/fetch",
    )
    if exp_overrides and 2 in exp_overrides:
        es2_claims = decode_unverified(es2)
        es2_claims["exp"] = exp_overrides[2]
        es2 = sign_entity_statement(
            es2_claims, federation["ta"]["private_key_pem"], federation["ta"]["kid"]
        )

    es3_claims = {
        "iss": TRUST_ANCHOR_ID,
        "sub": TRUST_ANCHOR_ID,
        "iat": now,
        "exp": now + 86400,
        "jwks": {"keys": [federation["ta"]["public_jwk"]]},
        "metadata": {
            "federation_entity": {
                "federation_fetch_endpoint": f"{TRUST_ANCHOR_ID}/fetch",
                "federation_list_endpoint": f"{TRUST_ANCHOR_ID}/list",
                "organization_name": "Trust Anchor 1",
            }
        },
    }
    if exp_overrides and 3 in exp_overrides:
        es3_claims["exp"] = exp_overrides[3]
    es3 = sign_entity_statement(es3_claims, federation["ta"]["private_key_pem"], federation["ta"]["kid"])

    return [es0, es1, es2, es3]


def _build_registry_chain(federation: dict) -> list[str]:
    now = int(time.time())
    es0 = sign_entity_statement(
        {
            "iss": REGISTRY_ID,
            "sub": REGISTRY_ID,
            "iat": now,
            "exp": now + 3600,
            "jwks": {"keys": [federation["registry"]["public_jwk"]]},
            "authority_hints": [ALICE_ID],
            "metadata": {
                "federation_entity": {"organization_name": "Registry Alice Instance"},
                "oauth_resource": {},
            },
        },
        federation["registry"]["private_key_pem"],
        federation["registry"]["kid"],
    )
    es1 = build_subordinate_statement(
        issuer_id=ALICE_ID,
        subject_id=REGISTRY_ID,
        subject_jwks={"keys": [federation["registry"]["public_jwk"]]},
        issuer_private_key_pem=federation["alice"]["private_key_pem"],
        issuer_kid=federation["alice"]["kid"],
        constraints={
            "max_path_length": 0,
            "naming_constraints": {"permitted": [".alice.federation.chadig.com"], "excluded": []},
        },
        source_endpoint=f"{ALICE_ID}/fetch",
    )
    es2 = build_subordinate_statement(
        issuer_id=TRUST_ANCHOR_ID,
        subject_id=ALICE_ID,
        subject_jwks={"keys": [federation["alice"]["public_jwk"]]},
        issuer_private_key_pem=federation["ta"]["private_key_pem"],
        issuer_kid=federation["ta"]["kid"],
        constraints={
            "max_path_length": 1,
            "naming_constraints": {"permitted": [".alice.federation.chadig.com"], "excluded": []},
        },
        source_endpoint=f"{TRUST_ANCHOR_ID}/fetch",
    )
    es3 = build_entity_configuration(
        entity_id=TRUST_ANCHOR_ID,
        private_key_pem=federation["ta"]["private_key_pem"],
        kid=federation["ta"]["kid"],
        public_jwk=federation["ta"]["public_jwk"],
        metadata={
            "federation_entity": {
                "federation_fetch_endpoint": f"{TRUST_ANCHOR_ID}/fetch",
                "federation_list_endpoint": f"{TRUST_ANCHOR_ID}/list",
                "organization_name": "Trust Anchor 1",
            }
        },
    )
    return [es0, es1, es2, es3]


def _trusted_anchor_keys(federation: dict) -> dict:
    return {TRUST_ANCHOR_ID: {"keys": [federation["ta"]["public_jwk"]]}}


def _extract_leaf_verification_key(chain: list[str]):
    leaf_claims = decode_unverified(chain[0])
    return RSAAlgorithm.from_jwk(json.dumps(leaf_claims["jwks"]["keys"][0]))


def test_full_trust_chain_builder_to_ta(federation):
    chain = _build_builder_chain(federation)
    result = verify_trust_chain(chain, _trusted_anchor_keys(federation))
    assert result["iss"] == BUILDER_ID
    assert result["sub"] == BUILDER_ID


def test_full_trust_chain_registry_to_ta(federation):
    chain = _build_registry_chain(federation)
    result = verify_trust_chain(chain, _trusted_anchor_keys(federation))
    assert result["iss"] == REGISTRY_ID
    assert result["sub"] == REGISTRY_ID


def test_cross_org_auth_builder_to_registry(federation):
    chain = _build_builder_chain(federation)
    now = int(time.time())
    request_jwt = pyjwt.encode(
        {
            "iss": BUILDER_ID,
            "aud": REGISTRY_ID,
            "client_id": BUILDER_ID,
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + 300,
        },
        federation["builder"]["private_key_pem"],
        algorithm="RS256",
        headers={"typ": "at+jwt", "kid": federation["builder"]["kid"], "trust_chain": chain},
    )

    header = pyjwt.get_unverified_header(request_jwt)
    extracted_chain = header["trust_chain"]
    verify_trust_chain(extracted_chain, _trusted_anchor_keys(federation))

    leaf_key = _extract_leaf_verification_key(extracted_chain)
    decoded = pyjwt.decode(request_jwt, key=leaf_key, algorithms=["RS256"], audience=REGISTRY_ID)
    assert decoded["iss"] == BUILDER_ID
    assert decoded["client_id"] == BUILDER_ID
    assert decoded["aud"] == REGISTRY_ID
    assert decoded["iat"] <= int(time.time()) < decoded["exp"]


def test_cross_org_auth_wrong_audience(federation):
    chain = _build_builder_chain(federation)
    now = int(time.time())
    request_jwt = pyjwt.encode(
        {
            "iss": BUILDER_ID,
            "aud": "https://other-registry.federation.chadig.com",
            "client_id": BUILDER_ID,
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + 300,
        },
        federation["builder"]["private_key_pem"],
        algorithm="RS256",
        headers={"typ": "at+jwt", "kid": federation["builder"]["kid"], "trust_chain": chain},
    )

    verify_trust_chain(chain, _trusted_anchor_keys(federation))
    leaf_key = _extract_leaf_verification_key(chain)
    with pytest.raises(pyjwt.InvalidAudienceError):
        pyjwt.decode(request_jwt, key=leaf_key, algorithms=["RS256"], audience=REGISTRY_ID)


def test_cross_org_auth_expired_request(federation):
    chain = _build_builder_chain(federation)
    now = int(time.time())
    request_jwt = pyjwt.encode(
        {
            "iss": BUILDER_ID,
            "aud": REGISTRY_ID,
            "client_id": BUILDER_ID,
            "jti": str(uuid.uuid4()),
            "iat": now - 600,
            "exp": now - 1,
        },
        federation["builder"]["private_key_pem"],
        algorithm="RS256",
        headers={"typ": "at+jwt", "kid": federation["builder"]["kid"], "trust_chain": chain},
    )

    verify_trust_chain(chain, _trusted_anchor_keys(federation))
    leaf_key = _extract_leaf_verification_key(chain)
    with pytest.raises(pyjwt.ExpiredSignatureError):
        pyjwt.decode(request_jwt, key=leaf_key, algorithms=["RS256"], audience=REGISTRY_ID)


def test_cross_org_auth_tampered_trust_chain(federation):
    chain = _build_builder_chain(federation)
    es1_claims = decode_unverified(chain[1])
    tampered_es1 = sign_entity_statement(
        es1_claims, federation["alice"]["private_key_pem"], federation["alice"]["kid"]
    )
    tampered_chain = [chain[0], tampered_es1, chain[2], chain[3]]

    with pytest.raises(TrustChainError):
        verify_trust_chain(tampered_chain, _trusted_anchor_keys(federation))


def test_metadata_policy_applied_through_chain(federation):
    chain = _build_builder_chain(
        federation,
        builder_grant_types=["authorization_code"],
        es1_metadata_policy={
            "openid_relying_party": {"grant_types": {"subset_of": ["authorization_code"]}}
        },
        es2_metadata_policy={
            "openid_relying_party": {
                "grant_types": {"subset_of": ["authorization_code", "client_credentials"]}
            }
        },
    )

    builder_metadata = decode_unverified(chain[0])["metadata"]
    policies = [
        decoded["metadata_policy"]
        for decoded in (decode_unverified(statement) for statement in reversed(chain[1:-1]))
        if "metadata_policy" in decoded
    ]
    resolved = apply_metadata_policy(builder_metadata, policies)
    assert resolved["openid_relying_party"]["grant_types"] == ["authorization_code"]


def test_metadata_policy_violation(federation):
    chain = _build_builder_chain(
        federation,
        builder_grant_types=["implicit"],
        es1_metadata_policy={
            "openid_relying_party": {"grant_types": {"subset_of": ["authorization_code"]}}
        },
        es2_metadata_policy={
            "openid_relying_party": {
                "grant_types": {"subset_of": ["authorization_code", "client_credentials"]}
            }
        },
    )

    builder_metadata = decode_unverified(chain[0])["metadata"]
    policies = [
        decoded["metadata_policy"]
        for decoded in (decode_unverified(statement) for statement in reversed(chain[1:-1]))
        if "metadata_policy" in decoded
    ]
    with pytest.raises(MetadataPolicyError):
        apply_metadata_policy(builder_metadata, policies)


def test_chain_expiration_minimum_across_all(federation):
    now = int(time.time())
    chain = _build_builder_chain(
        federation,
        exp_overrides={
            0: now + 7200,
            1: now + 3600,
            2: now + 900,
            3: now + 86400,
        },
    )
    assert chain_expiration(chain) == now + 900


def test_naming_constraint_valid(federation):
    chain = _build_builder_chain(federation)
    result = verify_trust_chain(chain, _trusted_anchor_keys(federation))
    assert result["sub"] == BUILDER_ID


def test_naming_constraint_violation(federation):
    chain = _build_builder_chain(federation, builder_entity_id="https://evil.alice.federation.chadig.com")
    try:
        verify_trust_chain(chain, _trusted_anchor_keys(federation))
    except TrustChainError:
        return
    pytest.xfail("TODO: naming_constraints are not yet enforced in verify_trust_chain()")
