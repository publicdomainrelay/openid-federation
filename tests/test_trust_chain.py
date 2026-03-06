import time

import pytest

from federation import jwt_helper, trust_chain
from federation.trust_chain import TrustChainError


def _decode_claims(token: str) -> dict:
    return trust_chain.decode_unverified(token)


def _resign_with_updates(token: str, key_pem: bytes, kid: str, updates: dict) -> str:
    claims = _decode_claims(token)
    claims.update(updates)
    return jwt_helper.sign_entity_statement(claims, key_pem, kid)


def _pub_with_kid(key_fixture: dict) -> dict:
    pub = dict(key_fixture["public_jwk"])
    pub["kid"] = key_fixture["kid"]
    return pub


def test_verify_valid_chain(valid_trust_chain, ta_trusted_keys):
    claims = trust_chain.verify_trust_chain(valid_trust_chain, ta_trusted_keys)
    assert claims["iss"] == "https://builders.bob.federation.chadig.com"
    assert claims["sub"] == "https://builders.bob.federation.chadig.com"


def test_verify_chain_returns_jwks(valid_trust_chain, ta_trusted_keys, leaf_key):
    claims = trust_chain.verify_trust_chain(valid_trust_chain, ta_trusted_keys)
    assert "jwks" in claims
    assert claims["jwks"]["keys"][0]["kid"] == leaf_key["kid"]


def test_verify_chain_two_elements(ta_key, leaf_key):
    ta_entity = "https://trust-anchor-1.federation.chadig.com"
    leaf_entity = "https://registry.alice.federation.chadig.com"
    now = int(time.time())

    es0 = jwt_helper.sign_entity_statement(
        {
            "iss": leaf_entity,
            "sub": leaf_entity,
            "iat": now,
            "exp": now + 3600,
            "jwks": {"keys": [_pub_with_kid(leaf_key)]},
            "authority_hints": [ta_entity],
            "metadata": {"federation_entity": {"organization_name": "Registry Alice"}},
        },
        leaf_key["private_key_pem"],
        leaf_key["kid"],
    )
    es1 = jwt_helper.sign_entity_statement(
        {
            "iss": ta_entity,
            "sub": leaf_entity,
            "iat": now,
            "exp": now + 3600,
            "jwks": {"keys": [_pub_with_kid(leaf_key)]},
        },
        ta_key["private_key_pem"],
        ta_key["kid"],
    )

    claims = trust_chain.verify_trust_chain(
        [es0, es1], {ta_entity: {"keys": [_pub_with_kid(ta_key)]}}
    )
    assert claims["iss"] == leaf_entity
    assert claims["sub"] == leaf_entity


def test_verify_chain_expired(valid_trust_chain, ta_trusted_keys, leaf_key):
    expired_es0 = _resign_with_updates(
        valid_trust_chain[0],
        leaf_key["private_key_pem"],
        leaf_key["kid"],
        {"exp": int(time.time()) - 1},
    )
    chain = [expired_es0, *valid_trust_chain[1:]]
    with pytest.raises(TrustChainError, match="expired"):
        trust_chain.verify_trust_chain(chain, ta_trusted_keys)


def test_verify_chain_future_iat(valid_trust_chain, ta_trusted_keys, leaf_key):
    future_es0 = _resign_with_updates(
        valid_trust_chain[0],
        leaf_key["private_key_pem"],
        leaf_key["kid"],
        {"iat": int(time.time()) + 600},
    )
    chain = [future_es0, *valid_trust_chain[1:]]
    with pytest.raises(TrustChainError, match="future"):
        trust_chain.verify_trust_chain(chain, ta_trusted_keys)


def test_verify_chain_wrong_signature(valid_trust_chain, ta_trusted_keys, alice_key):
    tampered_es1 = _resign_with_updates(
        valid_trust_chain[1],
        alice_key["private_key_pem"],
        alice_key["kid"],
        {},
    )
    chain = [valid_trust_chain[0], tampered_es1, valid_trust_chain[2], valid_trust_chain[3]]
    with pytest.raises(TrustChainError):
        trust_chain.verify_trust_chain(chain, ta_trusted_keys)


def test_verify_chain_broken_iss_sub_link(valid_trust_chain, ta_trusted_keys, bob_key):
    broken_es1 = _resign_with_updates(
        valid_trust_chain[1],
        bob_key["private_key_pem"],
        bob_key["kid"],
        {"sub": "https://wrong-subject.federation.chadig.com"},
    )
    chain = [valid_trust_chain[0], broken_es1, valid_trust_chain[2], valid_trust_chain[3]]
    with pytest.raises(TrustChainError, match="mismatch"):
        trust_chain.verify_trust_chain(chain, ta_trusted_keys)


def test_verify_chain_untrusted_anchor(valid_trust_chain):
    with pytest.raises(TrustChainError, match="Untrusted anchor issuer"):
        trust_chain.verify_trust_chain(valid_trust_chain, {})


def test_verify_chain_first_element_not_self_signed(valid_trust_chain, ta_trusted_keys, leaf_key):
    bad_es0 = _resign_with_updates(
        valid_trust_chain[0],
        leaf_key["private_key_pem"],
        leaf_key["kid"],
        {"iss": "https://not-self-signed.federation.chadig.com"},
    )
    chain = [bad_es0, *valid_trust_chain[1:]]
    with pytest.raises(TrustChainError, match="not an Entity Configuration"):
        trust_chain.verify_trust_chain(chain, ta_trusted_keys)


def test_verify_chain_empty(ta_trusted_keys):
    with pytest.raises(TrustChainError, match="empty"):
        trust_chain.verify_trust_chain([], ta_trusted_keys)


def test_verify_chain_single_element(valid_trust_chain, ta_trusted_keys):
    with pytest.raises(TrustChainError):
        trust_chain.verify_trust_chain([valid_trust_chain[0]], ta_trusted_keys)


def test_chain_expiration_returns_minimum(ta_key, bob_key, leaf_key):
    leaf_entity = "https://builders.bob.federation.chadig.com"
    bob_entity = "https://bob.federation.chadig.com"
    ta_entity = "https://trust-anchor-1.federation.chadig.com"
    now = int(time.time())

    es0 = jwt_helper.sign_entity_statement(
        {
            "iss": leaf_entity,
            "sub": leaf_entity,
            "iat": now,
            "exp": now + 3600,
            "jwks": {"keys": [_pub_with_kid(leaf_key)]},
            "metadata": {"federation_entity": {"organization_name": "Builders Bob"}},
        },
        leaf_key["private_key_pem"],
        leaf_key["kid"],
    )
    es1 = jwt_helper.sign_entity_statement(
        {
            "iss": bob_entity,
            "sub": leaf_entity,
            "iat": now,
            "exp": now + 7200,
            "jwks": {"keys": [_pub_with_kid(leaf_key)]},
        },
        bob_key["private_key_pem"],
        bob_key["kid"],
    )
    es2 = jwt_helper.sign_entity_statement(
        {
            "iss": ta_entity,
            "sub": bob_entity,
            "iat": now,
            "exp": now + 1800,
            "jwks": {"keys": [_pub_with_kid(bob_key)]},
        },
        ta_key["private_key_pem"],
        ta_key["kid"],
    )
    es3 = jwt_helper.sign_entity_statement(
        {
            "iss": ta_entity,
            "sub": ta_entity,
            "iat": now,
            "exp": now + 86400,
            "jwks": {"keys": [_pub_with_kid(ta_key)]},
            "metadata": {"federation_entity": {"organization_name": "Trust Anchor 1"}},
        },
        ta_key["private_key_pem"],
        ta_key["kid"],
    )

    assert trust_chain.chain_expiration([es0, es1, es2, es3]) == now + 1800


def test_decode_unverified(leaf_key):
    now = int(time.time())
    token = jwt_helper.sign_entity_statement(
        {
            "iss": "https://builders.bob.federation.chadig.com",
            "sub": "https://builders.bob.federation.chadig.com",
            "iat": now,
            "exp": now + 300,
            "jwks": {"keys": [_pub_with_kid(leaf_key)]},
            "metadata": {"federation_entity": {"organization_name": "Builders Bob"}},
        },
        leaf_key["private_key_pem"],
        leaf_key["kid"],
    )
    claims = trust_chain.decode_unverified(token)
    assert claims["iss"] == "https://builders.bob.federation.chadig.com"
    assert claims["sub"] == "https://builders.bob.federation.chadig.com"
