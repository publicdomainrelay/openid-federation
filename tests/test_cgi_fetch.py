import json

import jwt as pyjwt

from federation.entity_config import get_entity_config
from federation.jwt_helper import load_or_create_entity_key
from federation.subordinates import register_subordinate

from conftest import ALICE_ID, TRUST_ANCHOR_ID, run_cgi


def _decode_unverified(token: str) -> dict:
    return pyjwt.decode(token, options={"verify_signature": False, "verify_exp": False})


def _setup_ta_and_alice(tmp_data_dir):
    ta_cfg = get_entity_config(TRUST_ANCHOR_ID, tmp_data_dir)
    alice_cfg = get_entity_config(ALICE_ID, tmp_data_dir)

    load_or_create_entity_key(ta_cfg["key_name"], tmp_data_dir)
    _, alice_pub_jwk, _, _ = load_or_create_entity_key(alice_cfg["key_name"], tmp_data_dir)

    register_subordinate(
        TRUST_ANCHOR_ID,
        ALICE_ID,
        subject_jwks={"keys": [alice_pub_jwk]},
        data_dir=tmp_data_dir,
    )
    return alice_pub_jwk


def test_fetch_known_subordinate(tmp_data_dir):
    alice_pub_jwk = _setup_ta_and_alice(tmp_data_dir)
    from federation.cgi.fetch import serve_subordinate_statement

    result = run_cgi(
        serve_subordinate_statement,
        {
            "ENTITY_ID": TRUST_ANCHOR_ID,
            "DATABASE_URI": str(tmp_data_dir),
            "QUERY_STRING": "sub=https%3A%2F%2Falice.federation.chadig.com",
        },
    )

    assert result.status == 200
    assert result.content_type == "application/entity-statement+jwt"
    claims = _decode_unverified(result.body.strip())
    assert claims["iss"] == TRUST_ANCHOR_ID
    assert claims["sub"] == ALICE_ID
    assert claims["jwks"]["keys"]
    assert claims["jwks"]["keys"][0]["kty"] == alice_pub_jwk["kty"]


def test_fetch_missing_sub_param(tmp_data_dir):
    _setup_ta_and_alice(tmp_data_dir)
    from federation.cgi.fetch import main

    result = run_cgi(
        main,
        {
            "ENTITY_ID": TRUST_ANCHOR_ID,
            "DATABASE_URI": str(tmp_data_dir),
            "QUERY_STRING": "",
        },
    )

    assert result.status == 400
    assert result.content_type == "application/json"
    body = json.loads(result.body)
    assert body["error"] == "invalid_request"


def test_fetch_self_reference(tmp_data_dir):
    _setup_ta_and_alice(tmp_data_dir)
    from federation.cgi.fetch import main

    result = run_cgi(
        main,
        {
            "ENTITY_ID": TRUST_ANCHOR_ID,
            "DATABASE_URI": str(tmp_data_dir),
            "QUERY_STRING": "sub=https%3A%2F%2Ftrust-anchor-1.federation.chadig.com",
        },
    )

    assert result.status == 400
    assert result.content_type == "application/json"
    assert json.loads(result.body)["error"] == "invalid_request"


def test_fetch_unknown_subordinate(tmp_data_dir):
    _setup_ta_and_alice(tmp_data_dir)
    from federation.cgi.fetch import main

    result = run_cgi(
        main,
        {
            "ENTITY_ID": TRUST_ANCHOR_ID,
            "DATABASE_URI": str(tmp_data_dir),
            "QUERY_STRING": "sub=https%3A%2F%2Funknown.federation.chadig.com",
        },
    )

    assert result.status == 404
    assert result.content_type == "application/json"
    assert json.loads(result.body)["error"] == "not_found"


def test_fetch_includes_constraints(tmp_data_dir):
    _setup_ta_and_alice(tmp_data_dir)
    from federation.cgi.fetch import serve_subordinate_statement

    result = run_cgi(
        serve_subordinate_statement,
        {
            "ENTITY_ID": TRUST_ANCHOR_ID,
            "DATABASE_URI": str(tmp_data_dir),
            "QUERY_STRING": "sub=https%3A%2F%2Falice.federation.chadig.com",
        },
    )

    assert result.status == 200
    claims = _decode_unverified(result.body.strip())
    constraints = claims["constraints"]
    assert constraints["max_path_length"] == 1
    assert constraints["naming_constraints"]["permitted"] == [".alice.federation.chadig.com"]
