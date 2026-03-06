import jwt as pyjwt

from federation.entity_config import get_entity_config
from federation.jwt_helper import load_or_create_entity_key

from conftest import ALICE_ID, TRUST_ANCHOR_ID, run_cgi


def _decode_unverified(token: str) -> dict:
    return pyjwt.decode(token, options={"verify_signature": False, "verify_exp": False})


def test_trust_anchor_entity_config(tmp_data_dir):
    cfg = get_entity_config(TRUST_ANCHOR_ID, tmp_data_dir)
    load_or_create_entity_key(cfg["key_name"], tmp_data_dir)

    from federation.cgi.well_known.openid_federation import serve_entity_configuration

    result = run_cgi(
        serve_entity_configuration,
        {
            "ENTITY_ID": TRUST_ANCHOR_ID,
            "DATABASE_URI": str(tmp_data_dir),
        },
    )

    assert result.status == 200
    assert result.content_type == "application/entity-statement+jwt"
    token = result.body.strip()
    assert token
    claims = _decode_unverified(token)
    assert claims["iss"] == TRUST_ANCHOR_ID
    assert claims["sub"] == TRUST_ANCHOR_ID
    assert "authority_hints" not in claims
    fed_meta = claims["metadata"]["federation_entity"]
    assert "federation_fetch_endpoint" in fed_meta
    assert "federation_list_endpoint" in fed_meta


def test_intermediate_entity_config(tmp_data_dir):
    cfg = get_entity_config(ALICE_ID, tmp_data_dir)
    load_or_create_entity_key(cfg["key_name"], tmp_data_dir)

    from federation.cgi.well_known.openid_federation import serve_entity_configuration

    result = run_cgi(
        serve_entity_configuration,
        {
            "ENTITY_ID": ALICE_ID,
            "DATABASE_URI": str(tmp_data_dir),
        },
    )

    assert result.status == 200
    claims = _decode_unverified(result.body.strip())
    assert claims["iss"] == ALICE_ID
    assert claims["sub"] == ALICE_ID
    assert claims["authority_hints"] == [TRUST_ANCHOR_ID]


def test_entity_config_jwt_headers(tmp_data_dir):
    cfg = get_entity_config(ALICE_ID, tmp_data_dir)
    _, _, expected_kid, _ = load_or_create_entity_key(cfg["key_name"], tmp_data_dir)

    from federation.cgi.well_known.openid_federation import serve_entity_configuration

    result = run_cgi(
        serve_entity_configuration,
        {
            "ENTITY_ID": ALICE_ID,
            "DATABASE_URI": str(tmp_data_dir),
        },
    )
    assert result.status == 200

    headers = pyjwt.get_unverified_header(result.body.strip())
    assert headers["typ"] == "entity-statement+jwt"
    assert headers["kid"] == expected_kid
