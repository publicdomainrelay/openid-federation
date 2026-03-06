import json

from federation.subordinates import register_subordinate

from conftest import ALICE_ID, BOB_ID, TRUST_ANCHOR_ID, run_cgi


def test_list_with_subordinates(tmp_data_dir):
    register_subordinate(TRUST_ANCHOR_ID, ALICE_ID, data_dir=tmp_data_dir)
    register_subordinate(TRUST_ANCHOR_ID, BOB_ID, data_dir=tmp_data_dir)
    from federation.cgi.list import serve_subordinate_list

    result = run_cgi(
        serve_subordinate_list,
        {
            "ENTITY_ID": TRUST_ANCHOR_ID,
            "DATABASE_URI": str(tmp_data_dir),
            "QUERY_STRING": "",
        },
    )

    assert result.status == 200
    assert result.content_type == "application/json"
    payload = json.loads(result.body)
    assert isinstance(payload, list)
    assert ALICE_ID in payload
    assert BOB_ID in payload


def test_list_empty(tmp_data_dir):
    from federation.cgi.list import serve_subordinate_list

    result = run_cgi(
        serve_subordinate_list,
        {
            "ENTITY_ID": "https://no-subs.federation.chadig.com",
            "DATABASE_URI": str(tmp_data_dir),
            "QUERY_STRING": "",
        },
    )

    assert result.status == 200
    assert result.content_type == "application/json"
    assert json.loads(result.body) == []


def test_list_returns_json_array(tmp_data_dir):
    register_subordinate(TRUST_ANCHOR_ID, ALICE_ID, data_dir=tmp_data_dir)
    from federation.cgi.list import serve_subordinate_list

    result = run_cgi(
        serve_subordinate_list,
        {
            "ENTITY_ID": TRUST_ANCHOR_ID,
            "DATABASE_URI": str(tmp_data_dir),
            "QUERY_STRING": "",
        },
    )

    payload = json.loads(result.body)
    assert isinstance(payload, list)
