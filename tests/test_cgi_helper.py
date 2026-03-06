import io
import json
from unittest.mock import patch

from federation.cgi_helper import (
    entity_statement_response,
    error_response,
    get_authorization_header,
    get_query_param,
    json_response,
)


def test_entity_statement_response_success():
    @entity_statement_response
    def handler():
        return "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.signature"

    output = io.StringIO()
    with patch("sys.stdout", output):
        handler()

    text = output.getvalue()
    assert "Status: 200" in text
    assert "Content-Type: application/entity-statement+jwt" in text
    assert "\n\n" in text
    assert "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.signature" in text


def test_entity_statement_response_error():
    @entity_statement_response
    def handler():
        raise Exception("boom")

    output = io.StringIO()
    with patch("sys.stdout", output):
        handler()

    text = output.getvalue()
    assert "Status: 500" in text
    assert "Content-Type: application/json" in text
    assert '"error": "server_error"' in text


def test_json_response_success():
    @json_response
    def handler():
        return {"key": "value"}

    output = io.StringIO()
    with patch("sys.stdout", output):
        handler()

    text = output.getvalue()
    assert "Status: 200" in text
    assert "Content-Type: application/json" in text
    assert json.dumps({"key": "value"}) in text


def test_error_response_format():
    output = io.StringIO()
    with patch("sys.stdout", output):
        error_response(404, "not_found", "Entity not found")

    text = output.getvalue()
    assert "Status: 404" in text
    assert "Content-Type: application/json" in text
    assert json.dumps({"error": "not_found", "error_description": "Entity not found"}) in text


def test_get_query_param():
    with patch.dict(
        "os.environ",
        {"QUERY_STRING": "sub=https%3A%2F%2Falice.federation.chadig.com&foo=bar"},
        clear=False,
    ):
        assert get_query_param("sub") == "https://alice.federation.chadig.com"


def test_get_query_param_missing():
    with patch.dict("os.environ", {"QUERY_STRING": ""}, clear=False):
        assert get_query_param("sub") is None


def test_get_authorization_header():
    with patch.dict("os.environ", {"HTTP_AUTHORIZATION": "Bearer abc123"}, clear=False):
        assert get_authorization_header() == "Bearer abc123"
