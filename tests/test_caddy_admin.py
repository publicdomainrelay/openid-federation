import json
from unittest.mock import MagicMock, patch

import httpx
import pytest

from federation.caddy_admin import caddy_config_update, wait_for_caddy


MOCK_CADDY_CONFIG = {
    "apps": {
        "http": {
            "servers": {
                "srv0": {
                    "routes": [
                        {"match": [{"host": ["trust-anchor-1.federation.chadig.com"]}], "handle": []},
                        {"match": [{"host": ["alice.federation.chadig.com"]}], "handle": []},
                        {"match": [{"host": ["bob.federation.chadig.com"]}], "handle": []},
                        {"match": [{"host": ["api.federation.chadig.com"]}], "handle": []},
                        {
                            "match": [{"host": ["__TEMPLATE__.federation.chadig.com"]}],
                            "handle": [
                                {
                                    "handler": "cgi",
                                    "env": {"ENTITY_ID": "https://__TEMPLATE__.federation.chadig.com"},
                                }
                            ],
                        },
                    ]
                }
            }
        }
    }
}


def _ok_response(payload=None):
    response = MagicMock()
    response.status_code = 200
    response.text = "OK"
    response.raise_for_status.return_value = None
    if payload is not None:
        response.json.return_value = payload
    return response


def test_caddy_config_update_adds_route():
    initial = json.loads(json.dumps(MOCK_CADDY_CONFIG))

    with patch("federation.caddy_admin.httpx.Client") as mock_client_cls:
        client = MagicMock()
        mock_client_cls.return_value.__enter__.return_value = client

        client.get.side_effect = [
            _ok_response(payload=initial),  # wait_for_caddy
            _ok_response(payload=initial),  # caddy_config_update fetch
        ]
        client.post.return_value = _ok_response()

        caddy_config_update("http://localhost:2019", "registry.alice.federation.chadig.com")

    client.post.assert_called_once()
    posted = json.loads(client.post.call_args.kwargs["content"])
    routes = posted["apps"]["http"]["servers"]["srv0"]["routes"]
    assert len(routes) == 9

    hostname = "registry.alice.federation.chadig.com"
    new_routes = [
        route
        for route in routes
        if any(
            match.get("host") == [hostname]
            for match in route.get("match", [])
            if isinstance(match, dict)
        )
    ]
    assert len(new_routes) == 4

    expected_paths = {
        "/.well-known/openid-federation": "federation.cgi.well_known.openid_federation",
        "/fetch": "federation.cgi.fetch",
        "/list": "federation.cgi.list",
        "/artifacts": "federation.cgi.registry.push",
    }

    for path, module in expected_paths.items():
        route = next(
            r
            for r in new_routes
            if any(match.get("path") == [path] for match in r.get("match", []))
        )
        handler = route["handle"][0]
        assert handler["executable"] == "{env.PYTHON}"
        assert handler["args"] == ["-um", module]
        assert handler["envs"] == [f"ENTITY_ID=https://{hostname}"]
        assert route.get("terminal", False) is True
        if path == "/artifacts":
            assert handler["passEnvs"] == [
                "VIRTUAL_ENV",
                "DATABASE_URI",
                "TELEMETRY_URL",
                "OPA_URL",
            ]
            assert route["match"][0]["method"] == ["POST"]
        else:
            assert handler["passEnvs"] == [
                "VIRTUAL_ENV",
                "DATABASE_URI",
                "TELEMETRY_URL",
            ]
            assert route["match"][0]["method"] == ["GET"]


def test_caddy_config_update_idempotent():
    initial = json.loads(json.dumps(MOCK_CADDY_CONFIG))
    initial["apps"]["http"]["servers"]["srv0"]["routes"].append(
        {
            "match": [{"host": ["registry.alice.federation.chadig.com"]}],
            "handle": [{"handler": "cgi", "env": {"ENTITY_ID": "https://registry.alice.federation.chadig.com"}}],
        }
    )

    with patch("federation.caddy_admin.httpx.Client") as mock_client_cls:
        client = MagicMock()
        mock_client_cls.return_value.__enter__.return_value = client
        client.get.side_effect = [
            _ok_response(payload=initial),
            _ok_response(payload=initial),
        ]

        caddy_config_update("http://localhost:2019", "registry.alice.federation.chadig.com")

    client.post.assert_not_called()


def test_caddy_config_update_load_failure():
    initial = json.loads(json.dumps(MOCK_CADDY_CONFIG))

    with patch("federation.caddy_admin.httpx.Client") as mock_client_cls:
        client = MagicMock()
        mock_client_cls.return_value.__enter__.return_value = client
        client.get.side_effect = [
            _ok_response(payload=initial),
            _ok_response(payload=initial),
        ]

        failed = MagicMock()
        failed.status_code = 500
        failed.text = "boom"
        client.post.return_value = failed

        with pytest.raises(RuntimeError, match="Caddy config load failed"):
            caddy_config_update("http://localhost:2019", "registry.alice.federation.chadig.com")


def test_wait_for_caddy_retries():
    with patch("federation.caddy_admin.httpx.Client") as mock_client_cls:
        client = MagicMock()
        mock_client_cls.return_value.__enter__.return_value = client
        client.get.side_effect = [
            httpx.ConnectError("connect failed"),
            httpx.ConnectError("connect failed"),
            _ok_response(payload={"apps": {}}),
        ]
        wait_for_caddy("http://localhost:2019", timeout=1.0)


def test_wait_for_caddy_timeout():
    with patch("federation.caddy_admin.httpx.Client") as mock_client_cls:
        client = MagicMock()
        mock_client_cls.return_value.__enter__.return_value = client
        client.get.side_effect = httpx.ConnectError("still down")

        with pytest.raises(RuntimeError, match="Caddy admin API not ready"):
            wait_for_caddy("http://localhost:2019", timeout=0.2)
