from __future__ import annotations

import importlib

import httpx
import pytest

from federation.telemetry import client as telemetry_client


def _reload_client_module():
    return importlib.reload(telemetry_client)


def test_emit_sends_post(monkeypatch):
    client = _reload_client_module()
    monkeypatch.setenv("TELEMETRY_URL", "http://test:8080")

    captured = {}

    def _mock_post(url, json, timeout):  # noqa: ANN001
        captured["url"] = url
        captured["json"] = json
        captured["timeout"] = timeout
        return None

    monkeypatch.setattr(client.httpx, "post", _mock_post)
    client.emit("trust_chain_verified", "https://registry.alice.federation.chadig.com", phase="phase3")

    assert captured["url"] == "http://test:8080/events"
    assert captured["timeout"] == 0.5
    payload = captured["json"]
    assert payload["event_type"] == "trust_chain_verified"
    assert payload["source"] == "https://registry.alice.federation.chadig.com"
    assert payload["phase"] == "phase3"
    assert payload["status"] == "success"
    assert isinstance(payload["id"], str) and payload["id"]
    assert isinstance(payload["timestamp"], str) and payload["timestamp"]


def test_emit_noop_when_url_unset(monkeypatch):
    client = _reload_client_module()
    monkeypatch.delenv("TELEMETRY_URL", raising=False)

    called = {"post": False}

    def _mock_post(url, json, timeout):  # noqa: ANN001
        called["post"] = True
        return None

    monkeypatch.setattr(client.httpx, "post", _mock_post)
    client.emit("trust_chain_verified", "source")
    assert called["post"] is False


def test_emit_swallows_exceptions(monkeypatch):
    client = _reload_client_module()
    monkeypatch.setenv("TELEMETRY_URL", "http://test:8080")

    def _mock_post(url, json, timeout):  # noqa: ANN001
        raise httpx.ConnectError("boom")

    monkeypatch.setattr(client.httpx, "post", _mock_post)
    client.emit("trust_chain_verified", "source")


def test_timed_context_success(monkeypatch):
    client = _reload_client_module()
    events = []

    def _mock_emit(*args, **kwargs):  # noqa: ANN002, ANN003
        events.append((args, kwargs))

    monkeypatch.setattr(client, "emit", _mock_emit)
    with client.timed("trust_chain_verified", "source", phase="phase3"):
        pass

    assert len(events) == 1
    args, kwargs = events[0]
    assert kwargs["event_type"] == "trust_chain_verified"
    assert kwargs["source"] == "source"
    assert kwargs["phase"] == "phase3"
    assert kwargs["status"] == "success"
    assert isinstance(kwargs["duration_ms"], int)
    assert kwargs["duration_ms"] >= 0


def test_timed_context_error(monkeypatch):
    client = _reload_client_module()
    events = []

    def _mock_emit(*args, **kwargs):  # noqa: ANN002, ANN003
        events.append((args, kwargs))

    monkeypatch.setattr(client, "emit", _mock_emit)
    with pytest.raises(RuntimeError, match="expected failure"):
        with client.timed("trust_chain_verified", "source", phase="phase3"):
            raise RuntimeError("expected failure")

    assert len(events) == 1
    _args, kwargs = events[0]
    assert kwargs["status"] == "error"
    assert "expected failure" in kwargs["data"]["error"]
    assert isinstance(kwargs["duration_ms"], int)
    assert kwargs["duration_ms"] >= 0
