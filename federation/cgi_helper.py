"""CGI response and request-parsing helpers for federation endpoints."""

from __future__ import annotations

import functools
import json
import os
import time
from http import HTTPStatus
from typing import Any, Callable
from urllib.parse import parse_qs

from federation.telemetry import client as telemetry
from federation.telemetry.events import (
    ENTITY_CONFIG_SERVED,
    SUBORDINATE_LIST_SERVED,
    SUBORDINATE_STATEMENT_SERVED,
)

ERROR_CODES = {
    "invalid_request",
    "invalid_client",
    "invalid_subject",
    "invalid_trust_anchor",
    "invalid_trust_chain",
    "invalid_metadata",
    "not_found",
    "unsupported_parameter",
    "server_error",
    "temporarily_unavailable",
}


def error_response(status_code: int | HTTPStatus, error_code: str, description: str) -> None:
    code = HTTPStatus(status_code)
    if error_code not in ERROR_CODES:
        error_code = "server_error"
    print(f"Status: {code.value} {code.phrase}")
    print("Content-Type: application/json")
    print()
    print(json.dumps({"error": error_code, "error_description": description}))


def _infer_event_type(func: Callable[..., Any]) -> str:
    if func.__name__ == "serve_entity_configuration":
        return ENTITY_CONFIG_SERVED
    if func.__name__ == "serve_subordinate_statement":
        return SUBORDINATE_STATEMENT_SERVED
    if func.__name__ == "serve_subordinate_list":
        return SUBORDINATE_LIST_SERVED
    return func.__name__


def _try_emit(
    event_type: str,
    source: str,
    status: str,
    data: dict[str, Any],
    duration_ms: int,
) -> None:
    try:
        telemetry.emit(
            event_type=event_type,
            source=source,
            phase="phase1",
            status=status,
            data=data,
            duration_ms=duration_ms,
        )
    except Exception:
        pass


def entity_statement_response(func: Callable[..., str]) -> Callable[..., None]:
    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> None:
        entity_id = os.environ.get("ENTITY_ID", "unknown")
        event_type = _infer_event_type(func)
        start = time.monotonic()
        try:
            signed_jwt = func(*args, **kwargs)
        except Exception as exc:
            elapsed = int((time.monotonic() - start) * 1000)
            _try_emit(event_type, entity_id, "error", {"error": str(exc)}, elapsed)
            error_response(HTTPStatus.INTERNAL_SERVER_ERROR, "server_error", str(exc) or "Unexpected error")
            return

        elapsed = int((time.monotonic() - start) * 1000)
        _try_emit(event_type, entity_id, "success", {}, elapsed)
        print(f"Status: {HTTPStatus.OK.value} {HTTPStatus.OK.phrase}")
        print("Content-Type: application/entity-statement+jwt")
        print()
        print(signed_jwt)

    return wrapper


def json_response(func: Callable[..., Any]) -> Callable[..., None]:
    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> None:
        entity_id = os.environ.get("ENTITY_ID", "unknown")
        event_type = _infer_event_type(func)
        start = time.monotonic()
        try:
            payload = func(*args, **kwargs)
        except Exception as exc:
            elapsed = int((time.monotonic() - start) * 1000)
            _try_emit(event_type, entity_id, "error", {"error": str(exc)}, elapsed)
            error_response(HTTPStatus.INTERNAL_SERVER_ERROR, "server_error", str(exc) or "Unexpected error")
            return

        elapsed = int((time.monotonic() - start) * 1000)
        _try_emit(event_type, entity_id, "success", {}, elapsed)
        print(f"Status: {HTTPStatus.OK.value} {HTTPStatus.OK.phrase}")
        print("Content-Type: application/json")
        print()
        print(json.dumps(payload))

    return wrapper


def get_query_param(name: str) -> str | None:
    query_string = os.environ.get("QUERY_STRING", "")
    parsed = parse_qs(query_string, keep_blank_values=True)
    values = parsed.get(name)
    if not values:
        return None
    return values[0]


def get_authorization_header() -> str | None:
    return os.environ.get("HTTP_AUTHORIZATION")

