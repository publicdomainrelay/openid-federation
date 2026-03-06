"""Fire-and-forget telemetry client for federation services."""

from __future__ import annotations

import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx

from federation.telemetry.events import *  # noqa: F403,F401

_TELEMETRY_URL: str | None = None


def _get_url() -> str | None:
    global _TELEMETRY_URL
    env_url = os.environ.get("TELEMETRY_URL", "")
    if not env_url:
        _TELEMETRY_URL = ""
        return None
    if _TELEMETRY_URL != env_url:
        _TELEMETRY_URL = env_url
    return _TELEMETRY_URL


def emit(
    event_type: str,
    source: str,
    phase: str = "unknown",
    status: str = "success",
    data: dict[str, Any] | None = None,
    duration_ms: int | None = None,
) -> None:
    """Emit a telemetry event. Fire-and-forget — never raises."""
    url = _get_url()
    if not url:
        return

    event = {
        "id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "source": source,
        "phase": phase,
        "status": status,
        "data": data or {},
        "duration_ms": duration_ms,
    }

    try:
        httpx.post(
            f"{url.rstrip('/')}/events",
            json=event,
            timeout=0.5,
        )
    except Exception:
        pass


def timed(event_type: str, source: str, phase: str = "unknown"):
    """Context manager that emits an event with duration on exit."""

    class _Timer:
        def __init__(self):
            self.data: dict[str, Any] = {}
            self.status = "success"
            self._start = 0.0

        def __enter__(self):
            self._start = time.monotonic()
            return self

        def __exit__(self, exc_type, exc_val, exc_tb):
            elapsed = int((time.monotonic() - self._start) * 1000)
            if exc_type is not None:
                self.status = "error"
                self.data["error"] = str(exc_val)
            emit(
                event_type=event_type,
                source=source,
                phase=phase,
                status=self.status,
                data=self.data,
                duration_ms=elapsed,
            )
            return False

    return _Timer()
