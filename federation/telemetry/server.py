import argparse
import json
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aiohttp import WSMsgType, web

MAX_EVENTS = 10_000


@dataclass
class TelemetryEvent:
    id: str
    timestamp: str
    event_type: str
    source: str
    phase: str
    status: str
    data: dict[str, Any]
    duration_ms: int | None = None


event_store: list[TelemetryEvent] = []
websocket_clients: set[web.WebSocketResponse] = set()


def _utc_now_iso() -> str:
    return datetime.now(tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso_timestamp(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def store_event(event: TelemetryEvent) -> None:
    event_store.append(event)
    if len(event_store) > MAX_EVENTS:
        event_store.pop(0)


async def broadcast_event(event: TelemetryEvent) -> None:
    message = json.dumps({"type": "event", "event": asdict(event)})
    dead: set[web.WebSocketResponse] = set()
    for ws in set(websocket_clients):
        try:
            await ws.send_str(message)
        except (ConnectionResetError, ConnectionError):
            dead.add(ws)
    websocket_clients.difference_update(dead)


def _build_event(raw: dict[str, Any]) -> TelemetryEvent:
    return TelemetryEvent(
        id=str(raw.get("id", uuid.uuid4())),
        timestamp=str(raw.get("timestamp", _utc_now_iso())),
        event_type=raw["event_type"],
        source=str(raw.get("source", "unknown")),
        phase=str(raw.get("phase", "unknown")),
        status=str(raw.get("status", "success")),
        data=raw.get("data", {}),
        duration_ms=raw.get("duration_ms"),
    )


async def handle_event_ingest(request: web.Request) -> web.Response:
    try:
        body = await request.json()
    except json.JSONDecodeError:
        return web.json_response({"error": "invalid_json"}, status=400)

    if isinstance(body, list):
        raw_events = body
    elif isinstance(body, dict):
        raw_events = [body]
    else:
        return web.json_response({"error": "invalid_payload"}, status=400)

    accepted = 0
    for raw in raw_events:
        if not isinstance(raw, dict) or "event_type" not in raw:
            return web.json_response({"error": "invalid_event"}, status=400)
        event = _build_event(raw)
        store_event(event)
        await broadcast_event(event)
        accepted += 1

    return web.json_response({"accepted": accepted})


async def handle_event_history(request: web.Request) -> web.Response:
    phase = request.query.get("phase")
    event_type = request.query.get("event_type")
    since = request.query.get("since")
    since_dt = _parse_iso_timestamp(since) if since else None

    filtered: list[TelemetryEvent] = []
    for event in event_store:
        if phase and event.phase != phase:
            continue
        if event_type and event.event_type != event_type:
            continue
        if since_dt is not None:
            event_dt = _parse_iso_timestamp(event.timestamp)
            if event_dt is None or event_dt <= since_dt:
                continue
        filtered.append(event)

    return web.json_response([asdict(event) for event in filtered])


async def handle_websocket(request: web.Request) -> web.WebSocketResponse:
    ws = web.WebSocketResponse()
    await ws.prepare(request)
    websocket_clients.add(ws)

    await ws.send_json({"type": "connected", "event_count": len(event_store)})

    try:
        async for msg in ws:
            if msg.type == WSMsgType.TEXT:
                try:
                    data = json.loads(msg.data)
                except json.JSONDecodeError:
                    continue
                if data.get("replay"):
                    for event in event_store:
                        await ws.send_json({"type": "event", "event": asdict(event)})
                    await ws.send_json({"type": "replay_complete"})
            elif msg.type in (WSMsgType.ERROR, WSMsgType.CLOSE):
                break
    finally:
        websocket_clients.discard(ws)

    return ws


async def handle_event_reset(_request: web.Request) -> web.Response:
    event_store.clear()
    return web.json_response({"cleared": True})


def _default_static_dir() -> str | None:
    container_path = Path("/app/telemetry-ui")
    if container_path.exists():
        return str(container_path)

    local_path = Path.cwd() / "telemetry-ui"
    if local_path.exists():
        return str(local_path)

    return None


def create_app(static_dir: str | None = None) -> web.Application:
    app = web.Application()
    app.router.add_post("/events", handle_event_ingest)
    app.router.add_get("/events/history", handle_event_history)
    app.router.add_get("/events/stream", handle_websocket)
    app.router.add_post("/events/reset", handle_event_reset)

    resolved_static_dir = static_dir or _default_static_dir()
    if resolved_static_dir:
        static_path = Path(resolved_static_dir)
        index_file = static_path / "index.html"

        async def serve_index(_request: web.Request) -> web.FileResponse:
            return web.FileResponse(index_file)

        if index_file.exists():
            app.router.add_get("/", serve_index)
        app.router.add_static("/", resolved_static_dir, show_index=True)

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Run telemetry ingest and streaming server.")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--static-dir", default=None)
    args = parser.parse_args()

    app = create_app(args.static_dir)
    web.run_app(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
