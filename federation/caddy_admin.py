"""Helpers for dynamic Caddy Admin API route provisioning."""

from __future__ import annotations

import json
import logging
import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, Literal, Sequence

import httpx

from pydantic import BaseModel

from federation.telemetry.client import emit
from federation.telemetry.events import CADDY_ROUTE_ADDED


DEFAULT_ADMIN_URL = "http://localhost:2019"


class RouteMatch(BaseModel):
    host: list[str] | None = None
    path: list[str] | None = None
    method: list[str] | None = None


class CgiHandler(BaseModel):
    handler: Literal["cgi"] = "cgi"
    executable: str
    args: list[str]
    envs: list[str]
    passEnvs: list[str]


class Route(BaseModel):
    match: list[RouteMatch]
    handle: list[CgiHandler]
    terminal: bool = True


_CGI_PASS_ENVS = ("VIRTUAL_ENV", "DATABASE_URI", "TELEMETRY_URL")
_ARTIFACT_PASS_ENVS = (*_CGI_PASS_ENVS, "OPA_URL")


def _build_cgi_route(
    hostname: str,
    module: str,
    path: str,
    method: str,
    pass_envs: Sequence[str],
) -> dict[str, Any]:
    handler = CgiHandler(
        executable="{env.PYTHON}",
        args=["-um", module],
        envs=[f"ENTITY_ID=https://{hostname}"],
        passEnvs=list(pass_envs),
    )
    route = Route(
        match=[RouteMatch(host=[hostname], path=[path], method=[method])],
        handle=[handler],
    )
    return route.model_dump(by_alias=True, exclude_none=True)


def _build_subordinate_routes(hostname: str) -> list[dict[str, Any]]:
    return [
        _build_cgi_route(
            hostname,
            "federation.cgi.well_known.openid_federation",
            "/.well-known/openid-federation",
            "GET",
            _CGI_PASS_ENVS,
        ),
        _build_cgi_route(
            hostname,
            "federation.cgi.fetch",
            "/fetch",
            "GET",
            _CGI_PASS_ENVS,
        ),
        _build_cgi_route(
            hostname,
            "federation.cgi.list",
            "/list",
            "GET",
            _CGI_PASS_ENVS,
        ),
        _build_cgi_route(
            hostname,
            "federation.cgi.registry.push",
            "/artifacts",
            "POST",
            _ARTIFACT_PASS_ENVS,
        ),
    ]

logger = logging.getLogger(__name__)


def _resolve_admin_url(admin_url: str | None) -> str:
    return admin_url or os.environ.get("CADDY_ADMIN_URL", DEFAULT_ADMIN_URL)


@contextmanager
def _admin_client(admin_url: str) -> Iterator[tuple[httpx.Client, str]]:
    """Return an HTTP client and base URL for Caddy admin access.

    Supports:
    - HTTP/TCP endpoint, e.g. ``http://localhost:2019``
    - Unix socket endpoint, e.g. ``unix:///run/caddy/caddy-admin.sock``
    """
    if admin_url.startswith("unix://"):
        uds_path = admin_url.removeprefix("unix://")
        transport = httpx.HTTPTransport(uds=uds_path)
        with httpx.Client(transport=transport, timeout=5.0) as client:
            yield client, "http://127.0.0.1"
        return

    with httpx.Client(base_url=admin_url, timeout=5.0) as client:
        yield client, ""


def wait_for_caddy(admin_url: str, timeout: float = 5.0) -> None:
    """Poll the Caddy admin API until `/config/` is reachable."""
    resolved_admin_url = _resolve_admin_url(admin_url)
    deadline = time.monotonic() + timeout

    with _admin_client(resolved_admin_url) as (client, base_url):
        while True:
            try:
                response = client.get(f"{base_url}/config/")
                response.raise_for_status()
                return
            except (httpx.TransportError, httpx.HTTPStatusError):
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.1)

    raise RuntimeError(f"Caddy admin API not ready after {timeout:.1f}s: {resolved_admin_url}")


def caddy_config_update(admin_url: str, new_hostname: str) -> None:
    """Add the required CGI routes for `new_hostname`."""
    resolved_admin_url = _resolve_admin_url(admin_url)
    wait_for_caddy(resolved_admin_url)

    with _admin_client(resolved_admin_url) as (client, base_url):
        response = client.get(f"{base_url}/config/")
        response.raise_for_status()
        caddy_config: dict[str, Any] = response.json()

        routes = (
            caddy_config.get("apps", {})
            .get("http", {})
            .get("servers", {})
            .get("srv0", {})
            .get("routes")
        )
        if not isinstance(routes, list):
            raise RuntimeError("Invalid Caddy config: missing apps.http.servers.srv0.routes list")

        for route in routes:
            if not isinstance(route, dict):
                continue
            for match in route.get("match", []):
                if not isinstance(match, dict):
                    continue
                for host in match.get("host", []):
                    if not isinstance(host, str):
                        continue
                    if host == new_hostname:
                        logger.info("Route already exists for %s; skipping update", new_hostname)
                        emit(
                            CADDY_ROUTE_ADDED,
                            new_hostname,
                            phase="phase2",
                            data={"action": "already_exists"},
                        )
                        return

        new_routes = _build_subordinate_routes(new_hostname)
        routes.extend(new_routes)

        load_response = client.post(
            f"{base_url}/load",
            headers={"Content-Type": "application/json"},
            content=json.dumps(caddy_config),
        )
        if load_response.status_code != 200:
            raise RuntimeError(
                f"Caddy config load failed: {load_response.status_code}: {load_response.text}"
            )
        emit(
            CADDY_ROUTE_ADDED,
            new_hostname,
            phase="phase2",
            data={"action": "created", "total_routes": len(routes)},
        )
