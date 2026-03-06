#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["httpx"]
# ///
"""OpenID Federation demo — validates all phases of the federation POC.

Can run in two modes:
  1. Standalone (default): manages docker compose lifecycle, talks to services
     through published ports, and shells into the container for client actions.
  2. Inside-container (--inside-container): called by full_demo.py within the
     federation container where key material and the federation package are
     available directly.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import time
from urllib.parse import quote

import httpx

BLUE = "\033[1;34m"
GREEN = "\033[1;32m"
RED = "\033[1;31m"
YELLOW = "\033[1;33m"
RESET = "\033[0m"


def info(msg: str) -> None:
    print(f"{BLUE}> {msg}{RESET}")


def ok(msg: str) -> None:
    print(f"{GREEN}[PASS] {msg}{RESET}")


def fail(msg: str) -> None:
    print(f"{RED}[FAIL] {msg}{RESET}", file=sys.stderr)
    raise RuntimeError(msg)


def header(msg: str) -> None:
    print(f"\n{YELLOW}=== {msg} ==={RESET}\n")


# ---------------------------------------------------------------------------
# JWT helpers (no signature verification, decode-only)
# ---------------------------------------------------------------------------

def _decode_jwt_segment(segment: str) -> dict:
    padding = "=" * ((4 - len(segment) % 4) % 4)
    return json.loads(base64.urlsafe_b64decode(segment + padding))


def decode_jwt(token: str) -> tuple[dict, dict]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("Token is not a valid 3-part JWT")
    return _decode_jwt_segment(parts[0]), _decode_jwt_segment(parts[1])


def print_jwt(token: str) -> None:
    hdr, payload = decode_jwt(token)
    print("=== JWT Header ===")
    print(json.dumps(hdr, indent=2))
    print("\n=== JWT Payload ===")
    print(json.dumps(payload, indent=2))


# ---------------------------------------------------------------------------
# Assertion helpers
# ---------------------------------------------------------------------------

def assert_jwt(token: str, expr: str, message: str) -> None:
    _, data = decode_jwt(token)
    if not eval(expr, {"__builtins__": {}}, {"data": data}):  # noqa: S307
        fail(message)
    ok(message)


def assert_json(body: str, expr: str, message: str) -> None:
    data = json.loads(body)
    if not eval(expr, {"__builtins__": {"len": len}}, {"data": data}):  # noqa: S307
        fail(message)
    ok(message)


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def get(
    base_url: str,
    path: str,
    *,
    host: str | None = None,
    params: dict[str, str] | None = None,
) -> httpx.Response:
    url = f"{base_url.rstrip('/')}{path}"
    headers = {"Host": host} if host else {}
    return httpx.get(url, headers=headers, params=params, timeout=10.0)


def post(
    base_url: str,
    path: str,
    *,
    host: str | None = None,
    content: str | None = None,
    json_body: dict | None = None,
    extra_headers: dict[str, str] | None = None,
) -> httpx.Response:
    url = f"{base_url.rstrip('/')}{path}"
    headers: dict[str, str] = {}
    if host:
        headers["Host"] = host
    if extra_headers:
        headers.update(extra_headers)
    return httpx.post(url, headers=headers, content=content, json=json_body, timeout=10.0)


# ---------------------------------------------------------------------------
# Subprocess helpers
# ---------------------------------------------------------------------------

def run(
    args: list[str],
    *,
    check: bool = True,
    capture: bool = False,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, check=check, capture_output=capture, text=True)


def compose_exec(cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run(["docker", "compose", "exec", "-T", "federation"] + cmd, check=check)


# ---------------------------------------------------------------------------
# Demo phases
# ---------------------------------------------------------------------------

def phase0(demo_host: str, compose: str) -> None:
    header("PHASE 0: Starting the federation stack")
    run(compose.split() + ["up", "-d", "--build"])

    info("Waiting for Caddy admin API...")
    for i in range(1, 31):
        try:
            r = httpx.get(f"http://{demo_host}:2019/config/", timeout=2.0)
            if r.status_code == 200:
                ok("Caddy admin API is ready")
                break
        except httpx.TransportError:
            pass
        if i == 30:
            fail("Caddy admin API did not become ready in time")
        time.sleep(1)


BASE_DOMAIN = "federation.chadig.com"


def phase1(demo_url: str) -> None:
    header("PHASE 1: Static Federation Entities")

    info("Fetching Trust Anchor Entity Configuration...")
    ta_config = get(demo_url, "/.well-known/openid-federation",
                    host=f"trust-anchor-1.{BASE_DOMAIN}").text.strip()
    print_jwt(ta_config)
    assert_jwt(ta_config,
               'data.get("iss") == data.get("sub") == "https://trust-anchor-1.federation.chadig.com"',
               "Trust Anchor is self-signed (iss == sub)")
    assert_jwt(ta_config, '"authority_hints" not in data',
               "Trust Anchor has no authority_hints")
    assert_jwt(ta_config,
               '"federation_fetch_endpoint" in data["metadata"]["federation_entity"] '
               'and "federation_list_endpoint" in data["metadata"]["federation_entity"]',
               "Trust Anchor metadata includes fetch/list endpoints")

    info("Fetching Alice and Bob Entity Configurations...")
    alice_config = get(demo_url, "/.well-known/openid-federation",
                       host=f"alice.{BASE_DOMAIN}").text.strip()
    bob_config = get(demo_url, "/.well-known/openid-federation",
                     host=f"bob.{BASE_DOMAIN}").text.strip()
    assert_jwt(alice_config,
               'data.get("authority_hints") == ["https://trust-anchor-1.federation.chadig.com"]',
               "Alice authority_hints points to Trust Anchor")
    assert_jwt(bob_config,
               'data.get("authority_hints") == ["https://trust-anchor-1.federation.chadig.com"]',
               "Bob authority_hints points to Trust Anchor")

    info("Listing Trust Anchor subordinates...")
    ta_subs = get(demo_url, "/list", host=f"trust-anchor-1.{BASE_DOMAIN}").text
    print(ta_subs)
    assert_json(ta_subs,
                '"https://alice.federation.chadig.com" in data '
                'and "https://bob.federation.chadig.com" in data',
                "Trust Anchor subordinate list includes Alice and Bob")

    info("Fetching subordinate statements TA -> Alice and TA -> Bob...")
    for entity in ("alice", "bob"):
        get(demo_url, "/fetch",
            host=f"trust-anchor-1.{BASE_DOMAIN}",
            params={"sub": f"https://{entity}.{BASE_DOMAIN}"})
    ok("TA subordinate statements are accessible")

    info("Verifying Alice has no subordinates yet...")
    alice_subs = get(demo_url, "/list", host=f"alice.{BASE_DOMAIN}").text
    print(alice_subs)
    assert_json(alice_subs, "len(data) == 0",
                "Alice subordinate list is empty before provisioning")

    info("Verifying fetch for unknown subordinate returns not_found...")
    r = get(demo_url, "/fetch",
            host=f"alice.{BASE_DOMAIN}",
            params={"sub": f"https://nobody.{BASE_DOMAIN}"})
    print(r.text)
    if r.status_code < 400:
        fail("Unknown subordinate fetch must return an error status")
    assert_json(r.text, 'data.get("error") == "not_found"',
                "Unknown subordinate returns not_found")


def _run_client(
    args: list[str],
    *,
    inside_container: bool,
    python_bin: str,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    if inside_container:
        return run([python_bin, "-um", "federation.client"] + args, check=check)
    return compose_exec([python_bin, "-um", "federation.client"] + args, check=check)


def phase2(
    demo_url: str,
    *,
    inside_container: bool,
    python_bin: str,
) -> None:
    header("PHASE 2: Dynamic Leaf Provisioning")

    info(f"Provisioning registry.alice.{BASE_DOMAIN}...")
    _run_client([
        "--action", "provision",
        "--requester", f"https://alice.{BASE_DOMAIN}",
        "--leaf-hostname", "registry.alice",
        "--entity-types", "federation_entity,oauth_resource",
        "--data-dir", "/data",
        "--api-url", "http://localhost",
        "--api-host", f"api.{BASE_DOMAIN}",
        "--federation-url", "http://localhost",
    ], inside_container=inside_container, python_bin=python_bin)
    ok("Registry leaf provisioned under Alice")

    info(f"Provisioning builders.bob.{BASE_DOMAIN}...")
    _run_client([
        "--action", "provision",
        "--requester", f"https://bob.{BASE_DOMAIN}",
        "--leaf-hostname", "builders.bob",
        "--entity-types", "federation_entity,openid_relying_party",
        "--data-dir", "/data",
        "--api-url", "http://localhost",
        "--api-host", f"api.{BASE_DOMAIN}",
        "--federation-url", "http://localhost",
    ], inside_container=inside_container, python_bin=python_bin)
    ok("Builder leaf provisioned under Bob")

    info("Verifying provisioned leaves serve Entity Configurations...")
    reg_config = get(demo_url, "/.well-known/openid-federation",
                     host=f"registry.alice.{BASE_DOMAIN}").text.strip()
    build_config = get(demo_url, "/.well-known/openid-federation",
                       host=f"builders.bob.{BASE_DOMAIN}").text.strip()
    assert_jwt(reg_config,
               '"oauth_resource" in data.get("metadata", {})',
               "registry.alice metadata contains oauth_resource")
    assert_jwt(build_config,
               '"openid_relying_party" in data.get("metadata", {})',
               "builders.bob metadata contains openid_relying_party")

    info("Verifying Alice now lists registry as subordinate...")
    alice_subs = get(demo_url, "/list", host=f"alice.{BASE_DOMAIN}").text
    print(alice_subs)
    assert_json(alice_subs,
                '"https://registry.alice.federation.chadig.com" in data',
                "Alice subordinate list includes registry.alice after provisioning")


def phase3(
    *,
    inside_container: bool,
    python_bin: str,
) -> None:
    header("PHASE 3: Cross-Organizational Authentication")
    info("Builder pushes artifact to Registry using trust-chain-based JWT...")
    _run_client([
        "--action", "push",
        "--builder", f"https://builders.bob.{BASE_DOMAIN}",
        "--registry", f"https://registry.alice.{BASE_DOMAIN}",
        "--data-dir", "/data",
        "--artifact", "my-package",
        "--version", "1.0.0",
        "--registry-url", "http://localhost",
        "--registry-host", f"registry.alice.{BASE_DOMAIN}",
        "--federation-url", "http://localhost",
    ], inside_container=inside_container, python_bin=python_bin)
    ok("Cross-organizational artifact push succeeded")


def phase4(
    *,
    inside_container: bool,
    python_bin: str,
) -> None:
    header("PHASE 4: Negative Tests")
    info("Attempting push from Alice's entity to Alice's registry (should be denied by OPA)...")
    result = _run_client([
        "--action", "push",
        "--builder", f"https://registry.alice.{BASE_DOMAIN}",
        "--registry", f"https://registry.alice.{BASE_DOMAIN}",
        "--data-dir", "/data",
        "--artifact", "blocked-package",
        "--version", "1.0.0",
        "--registry-url", "http://localhost",
        "--registry-host", f"registry.alice.{BASE_DOMAIN}",
        "--federation-url", "http://localhost",
    ], inside_container=inside_container, python_bin=python_bin, check=False)
    if result.returncode == 0:
        fail("Negative test failed: request should have been denied")
    ok("Access correctly denied for wrong organization")


def phase5(compose: str) -> None:
    header("PHASE 5: Cleanup")
    run(compose.split() + ["down", "-v"], check=False)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="OpenID Federation demo runner")
    p.add_argument("--demo-host", default=os.environ.get("DEMO_HOST", "localhost"),
                   help="Host for HTTP requests (default: localhost)")
    p.add_argument("--python-bin", default=os.environ.get("PYTHON_BIN", "/opt/venv/bin/python"),
                   help="Python binary path inside the federation container")
    p.add_argument("--compose", default=os.environ.get("COMPOSE", "docker compose"),
                   help="Docker compose command")
    p.add_argument("--inside-container", action="store_true",
                   help="Run inside the federation container (skip compose lifecycle)")
    return p


def main() -> int:
    args = build_parser().parse_args()
    demo_url = f"http://{args.demo_host}"
    stack_up = False

    try:
        if not args.inside_container:
            phase0(args.demo_host, args.compose)
            stack_up = True

        phase1(demo_url)
        phase2(demo_url, inside_container=args.inside_container, python_bin=args.python_bin)
        phase3(inside_container=args.inside_container, python_bin=args.python_bin)
        phase4(inside_container=args.inside_container, python_bin=args.python_bin)

        if not args.inside_container:
            phase5(args.compose)
            stack_up = False

        ok("All phases passed. Federation POC validated end-to-end.")
        return 0
    except RuntimeError as exc:
        print(f"{RED}Error: {exc}{RESET}", file=sys.stderr)
        return 1
    finally:
        if stack_up:
            phase5(args.compose)


if __name__ == "__main__":
    raise SystemExit(main())
