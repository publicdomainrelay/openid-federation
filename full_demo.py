#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Run the full public OpenID Federation demo with remote Caddy + SSH tunnel."""

from __future__ import annotations

import argparse
import atexit
import os
import platform
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent

BLUE = "\033[1;34m"
GREEN = "\033[1;32m"
RED = "\033[1;31m"
YELLOW = "\033[1;33m"
RESET = "\033[0m"


def info(message: str) -> None:
    print(f"{BLUE}> {message}{RESET}")


def ok(message: str) -> None:
    print(f"{GREEN}[PASS] {message}{RESET}")


def fail(message: str) -> None:
    print(f"{RED}[FAIL] {message}{RESET}", file=sys.stderr)
    raise RuntimeError(message)


def header(message: str) -> None:
    print(f"\n{YELLOW}=== {message} ==={RESET}\n")


def run(
    args: list[str],
    *,
    check: bool = True,
    capture_output: bool = False,
    text: bool = True,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=PROJECT_ROOT,
        check=check,
        capture_output=capture_output,
        text=text,
        input=input_text,
    )


class RuntimeState:
    def __init__(self) -> None:
        self.compose_started = False
        self.tunnel_open = False
        self.tunnel_socket: Path | None = None


STATE = RuntimeState()


def cleanup(remote: str) -> None:
    if STATE.tunnel_open and STATE.tunnel_socket is not None:
        info("Closing SSH tunnel...")
        run(
            ["ssh", "-S", str(STATE.tunnel_socket), "-O", "exit", remote],
            check=False,
            capture_output=True,
        )
        STATE.tunnel_open = False
        ok("SSH tunnel closed")
    if STATE.compose_started:
        info("Stopping Docker Compose stack...")
        run(["docker", "compose", "down", "-v"], check=False)
        STATE.compose_started = False
        ok("Docker Compose stack stopped")


def require_prerequisites() -> None:
    header("Step 1: Verify local prerequisites")
    for cmd in ("docker", "ssh", "curl"):
        if not shutil.which(cmd):
            fail(f"Missing required command: {cmd}")
        ok(f"Found command: {cmd}")
    run(["docker", "compose", "version"], capture_output=True)
    ok("Docker Compose plugin is available")


def verify_passwordless_ssh(remote: str) -> None:
    header("Step 2: Verify passwordless SSH")
    run(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            remote,
            "true",
        ],
        capture_output=True,
    )
    ok(f"Passwordless SSH works for {remote}")


def ensure_remote_caddy(remote: str) -> None:
    header("Step 3: Ensure remote Caddy is installed")
    script = """
set -euo pipefail
if command -v caddy >/dev/null 2>&1; then
  exit 0
fi
if ! command -v apt-get >/dev/null 2>&1; then
  echo "apt-get not found; cannot auto-install Caddy" >&2
  exit 1
fi
sudo apt-get update
sudo apt-get install -y debian-keyring debian-archive-keyring apt-transport-https curl
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | sudo tee /etc/apt/sources.list.d/caddy-stable.list >/dev/null
sudo apt-get update
sudo apt-get install -y caddy
"""
    run(["ssh", remote, "bash", "-s"], input_text=script)
    ok("Remote Caddy is installed")


def parse_hostnames() -> list[str]:
    caddyfile = (PROJECT_ROOT / "Caddyfile").read_text(encoding="utf-8")
    compose = (PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8")

    hosts: set[str] = set()

    for line in caddyfile.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("{"):
            continue
        if stripped.endswith("{"):
            site = stripped[:-1].strip()
            if "," in site:
                labels = [part.strip() for part in site.split(",")]
            else:
                labels = [site]
            for label in labels:
                label = re.sub(r"^https?://", "", label)
                if re.fullmatch(r"[a-z0-9.-]+\.federation\.chadig\.com", label) and "__" not in label:
                    hosts.add(label)

    for match in re.findall(r"[a-z0-9.-]+\.federation\.chadig\.com", compose):
        if "__" not in match:
            hosts.add(match)

    if not hosts:
        fail("No federation hostnames discovered from Caddyfile/docker-compose.yml")
    return sorted(hosts)


def build_remote_caddyfile(hosts: list[str]) -> str:
    host_list = ", ".join(hosts)
    return (
        f"{host_list} {{\n"
        "    reverse_proxy localhost:9000\n"
        "}\n"
    )


def write_and_reload_remote_caddy(remote: str, hosts: list[str]) -> None:
    header("Step 4-5: Configure and reload remote Caddy")
    cfg = build_remote_caddyfile(hosts)
    remote_tmp = "/tmp/full-demo-Caddyfile"
    run(["ssh", remote, f"cat > {shlex.quote(remote_tmp)}"], input_text=cfg)
    run(
        [
            "ssh",
            remote,
            f"sudo mv {shlex.quote(remote_tmp)} /etc/caddy/Caddyfile && "
            "sudo caddy validate --config /etc/caddy/Caddyfile && "
            "(sudo systemctl reload caddy || sudo systemctl restart caddy)",
        ]
    )
    ok(f"Remote Caddy configured for {len(hosts)} hostnames")


def compose_up() -> None:
    header("Step 6: Build and start local Docker Compose stack")
    run(["docker", "compose", "down", "-v"], check=False)
    run(["docker", "compose", "up", "-d", "--build"])
    STATE.compose_started = True
    ok("Local stack started")


def wait_for_readiness(timeout_seconds: int = 120) -> None:
    header("Step 7: Wait for local readiness")
    deadline = time.monotonic() + timeout_seconds
    federation_ready = False
    telemetry_ready = False

    while time.monotonic() < deadline:
        if not federation_ready:
            proc = run(
                ["curl", "-sf", "http://127.0.0.1:2019/config/"],
                check=False,
                capture_output=True,
            )
            federation_ready = proc.returncode == 0
        if not telemetry_ready:
            proc = run(
                ["curl", "-sf", "http://127.0.0.1:8080/events/history"],
                check=False,
                capture_output=True,
            )
            telemetry_ready = proc.returncode == 0
        if federation_ready and telemetry_ready:
            ok("Federation Caddy and telemetry server are ready")
            return
        time.sleep(1)

    fail("Timed out waiting for local federation/telemetry readiness")


def open_tunnel(remote: str) -> None:
    header("Step 8: Establish SSH remote port-forward tunnel")
    socket_path = Path(tempfile.gettempdir()) / f"full-demo-{os.getpid()}.sock"
    run(
        [
            "ssh",
            "-MNf",
            "-S",
            str(socket_path),
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "ServerAliveInterval=30",
            "-o",
            "ServerAliveCountMax=3",
            "-R",
            "9000:localhost:9000",
            remote,
        ]
    )
    STATE.tunnel_open = True
    STATE.tunnel_socket = socket_path
    ok("SSH tunnel established")


def open_dashboard(url: str) -> None:
    header("Step 9: Open web UI dashboard")
    system = platform.system().lower()
    if system == "darwin":
        run(["open", url], check=False)
    elif system == "linux":
        run(["xdg-open", url], check=False)
    elif system == "windows":
        run(["cmd", "/c", "start", "", url], check=False)
    else:
        info(f"Unsupported OS for auto-open; open this URL manually: {url}")
    ok(f"Dashboard URL: {url}")


def run_demo_inside_container() -> None:
    header("Step 10: Run demo flow inside federation container")
    demo_script = (PROJECT_ROOT / "demo.py").read_text(encoding="utf-8")
    run(
        [
            "docker", "compose", "exec", "-T", "federation",
            "/opt/venv/bin/python", "-", "--inside-container",
        ],
        input_text=demo_script,
    )
    ok("Demo flow completed")


def hold_until_interrupt() -> None:
    header("Step 11: Hold open for exploration")
    info("Tunnel and stack are running. Press Ctrl+C to exit and clean up.")
    while True:
        time.sleep(1)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the full remote OpenID Federation demo")
    parser.add_argument(
        "--remote",
        default=os.environ.get("FEDERATION_REMOTE_HOST", "federation.chadig.com"),
        help="SSH target for remote Caddy host (default: federation.chadig.com or $FEDERATION_REMOTE_HOST)",
    )
    parser.add_argument(
        "--dashboard-url",
        default="https://demo-ui.federation.chadig.com",
        help="Dashboard URL to open in browser",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()

    def _signal_handler(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)
    atexit.register(cleanup, args.remote)

    try:
        require_prerequisites()
        verify_passwordless_ssh(args.remote)
        ensure_remote_caddy(args.remote)
        hosts = parse_hostnames()
        write_and_reload_remote_caddy(args.remote, hosts)
        compose_up()
        wait_for_readiness()
        open_tunnel(args.remote)
        open_dashboard(args.dashboard_url)
        run_demo_inside_container()
        hold_until_interrupt()
    except KeyboardInterrupt:
        info("Interrupted by user")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"{RED}Error: {exc}{RESET}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
