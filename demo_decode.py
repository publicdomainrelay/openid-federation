"""Decode and pretty-print a JWT from stdin or argument. No signature verification."""

from __future__ import annotations

import base64
import json
import sys


def _decode_segment(segment: str) -> dict:
    padding = "=" * ((4 - len(segment) % 4) % 4)
    return json.loads(base64.urlsafe_b64decode(segment + padding))


def decode_jwt_payload(token: str) -> dict:
    return _decode_segment(token.split(".")[1])


if __name__ == "__main__":
    token = sys.argv[1] if len(sys.argv) > 1 else sys.stdin.read().strip()
    header = _decode_segment(token.split(".")[0])
    payload = decode_jwt_payload(token)
    print("=== JWT Header ===")
    print(json.dumps(header, indent=2))
    print("\n=== JWT Payload ===")
    print(json.dumps(payload, indent=2))
