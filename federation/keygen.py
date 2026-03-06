"""CLI to generate and persist federation entity signing keys."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from federation.jwt_helper import (
    generate_rsa_private_key,
    get_kid_thumbprint,
    get_public_jwk_dict,
    key_path,
    save_private_key_pem,
)
from federation.telemetry.client import emit
from federation.telemetry.events import KEY_GENERATED


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate OpenID Federation entity key material.")
    parser.add_argument("--entity", required=True, help="Entity name used for the PEM filename")
    parser.add_argument("--data-dir", required=True, help="Directory where PEM files are stored")
    args = parser.parse_args()

    pem_path = key_path(args.data_dir, args.entity)
    was_created = False
    if pem_path.exists():
        print("Key already exists")
    else:
        pem_path.parent.mkdir(parents=True, exist_ok=True)
        key = generate_rsa_private_key()
        save_private_key_pem(key, pem_path)
        was_created = True

        public_jwk = get_public_jwk_dict(key)
        kid = get_kid_thumbprint(key)
        print(json.dumps({"public_jwk": public_jwk, "kid": kid}, indent=2))

    emit(
        KEY_GENERATED,
        args.entity,
        phase="startup",
        data={"data_dir": str(args.data_dir), "created": was_created},
    )


if __name__ == "__main__":
    main()

