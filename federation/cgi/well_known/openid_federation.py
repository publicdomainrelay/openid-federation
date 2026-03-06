"""CGI endpoint for `/.well-known/openid-federation`."""

from __future__ import annotations

import os
from http import HTTPStatus

from federation.cgi_helper import entity_statement_response, error_response
from federation.entity_config import get_entity_config
from federation.jwt_helper import build_entity_configuration, load_or_create_entity_key
from federation.subordinates import resolve_data_dir


@entity_statement_response
def serve_entity_configuration() -> str:
    entity_id = os.environ.get("ENTITY_ID")
    if not entity_id:
        raise ValueError("Missing ENTITY_ID")
    config = get_entity_config(entity_id)
    data_dir = resolve_data_dir()
    private_key_pem, public_jwk, kid, _ = load_or_create_entity_key(config["key_name"], data_dir)
    return build_entity_configuration(
        entity_id=config["entity_id"],
        private_key_pem=private_key_pem,
        kid=kid,
        public_jwk=public_jwk,
        metadata=config["metadata"],
        authority_hints=config.get("authority_hints"),
    )


def main() -> None:
    try:
        serve_entity_configuration()
    except KeyError as exc:
        error_response(HTTPStatus.NOT_FOUND, "not_found", str(exc))


if __name__ == "__main__":
    main()

