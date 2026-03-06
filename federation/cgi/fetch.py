"""CGI endpoint for federation fetch (`GET /fetch?sub=...`)."""

from __future__ import annotations

import os
from http import HTTPStatus

from federation.cgi_helper import entity_statement_response, error_response, get_query_param
from federation.entity_config import get_entity_config
from federation.jwt_helper import build_subordinate_statement, load_or_create_entity_key
from federation.subordinates import (
    get_subordinate_record,
    load_subject_jwks,
    resolve_data_dir,
    subordinate_statement_overrides,
)
from federation.telemetry.client import emit
from federation.telemetry.events import SUBORDINATE_STATEMENT_SERVED


def _build_subordinate_statement() -> str:
    issuer_id = os.environ.get("ENTITY_ID")
    if not issuer_id:
        raise ValueError("Missing ENTITY_ID")
    subject_id = get_query_param("sub")
    if not subject_id:
        raise ValueError("Missing required query parameter: sub")
    if subject_id == issuer_id:
        raise ValueError("The `sub` parameter cannot reference the issuer itself")

    data_dir = resolve_data_dir()
    if get_subordinate_record(issuer_id, subject_id, data_dir) is None:
        raise LookupError(f"Unknown subordinate: {subject_id}")

    issuer_config = get_entity_config(issuer_id)
    issuer_private_key_pem, _, issuer_kid, _ = load_or_create_entity_key(issuer_config["key_name"], data_dir)
    subject_jwks = load_subject_jwks(issuer_id, subject_id, data_dir)
    metadata_policy, constraints = subordinate_statement_overrides(issuer_id, subject_id, data_dir)
    source_endpoint = issuer_config["metadata"]["federation_entity"].get("federation_fetch_endpoint")

    signed_jwt = build_subordinate_statement(
        issuer_id=issuer_id,
        subject_id=subject_id,
        subject_jwks=subject_jwks,
        issuer_private_key_pem=issuer_private_key_pem,
        issuer_kid=issuer_kid,
        metadata_policy=metadata_policy,
        constraints=constraints,
        source_endpoint=source_endpoint,
    )
    emit(
        SUBORDINATE_STATEMENT_SERVED,
        issuer_id,
        phase="phase1",
        data={
            "issuer": issuer_id,
            "subject": subject_id,
            "has_constraints": constraints is not None,
            "has_metadata_policy": metadata_policy is not None,
        },
    )
    return signed_jwt


@entity_statement_response
def serve_subordinate_statement() -> str:
    return _build_subordinate_statement()


def main() -> None:
    try:
        signed_jwt = _build_subordinate_statement()
    except KeyError as exc:
        error_response(HTTPStatus.NOT_FOUND, "not_found", str(exc))
    except ValueError as exc:
        error_response(HTTPStatus.BAD_REQUEST, "invalid_request", str(exc))
    except LookupError as exc:
        error_response(HTTPStatus.NOT_FOUND, "not_found", str(exc))
    else:
        print(f"Status: {HTTPStatus.OK.value} {HTTPStatus.OK.phrase}")
        print("Content-Type: application/entity-statement+jwt")
        print()
        print(signed_jwt)


if __name__ == "__main__":
    main()

