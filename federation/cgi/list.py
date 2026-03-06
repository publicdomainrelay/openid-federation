"""CGI endpoint for federation list (`GET /list`)."""

from __future__ import annotations

import os
from http import HTTPStatus

from federation.cgi_helper import error_response, get_query_param, json_response
from federation.subordinates import get_subordinate_record, list_subordinates, resolve_data_dir


@json_response
def serve_subordinate_list() -> list[str]:
    issuer_id = os.environ.get("ENTITY_ID")
    if not issuer_id:
        raise ValueError("Missing ENTITY_ID")

    data_dir = resolve_data_dir()
    entity_type_filter = get_query_param("entity_type")
    candidates = list_subordinates(issuer_id, data_dir)
    if not entity_type_filter:
        return candidates

    filtered: list[str] = []
    for subject in candidates:
        record = get_subordinate_record(issuer_id, subject, data_dir) or {}
        entity_types = record.get("entity_types", [])
        if entity_type_filter in entity_types:
            filtered.append(subject)
    return filtered


def main() -> None:
    try:
        serve_subordinate_list()
    except ValueError as exc:
        error_response(HTTPStatus.BAD_REQUEST, "invalid_request", str(exc))


if __name__ == "__main__":
    main()

