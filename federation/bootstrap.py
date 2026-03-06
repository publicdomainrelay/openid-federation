"""Bootstrap federation entities from a configuration file.

Reads federation.json and writes:
- Per-entity config files to {data_dir}/entities/{hostname}.json
- RSA signing keys to {data_dir}/{key_name}.pem
- Subordinate registry to {data_dir}/subordinates.json
- Caddyfile to the specified output path
"""

from __future__ import annotations

import argparse
import json
import os
from copy import deepcopy
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from federation.jwt_helper import generate_rsa_private_key, key_path, save_private_key_pem


def load_federation_config(config_path: str | Path) -> dict[str, Any]:
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Federation config not found: {path}")
    return json.loads(path.read_text())


def _hostname_from_entity_id(entity_id: str) -> str:
    hostname = urlparse(entity_id).hostname
    if not hostname:
        raise ValueError(f"Invalid entity identifier: {entity_id}")
    return hostname


def _build_entity_config(entity_id: str, raw: dict[str, Any]) -> dict[str, Any]:
    """Build the full runtime entity config from the bootstrap definition."""
    config: dict[str, Any] = {
        "entity_id": entity_id,
        "key_name": raw["key_name"],
    }

    if "authority_hints" in raw:
        config["authority_hints"] = raw["authority_hints"]

    metadata = deepcopy(raw.get("metadata", {}))
    fed_meta = metadata.setdefault("federation_entity", {})
    if "federation_fetch_endpoint" not in fed_meta:
        fed_meta["federation_fetch_endpoint"] = f"{entity_id}/fetch"
    if "federation_list_endpoint" not in fed_meta:
        fed_meta["federation_list_endpoint"] = f"{entity_id}/list"
    config["metadata"] = metadata

    if "subordinate_statement_defaults" in raw:
        config["subordinate_statement_defaults"] = raw["subordinate_statement_defaults"]

    return config


def write_entity_configs(
    entities: dict[str, dict[str, Any]],
    data_dir: Path,
) -> None:
    entities_dir = data_dir / "entities"
    entities_dir.mkdir(parents=True, exist_ok=True)
    for entity_id, raw in entities.items():
        hostname = _hostname_from_entity_id(entity_id)
        config = _build_entity_config(entity_id, raw)
        config_path = entities_dir / f"{hostname}.json"
        config_path.write_text(json.dumps(config, indent=2, sort_keys=True))


def generate_keys(
    entities: dict[str, dict[str, Any]],
    data_dir: Path,
) -> None:
    for raw in entities.values():
        key_name = raw["key_name"]
        pem_path = key_path(data_dir, key_name)
        if pem_path.exists():
            continue
        pem_path.parent.mkdir(parents=True, exist_ok=True)
        key = generate_rsa_private_key()
        save_private_key_pem(key, pem_path)


def write_subordinates(
    entities: dict[str, dict[str, Any]],
    subordinates_config: dict[str, list[str]],
    data_dir: Path,
) -> None:
    registry: dict[str, dict[str, Any]] = {}
    for entity_id in entities:
        registry.setdefault(entity_id, {})

    for issuer_id, subject_ids in subordinates_config.items():
        issuer_subs = registry.setdefault(issuer_id, {})
        issuer_raw = entities.get(issuer_id, {})
        for subject_id in subject_ids:
            subject_raw = entities.get(subject_id, {})
            entry: dict[str, Any] = {}
            if "key_name" in subject_raw:
                entry["key_name"] = subject_raw["key_name"]
            issuer_subs[subject_id] = entry

    path = data_dir / "subordinates.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(registry, indent=2, sort_keys=True))


def generate_caddyfile(
    entities: dict[str, dict[str, Any]],
    base_domain: str,
    python_cmd: str = "python",
) -> str:
    lines = [
        "{",
        "    order cgi before respond",
        "    admin 0.0.0.0:2019",
        "    auto_https off",
        "    log default {",
        "        level debug",
        "    }",
        "}",
        "",
    ]

    for entity_id in sorted(entities):
        hostname = _hostname_from_entity_id(entity_id)
        lines.extend(_entity_caddy_block(hostname, entity_id, python_cmd))
        lines.append("")

    lines.extend([
        f"http://api.{base_domain} {{",
        "    @provision {",
        "        path /provision",
        "        method POST",
        "    }",
        "    handle @provision {",
        f"        cgi * {{env.PYTHON}} -um federation.cgi.api.provision {{",
        "            pass_env VIRTUAL_ENV DATABASE_URI OPA_URL CADDY_ADMIN_URL TELEMETRY_URL",
        "        }",
        "    }",
        "}",
        "",
        f"http://demo-ui.{base_domain} {{",
        "    reverse_proxy telemetry:8080",
        "}",
        "",
    ])

    lines.extend(_template_caddy_block(base_domain, python_cmd))
    lines.append("")

    return "\n".join(lines) + "\n"


def _entity_caddy_block(hostname: str, entity_id: str, python_cmd: str) -> list[str]:
    return [
        f"http://{hostname} {{",
        "    @entity_config {",
        "        path /.well-known/openid-federation",
        "        method GET",
        "    }",
        "    handle @entity_config {",
        f"        cgi * {{env.PYTHON}} -um federation.cgi.well_known.openid_federation {{",
        "            pass_env VIRTUAL_ENV DATABASE_URI TELEMETRY_URL",
        f"            env ENTITY_ID={entity_id}",
        "        }",
        "    }",
        "",
        "    @fetch {",
        "        path /fetch",
        "        method GET",
        "    }",
        "    handle @fetch {",
        f"        cgi * {{env.PYTHON}} -um federation.cgi.fetch {{",
        "            pass_env VIRTUAL_ENV DATABASE_URI TELEMETRY_URL",
        f"            env ENTITY_ID={entity_id}",
        "        }",
        "    }",
        "",
        "    @list {",
        "        path /list",
        "        method GET",
        "    }",
        "    handle @list {",
        f"        cgi * {{env.PYTHON}} -um federation.cgi.list {{",
        "            pass_env VIRTUAL_ENV DATABASE_URI TELEMETRY_URL",
        f"            env ENTITY_ID={entity_id}",
        "        }",
        "    }",
        "}",
    ]


def _template_caddy_block(base_domain: str, python_cmd: str) -> list[str]:
    template_host = f"__TEMPLATE__.{base_domain}"
    template_entity = f"https://{template_host}"
    return [
        f"http://{template_host} {{",
        "    @entity_config {",
        "        path /.well-known/openid-federation",
        "        method GET",
        "    }",
        "    handle @entity_config {",
        f"        cgi * {{env.PYTHON}} -um federation.cgi.well_known.openid_federation {{",
        "            pass_env VIRTUAL_ENV DATABASE_URI TELEMETRY_URL",
        f"            env ENTITY_ID={template_entity}",
        "        }",
        "    }",
        "",
        "    @artifacts {",
        "        path /artifacts",
        "        method POST",
        "    }",
        "    handle @artifacts {",
        f"        cgi * {{env.PYTHON}} -um federation.cgi.registry.push {{",
        "            pass_env VIRTUAL_ENV DATABASE_URI OPA_URL TELEMETRY_URL",
        f"            env ENTITY_ID={template_entity}",
        "        }",
        "    }",
        "",
        "    @fetch {",
        "        path /fetch",
        "        method GET",
        "    }",
        "    handle @fetch {",
        f"        cgi * {{env.PYTHON}} -um federation.cgi.fetch {{",
        "            pass_env VIRTUAL_ENV DATABASE_URI TELEMETRY_URL",
        f"            env ENTITY_ID={template_entity}",
        "        }",
        "    }",
        "",
        "    @list {",
        "        path /list",
        "        method GET",
        "    }",
        "    handle @list {",
        f"        cgi * {{env.PYTHON}} -um federation.cgi.list {{",
        "            pass_env VIRTUAL_ENV DATABASE_URI TELEMETRY_URL",
        f"            env ENTITY_ID={template_entity}",
        "        }",
        "    }",
        "}",
    ]


def bootstrap(config_path: str | Path, data_dir: str | Path, caddyfile_path: str | Path | None = None) -> None:
    config = load_federation_config(config_path)
    data = Path(data_dir)
    data.mkdir(parents=True, exist_ok=True)

    entities = config["entities"]
    base_domain = config.get("base_domain", "federation.chadig.com")

    write_entity_configs(entities, data)
    generate_keys(entities, data)
    write_subordinates(entities, config.get("subordinates", {}), data)

    if caddyfile_path:
        caddyfile = generate_caddyfile(entities, base_domain)
        Path(caddyfile_path).write_text(caddyfile)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Bootstrap federation entities from config.")
    parser.add_argument("--config", required=True, help="Path to federation.json config file")
    parser.add_argument("--data-dir", required=True, help="Directory for runtime data (keys, configs, registry)")
    parser.add_argument("--caddyfile", default=None, help="Path to write the generated Caddyfile")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    bootstrap(args.config, args.data_dir, args.caddyfile)


if __name__ == "__main__":
    main()
