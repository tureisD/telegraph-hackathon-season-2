"""Static checks for the deployment artifacts (no Docker required).

The review host has no Docker executable, so this script verifies the
properties that a build/smoke test would otherwise cover by inspection:

* production mode is the compose and image default;
* no ``THREAT_PROVIDER_AS_OF`` is forwarded in the production service;
* both Compose configurations resolve to explicit, distinct state volumes;
* the state mount is read-only for the service and a separate updater is the
  only writer in both stacks;
* the demo override uses the demo project, demo mode, demo volume and fixture
  mode for its updater, and the documented seed/serve commands use that stack;
* the updater defaults to CERT-only operational mode with a read-write
  production state mount, and no PhishTank key is baked into compose or the
  image;
* the port binds loopback and the image runs non-root with no access log;
* the demo override is explicit, separate and local-only;
* the feed-operations and 8 KiB ingress-limit documentation is linked.

Compose files are merged with PyYAML using the parts of the Compose
specification this repository relies on: service mappings merge, service
``environment`` mappings merge, service ``volumes`` merge by container target,
and a top-level ``name`` or volume ``name`` in a later file wins. The actual
resolved volume names are compared, rather than only matching source strings.

Run from the repository root::

    python -m deploy.check_static

Exit 0 means every static check passed.  It does **not** build the image or run
a container.
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

import yaml

BASE_COMPOSE = Path("deploy") / "docker-compose.yml"
DEMO_COMPOSE = Path("deploy") / "docker-compose.demo.yml"
PRODUCTION_STATE_VOLUME = "telegraph-provider-state"
DEMO_STATE_VOLUME = "telegraph-provider-demo-state"
STATE_MOUNT_TARGET = "/var/lib/telegraph"


class ComposeResolutionError(ValueError):
    """A Compose document cannot be merged or a mount cannot be resolved."""


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _active_lines(text: str) -> str:
    """Drop full-line and trailing comments for configuration assertions."""

    lines = []
    for line in text.splitlines():
        stripped = line.split("#", 1)[0].rstrip()
        if stripped:
            lines.append(stripped)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Compose resolution
# ---------------------------------------------------------------------------


def load_compose_document(path: Path) -> dict[str, Any]:
    """Load one Compose file as a mapping."""

    try:
        document = yaml.safe_load(_read(path))
    except yaml.YAMLError as exc:
        raise ComposeResolutionError(f"invalid YAML: {path.name}") from exc
    if document is None:
        return {}
    if not isinstance(document, Mapping):
        raise ComposeResolutionError(f"Compose document is not a mapping: {path.name}")
    return copy.deepcopy(dict(document))


def _mount_target(mount: Any) -> str | None:
    if isinstance(mount, str):
        parts = mount.split(":")
        if len(parts) == 1:
            return parts[0] or None
        if len(parts) in (2, 3):
            return parts[1] or None
        raise ComposeResolutionError("unsupported short volume syntax")
    if isinstance(mount, Mapping):
        target = mount.get("target")
        if isinstance(target, str) and target:
            return target
        return None
    raise ComposeResolutionError("unsupported volume entry")


def _mount_source(mount: Any) -> str | None:
    if isinstance(mount, str):
        parts = mount.split(":")
        if len(parts) == 1:
            return None
        return parts[0] or None
    if isinstance(mount, Mapping):
        source = mount.get("source")
        return source if isinstance(source, str) and source else None
    return None


def _mount_read_only(mount: Any) -> bool:
    if isinstance(mount, str):
        parts = mount.split(":")
        if len(parts) < 3:
            return False
        return "ro" in parts[2].split(",")
    if isinstance(mount, Mapping):
        return mount.get("read_only") is True
    return False


def _merge_mount_lists(base: Any, override: Any) -> list[Any]:
    """Merge service volume lists by container target, override last."""

    result: list[Any] = []
    positions: dict[str, int] = {}
    for mount in list(base or []) + list(override or []):
        target = _mount_target(mount)
        if target is None:
            result.append(copy.deepcopy(mount))
            continue
        copied = copy.deepcopy(mount)
        if target in positions:
            result[positions[target]] = copied
        else:
            positions[target] = len(result)
            result.append(copied)
    return result


def _merge_environment(base: Any, override: Any) -> dict[str, Any]:
    """Merge mapping-form service environments (the form used here)."""

    if base is None:
        merged: dict[str, Any] = {}
    elif isinstance(base, Mapping):
        merged = copy.deepcopy(dict(base))
    else:
        raise ComposeResolutionError("list-form environment is not supported")
    if override is None:
        return merged
    if not isinstance(override, Mapping):
        raise ComposeResolutionError("list-form environment is not supported")
    merged.update(copy.deepcopy(dict(override)))
    return merged


def _merge_service(base: Mapping[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(dict(base))
    for key, value in override.items():
        if key == "volumes":
            merged[key] = _merge_mount_lists(merged.get(key), value)
        elif key == "environment":
            merged[key] = _merge_environment(merged.get(key), value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def merge_compose_documents(documents: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Merge Compose documents in order with the subset of rules we use."""

    resolved: dict[str, Any] = {}
    for document in documents:
        for key, value in document.items():
            if key == "services":
                if not isinstance(value, Mapping):
                    raise ComposeResolutionError("services must be a mapping")
                services = resolved.setdefault("services", {})
                for name, service in value.items():
                    if not isinstance(service, Mapping):
                        raise ComposeResolutionError("service must be a mapping")
                    if name in services:
                        services[name] = _merge_service(services[name], service)
                    else:
                        services[name] = copy.deepcopy(dict(service))
            elif key == "volumes":
                if not isinstance(value, Mapping):
                    raise ComposeResolutionError("volumes must be a mapping")
                volumes = resolved.setdefault("volumes", {})
                for name, config in value.items():
                    if config is None:
                        config = {}
                    if not isinstance(config, Mapping):
                        raise ComposeResolutionError("volume must be a mapping")
                    if name in volumes and isinstance(volumes[name], Mapping):
                        merged = copy.deepcopy(dict(volumes[name]))
                        merged.update(copy.deepcopy(dict(config)))
                        volumes[name] = merged
                    else:
                        volumes[name] = copy.deepcopy(dict(config))
            else:
                resolved[key] = copy.deepcopy(value)
    return resolved


def resolve_compose(root: Path | None = None, *overrides: Path) -> dict[str, Any]:
    """Resolve the base Compose file plus optional override files."""

    base = Path(root) if root is not None else Path(__file__).resolve().parents[1]
    paths = [base / BASE_COMPOSE, *(base / override for override in overrides)]
    return merge_compose_documents(load_compose_document(path) for path in paths)


def production_compose(root: Path | None = None) -> dict[str, Any]:
    return resolve_compose(root)


def demo_compose(root: Path | None = None) -> dict[str, Any]:
    return resolve_compose(root, DEMO_COMPOSE)


def _service_environment(service: Mapping[str, Any]) -> dict[str, Any]:
    environment = service.get("environment")
    if environment is None:
        return {}
    if not isinstance(environment, Mapping):
        raise ComposeResolutionError("list-form environment is not supported")
    return dict(environment)


def service_state_mount(
    resolved: Mapping[str, Any],
    service_name: str,
) -> dict[str, Any]:
    """Resolve one service's state mount to its actual named volume."""

    services = resolved.get("services")
    if not isinstance(services, Mapping) or service_name not in services:
        raise ComposeResolutionError(f"service is missing: {service_name}")
    service = services[service_name]
    if not isinstance(service, Mapping):
        raise ComposeResolutionError(f"service is not a mapping: {service_name}")

    environment = _service_environment(service)
    target = environment.get("THREAT_PROVIDER_STATE_DIR", STATE_MOUNT_TARGET)
    if not isinstance(target, str) or not target:
        raise ComposeResolutionError(f"state directory is invalid: {service_name}")

    mounts = service.get("volumes") or []
    if not isinstance(mounts, list):
        raise ComposeResolutionError(f"volumes are not a list: {service_name}")
    selected = next((mount for mount in mounts if _mount_target(mount) == target), None)
    if selected is None:
        raise ComposeResolutionError(f"state mount is missing: {service_name}")

    source = _mount_source(selected)
    declared = resolved.get("volumes")
    if source is None or not isinstance(declared, Mapping) or source not in declared:
        raise ComposeResolutionError(
            f"state mount is not a declared named volume: {service_name}"
        )
    config = declared[source] or {}
    if not isinstance(config, Mapping):
        raise ComposeResolutionError(f"volume config is invalid: {source}")
    explicit_name = config.get("name")
    explicit = isinstance(explicit_name, str) and bool(explicit_name)
    if explicit:
        actual_name = str(explicit_name)
    else:
        project = resolved.get("name")
        if not isinstance(project, str) or not project:
            project = "default"
        actual_name = f"{project}_{source}"

    return {
        "service": service_name,
        "source": source,
        "name": actual_name,
        "explicit": explicit,
        "read_only": _mount_read_only(selected),
        "target": target,
    }


def service_command(service: Mapping[str, Any]) -> list[str]:
    command = service.get("command")
    if command is None:
        return []
    if isinstance(command, str):
        return command.split()
    if isinstance(command, Sequence) and not isinstance(command, (bytes, bytearray)):
        return [str(part) for part in command]
    raise ComposeResolutionError("unsupported command form")


def fenced_code_blocks(text: str) -> list[str]:
    """Return fenced code-block bodies for documented-command checks."""
    blocks: list[str] = []
    current: list[str] | None = None
    for line in text.splitlines():
        if line.strip().startswith("```"):
            if current is None:
                current = []
            else:
                blocks.append("\n".join(current))
                current = None
        elif current is not None:
            current.append(line)
    return blocks


def _mode_after(command: Sequence[str], flag: str) -> str | None:
    try:
        index = command.index(flag)
    except ValueError:
        return None
    if index + 1 >= len(command):
        return None
    return command[index + 1]


# ---------------------------------------------------------------------------
# Static checks
# ---------------------------------------------------------------------------


def check(root: Path | None = None) -> list[dict[str, Any]]:
    """Return static deployment checks with sanitized details."""

    base = Path(root) if root is not None else Path(__file__).resolve().parents[1]
    compose = _read(base / BASE_COMPOSE)
    demo = _read(base / DEMO_COMPOSE)
    dockerfile = _read(base / "deploy" / "Dockerfile")

    checks: list[dict[str, Any]] = []

    def record(name: str, passed: bool, detail: Any) -> None:
        checks.append({"name": name, "passed": bool(passed), "detail": detail})

    provider_block = compose.split("  updater:", 1)[0]
    updater_block = compose.split("  updater:", 1)[1].split("  readiness:", 1)[0]
    provider_active = _active_lines(provider_block)
    updater_active = _active_lines(updater_block)
    dockerfile_active = _active_lines(dockerfile)
    deploy_readme = _read(base / "deploy" / "README.md")
    record(
        "production_mode_default",
        "THREAT_PROVIDER_MODE: production" in provider_active,
        {"present": "THREAT_PROVIDER_MODE" in provider_active},
    )
    record(
        "explicit_state_dir",
        "THREAT_PROVIDER_STATE_DIR: /var/lib/telegraph" in provider_active,
        {"present": "THREAT_PROVIDER_STATE_DIR" in provider_active},
    )
    record(
        "no_forwarded_as_of_in_production",
        "THREAT_PROVIDER_AS_OF" not in provider_active,
        {"present": "THREAT_PROVIDER_AS_OF" in provider_active},
    )
    record(
        "service_state_read_only",
        "provider-state:/var/lib/telegraph:ro" in provider_active,
        {"present": ":ro" in provider_active},
    )
    record(
        "loopback_bind",
        '"127.0.0.1:${PROVIDER_PORT:-8000}:8000"' in provider_active,
        {"present": "127.0.0.1:" in provider_active},
    )
    record(
        "service_read_only_root",
        "read_only: true" in provider_active,
        {"present": "read_only: true" in provider_active},
    )
    record(
        "separate_updater_writer",
        'profiles: ["updater"]' in compose
        and "provider-state:/var/lib/telegraph\n" in updater_active
        and "tools.sync_feeds" in compose,
        {"present": "updater profile" in compose},
    )
    record(
        "operational_updater_default",
        all(
            token in updater_active
            for token in (
                '"--mode"',
                '"operational"',
                '"--source"',
                '"cert"',
                '"--allow-network"',
            )
        ),
        {
            "present": all(
                token in updater_active
                for token in ('"--mode"', '"operational"', '"--source"', '"cert"')
            )
        },
    )
    record(
        "updater_state_read_write",
        "provider-state:/var/lib/telegraph" in updater_active
        and "provider-state:/var/lib/telegraph:ro" not in updater_active,
        {"present": "read-write state mount" in updater_active},
    )
    record(
        "no_phishtank_key_baked",
        "TELEGRAPH_PHISHTANK_KEY:" not in updater_active
        and "phishtank.key" not in updater_active,
        {"present": "key material" in updater_active},
    )
    record(
        "feed_operations_linked",
        (base / "docs" / "feed-operations.md").is_file()
        and "docs/feed-operations.md" in deploy_readme,
        {"present": "docs/feed-operations.md" in deploy_readme},
    )
    record(
        "ingress_limit_documented",
        ("8 KiB" in deploy_readme or "8KB" in deploy_readme),
        {"present": "8 KiB" in deploy_readme},
    )
    record(
        "demo_override_explicit",
        "THREAT_PROVIDER_MODE: demo" in demo
        and 'THREAT_PROVIDER_AS_OF: "2026-11-21T12:00:00Z"' in demo,
        {"present": "demo override" in demo},
    )
    record(
        "demo_no_phishtank_key_baked",
        "TELEGRAPH_PHISHTANK_KEY:" not in demo
        and "phishtank.key" not in demo,
        {"present": "key material" in demo},
    )
    record(
        "image_production_default",
        "THREAT_PROVIDER_MODE=production" in dockerfile_active,
        {"present": "THREAT_PROVIDER_MODE=production" in dockerfile_active},
    )
    record(
        "image_no_pinned_clock",
        "THREAT_PROVIDER_AS_OF" not in dockerfile_active,
        {"present": "THREAT_PROVIDER_AS_OF" in dockerfile_active},
    )
    record(
        "image_non_root",
        "USER provider" in dockerfile_active
        and "useradd --system --uid 10001" in dockerfile_active,
        {"present": "USER provider" in dockerfile_active},
    )
    record(
        "image_access_log_disabled",
        "--no-access-log" in dockerfile_active,
        {"present": "--no-access-log" in dockerfile_active},
    )

    # Actual resolved volume identities, not source-string matches.
    resolved_error: str | None = None
    try:
        production = production_compose(base)
        demo_resolved = demo_compose(base)
        production_provider = service_state_mount(production, "provider")
        production_updater = service_state_mount(production, "updater")
        demo_provider = service_state_mount(demo_resolved, "provider")
        demo_updater = service_state_mount(demo_resolved, "updater")
    except (ComposeResolutionError, OSError) as exc:
        resolved_error = type(exc).__name__
        production_provider = production_updater = None
        demo_provider = demo_updater = None
        production = demo_resolved = {}

    def mount_names(mount: Mapping[str, Any] | None) -> Any:
        if mount is None:
            return None
        return {
            "name": mount["name"],
            "explicit": mount["explicit"],
            "read_only": mount["read_only"],
        }

    record(
        "compose_configurations_resolve",
        resolved_error is None,
        {"error": resolved_error},
    )
    record(
        "production_state_volume_explicit",
        production_provider is not None
        and production_updater is not None
        and production_provider["name"] == PRODUCTION_STATE_VOLUME
        and production_updater["name"] == PRODUCTION_STATE_VOLUME
        and production_provider["explicit"]
        and production_updater["explicit"],
        {
            "provider": mount_names(production_provider),
            "updater": mount_names(production_updater),
            "expected": PRODUCTION_STATE_VOLUME,
        },
    )
    record(
        "production_reader_writer_agree",
        production_provider is not None
        and production_updater is not None
        and production_provider["source"] == production_updater["source"]
        and production_provider["target"] == production_updater["target"]
        and production_provider["read_only"]
        and not production_updater["read_only"],
        {
            "provider": mount_names(production_provider),
            "updater": mount_names(production_updater),
        },
    )
    record(
        "demo_state_volume_explicit",
        demo_provider is not None
        and demo_updater is not None
        and demo_provider["name"] == DEMO_STATE_VOLUME
        and demo_updater["name"] == DEMO_STATE_VOLUME
        and demo_provider["explicit"]
        and demo_updater["explicit"],
        {
            "provider": mount_names(demo_provider),
            "updater": mount_names(demo_updater),
            "expected": DEMO_STATE_VOLUME,
        },
    )
    record(
        "demo_reader_writer_agree",
        demo_provider is not None
        and demo_updater is not None
        and demo_provider["source"] == demo_updater["source"]
        and demo_provider["target"] == demo_updater["target"]
        and demo_provider["read_only"]
        and not demo_updater["read_only"],
        {
            "provider": mount_names(demo_provider),
            "updater": mount_names(demo_updater),
        },
    )
    record(
        "demo_volume_distinct_from_production",
        production_provider is not None
        and production_updater is not None
        and demo_provider is not None
        and demo_updater is not None
        and production_provider["name"] != demo_provider["name"]
        and production_updater["name"] != demo_updater["name"]
        and production_provider["source"] != demo_provider["source"],
        {
            "production": (
                mount_names(production_provider) if production_provider else None
            ),
            "demo": mount_names(demo_provider) if demo_provider else None,
        },
    )
    record(
        "demo_project_name_distinct",
        isinstance(production.get("name"), str)
        and isinstance(demo_resolved.get("name"), str)
        and production["name"] != demo_resolved["name"],
        {
            "production": production.get("name"),
            "demo": demo_resolved.get("name"),
        },
    )

    production_services = production.get("services", {})
    demo_services = demo_resolved.get("services", {})
    production_updater_command = (
        service_command(production_services["updater"])
        if "updater" in production_services
        else []
    )
    demo_updater_command = (
        service_command(demo_services["updater"])
        if "updater" in demo_services
        else []
    )
    record(
        "production_updater_operational_mode",
        _mode_after(production_updater_command, "--mode") == "operational"
        and "--allow-network" in production_updater_command
        and "--fixture-dir" not in production_updater_command,
        {"command": production_updater_command},
    )
    record(
        "demo_updater_fixture_mode",
        _mode_after(demo_updater_command, "--mode") == "fixture"
        and "--fixture-dir" in demo_updater_command
        and "--allow-network" not in demo_updater_command,
        {"command": demo_updater_command},
    )
    record(
        "readiness_has_no_state_mount",
        all(
            _mount_target(mount) != STATE_MOUNT_TARGET
            for mount in (
                production_services.get("readiness", {}).get("volumes") or []
            )
        ),
        {"present": "readiness state mount" in production_services},
    )

    # Documented demo commands must use the demo stack, not the base updater.
    readme_blocks = fenced_code_blocks(deploy_readme)
    seed_blocks = [
        block
        for block in readme_blocks
        if "--profile updater" in block and "fixtures/feeds/demo" in block
    ]
    serve_blocks = [
        block
        for block in readme_blocks
        if "up -d provider" in block and "docker-compose.demo.yml" in block
    ]
    fixture_compose_blocks = [
        block
        for block in readme_blocks
        if "docker compose" in block
        and (
            "--fixture-dir" in block
            or "--mode fixture" in block
            or "fixtures/feeds/demo" in block
        )
    ]
    record(
        "demo_seed_docs_use_demo_stack",
        bool(seed_blocks)
        and all(
            "docker-compose.yml" in block and "docker-compose.demo.yml" in block
            for block in seed_blocks
        ),
        {"blocks": len(seed_blocks)},
    )
    record(
        "demo_serve_docs_use_demo_stack",
        bool(serve_blocks)
        and all("docker-compose.demo.yml" in block for block in serve_blocks),
        {"blocks": len(serve_blocks)},
    )
    record(
        "no_base_only_fixture_compose_command",
        all("docker-compose.demo.yml" in block for block in fixture_compose_blocks),
        {"blocks": len(fixture_compose_blocks)},
    )
    record(
        "volume_identities_documented",
        PRODUCTION_STATE_VOLUME in deploy_readme
        and DEMO_STATE_VOLUME in deploy_readme
        and "explicit" in deploy_readme.lower(),
        {
            "production": PRODUCTION_STATE_VOLUME in deploy_readme,
            "demo": DEMO_STATE_VOLUME in deploy_readme,
        },
    )
    record(
        "fixture_guard_documented",
        "operational_state_rejected" in deploy_readme
        and "synthetic_state_rejected" in deploy_readme,
        {
            "fixture": "operational_state_rejected" in deploy_readme,
            "operational": "synthetic_state_rejected" in deploy_readme,
        },
    )
    return checks


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m deploy.check_static",
        description=(
            "Check compose and Dockerfile deployment invariants without Docker."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the checks as JSON",
    )
    args = parser.parse_args(argv)

    checks = check()
    passed = all(item["passed"] for item in checks)
    if args.json:
        print(json.dumps({"passed": passed, "checks": checks}, indent=2, sort_keys=True))
    else:
        for item in checks:
            marker = "PASS" if item["passed"] else "FAIL"
            print(f"{marker} {item['name']}")
        print(f"static deployment check: {'passed' if passed else 'FAILED'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
