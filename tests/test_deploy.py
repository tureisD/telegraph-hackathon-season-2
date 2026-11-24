"""Deployment-configuration acceptance tests for repair card H.

These tests need no Docker. They merge the Compose files with PyYAML, compare
the actual resolved provider/updater volume identities, and exercise the
fixture publisher against an operational pointer using an injected fake vendor
transport and a controlled fixture clock.
"""

from __future__ import annotations

import dataclasses
import json
import re
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from deploy import check_static
from threat_provider import feeds
from threat_provider.store import GenerationStore, SnapshotError
from tools.sync_feeds import FeedSyncError, main, sync_from_fixtures, sync_operational

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_FIXTURE_DIR = REPO_ROOT / "fixtures" / "feeds" / "demo"
DEPLOY_README = REPO_ROOT / "deploy" / "README.md"
NOW = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
PINNED_DEMO_CLOCK = "2026-11-21T12:00:00Z"
FIXTURE_GUARD_CATEGORY = "operational_state_rejected"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def read_pointer(state_dir: Path) -> dict[str, Any]:
    return json.loads((state_dir / "current.json").read_text(encoding="utf-8"))


def readiness_at(state_dir: Path, at: datetime):
    return GenerationStore(state_dir, clock=lambda: at).readiness()


class _FakeResponse:
    def __init__(
        self,
        body: bytes,
        *,
        content_type: str = "text/plain",
        etag: str | None = '"op-cert-1"',
    ) -> None:
        self._body = body
        self._offset = 0
        self.status = 200
        self.headers = {"Content-Type": content_type}
        if etag is not None:
            self.headers["ETag"] = etag

    def read(self, amount: int = -1) -> bytes:
        if amount < 0:
            amount = len(self._body) - self._offset
        chunk = self._body[self._offset : self._offset + amount]
        self._offset += len(chunk)
        return chunk

    def getcode(self) -> int:
        return self.status

    def close(self) -> None:
        pass


def _small_cert_config() -> feeds.SourceConfig:
    return dataclasses.replace(
        feeds.CERT_CONFIG,
        min_entries=1,
        max_entries=100,
        max_compressed_bytes=4096,
        max_decompressed_bytes=65536,
        max_drop_fraction=None,
    )


def publish_operational_state(state_dir: Path, clock: datetime) -> dict[str, Any]:
    """Publish an operational generation through the operational updater API."""

    config = _small_cert_config()

    def opener_factory(_config: feeds.SourceConfig):
        def opener(_request: Any, timeout: float) -> _FakeResponse:
            assert timeout > 0
            return _FakeResponse(b"alpha.test\n")

        return opener

    return sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=lambda: clock,
        opener_factory=opener_factory,
        configs={"cert": config},
    )


def fixture_copy(tmp_path: Path, clock: datetime) -> Path:
    """Copy the demo fixture and give every timestamp one controlled value."""

    target = tmp_path / f"demo-fixture-{iso(clock).replace(':', '')}"
    shutil.copytree(DEMO_FIXTURE_DIR, target)
    meta_path = target / "meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    stamp = iso(clock)
    meta["fixture_clock"] = stamp
    for source in meta["sources"]:
        source["checked_at"] = stamp
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return target


def error_category(exc: BaseException) -> str | None:
    category = getattr(exc, "category", None)
    if isinstance(category, str) and category:
        return category
    text = str(exc)
    return text if text else None


def compose_volume_table() -> tuple[dict[str, Any], dict[str, Any]]:
    production = check_static.production_compose(REPO_ROOT)
    demo = check_static.demo_compose(REPO_ROOT)
    return production, demo


# ---------------------------------------------------------------------------
# A · Compose volume identities and documented demo workflow
# ---------------------------------------------------------------------------


def test_compose_volumes_separate_demo_and_production() -> None:
    production, demo = compose_volume_table()

    prod_provider = check_static.service_state_mount(production, "provider")
    prod_updater = check_static.service_state_mount(production, "updater")
    demo_provider = check_static.service_state_mount(demo, "provider")
    demo_updater = check_static.service_state_mount(demo, "updater")

    assert prod_provider["name"] == check_static.PRODUCTION_STATE_VOLUME
    assert prod_updater["name"] == check_static.PRODUCTION_STATE_VOLUME
    assert prod_provider["source"] == prod_updater["source"] == "provider-state"
    assert prod_provider["explicit"] and prod_updater["explicit"]
    assert prod_provider["target"] == prod_updater["target"] == "/var/lib/telegraph"
    assert prod_provider["read_only"] is True
    assert prod_updater["read_only"] is False

    assert demo_provider["name"] == check_static.DEMO_STATE_VOLUME
    assert demo_updater["name"] == check_static.DEMO_STATE_VOLUME
    assert demo_provider["source"] == demo_updater["source"] == "demo-provider-state"
    assert demo_provider["explicit"] and demo_updater["explicit"]
    assert demo_provider["target"] == demo_updater["target"] == "/var/lib/telegraph"
    assert demo_provider["read_only"] is True
    assert demo_updater["read_only"] is False

    # The names, not only the Compose project prefixes, must differ.
    assert prod_provider["name"] != demo_provider["name"]
    assert prod_updater["name"] != demo_updater["name"]
    assert prod_provider["source"] != demo_provider["source"]
    assert production["name"] != demo["name"]

    # Both explicit names are declared with `name:`, so a project-name flag
    # cannot redirect either stack to the other volume.
    assert production["volumes"]["provider-state"]["name"] == (
        check_static.PRODUCTION_STATE_VOLUME
    )
    assert demo["volumes"]["demo-provider-state"]["name"] == (
        check_static.DEMO_STATE_VOLUME
    )


def test_demo_seeding_uses_the_demo_stack_and_volume() -> None:
    production, demo = compose_volume_table()
    prod_updater = production["services"]["updater"]
    demo_updater = demo["services"]["updater"]

    prod_command = check_static.service_command(prod_updater)
    demo_command = check_static.service_command(demo_updater)
    assert prod_updater.get("profiles") == ["updater"]
    assert demo_updater.get("profiles") == ["updater"]
    assert prod_command[prod_command.index("--mode") + 1] == "operational"
    assert "--allow-network" in prod_command
    assert "--fixture-dir" not in prod_command

    assert demo_command[demo_command.index("--mode") + 1] == "fixture"
    assert demo_command[demo_command.index("--fixture-dir") + 1] == "/fixtures"
    assert "--allow-network" not in demo_command

    # The demo reader and writer resolve to the same demo volume, and neither
    # touches the production volume.
    demo_provider = check_static.service_state_mount(demo, "provider")
    demo_writer = check_static.service_state_mount(demo, "updater")
    assert demo_provider["source"] == demo_writer["source"] == "demo-provider-state"
    assert demo_provider["name"] == demo_writer["name"] == (
        check_static.DEMO_STATE_VOLUME
    )

    readme = DEPLOY_README.read_text(encoding="utf-8")
    seed_blocks = [
        block
        for block in check_static.fenced_code_blocks(readme)
        if "--profile updater" in block and "fixtures/feeds/demo" in block
    ]
    serve_blocks = [
        block
        for block in check_static.fenced_code_blocks(readme)
        if "up -d provider" in block and "docker-compose.demo.yml" in block
    ]
    assert seed_blocks, "README must document the demo seeding command"
    assert serve_blocks, "README must document the demo serving command"
    for block in seed_blocks:
        assert "docker-compose.yml" in block
        assert "docker-compose.demo.yml" in block
        assert "updater" in block
    for block in serve_blocks:
        assert "docker-compose.demo.yml" in block
    for block in check_static.fenced_code_blocks(readme):
        if "docker compose" in block and (
            "--fixture-dir" in block
            or "--mode fixture" in block
            or "fixtures/feeds/demo" in block
        ):
            assert "docker-compose.demo.yml" in block, (
                "a fixture-mode Compose command must use the demo stack"
            )


# ---------------------------------------------------------------------------
# B · Fixture-mode guard against operational state
# ---------------------------------------------------------------------------


def test_fixture_sync_refuses_operational_state_with_newer_fixture_timestamps(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state_dir = tmp_path / "state"
    operational = publish_operational_state(state_dir, NOW)
    assert operational["published"] is True
    assert operational["synthetic"] is False

    pointer_path = state_dir / "current.json"
    pointer_before_bytes = pointer_path.read_bytes()
    pointer_before = read_pointer(state_dir)
    assert pointer_before["synthetic"] is False
    assert pointer_before["fixture_clock"] is None

    store = GenerationStore(state_dir, clock=lambda: NOW + timedelta(minutes=1))
    readiness_before = store.readiness()
    generation_ids_before = store.generation_ids()
    assert readiness_before.snapshot_id == pointer_before["snapshot_id"]
    assert readiness_before.reasons == ()

    # A newer fixture clock is not a permission to relabel operational state.
    newer = NOW + timedelta(hours=1)
    fixture_dir = fixture_copy(tmp_path, newer)
    plan = feeds.load_demo_plan(fixture_dir)
    assert plan.fixture_clock > datetime.fromisoformat(
        pointer_before["created_at"].replace("Z", "+00:00")
    )

    with pytest.raises((FeedSyncError, SnapshotError)) as caught:
        sync_from_fixtures(fixture_dir, state_dir)

    assert error_category(caught.value) == FIXTURE_GUARD_CATEGORY
    if isinstance(caught.value, FeedSyncError):
        assert caught.value.summary.get("prior_generation") == "operational"

    pointer_after_bytes = pointer_path.read_bytes()
    pointer_after = read_pointer(state_dir)
    assert pointer_after_bytes == pointer_before_bytes
    assert pointer_after["snapshot_id"] == pointer_before["snapshot_id"]
    assert pointer_after["synthetic"] is False
    assert pointer_after["fixture_clock"] is None
    assert pointer_after["database_sha256"] == pointer_before["database_sha256"]

    readiness_after = GenerationStore(
        state_dir, clock=lambda: NOW + timedelta(minutes=1)
    ).readiness()
    assert readiness_after == readiness_before
    assert readiness_after.snapshot_id == pointer_before["snapshot_id"]
    assert readiness_after.reasons == ()
    assert store.generation_ids() == generation_ids_before

    # The documented fixture CLI takes the same refusal path and changes
    # nothing. It prints a sanitized JSON error rather than a traceback.
    cli_exit = main(
        [
            "--mode",
            "fixture",
            "--fixture-dir",
            str(fixture_dir),
            "--state-dir",
            str(state_dir),
        ]
    )
    captured = capsys.readouterr()
    assert cli_exit == 2
    assert FIXTURE_GUARD_CATEGORY in captured.err
    assert "Traceback" not in captured.err
    assert pointer_path.read_bytes() == pointer_before_bytes
    assert read_pointer(state_dir)["snapshot_id"] == pointer_before["snapshot_id"]


def test_empty_state_accepts_demo_fixture_and_normal_demo_refresh(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "fresh-demo-state"
    first = sync_from_fixtures(DEMO_FIXTURE_DIR, state_dir)
    assert first["synthetic"] is True
    assert Path(state_dir / "current.json").is_file()

    pointer_first = read_pointer(state_dir)
    assert pointer_first["snapshot_id"] == first["snapshot_id"]
    assert pointer_first["synthetic"] is True
    assert pointer_first["fixture_clock"] == PINNED_DEMO_CLOCK
    first_readiness = readiness_at(state_dir, NOW)
    assert first_readiness.snapshot_id == first["snapshot_id"]
    assert first_readiness.reasons == ()

    # A normal demo refresh with a later fixture clock is still supported.
    later = NOW + timedelta(minutes=5)
    refreshed_fixture = fixture_copy(tmp_path, later)
    second = sync_from_fixtures(refreshed_fixture, state_dir)
    assert second["synthetic"] is True
    pointer_second = read_pointer(state_dir)
    assert pointer_second["synthetic"] is True
    assert pointer_second["snapshot_id"] == second["snapshot_id"]
    assert pointer_second["snapshot_id"] != pointer_first["snapshot_id"]
    assert pointer_second["fixture_clock"] == iso(later)
    second_readiness = readiness_at(state_dir, later)
    assert second_readiness.snapshot_id == second["snapshot_id"]
    assert second_readiness.reasons == ()


# ---------------------------------------------------------------------------
# C · Static Compose/image evidence
# ---------------------------------------------------------------------------


def test_static_deployment_check_passes() -> None:
    checks = check_static.check(REPO_ROOT)
    failed = [item["name"] for item in checks if not item["passed"]]
    assert failed == []

    names = {item["name"] for item in checks}
    for required in (
        "compose_configurations_resolve",
        "production_state_volume_explicit",
        "production_reader_writer_agree",
        "demo_state_volume_explicit",
        "demo_reader_writer_agree",
        "demo_volume_distinct_from_production",
        "demo_project_name_distinct",
        "production_updater_operational_mode",
        "demo_updater_fixture_mode",
        "demo_seed_docs_use_demo_stack",
        "demo_serve_docs_use_demo_stack",
        "no_base_only_fixture_compose_command",
        "volume_identities_documented",
        "fixture_guard_documented",
    ):
        assert required in names
    assert check_static.main([]) == 0


def test_only_the_updater_can_write_state() -> None:
    for resolved in compose_volume_table():
        provider = check_static.service_state_mount(resolved, "provider")
        updater = check_static.service_state_mount(resolved, "updater")
        assert provider["read_only"] is True
        assert updater["read_only"] is False
        assert resolved["services"]["provider"]["read_only"] is True
        assert resolved["services"]["updater"]["read_only"] is True

        # The readiness one-shot has no state mount at all.
        readiness = resolved["services"]["readiness"]
        assert not readiness.get("volumes")

        # No other service receives the writable state directory.
        writable = []
        for name, service in resolved["services"].items():
            environment = service.get("environment") or {}
            target = environment.get(
                "THREAT_PROVIDER_STATE_DIR", check_static.STATE_MOUNT_TARGET
            )
            for mount in service.get("volumes") or []:
                if check_static._mount_target(mount) == target:
                    if not check_static._mount_read_only(mount):
                        writable.append(name)
        assert writable == ["updater"]


def test_no_secrets_are_baked_into_deployment_artifacts() -> None:
    compose = (REPO_ROOT / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
    demo = (REPO_ROOT / "deploy" / "docker-compose.demo.yml").read_text(
        encoding="utf-8"
    )
    dockerfile = (REPO_ROOT / "deploy" / "Dockerfile").read_text(encoding="utf-8")
    dockerignore = (REPO_ROOT / "deploy" / "Dockerfile.dockerignore").read_text(
        encoding="utf-8"
    )

    for text in (compose, demo, dockerfile):
        assert "BEGIN PRIVATE KEY" not in text
        assert "BEGIN OPENSSH PRIVATE KEY" not in text
        assert re.search(
            r"TELEGRAPH_PHISHTANK_KEY\s*[:=]\s*[A-Za-z0-9]", text
        ) is None
        assert "docker.sock" not in text

    copies = [
        line.strip()
        for line in dockerfile.splitlines()
        if line.strip().upper().startswith("COPY ")
    ]
    assert copies
    for line in copies:
        for forbidden in (
            ".env",
            "secrets",
            "fixtures",
            "tests",
            "miners",
            "restricted",
            "private",
            ".key",
        ):
            assert forbidden not in line.lower()

    for excluded in (".env", "secrets", "*.key", "*.pem", "*.seed"):
        assert excluded in dockerignore


def test_production_mode_and_pinned_clock_defaults_remain_correct() -> None:
    production, demo = compose_volume_table()
    prod_env = production["services"]["provider"]["environment"]
    demo_env = demo["services"]["provider"]["environment"]

    assert prod_env["THREAT_PROVIDER_MODE"] == "production"
    assert "THREAT_PROVIDER_AS_OF" not in prod_env
    assert prod_env["THREAT_PROVIDER_STATE_DIR"] == "/var/lib/telegraph"

    assert demo_env["THREAT_PROVIDER_MODE"] == "demo"
    assert demo_env["THREAT_PROVIDER_AS_OF"] == PINNED_DEMO_CLOCK
    assert demo_env["THREAT_PROVIDER_STATE_DIR"] == "/var/lib/telegraph"

    # The demo serving clock and the shipped fixture clock stay aligned.
    fixture_meta = json.loads(
        (DEMO_FIXTURE_DIR / "meta.json").read_text(encoding="utf-8")
    )
    assert fixture_meta["fixture_clock"] == PINNED_DEMO_CLOCK

    dockerfile = (REPO_ROOT / "deploy" / "Dockerfile").read_text(encoding="utf-8")
    dockerfile_active = "\n".join(
        line.split("#", 1)[0].rstrip()
        for line in dockerfile.splitlines()
        if line.split("#", 1)[0].strip()
    )
    assert "THREAT_PROVIDER_MODE=production" in dockerfile_active
    assert "THREAT_PROVIDER_AS_OF" not in dockerfile_active

    # The production updater must not inherit the demo fixture command or mode.
    prod_updater = production["services"]["updater"]
    assert "THREAT_PROVIDER_AS_OF" not in (prod_updater.get("environment") or {})
