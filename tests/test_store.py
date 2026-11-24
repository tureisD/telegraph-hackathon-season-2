"""W03 snapshot-store acceptance tests.

Every record is synthetic and every host uses a reserved ``.test`` name.  The
suite uses temporary state directories and injected clocks; it makes no network
request and never shells out to the refresh command.
"""

from __future__ import annotations

import dataclasses
import gzip
import hashlib
import json
import os
import shutil
import sqlite3
import statistics
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from threat_provider import feeds
from threat_provider import store as store_module
from threat_provider.health import ReadinessReport
from threat_provider.policy import DEFAULT_POLICY, decide
from threat_provider.store import (
    EntryInput,
    EvidenceMatch,
    GenerationStore,
    RefreshPlan,
    SnapshotError,
    SourceUpdate,
    publish_generation,
)
from threat_provider.urls import parse_url
from tools.sync_feeds import sync_from_fixtures

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = REPO_ROOT / "fixtures" / "feeds" / "demo"
FIXTURE_CLOCK = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Fixture and lookup helpers
# ---------------------------------------------------------------------------


def iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def copy_demo(tmp_path: Path) -> Path:
    destination = tmp_path / "fixture"
    shutil.copytree(DEMO_DIR, destination)
    return destination


def read_meta(fixture_dir: Path) -> dict[str, Any]:
    with (fixture_dir / "meta.json").open("r", encoding="utf-8") as handle:
        return json.load(handle)


def write_meta(fixture_dir: Path, meta: dict[str, Any]) -> None:
    with (fixture_dir / "meta.json").open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(meta, handle, indent=2)
        handle.write("\n")


def source_meta(meta: dict[str, Any], source_id: str) -> dict[str, Any]:
    for source in meta["sources"]:
        if source["source_id"] == source_id:
            return source
    raise AssertionError(f"missing fixture source {source_id}")


def set_clock(fixture_dir: Path, at: datetime) -> None:
    meta = read_meta(fixture_dir)
    meta["fixture_clock"] = iso(at)
    write_meta(fixture_dir, meta)


def configure_source(
    fixture_dir: Path,
    source_id: str,
    *,
    checked_at: datetime,
    result: str = "downloaded",
    content_file: str | None = None,
    content_encoding: str | None = None,
    error_category: str | None = None,
) -> None:
    meta = read_meta(fixture_dir)
    source = source_meta(meta, source_id)
    source["checked_at"] = iso(checked_at)
    source["result"] = result
    if content_file is not None:
        source["content_file"] = content_file
    source["content_encoding"] = content_encoding
    if error_category is not None:
        source["error_category"] = error_category
    write_meta(fixture_dir, meta)


def write_cert(fixture_dir: Path, domains: list[str]) -> None:
    lines = ["# Synthetic CERT Polska demo snapshot. Reserved .test domains only."]
    lines.extend(domains)
    (fixture_dir / "cert_domains.txt").write_text(
        "\n".join(lines) + "\n", encoding="utf-8", newline="\n"
    )


def read_phish(fixture_dir: Path) -> list[dict[str, Any]]:
    with (fixture_dir / "phishtank_online.json").open("r", encoding="utf-8") as handle:
        return json.load(handle)


def write_phish(fixture_dir: Path, records: list[dict[str, Any]]) -> None:
    with (fixture_dir / "phishtank_online.json").open(
        "w", encoding="utf-8", newline="\n"
    ) as handle:
        json.dump(records, handle, indent=2)
        handle.write("\n")


def append_phish(fixture_dir: Path, url: str, phish_id: int) -> None:
    records = read_phish(fixture_dir)
    records.append(
        {
            "phish_id": phish_id,
            "url": url,
            "phish_detail_url": (
                "https://detail.phishtank.test/phish_detail.php"
                f"?phish_id={phish_id}"
            ),
            "submission_time": "2026-11-21T11:30:00+00:00",
            "verified": "yes",
            "verification_time": "2026-11-21T11:35:00+00:00",
            "online": "yes",
            "target": "Synthetic Concurrent Example",
        }
    )
    write_phish(fixture_dir, records)


def publish(fixture_dir: Path, state_dir: Path) -> dict[str, Any]:
    return sync_from_fixtures(fixture_dir, state_dir)


def lookup(
    state_dir: Path,
    url: str,
    at: datetime,
    *,
    clock: Any = None,
) -> tuple[EvidenceMatch, ...]:
    store = GenerationStore(state_dir, clock=clock or (lambda: at))
    snapshot = store.open_snapshot()
    assert snapshot is not None
    try:
        return snapshot.lookup(parse_url(url), at)
    finally:
        snapshot.close()


def source_sets(matches: tuple[EvidenceMatch, ...]) -> set[str]:
    return {match.source_id for match in matches}


def current_source_names(state_dir: Path) -> list[str]:
    snapshot = GenerationStore(state_dir).open_snapshot()
    assert snapshot is not None
    try:
        return [record.source_id for record in snapshot.source_details()]
    finally:
        snapshot.close()


def source_summary(summary: dict[str, Any], source_id: str) -> dict[str, Any]:
    for source in summary["sources"]:
        if source["source_id"] == source_id:
            return source
    raise AssertionError(f"missing summary source {source_id}")


def metadata_source(summary: dict[str, Any], source_id: str) -> dict[str, Any]:
    with Path(summary["metadata_path"]).open("r", encoding="utf-8") as handle:
        metadata = json.load(handle)
    for source in metadata["sources"]:
        if source["source_id"] == source_id:
            return source
    raise AssertionError(f"missing metadata source {source_id}")


class MutableClock:
    def __init__(self, value: datetime) -> None:
        self.value = value

    def __call__(self) -> datetime:
        return self.value

    def advance(self, delta: timedelta) -> None:
        self.value = self.value + delta


def demo_failed_update(
    source_id: str, *, attempted_at: datetime
) -> SourceUpdate:
    config = (
        feeds.CERT_CONFIG if source_id == "cert" else feeds.PHISHTANK_CONFIG
    )
    return SourceUpdate(
        source_id=config.source_id,
        scope=config.scope,
        required=config.required,
        stale_after_seconds=config.stale_after_seconds,
        result="failed",
        error_category="download_failed",
        attempted_at=attempted_at,
    )


def demo_downloaded_update(
    source_id: str,
    *,
    checked_at: datetime,
    entries: tuple[str, ...],
) -> SourceUpdate:
    config = (
        feeds.CERT_CONFIG if source_id == "cert" else feeds.PHISHTANK_CONFIG
    )
    return SourceUpdate(
        source_id=config.source_id,
        scope=config.scope,
        required=config.required,
        stale_after_seconds=config.stale_after_seconds,
        result="downloaded",
        checked_at=checked_at,
        fetched_at=checked_at,
        entries=tuple(EntryInput(key=key) for key in entries),
        content_sha256=hashlib.sha256(
            ("|".join(sorted(entries)) + iso(checked_at)).encode("utf-8")
        ).hexdigest(),
        content_bytes=sum(len(entry) for entry in entries),
    )


def domain_update(
    *,
    checked_at: datetime,
    key: str,
    source_id: str = "feed",
    stale_after_seconds: int = 3600,
    fetched_at: datetime | None = None,
    etag: str | None = None,
    last_modified: str | None = None,
) -> SourceUpdate:
    return SourceUpdate(
        source_id=source_id,
        scope="domain",
        required=True,
        stale_after_seconds=stale_after_seconds,
        result="downloaded",
        checked_at=checked_at,
        fetched_at=fetched_at or checked_at,
        entries=(EntryInput(key=key),),
        content_sha256=hashlib.sha256(key.encode("utf-8")).hexdigest(),
        content_bytes=len(key),
        etag=etag,
        last_modified=last_modified,
    )


def wait_for(predicate: Any, *, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("timed out waiting for subprocess marker")


def refresh_plan(state_dir: Path) -> RefreshPlan:
    snapshot = GenerationStore(state_dir).open_snapshot()
    assert snapshot is not None
    try:
        return RefreshPlan(
            snapshot_id=snapshot.snapshot_id,
            sources=tuple(
                record.identity() for record in snapshot.source_details()
            ),
        )
    finally:
        snapshot.close()


# ---------------------------------------------------------------------------
# 1. Demo acceptance table
# ---------------------------------------------------------------------------


def test_demo_cases_are_exact_and_scope_correct(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    summary = publish(DEMO_DIR, state_dir)

    checkout_a = lookup(state_dir, "https://checkout.test/a", FIXTURE_CLOCK)
    assert len(checkout_a) == 1
    assert checkout_a[0].source_id == "phishtank"
    assert checkout_a[0].scope == "exact_url"
    assert checkout_a[0].key == "https://checkout.test/a"
    assert checkout_a[0].checked_at == FIXTURE_CLOCK

    assert lookup(state_dir, "https://checkout.test/b", FIXTURE_CLOCK) == ()

    both_pay = lookup(state_dir, "https://both.test/pay", FIXTURE_CLOCK)
    assert source_sets(both_pay) == {"cert", "phishtank"}
    assert {match.scope for match in both_pay} == {"domain", "exact_url"}

    assert lookup(state_dir, "https://merchant.test/pay", FIXTURE_CLOCK) == ()

    shop_a = lookup(state_dir, "https://shop.test/a", FIXTURE_CLOCK)
    assert source_sets(shop_a) == {"phishtank"}
    assert lookup(state_dir, "https://shop.test/b", FIXTURE_CLOCK) == ()

    # Records with verified=false or online=false never become entries.
    assert lookup(state_dir, "https://offline.test/pay", FIXTURE_CLOCK) == ()
    assert lookup(state_dir, "https://unverified.test/pay", FIXTURE_CLOCK) == ()

    # A CERT-listed host covers a child label, not a parent or string suffix.
    assert source_sets(lookup(state_dir, "https://pay.both.test/", FIXTURE_CLOCK)) == {
        "cert"
    }
    assert lookup(state_dir, "https://notboth.test/", FIXTURE_CLOCK) == ()

    assert summary["published"] is True
    assert summary["synthetic"] is True
    assert source_summary(summary, "cert")["count"] == 3
    assert source_summary(summary, "phishtank")["count"] == 5


# ---------------------------------------------------------------------------
# 2. Removal after successful replacement
# ---------------------------------------------------------------------------


def test_successful_replacement_removes_absent_entries(tmp_path: Path) -> None:
    fixture_dir = copy_demo(tmp_path)
    state_dir = tmp_path / "state"
    publish(fixture_dir, state_dir)
    assert source_sets(
        lookup(state_dir, "https://example.test/", FIXTURE_CLOCK)
    ) == {"cert"}

    write_cert(fixture_dir, ["both.test", "legacy-payment.test"])
    later = FIXTURE_CLOCK + timedelta(minutes=5)
    set_clock(fixture_dir, later)
    configure_source(fixture_dir, "cert", checked_at=later)
    configure_source(fixture_dir, "phishtank", checked_at=later)
    summary = publish(fixture_dir, state_dir)

    assert lookup(state_dir, "https://example.test/", later) == ()
    assert source_sets(lookup(state_dir, "https://both.test/pay", later)) == {
        "cert",
        "phishtank",
    }
    assert source_summary(summary, "cert")["count"] == 2

    snapshot = GenerationStore(state_dir).open_snapshot()
    assert snapshot is not None
    try:
        stored = snapshot.connection.execute(
            "SELECT COUNT(*) FROM entries e "
            "JOIN sources s ON s.source_id = e.source_id "
            "WHERE s.source_id = 'cert' AND e.key = 'example.test'"
        ).fetchone()[0]
        assert stored == 0
    finally:
        snapshot.close()


# ---------------------------------------------------------------------------
# 3. 304 unchanged
# ---------------------------------------------------------------------------


def test_304_advances_check_time_and_retains_content(tmp_path: Path) -> None:
    fixture_dir = copy_demo(tmp_path)
    state_dir = tmp_path / "state"
    first = publish(fixture_dir, state_dir)
    first_meta = metadata_source(first, "cert")

    later = FIXTURE_CLOCK + timedelta(minutes=10)
    set_clock(fixture_dir, later)
    configure_source(fixture_dir, "cert", checked_at=later, result="unchanged")
    configure_source(fixture_dir, "phishtank", checked_at=later, result="downloaded")
    second = publish(fixture_dir, state_dir)

    cert = source_summary(second, "cert")
    assert cert["last_result"] == "unchanged"
    assert cert["checked_at"] == iso(later)
    assert cert["fetched_at"] == iso(FIXTURE_CLOCK)
    assert cert["count"] == first_meta["count"]

    cert_meta = metadata_source(second, "cert")
    assert cert_meta["last_result"] == "unchanged"
    assert cert_meta["content_sha256"] == first_meta["content_sha256"]
    assert cert_meta["content_bytes"] == first_meta["content_bytes"]
    assert cert_meta["fetched_at"] == iso(FIXTURE_CLOCK)
    assert cert_meta["checked_at"] == iso(later)

    store = GenerationStore(state_dir)
    snapshot = store.open_snapshot()
    assert snapshot is not None
    try:
        health = {item.source_id: item for item in snapshot.source_health(later)}
        assert health["cert"].status == "fresh"
        assert health["cert"].age_seconds == 0
        assert source_sets(
            snapshot.lookup(parse_url("https://both.test/pay"), later)
        ) == {"cert", "phishtank"}
    finally:
        snapshot.close()


# ---------------------------------------------------------------------------
# 4. Corrupt compression and truncated/empty feeds
# ---------------------------------------------------------------------------


def test_corrupt_and_truncated_feeds_retain_previous_generation(
    tmp_path: Path,
) -> None:
    fixture_dir = copy_demo(tmp_path)
    state_dir = tmp_path / "state"
    publish(fixture_dir, state_dir)

    later = FIXTURE_CLOCK + timedelta(minutes=5)
    set_clock(fixture_dir, later)
    (fixture_dir / "cert_domains.txt.gz").write_bytes(b"this is not a gzip stream")
    configure_source(
        fixture_dir,
        "cert",
        checked_at=later,
        content_file="cert_domains.txt.gz",
        content_encoding="gzip",
    )
    (fixture_dir / "phishtank_online.json").write_text(
        '[{"phish_id": 900001, "url": "https://checkout.test/a", "verified": "yes"',
        encoding="utf-8",
        newline="\n",
    )
    configure_source(fixture_dir, "phishtank", checked_at=later)

    summary = publish(fixture_dir, state_dir)
    cert = source_summary(summary, "cert")
    phishtank = source_summary(summary, "phishtank")
    assert cert["last_result"] == "retained_after_error"
    assert cert["error_category"] == feeds.CORRUPT_GZIP
    assert cert["checked_at"] == iso(FIXTURE_CLOCK)
    assert cert["fetched_at"] == iso(FIXTURE_CLOCK)
    assert cert["count"] == 3
    assert phishtank["last_result"] == "retained_after_error"
    assert phishtank["error_category"] == feeds.INVALID_JSON
    assert phishtank["checked_at"] == iso(FIXTURE_CLOCK)
    assert phishtank["count"] == 5

    assert source_sets(
        lookup(state_dir, "https://both.test/pay", later)
    ) == {"cert", "phishtank"}
    assert source_sets(
        lookup(state_dir, "https://checkout.test/a", later)
    ) == {"phishtank"}

    # A subsequent unexpectedly empty download is rejected too.
    empty_at = later + timedelta(minutes=1)
    set_clock(fixture_dir, empty_at)
    (fixture_dir / "cert_domains.txt").write_bytes(b"")
    configure_source(
        fixture_dir,
        "cert",
        checked_at=empty_at,
        content_file="cert_domains.txt",
        content_encoding=None,
    )
    configure_source(fixture_dir, "phishtank", checked_at=empty_at, result="error")
    empty_summary = publish(fixture_dir, state_dir)
    cert = source_summary(empty_summary, "cert")
    assert cert["last_result"] == "retained_after_error"
    assert cert["error_category"] == feeds.EMPTY_FEED
    assert cert["checked_at"] == iso(FIXTURE_CLOCK)
    assert source_sets(
        lookup(state_dir, "https://both.test/pay", empty_at)
    ) == {"cert", "phishtank"}


# ---------------------------------------------------------------------------
# 5. Partial failure
# ---------------------------------------------------------------------------


def test_partial_failure_updates_only_the_successful_source(tmp_path: Path) -> None:
    fixture_dir = copy_demo(tmp_path)
    state_dir = tmp_path / "state"
    publish(fixture_dir, state_dir)

    later = FIXTURE_CLOCK + timedelta(minutes=10)
    set_clock(fixture_dir, later)
    write_cert(fixture_dir, ["both.test", "example.test", "newly-listed.test"])
    configure_source(fixture_dir, "cert", checked_at=later)
    configure_source(
        fixture_dir,
        "phishtank",
        checked_at=later,
        result="error",
        error_category="download_failed",
    )
    summary = publish(fixture_dir, state_dir)

    cert = source_summary(summary, "cert")
    phishtank = source_summary(summary, "phishtank")
    assert cert["last_result"] == "downloaded"
    assert cert["count"] == 3
    assert cert["checked_at"] == iso(later)
    assert phishtank["last_result"] == "retained_after_error"
    assert phishtank["error_category"] == "download_failed"
    assert phishtank["count"] == 5
    assert phishtank["checked_at"] == iso(FIXTURE_CLOCK)

    assert source_sets(
        lookup(state_dir, "https://newly-listed.test/invoice", later)
    ) == {"cert"}
    assert source_sets(
        lookup(state_dir, "https://checkout.test/a", later)
    ) == {"phishtank"}

    snapshot = GenerationStore(state_dir).open_snapshot()
    assert snapshot is not None
    try:
        health = {item.source_id: item for item in snapshot.source_health(later)}
        assert health["cert"].age_seconds == 0
        assert health["phishtank"].age_seconds == 600
        assert health["phishtank"].status == "fresh"
    finally:
        snapshot.close()


# ---------------------------------------------------------------------------
# 6. Stale miss and stale hit
# ---------------------------------------------------------------------------


def test_stale_sources_are_not_returned_as_fresh_matches(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    publish(DEMO_DIR, state_dir)

    ten_minutes = FIXTURE_CLOCK + timedelta(minutes=10)
    assert source_sets(
        lookup(state_dir, "https://checkout.test/a", ten_minutes)
    ) == {"phishtank"}
    assert source_sets(
        lookup(state_dir, "https://both.test/pay", ten_minutes)
    ) == {"cert", "phishtank"}

    four_hours = FIXTURE_CLOCK + timedelta(hours=4)
    assert lookup(state_dir, "https://checkout.test/a", four_hours) == ()
    assert lookup(state_dir, "https://both.test/pay", four_hours) == ()

    store = GenerationStore(state_dir, clock=lambda: four_hours)
    report = store.readiness()
    assert report.snapshot_id is not None
    assert report.reasons == ("no_usable_required_source",)
    assert {source.source_id: source.status for source in report.sources} == {
        "cert": "stale",
        "phishtank": "stale",
    }
    assert {source.age_seconds for source in report.sources} == {4 * 60 * 60}

    snapshot = store.open_snapshot()
    assert snapshot is not None
    try:
        # The rows are still present; expiry is applied at lookup time.
        count = snapshot.connection.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
        assert count == 8
        health = snapshot.source_health(four_hours)
        assert all(source.status == "stale" for source in health)
    finally:
        snapshot.close()


# ---------------------------------------------------------------------------
# 7. Repeat refresh and stale-lock recovery
# ---------------------------------------------------------------------------


def test_repeat_refresh_is_safe_and_ignores_stale_lock_metadata(tmp_path: Path) -> None:
    fixture_dir = copy_demo(tmp_path)
    state_dir = tmp_path / "state"
    first = publish(fixture_dir, state_dir)
    second = publish(fixture_dir, state_dir)
    # The fixture clock and content are fixed, so the generation identity is
    # content-addressed and repeat publication is idempotent.
    assert first["snapshot_id"] == second["snapshot_id"]
    assert first["checksum"] == second["checksum"]
    assert lookup(state_dir, "https://checkout.test/a", FIXTURE_CLOCK)

    # The diagnostic file is deliberately old and carries a foreign pid.  Age
    # is not lock ownership: the OS advisory lock, not the file, decides.  The
    # path is kept for diagnostics instead of being unlinked.
    lock_path = state_dir / ".sync.lock"
    lock_path.write_text("999999 2026-11-21T10:00:00Z\n", encoding="ascii")
    old = time.time() - 2 * 60 * 60
    os.utime(lock_path, (old, old))
    leftover = state_dir / "snapshots" / ".staging-deadbeef.sqlite"
    leftover.write_bytes(b"partial build")
    os.utime(leftover, (old, old))

    third = publish(fixture_dir, state_dir)
    assert third["published"] is True
    assert lock_path.exists()
    assert not leftover.exists()

    store = GenerationStore(state_dir, clock=lambda: FIXTURE_CLOCK)
    snapshot = store.open_snapshot()
    assert snapshot is not None
    try:
        assert snapshot.snapshot_id == third["snapshot_id"]
        assert source_summary(third, "cert")["count"] == 3
        assert source_sets(
            snapshot.lookup(parse_url("https://both.test/pay"), FIXTURE_CLOCK)
        ) == {"cert", "phishtank"}
    finally:
        snapshot.close()
    assert store.readiness().reasons == ()


# ---------------------------------------------------------------------------
# 8. Reader spanning publication
# ---------------------------------------------------------------------------


def test_demo_generation_identity_is_content_addressed(tmp_path: Path) -> None:
    fixture_dir = copy_demo(tmp_path)
    first = publish(fixture_dir, tmp_path / "state-a")
    second = publish(fixture_dir, tmp_path / "state-b")
    assert first["snapshot_id"] == second["snapshot_id"]
    assert first["checksum"] == second["checksum"]
    # Pinned by the review card.  A data-semantics change must record a new
    # identity rather than silently redefining replay/evaluation provenance.
    assert first["snapshot_id"] == "snap-20261121T120000Z-01d6f6e9d9"
    assert (
        first["checksum"]
        == "43ec9193253bffe6eda931036cdaeb09ba0aafff05d274f49cef7c0b754ef3cc"
    )

    append_phish(fixture_dir, "https://content-change.test/pay", 910002)
    third = publish(fixture_dir, tmp_path / "state-c")
    assert third["snapshot_id"] != first["snapshot_id"]
    assert third["checksum"] != first["checksum"]


def test_snapshot_validation_is_cached_until_identity_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture_dir = copy_demo(tmp_path)
    state_dir = tmp_path / "state"
    publish(fixture_dir, state_dir)
    store = GenerationStore(state_dir, clock=lambda: FIXTURE_CLOCK)

    calls: list[Path] = []
    original = store_module._sha256_file

    def counting_digest(path: Path) -> str:
        calls.append(Path(path))
        return original(path)

    monkeypatch.setattr(store_module, "_sha256_file", counting_digest)

    first = store.open_snapshot()
    assert first is not None
    try:
        assert first.snapshot_id.startswith("snap-20261121T120000Z-")
    finally:
        first.close()
    assert len(calls) == 1

    calls.clear()
    second = store.open_snapshot()
    assert second is not None
    second.close()
    assert calls == []  # an unchanged pointer reuses the validated generation

    append_phish(fixture_dir, "https://cache-invalidation.test/pay", 910003)
    publish(fixture_dir, state_dir)
    calls.clear()
    third = store.open_snapshot()
    assert third is not None
    try:
        assert third.snapshot_id != first.snapshot_id
        assert source_sets(
            third.lookup(
                parse_url("https://cache-invalidation.test/pay"), FIXTURE_CLOCK
            )
        ) == {"phishtank"}
    finally:
        third.close()
    assert len(calls) == 1  # a new generation is validated once


def test_reader_spanning_publication_keeps_its_pinned_generation(
    tmp_path: Path,
) -> None:
    fixture_dir = copy_demo(tmp_path)
    state_dir = tmp_path / "state"
    first = publish(fixture_dir, state_dir)

    store = GenerationStore(state_dir, clock=lambda: FIXTURE_CLOCK)
    pinned = store.open_snapshot()
    assert pinned is not None
    assert pinned.snapshot_id == first["snapshot_id"]
    assert source_sets(
        pinned.lookup(parse_url("https://checkout.test/a"), FIXTURE_CLOCK)
    ) == {"phishtank"}
    pinned_path = pinned.path

    later = FIXTURE_CLOCK + timedelta(minutes=5)
    set_clock(fixture_dir, later)
    append_phish(fixture_dir, "https://added-after-pin.test/pay", 910001)
    configure_source(fixture_dir, "cert", checked_at=later, result="unchanged")
    configure_source(fixture_dir, "phishtank", checked_at=later)
    second = publish(fixture_dir, state_dir)

    try:
        assert pinned.lookup(parse_url("https://added-after-pin.test/pay"), later) == ()
        assert source_sets(
            pinned.lookup(parse_url("https://checkout.test/a"), later)
        ) == {"phishtank"}
        assert {item.source_id: item.status for item in pinned.source_health(later)} == {
            "cert": "fresh",
            "phishtank": "fresh",
        }
        assert pinned_path.exists()

        current = store.open_snapshot()
        assert current is not None
        try:
            assert current.snapshot_id == second["snapshot_id"]
            assert current.path != pinned_path
            assert source_sets(
                current.lookup(parse_url("https://added-after-pin.test/pay"), later)
            ) == {"phishtank"}
        finally:
            current.close()
    finally:
        pinned.close()


# ---------------------------------------------------------------------------
# 9. Concurrent readers during publication
# ---------------------------------------------------------------------------


def test_concurrent_readers_never_observe_a_mixed_generation(tmp_path: Path) -> None:
    fixture_dir = copy_demo(tmp_path)
    state_dir = tmp_path / "state"
    publish(fixture_dir, state_dir)

    first_at = FIXTURE_CLOCK + timedelta(minutes=1)
    set_clock(fixture_dir, first_at)
    append_phish(fixture_dir, "https://concurrent.test/b", 920001)
    configure_source(fixture_dir, "cert", checked_at=first_at, result="unchanged")
    configure_source(fixture_dir, "phishtank", checked_at=first_at)
    generation_b = publish(fixture_dir, state_dir)

    expected: dict[str, tuple[bool, bool, bool, bool]] = {
        generation_b["snapshot_id"]: (True, False, False, True)
    }
    second_at = FIXTURE_CLOCK + timedelta(minutes=2)
    set_clock(fixture_dir, second_at)
    append_phish(fixture_dir, "https://concurrent.test/c", 920002)
    configure_source(fixture_dir, "cert", checked_at=second_at, result="unchanged")
    configure_source(fixture_dir, "phishtank", checked_at=second_at)

    third_at = FIXTURE_CLOCK + timedelta(minutes=3)

    observed_ids: set[str] = set()
    observed_lock = threading.Lock()
    errors: list[BaseException] = []
    start = threading.Barrier(9)
    done = threading.Event()

    def reader() -> None:
        store = GenerationStore(state_dir)
        start.wait()
        try:
            for _ in range(30):
                snapshot = store.open_snapshot()
                if snapshot is None:
                    raise AssertionError("reader saw no generation")
                try:
                    with observed_lock:
                        observed_ids.add(snapshot.snapshot_id)
                    expected_pattern = expected.get(snapshot.snapshot_id)
                    if expected_pattern is None:
                        # A generation is written after its expected pattern is
                        # registered; wait for the writer rather than failing.
                        continue
                    b = bool(
                        snapshot.lookup(
                            parse_url("https://concurrent.test/b"), third_at
                        )
                    )
                    c = bool(
                        snapshot.lookup(
                            parse_url("https://concurrent.test/c"), third_at
                        )
                    )
                    d = bool(
                        snapshot.lookup(
                            parse_url("https://concurrent.test/d"), third_at
                        )
                    )
                    checkout = bool(
                        snapshot.lookup(
                            parse_url("https://checkout.test/a"), third_at
                        )
                    )
                    if (b, c, d, checkout) != expected_pattern:
                        raise AssertionError(
                            f"mixed generation {snapshot.snapshot_id}: "
                            f"{(b, c, d, checkout)} != {expected_pattern}"
                        )
                finally:
                    snapshot.close()
        except BaseException as exc:  # pragma: no cover - surfaced below
            errors.append(exc)
        finally:
            done.set()

    futures = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        for _ in range(8):
            futures.append(pool.submit(reader))
        start.wait()
        generation_c = publish(fixture_dir, state_dir)
        expected[generation_c["snapshot_id"]] = (True, True, False, True)
        time.sleep(0.01)
        set_clock(fixture_dir, third_at)
        append_phish(fixture_dir, "https://concurrent.test/d", 920003)
        configure_source(fixture_dir, "cert", checked_at=third_at, result="unchanged")
        configure_source(fixture_dir, "phishtank", checked_at=third_at)
        generation_d = publish(fixture_dir, state_dir)
        expected[generation_d["snapshot_id"]] = (True, True, True, True)
        for future in futures:
            future.result(timeout=30)

    assert done.is_set()
    assert errors == []
    assert observed_ids
    assert observed_ids <= set(expected)
    assert len(expected) == 3


# ---------------------------------------------------------------------------
# 10. Pointer and digest corruption
# ---------------------------------------------------------------------------


def write_pointer(state_dir: Path, payload: dict[str, Any]) -> None:
    with (state_dir / "current.json").open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")


def read_pointer(state_dir: Path) -> dict[str, Any]:
    with (state_dir / "current.json").open("r", encoding="utf-8") as handle:
        return json.load(handle)


def test_absent_and_invalid_pointers_are_distinguished(tmp_path: Path) -> None:
    missing_state = tmp_path / "missing"
    missing_store = GenerationStore(missing_state)
    assert missing_store.open_snapshot() is None
    assert missing_store.readiness() == ReadinessReport(reasons=("no_generation",))

    state_dir = tmp_path / "state"
    publish(DEMO_DIR, state_dir)
    store = GenerationStore(state_dir)
    original = read_pointer(state_dir)

    # Invalid JSON.
    (state_dir / "current.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(SnapshotError):
        store.open_snapshot()
    assert store.readiness() == ReadinessReport(reasons=("invalid_generation",))
    write_pointer(state_dir, original)

    # Path traversal.
    traversal = dict(original, database_path="../../outside.sqlite")
    write_pointer(state_dir, traversal)
    with pytest.raises(SnapshotError):
        store.open_snapshot()
    assert store.readiness().reasons == ("invalid_generation",)
    write_pointer(state_dir, original)

    # Absolute path outside the state directory.
    absolute = dict(original, database_path=str(tmp_path / "absolute.sqlite"))
    write_pointer(state_dir, absolute)
    with pytest.raises(SnapshotError):
        store.open_snapshot()
    write_pointer(state_dir, original)

    # Digest mismatch.
    digest = dict(original, database_sha256="0" * 64)
    write_pointer(state_dir, digest)
    with pytest.raises(SnapshotError):
        store.open_snapshot()
    assert store.readiness().reasons == ("invalid_generation",)
    write_pointer(state_dir, original)

    # Missing database file.
    database_path = state_dir / original["database_path"]
    renamed = database_path.with_suffix(".sqlite.bak")
    os.replace(database_path, renamed)
    try:
        with pytest.raises(SnapshotError):
            store.open_snapshot()
    finally:
        os.replace(renamed, database_path)
    write_pointer(state_dir, original)

    # Missing metadata file.
    metadata_path = state_dir / original["metadata_path"]
    renamed_meta = metadata_path.with_suffix(".json.bak")
    os.replace(metadata_path, renamed_meta)
    try:
        with pytest.raises(SnapshotError):
            store.open_snapshot()
    finally:
        os.replace(renamed_meta, metadata_path)
    write_pointer(state_dir, original)

    # A file with a matching digest that is not a valid SQLite generation.
    import hashlib

    bad_database = state_dir / "snapshots" / "bad.sqlite"
    bad_database.write_bytes(b"this is not a sqlite database")
    bad_digest = hashlib.sha256(bad_database.read_bytes()).hexdigest()
    bad_metadata = state_dir / "snapshots" / "bad.json"
    with metadata_path.open("r", encoding="utf-8") as handle:
        bad_meta_payload = json.load(handle)
    bad_meta_payload["database_sha256"] = bad_digest
    bad_metadata.write_text(json.dumps(bad_meta_payload), encoding="utf-8")
    broken_database = dict(
        original,
        database_path="snapshots/bad.sqlite",
        metadata_path="snapshots/bad.json",
        database_sha256=bad_digest,
    )
    write_pointer(state_dir, broken_database)
    with pytest.raises(SnapshotError):
        store.open_snapshot()
    assert store.readiness().reasons == ("invalid_generation",)

    # Restoring the last known good pointer restores service.
    write_pointer(state_dir, original)
    restored = store.open_snapshot()
    assert restored is not None
    restored.close()

    # Deleting the pointer is absence, not corruption.
    (state_dir / "current.json").unlink()
    assert store.open_snapshot() is None
    assert store.readiness().reasons == ("no_generation",)


def test_absent_pointer_is_a_normal_first_publication(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    assert not (state_dir / "current.json").exists()

    summary = publish_generation(
        state_dir,
        [domain_update(checked_at=FIXTURE_CLOCK, key="first.test")],
        created_at=FIXTURE_CLOCK,
        synthetic=False,
    )

    assert summary["published"] is True
    assert (state_dir / "current.json").is_file()
    snapshot = GenerationStore(state_dir).open_snapshot()
    assert snapshot is not None
    try:
        assert snapshot.snapshot_id == summary["snapshot_id"]
        assert source_sets(
            snapshot.lookup(parse_url("https://first.test/pay"), FIXTURE_CLOCK)
        ) == {"feed"}
    finally:
        snapshot.close()


def test_empty_store_with_no_expected_prior_plan_publishes_first_generation(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    assert not (state_dir / "current.json").exists()

    summary = publish_generation(
        state_dir,
        [domain_update(checked_at=FIXTURE_CLOCK, key="first.test")],
        created_at=FIXTURE_CLOCK,
        synthetic=False,
        refresh_plan=RefreshPlan(snapshot_id=None),
    )

    assert summary["published"] is True
    assert summary["refresh_plan"] == {
        "expected_snapshot_id": None,
        "status": "current",
        "merged_sources": [],
    }
    assert (state_dir / "current.json").is_file()
    assert source_sets(
        lookup(state_dir, "https://first.test/pay", FIXTURE_CLOCK)
    ) == {"feed"}


def test_plan_with_no_expected_prior_rejects_pointer_loss_not_empty_store(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    first = publish_generation(
        state_dir,
        [domain_update(checked_at=FIXTURE_CLOCK, key="retained.test")],
        created_at=FIXTURE_CLOCK,
        synthetic=False,
    )
    pointer_path = state_dir / "current.json"
    pointer_bytes = pointer_path.read_bytes()
    inventory = {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (state_dir / "snapshots").iterdir()
    }
    moved_pointer = state_dir / "current.json.removed"
    os.replace(pointer_path, moved_pointer)

    later = FIXTURE_CLOCK + timedelta(minutes=5)
    with pytest.raises(SnapshotError, match="refresh_plan_previous_missing"):
        publish_generation(
            state_dir,
            [domain_update(checked_at=later, key="replacement.test")],
            created_at=later,
            synthetic=False,
            refresh_plan=RefreshPlan(snapshot_id=None),
        )

    assert not pointer_path.exists()
    assert moved_pointer.read_bytes() == pointer_bytes
    assert {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (state_dir / "snapshots").iterdir()
    } == inventory
    pinned = GenerationStore(state_dir).open_snapshot(first["snapshot_id"])
    assert pinned is not None
    try:
        assert source_sets(
            pinned.lookup(parse_url("https://retained.test/pay"), later)
        ) == {"feed"}
    finally:
        pinned.close()

    # Restoring the pointer is the explicit recovery, and a plan with the same
    # expected id can then publish while retaining the prior source.
    os.replace(moved_pointer, pointer_path)
    assert pointer_path.read_bytes() == pointer_bytes
    retried = publish_generation(
        state_dir,
        [domain_update(checked_at=later, key="replacement.test")],
        created_at=later,
        synthetic=False,
        refresh_plan=refresh_plan(state_dir),
    )
    assert retried["published"] is True
    assert current_source_names(state_dir) == ["feed"]
    assert source_sets(
        lookup(state_dir, "https://replacement.test/pay", later)
    ) == {"feed"}
    assert lookup(state_dir, "https://retained.test/pay", later) == ()


def test_existing_unreadable_pointer_aborts_publication_and_preserves_state(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    at = FIXTURE_CLOCK
    first = publish_generation(
        state_dir,
        [domain_update(checked_at=at, key="kept.test")],
        created_at=at,
        synthetic=False,
    )
    pointer_path = state_dir / "current.json"
    good_pointer_bytes = pointer_path.read_bytes()
    later = at + timedelta(minutes=5)

    def assert_generation_preserved() -> None:
        snapshot = GenerationStore(state_dir).open_snapshot()
        assert snapshot is not None
        try:
            assert snapshot.snapshot_id == first["snapshot_id"]
            assert snapshot.checksum == first["checksum"]
            assert source_sets(
                snapshot.lookup(parse_url("https://kept.test/pay"), later)
            ) == {"feed"}
        finally:
            snapshot.close()

    # A pointer that exists but is not valid JSON is a read failure, not an
    # empty state.  Publication must abort and leave the pointer and retained
    # snapshots untouched.
    pointer_path.write_text("{not json", encoding="utf-8")
    corrupt_bytes = pointer_path.read_bytes()
    corrupt_inventory = sorted(
        path.name for path in (state_dir / "snapshots").iterdir()
    )
    with pytest.raises(
        SnapshotError, match="prior_generation_unreadable"
    ) as corrupt:
        publish_generation(
            state_dir,
            [domain_update(checked_at=later, key="dropped.test")],
            created_at=later,
            synthetic=False,
        )
    assert isinstance(corrupt.value.__cause__, SnapshotError)
    assert "pointer_invalid_json" in str(corrupt.value.__cause__)
    assert pointer_path.read_bytes() == corrupt_bytes
    assert (
        sorted(path.name for path in (state_dir / "snapshots").iterdir())
        == corrupt_inventory
    )

    # Restore the pointer, then exercise a validation failure rather than a
    # parse failure: the pointer is readable JSON but names the wrong digest.
    pointer_path.write_bytes(good_pointer_bytes)
    good_payload = read_pointer(state_dir)
    bad_payload = dict(good_payload, database_sha256="0" * 64)
    write_pointer(state_dir, bad_payload)
    validation_bytes = pointer_path.read_bytes()
    validation_inventory = sorted(
        path.name for path in (state_dir / "snapshots").iterdir()
    )
    with pytest.raises(
        SnapshotError, match="prior_generation_unreadable"
    ) as invalid:
        publish_generation(
            state_dir,
            [domain_update(checked_at=later, key="dropped.test")],
            created_at=later,
            synthetic=False,
        )
    assert isinstance(invalid.value.__cause__, SnapshotError)
    assert "metadata_checksum_mismatch" in str(invalid.value.__cause__)
    assert pointer_path.read_bytes() == validation_bytes
    assert (
        sorted(path.name for path in (state_dir / "snapshots").iterdir())
        == validation_inventory
    )

    # Restoring the last good pointer provides the explicit retry path.
    pointer_path.write_bytes(good_pointer_bytes)
    assert_generation_preserved()
    retried = publish_generation(
        state_dir,
        [domain_update(checked_at=later, key="retried.test")],
        created_at=later,
        synthetic=False,
    )
    assert retried["published"] is True
    snapshot = GenerationStore(state_dir).open_snapshot()
    assert snapshot is not None
    try:
        assert snapshot.snapshot_id == retried["snapshot_id"]
        assert source_sets(
            snapshot.lookup(parse_url("https://retried.test/pay"), later)
        ) == {"feed"}
        assert snapshot.lookup(parse_url("https://kept.test/pay"), later) == ()
    finally:
        snapshot.close()


# ---------------------------------------------------------------------------
# 11. Downloader allowlist and payload limits
# ---------------------------------------------------------------------------


class FakeResponse:
    def __init__(
        self,
        body: bytes = b"",
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
    ) -> None:
        self._body = body
        self._offset = 0
        self.status = status
        self.headers = headers or {}
        self.closed = False

    def read(self, amount: int = -1) -> bytes:
        if amount < 0:
            amount = len(self._body) - self._offset
        chunk = self._body[self._offset : self._offset + amount]
        self._offset += len(chunk)
        return chunk

    def getcode(self) -> int:
        return self.status

    def close(self) -> None:
        self.closed = True


def test_downloader_rejects_unconfigured_endpoints_without_network() -> None:
    called = False

    def opener(request: Any, timeout: float) -> FakeResponse:
        nonlocal called
        called = True
        return FakeResponse(headers={"Content-Type": "text/plain"})

    with pytest.raises(feeds.FeedError) as error:
        feeds.download_source(
            feeds.CERT_CONFIG,
            endpoint="https://evil.test/domains.txt",
            opener=opener,
        )
    assert error.value.category == feeds.ENDPOINT_NOT_ALLOWED

    with pytest.raises(feeds.FeedError) as error:
        feeds.download_source(
            feeds.CERT_CONFIG,
            endpoint="http://hole.cert.pl/domains/v2/domains.txt",
            opener=opener,
        )
    assert error.value.category == feeds.ENDPOINT_NOT_ALLOWED

    with pytest.raises(feeds.FeedError) as error:
        feeds.download_source(
            feeds.CERT_CONFIG,
            endpoint="https://hole.cert.pl/other/domains.txt",
            opener=opener,
        )
    assert error.value.category == feeds.ENDPOINT_NOT_ALLOWED
    assert called is False


def test_downloader_rejects_oversize_and_corrupt_payloads() -> None:
    small = dataclasses.replace(
        feeds.CERT_CONFIG,
        max_compressed_bytes=64,
        max_decompressed_bytes=128,
    )

    with pytest.raises(feeds.FeedError) as error:
        feeds.download_source(
            small,
            opener=lambda request, timeout: FakeResponse(
                b"a" * 65, headers={"Content-Type": "text/plain"}
            ),
        )
    assert error.value.category == feeds.OVERSIZE_COMPRESSED

    bomb = gzip.compress(b"a" * 4096)
    assert len(bomb) <= small.max_compressed_bytes
    with pytest.raises(feeds.FeedError) as error:
        feeds.download_source(
            small,
            opener=lambda request, timeout: FakeResponse(
                bomb,
                headers={
                    "Content-Type": "text/plain",
                    "Content-Encoding": "gzip",
                },
            ),
        )
    assert error.value.category == feeds.OVERSIZE_DECOMPRESSED

    with pytest.raises(feeds.FeedError) as error:
        feeds.download_source(
            small,
            opener=lambda request, timeout: FakeResponse(
                b"definitely not gzip",
                headers={
                    "Content-Type": "text/plain",
                    "Content-Encoding": "gzip",
                },
            ),
        )
    assert error.value.category == feeds.CORRUPT_GZIP

    with pytest.raises(feeds.FeedError) as error:
        feeds.download_source(
            small,
            opener=lambda request, timeout: FakeResponse(
                b"<html></html>", headers={"Content-Type": "text/html"}
            ),
        )
    assert error.value.category == feeds.WRONG_CONTENT_TYPE


def test_downloader_supports_conditional_304_and_valid_gzip() -> None:
    def not_modified(request: Any, timeout: float) -> FakeResponse:
        assert request.get_header("If-none-match") == '"etag-1"'
        return FakeResponse(
            status=304,
            headers={"ETag": '"etag-1"', "Content-Type": "text/plain"},
        )

    result = feeds.download_source(
        feeds.CERT_CONFIG,
        etag='"etag-1"',
        opener=not_modified,
    )
    assert result.not_modified is True
    assert result.content is None
    assert result.etag == '"etag-1"'

    body = b"both.test\nexample.test\n"
    compressed = gzip.compress(body)
    result = feeds.download_source(
        feeds.CERT_CONFIG,
        opener=lambda request, timeout: FakeResponse(
            compressed,
            headers={
                "Content-Type": "text/plain; charset=utf-8",
                "Content-Encoding": "gzip",
            },
        ),
    )
    assert result.not_modified is False
    assert result.content == body
    assert result.content_sha256 == feeds._sha256(body)


# ---------------------------------------------------------------------------
# 12. Read-only reader semantics
# ---------------------------------------------------------------------------


def test_snapshot_connection_is_read_only(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    publish(DEMO_DIR, state_dir)
    snapshot = GenerationStore(state_dir).open_snapshot()
    assert snapshot is not None
    try:
        assert snapshot.connection.execute("PRAGMA query_only").fetchone()[0] == 1
        with pytest.raises(sqlite3.OperationalError):
            snapshot.connection.execute(
                "INSERT INTO entries (source_id, key, scope) "
                "VALUES ('cert', 'write.test', 'domain')"
            )
        with pytest.raises(sqlite3.OperationalError):
            snapshot.connection.execute("DELETE FROM entries")
    finally:
        snapshot.close()
    snapshot.close()  # idempotent
    with pytest.raises(SnapshotError):
        snapshot.lookup(parse_url("https://checkout.test/a"), FIXTURE_CLOCK)


# ---------------------------------------------------------------------------
# 13. Synthetic provenance
# ---------------------------------------------------------------------------


def test_synthetic_flag_and_fixture_clock_are_explicit(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    summary = publish(DEMO_DIR, state_dir)
    assert summary["synthetic"] is True
    assert summary["fixture_clock"] == iso(FIXTURE_CLOCK)
    assert summary["created_at"] == iso(FIXTURE_CLOCK)

    store = GenerationStore(state_dir, clock=lambda: FIXTURE_CLOCK)
    snapshot = store.open_snapshot()
    assert snapshot is not None
    try:
        assert snapshot.synthetic is True
        assert snapshot.fixture_clock == FIXTURE_CLOCK
        assert snapshot.created_at == FIXTURE_CLOCK
    finally:
        snapshot.close()

    with Path(summary["metadata_path"]).open("r", encoding="utf-8") as handle:
        metadata = json.load(handle)
    assert metadata["synthetic"] is True
    assert metadata["fixture_clock"] == iso(FIXTURE_CLOCK)
    assert metadata["snapshot_id"] == summary["snapshot_id"]
    assert metadata["database_sha256"] == summary["checksum"]
    assert {source["count"] for source in metadata["sources"]} == {3, 5}

    report = store.readiness()
    assert report.snapshot_id == summary["snapshot_id"]
    report_fields = {field.name for field in dataclasses.fields(report)}
    assert report_fields == {"snapshot_id", "policy_id", "sources", "reasons"}

    # No report may leak entry keys, submitted URLs or feed contents.
    for payload in (summary, metadata):
        rendered = json.dumps(payload)
        for secret in (
            "checkout.test",
            "both.test",
            "legacy-payment.test",
            "phishtank_online.json",
        ):
            assert secret not in rendered
    assert "checkout.test" not in repr(report)


# ---------------------------------------------------------------------------
# 14. Health ages at the injected decision instant
# ---------------------------------------------------------------------------


def test_source_health_uses_the_injected_clock_while_the_store_stays_alive(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    publish(DEMO_DIR, state_dir)
    clock = MutableClock(FIXTURE_CLOCK)
    store = GenerationStore(state_dir, clock=clock)

    report = store.readiness()
    assert report.reasons == ()
    assert {source.status for source in report.sources} == {"fresh"}
    assert {source.age_seconds for source in report.sources} == {0}

    clock.advance(timedelta(minutes=10))
    report = store.readiness()
    assert report.reasons == ()
    assert {source.age_seconds for source in report.sources} == {600}

    clock.advance(timedelta(hours=4) - timedelta(minutes=10))
    report = store.readiness()
    assert report.reasons == ("no_usable_required_source",)
    assert {source.status for source in report.sources} == {"stale"}
    assert {source.age_seconds for source in report.sources} == {4 * 60 * 60}

    snapshot = store.open_snapshot()
    assert snapshot is not None
    try:
        healthy = {
            item.source_id: item for item in snapshot.source_health(FIXTURE_CLOCK)
        }
        assert {item.status for item in healthy.values()} == {"fresh"}
        expired = {
            item.source_id: item
            for item in snapshot.source_health(clock.value)
        }
        assert {item.status for item in expired.values()} == {"stale"}
        assert expired["cert"].age_seconds == 4 * 60 * 60

        naive = datetime(2026, 11, 21, 12, 0)
        with pytest.raises(ValueError):
            snapshot.source_health(naive)
        with pytest.raises(ValueError):
            snapshot.lookup(parse_url("https://checkout.test/a"), naive)
    finally:
        snapshot.close()


# ---------------------------------------------------------------------------
# Supporting parser/validation checks
# ---------------------------------------------------------------------------


def test_anomalous_count_drop_is_configurable() -> None:
    config = dataclasses.replace(
        feeds.PHISHTANK_CONFIG, min_entries=0, max_drop_fraction=0.5
    )
    entries = tuple(feeds.FeedEntry(key=f"https://drop.test/{index}") for index in range(4))
    with pytest.raises(feeds.FeedError) as error:
        feeds.validate_feed(config, entries, previous_count=10)
    assert error.value.category == feeds.COUNT_DROP

    five = tuple(feeds.FeedEntry(key=f"https://drop.test/{index}") for index in range(5))
    feeds.validate_feed(config, five, previous_count=10)

    demo = dataclasses.replace(config, max_drop_fraction=None)
    feeds.validate_feed(demo, entries, previous_count=10)


def test_naive_fixture_clock_is_rejected(tmp_path: Path) -> None:
    fixture_dir = copy_demo(tmp_path)
    meta = read_meta(fixture_dir)
    meta["fixture_clock"] = "2026-11-21T12:00:00"
    write_meta(fixture_dir, meta)
    with pytest.raises(ValueError):
        publish(fixture_dir, tmp_path / "state")
    assert not (tmp_path / "state" / "current.json").exists()


# ---------------------------------------------------------------------------
# 15. Snapshot-by-id interface for evaluation and replay
# ---------------------------------------------------------------------------


def test_snapshot_by_explicit_id_and_generation_ids_order(tmp_path: Path) -> None:
    fixture_dir = copy_demo(tmp_path)
    state_dir = tmp_path / "state"
    first = publish(fixture_dir, state_dir)

    later = FIXTURE_CLOCK + timedelta(minutes=5)
    set_clock(fixture_dir, later)
    append_phish(fixture_dir, "https://explicit-id.test/pay", 930001)
    configure_source(fixture_dir, "cert", checked_at=later, result="unchanged")
    configure_source(fixture_dir, "phishtank", checked_at=later)
    second = publish(fixture_dir, state_dir)
    assert first["snapshot_id"] != second["snapshot_id"]

    store = GenerationStore(state_dir, clock=lambda: later)
    expected = (second["snapshot_id"], first["snapshot_id"])
    assert store.generation_ids() == expected
    assert store.generation_ids() == expected  # deterministic and newest first

    old = store.open_snapshot(first["snapshot_id"])
    assert old is not None
    try:
        assert old.snapshot_id == first["snapshot_id"]
        assert old.lookup(parse_url("https://explicit-id.test/pay"), later) == ()
        assert source_sets(
            old.lookup(parse_url("https://checkout.test/a"), later)
        ) == {"phishtank"}
    finally:
        old.close()

    new = store.open_snapshot(second["snapshot_id"])
    assert new is not None
    try:
        assert source_sets(
            new.lookup(parse_url("https://explicit-id.test/pay"), later)
        ) == {"phishtank"}
    finally:
        new.close()

    current = store.open_snapshot()
    assert current is not None
    try:
        assert current.snapshot_id == second["snapshot_id"]
    finally:
        current.close()


def test_explicit_snapshot_id_rejects_unknown_and_traversal(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    publish(DEMO_DIR, state_dir)
    store = GenerationStore(state_dir)

    with pytest.raises(SnapshotError, match="snapshot_not_found"):
        store.open_snapshot("snap-19990101T000000Z-0000000000")

    for invalid in (
        "",
        "..",
        "../current",
        "..\\current",
        "snap-20261121T120000Z-01d6f6e9d9/../other",
        "snap-20261121T120000Z-01d6f6e9d9.sqlite",
        "not-a-snapshot",
    ):
        with pytest.raises(SnapshotError, match="snapshot_id_invalid"):
            store.open_snapshot(invalid)
    with pytest.raises(SnapshotError, match="snapshot_id_invalid"):
        store.open_snapshot(123)  # type: ignore[arg-type]

    # An absent file with a valid-looking name is not a fallback to current.
    with pytest.raises(SnapshotError, match="snapshot_not_found"):
        store.open_snapshot("snap-20261121T130000Z-aaaaaaaaaa")


def test_generation_ids_skip_invalid_or_foreign_files(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    publish(DEMO_DIR, state_dir)
    snapshots = state_dir / "snapshots"
    junk_id = "snap-20261121T130000Z-aaaaaaaaaa"
    (snapshots / f"{junk_id}.sqlite").write_bytes(b"not sqlite")
    (snapshots / "unrelated.sqlite").write_bytes(b"not sqlite")
    (snapshots / f"{junk_id}.json").write_text("{}", encoding="utf-8")

    ids = GenerationStore(state_dir).generation_ids()
    assert junk_id not in ids
    assert len(ids) == 1
    assert ids[0].startswith("snap-20261121T120000Z-")


def test_historical_snapshot_validation_uses_the_bounded_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture_dir = copy_demo(tmp_path)
    state_dir = tmp_path / "state"
    first = publish(fixture_dir, state_dir)
    store = GenerationStore(state_dir)

    calls: list[Path] = []
    original = store_module._sha256_file

    def counting_digest(path: Path) -> str:
        calls.append(Path(path))
        return original(path)

    monkeypatch.setattr(store_module, "_sha256_file", counting_digest)

    opened = store.open_snapshot(first["snapshot_id"])
    assert opened is not None
    opened.close()
    assert len(calls) == 1

    calls.clear()
    for _ in range(3):
        repeated = store.open_snapshot(first["snapshot_id"])
        assert repeated is not None
        repeated.close()
    assert calls == []  # a historical id is not re-hashed per open
    assert store.generation_ids() == (first["snapshot_id"],)
    assert calls == []

    later = FIXTURE_CLOCK + timedelta(minutes=5)
    set_clock(fixture_dir, later)
    append_phish(fixture_dir, "https://cache-by-id.test/pay", 930002)
    configure_source(fixture_dir, "cert", checked_at=later, result="unchanged")
    configure_source(fixture_dir, "phishtank", checked_at=later)
    second = publish(fixture_dir, state_dir)

    calls.clear()
    still_cached = store.open_snapshot(first["snapshot_id"])
    assert still_cached is not None
    still_cached.close()
    assert calls == []  # the prior generation stayed in the bounded cache

    current = store.open_snapshot()
    assert current is not None
    try:
        assert current.snapshot_id == second["snapshot_id"]
    finally:
        current.close()
    assert len(calls) == 1  # only the new generation needed validation
    assert len(store._validated) <= store_module.VALIDATED_CACHE_LIMIT


def test_rewritten_metadata_or_database_forces_revalidation(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    summary = publish(DEMO_DIR, state_dir)
    store = GenerationStore(state_dir)
    snapshot = store.open_snapshot()
    assert snapshot is not None
    snapshot.close()

    metadata_path = Path(str(summary["metadata_path"]))
    database_path = Path(str(summary["path"]))
    original_metadata = metadata_path.read_text(encoding="utf-8")
    payload = json.loads(original_metadata)
    payload["database_sha256"] = "0" * 64
    metadata_path.write_text(json.dumps(payload), encoding="utf-8")
    os.utime(metadata_path, None)

    with pytest.raises(SnapshotError, match="metadata_checksum_mismatch"):
        store.open_snapshot()
    with pytest.raises(
        SnapshotError,
        match="(metadata_checksum_mismatch|database_digest_mismatch)",
    ):
        store.open_snapshot(str(summary["snapshot_id"]))

    metadata_path.write_text(original_metadata, encoding="utf-8")
    os.utime(metadata_path, None)
    restored = store.open_snapshot()
    assert restored is not None
    restored.close()

    # A pointer rewrite is also a new identity; a cached validation may not
    # mask a contradictory created_at.
    original_pointer = read_pointer(state_dir)
    write_pointer(
        state_dir,
        dict(original_pointer, created_at=iso(FIXTURE_CLOCK + timedelta(seconds=1))),
    )
    with pytest.raises(SnapshotError, match="database_created_at_mismatch"):
        store.open_snapshot()
    write_pointer(state_dir, original_pointer)

    original_database = database_path.read_bytes()
    database_path.write_bytes(original_database + b"corruption")
    os.utime(database_path, None)
    with pytest.raises(SnapshotError, match="database_digest_mismatch"):
        store.open_snapshot()

    database_path.write_bytes(original_database)
    os.utime(database_path, None)
    repaired = store.open_snapshot()
    assert repaired is not None
    repaired.close()


# ---------------------------------------------------------------------------
# 16. Future evidence and the exact freshness boundary
# ---------------------------------------------------------------------------


def test_decision_instant_before_check_time_is_future_and_unusable(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    publish(DEMO_DIR, state_dir)
    before = FIXTURE_CLOCK - timedelta(days=1)

    store = GenerationStore(state_dir, clock=lambda: before)
    report = store.readiness()
    assert report.reasons == (
        "required_evidence_future",
        "no_usable_required_source",
    )
    assert {source.status for source in report.sources} == {"future"}
    assert {source.age_seconds for source in report.sources} == {-24 * 60 * 60}

    snapshot = store.open_snapshot()
    assert snapshot is not None
    try:
        assert snapshot.lookup(parse_url("https://checkout.test/a"), before) == ()
        assert {
            item.source_id: item.status for item in snapshot.source_health(before)
        } == {"cert": "future", "phishtank": "future"}
        future_decision = decide(
            parsed=parse_url("https://checkout.test/a"),
            snapshot=snapshot,
            policy=DEFAULT_POLICY,
            at=before,
        )
        assert future_decision.verdict == "Unknown"
        assert "fresh_abuse_match" not in future_decision.reason_codes
        at_check = decide(
            parsed=parse_url("https://checkout.test/a"),
            snapshot=snapshot,
            policy=DEFAULT_POLICY,
            at=FIXTURE_CLOCK,
        )
        assert at_check.verdict == "Malicious"
    finally:
        snapshot.close()


def test_mixed_future_required_source_blocks_readiness_and_lookup(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    at = FIXTURE_CLOCK
    earlier = at - timedelta(minutes=20)
    publish_generation(
        state_dir,
        [
            demo_downloaded_update(
                "cert", checked_at=earlier, entries=("mixed.test",)
            ),
            demo_downloaded_update(
                "phishtank",
                checked_at=at,
                entries=("https://mixed.test/a",),
            ),
        ],
        created_at=at,
        synthetic=False,
    )

    between = at - timedelta(minutes=10)
    store = GenerationStore(state_dir, clock=lambda: between)
    report = store.readiness()
    # CERT is fresh at this instant, but the required PhishTank check has not
    # happened yet, so the snapshot cannot be trusted for a decision.
    assert report.reasons == ("required_evidence_future",)
    assert {source.source_id: source.status for source in report.sources} == {
        "cert": "fresh",
        "phishtank": "future",
    }

    snapshot = store.open_snapshot()
    assert snapshot is not None
    try:
        assert source_sets(
            snapshot.lookup(parse_url("https://mixed.test/a"), between)
        ) == {"cert"}
        assert source_sets(
            snapshot.lookup(parse_url("https://mixed.test/a"), at)
        ) == {"cert", "phishtank"}
    finally:
        snapshot.close()


def test_freshness_ttl_boundary_is_half_open(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    publish(DEMO_DIR, state_dir)
    store = GenerationStore(state_dir, clock=lambda: FIXTURE_CLOCK)
    snapshot = store.open_snapshot()
    assert snapshot is not None

    def health(at: datetime) -> dict[str, Any]:
        return {item.source_id: item for item in snapshot.source_health(at)}

    cert_ttl = FIXTURE_CLOCK + timedelta(seconds=1800)
    just_before = cert_ttl - timedelta(seconds=1)
    just_after = cert_ttl + timedelta(seconds=1)

    assert health(FIXTURE_CLOCK)["cert"].status == "fresh"
    assert health(FIXTURE_CLOCK)["cert"].age_seconds == 0
    assert health(FIXTURE_CLOCK + timedelta(seconds=1))["cert"].status == "fresh"
    assert health(FIXTURE_CLOCK + timedelta(seconds=1))["cert"].age_seconds == 1
    assert health(just_before)["cert"].status == "fresh"
    assert health(just_before)["cert"].age_seconds == 1799
    assert health(cert_ttl)["cert"].status == "stale"
    assert health(cert_ttl)["cert"].age_seconds == 1800
    assert health(just_after)["cert"].status == "stale"
    assert health(just_after)["cert"].age_seconds == 1801

    # The stale source contributes no match at the exact TTL boundary, while
    # the still-fresh PhishTank exact row survives.
    assert source_sets(
        snapshot.lookup(parse_url("https://both.test/pay"), cert_ttl)
    ) == {"phishtank"}
    assert source_sets(
        snapshot.lookup(parse_url("https://both.test/pay"), just_after)
    ) == {"phishtank"}

    phishtank_ttl = FIXTURE_CLOCK + timedelta(seconds=10800)
    assert health(phishtank_ttl - timedelta(seconds=1))["phishtank"].status == "fresh"
    assert health(phishtank_ttl)["phishtank"].status == "stale"
    assert snapshot.lookup(parse_url("https://checkout.test/a"), phishtank_ttl) == ()
    snapshot.close()

    at_expiry = GenerationStore(state_dir, clock=lambda: phishtank_ttl)
    assert at_expiry.readiness().reasons == ("no_usable_required_source",)


# ---------------------------------------------------------------------------
# 17. Publication provenance and ordering
# ---------------------------------------------------------------------------


def test_synthetic_to_real_transition_cannot_carry_prior_records(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    publish(DEMO_DIR, state_dir)
    pointer_before = read_pointer(state_dir)
    later = FIXTURE_CLOCK + timedelta(minutes=5)

    with pytest.raises(
        SnapshotError, match="generation_mode_transition_carries_prior"
    ):
        publish_generation(
            state_dir,
            [
                demo_failed_update("cert", attempted_at=later),
                demo_failed_update("phishtank", attempted_at=later),
            ],
            created_at=later,
            synthetic=False,
        )
    assert read_pointer(state_dir) == pointer_before

    # A 304 carry-forward is also a carry even though it has a new check time.
    with pytest.raises(
        SnapshotError, match="generation_mode_transition_carries_prior"
    ):
        publish_generation(
            state_dir,
            [
                SourceUpdate(
                    source_id="cert",
                    scope="domain",
                    required=True,
                    stale_after_seconds=1800,
                    result="unchanged",
                    checked_at=later,
                ),
                SourceUpdate(
                    source_id="phishtank",
                    scope="exact_url",
                    required=True,
                    stale_after_seconds=10800,
                    result="unchanged",
                    checked_at=later,
                ),
            ],
            created_at=later,
            synthetic=False,
        )
    assert read_pointer(state_dir) == pointer_before

    # A mixed full replacement plus one failed carry is still a carry.
    with pytest.raises(
        SnapshotError, match="generation_mode_transition_carries_prior"
    ):
        publish_generation(
            state_dir,
            [
                demo_downloaded_update(
                    "cert", checked_at=later, entries=("mode.test",)
                ),
                demo_failed_update("phishtank", attempted_at=later),
            ],
            created_at=later,
            synthetic=False,
        )

    snapshot = GenerationStore(state_dir).open_snapshot()
    assert snapshot is not None
    try:
        assert snapshot.synthetic is True
        assert source_sets(
            snapshot.lookup(
                parse_url("https://checkout.test/a"), FIXTURE_CLOCK
            )
        ) == {"phishtank"}
    finally:
        snapshot.close()


def test_real_generation_can_start_from_a_full_downloaded_replacement(
    tmp_path: Path,
) -> None:
    scratch = tmp_path / "scratch"
    at = FIXTURE_CLOCK
    summary = publish_generation(
        scratch,
        [domain_update(checked_at=at, key="real.test")],
        created_at=at,
        synthetic=False,
    )
    assert summary["synthetic"] is False
    snapshot = GenerationStore(scratch).open_snapshot()
    assert snapshot is not None
    try:
        assert snapshot.synthetic is False
        assert source_sets(
            snapshot.lookup(parse_url("https://real.test/pay"), at)
        ) == {"feed"}
    finally:
        snapshot.close()

    state_dir = tmp_path / "state"
    publish(DEMO_DIR, state_dir)
    later = FIXTURE_CLOCK + timedelta(minutes=5)
    replacement = publish_generation(
        state_dir,
        [
            demo_downloaded_update(
                "cert", checked_at=later, entries=("replacement.test",)
            ),
            demo_downloaded_update(
                "phishtank",
                checked_at=later,
                entries=("https://replacement.test/a",),
            ),
        ],
        created_at=later,
        synthetic=False,
    )
    assert replacement["synthetic"] is False

    snapshot = GenerationStore(state_dir).open_snapshot()
    assert snapshot is not None
    try:
        assert snapshot.synthetic is False
        # The synthetic checkout row is gone, not carried into real evidence.
        assert snapshot.lookup(parse_url("https://checkout.test/a"), later) == ()
        assert source_sets(
            snapshot.lookup(parse_url("https://replacement.test/a"), later)
        ) == {"cert", "phishtank"}
        assert source_sets(
            snapshot.lookup(parse_url("https://pay.replacement.test/"), later)
        ) == {"cert"}
    finally:
        snapshot.close()


def test_unchanged_update_requires_a_prior_verified_source(
    tmp_path: Path,
) -> None:
    at = FIXTURE_CLOCK
    state_dir = tmp_path / "state"
    with pytest.raises(SnapshotError, match="source_unchanged_without_prior"):
        publish_generation(
            state_dir,
            [
                SourceUpdate(
                    source_id="feed",
                    scope="domain",
                    required=True,
                    stale_after_seconds=3600,
                    result="unchanged",
                    checked_at=at,
                )
            ],
            created_at=at,
            synthetic=False,
        )
    assert not (state_dir / "current.json").exists()

    # A prior source row exists but never proved a successful check/digest.
    publish_generation(
        state_dir,
        [
            domain_update(checked_at=at, key="present.test"),
            SourceUpdate(
                source_id="other",
                scope="domain",
                required=False,
                stale_after_seconds=3600,
                result="failed",
                error_category="download_failed",
                attempted_at=at,
            ),
        ],
        created_at=at,
        synthetic=False,
    )
    pointer_before = read_pointer(state_dir)
    later = at + timedelta(minutes=1)
    with pytest.raises(SnapshotError, match="source_unchanged_without_prior"):
        publish_generation(
            state_dir,
            [
                SourceUpdate(
                    source_id="other",
                    scope="domain",
                    required=False,
                    stale_after_seconds=3600,
                    result="unchanged",
                    checked_at=later,
                )
            ],
            created_at=later,
            synthetic=False,
        )
    assert read_pointer(state_dir) == pointer_before


def test_future_source_timestamps_are_rejected_before_publication(
    tmp_path: Path,
) -> None:
    at = FIXTURE_CLOCK

    checked_state = tmp_path / "checked"
    with pytest.raises(SnapshotError, match="source_checked_at_future"):
        publish_generation(
            checked_state,
            [
                domain_update(
                    checked_at=at + timedelta(seconds=1), key="future.test"
                )
            ],
            created_at=at,
            synthetic=False,
        )
    assert not (checked_state / "current.json").exists()

    fetched_state = tmp_path / "fetched"
    with pytest.raises(SnapshotError, match="source_fetched_at_future"):
        publish_generation(
            fetched_state,
            [
                domain_update(
                    checked_at=at,
                    fetched_at=at + timedelta(seconds=1),
                    key="future.test",
                )
            ],
            created_at=at,
            synthetic=False,
        )
    assert not (fetched_state / "current.json").exists()

    error_state = tmp_path / "error"
    published = "Sat, 21 Nov 2026 11:59:00 GMT"
    publish_generation(
        error_state,
        [
            domain_update(
                checked_at=at,
                key="ok.test",
                etag='"feed-1"',
                last_modified=published,
            )
        ],
        created_at=at,
        synthetic=False,
    )
    pointer_before = read_pointer(error_state)
    with pytest.raises(SnapshotError, match="source_last_error_at_future"):
        publish_generation(
            error_state,
            [
                SourceUpdate(
                    source_id="feed",
                    scope="domain",
                    required=True,
                    stale_after_seconds=3600,
                    result="failed",
                    error_category="timeout",
                    attempted_at=at + timedelta(seconds=1),
                )
            ],
            created_at=at,
            synthetic=False,
        )
    assert read_pointer(error_state) == pointer_before

    # A 304 confirmation may equal publication time; equality is not future.
    confirmed = at + timedelta(minutes=1)
    summary = publish_generation(
        error_state,
        [
            SourceUpdate(
                source_id="feed",
                scope="domain",
                required=True,
                stale_after_seconds=3600,
                result="unchanged",
                checked_at=confirmed,
                condition_sent=True,
                conditional_etag='"feed-1"',
                conditional_last_modified=published,
            )
        ],
        created_at=confirmed,
        synthetic=False,
    )
    assert summary["sources"][0]["checked_at"] == iso(confirmed)
    assert summary["sources"][0]["fetched_at"] == iso(at)
    assert summary["sources"][0]["count"] == 1


def test_out_of_order_writer_cannot_replace_newer_observation(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    first_at = FIXTURE_CLOCK
    publish_generation(
        state_dir,
        [domain_update(checked_at=first_at, key="old.test")],
        created_at=first_at,
        synthetic=False,
    )

    newer_at = first_at + timedelta(minutes=10)
    newer = publish_generation(
        state_dir,
        [domain_update(checked_at=newer_at, key="new.test")],
        created_at=newer_at,
        synthetic=False,
    )
    pointer_before = read_pointer(state_dir)

    delayed_at = first_at + timedelta(minutes=5)
    with pytest.raises(SnapshotError, match="source_checked_at_regressed"):
        publish_generation(
            state_dir,
            [domain_update(checked_at=delayed_at, key="delayed.test")],
            created_at=delayed_at,
            synthetic=False,
        )
    assert read_pointer(state_dir) == pointer_before

    snapshot = GenerationStore(state_dir).open_snapshot()
    assert snapshot is not None
    try:
        assert source_sets(
            snapshot.lookup(parse_url("https://new.test/pay"), newer_at)
        ) == {"feed"}
        assert snapshot.lookup(parse_url("https://delayed.test/pay"), newer_at) == ()
        assert snapshot.snapshot_id == newer["snapshot_id"]
    finally:
        snapshot.close()

    # A later failed attempt may retain the newer observation; it must not
    # replace it with an earlier check time.
    later_at = newer_at + timedelta(minutes=1)
    failed = publish_generation(
        state_dir,
        [
            SourceUpdate(
                source_id="feed",
                scope="domain",
                required=True,
                stale_after_seconds=3600,
                result="failed",
                error_category="timeout",
                attempted_at=later_at,
            )
        ],
        created_at=later_at,
        synthetic=False,
    )
    source = source_summary(failed, "feed")
    assert source["checked_at"] == iso(newer_at)
    assert source["last_result"] == "retained_after_error"
    assert source["error_category"] == "timeout"


def test_refresh_plan_merges_unplanned_sources_and_rejects_stale_unchanged(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    at = FIXTURE_CLOCK
    first = publish_generation(
        state_dir,
        [
            domain_update(
                checked_at=at,
                key="alpha-one.test",
                source_id="alpha",
                etag='"alpha-1"',
            ),
            domain_update(
                checked_at=at,
                key="beta-one.test",
                source_id="beta",
                etag='"beta-1"',
            ),
        ],
        created_at=at,
        synthetic=False,
    )
    plan = refresh_plan(state_dir)

    # Another writer replaces beta while an alpha refresh is in flight.
    beta_at = at + timedelta(minutes=5)
    publish_generation(
        state_dir,
        [
            domain_update(
                checked_at=beta_at,
                key="beta-two.test",
                source_id="beta",
                etag='"beta-2"',
            )
        ],
        created_at=beta_at,
        synthetic=False,
    )

    alpha_at = at + timedelta(minutes=10)
    merged = publish_generation(
        state_dir,
        [
            domain_update(
                checked_at=alpha_at,
                key="alpha-two.test",
                source_id="alpha",
                etag='"alpha-2"',
            )
        ],
        created_at=alpha_at,
        synthetic=False,
        refresh_plan=plan,
    )
    assert merged["refresh_plan"] == {
        "expected_snapshot_id": first["snapshot_id"],
        "status": "merged",
        "merged_sources": ["beta"],
    }
    assert source_summary(merged, "beta")["checked_at"] == iso(beta_at)
    assert source_sets(
        lookup(state_dir, "https://beta-two.test/pay", alpha_at)
    ) == {"beta"}
    assert source_sets(
        lookup(state_dir, "https://alpha-two.test/pay", alpha_at)
    ) == {"alpha"}
    assert lookup(state_dir, "https://beta-one.test/pay", alpha_at) == ()
    assert lookup(state_dir, "https://alpha-one.test/pay", alpha_at) == ()

    # A 304 for the plan's older alpha representation cannot confirm the
    # replacement that landed while the request was in flight.
    stale_at = alpha_at + timedelta(minutes=5)
    with pytest.raises(SnapshotError, match="refresh_plan_stale"):
        publish_generation(
            state_dir,
            [
                SourceUpdate(
                    source_id="alpha",
                    scope="domain",
                    required=True,
                    stale_after_seconds=3600,
                    result="unchanged",
                    checked_at=stale_at,
                    condition_sent=True,
                    conditional_etag='"alpha-1"',
                )
            ],
            created_at=stale_at,
            synthetic=False,
            refresh_plan=plan,
        )
    assert read_pointer(state_dir)["snapshot_id"] == merged["snapshot_id"]

    # A fresh plan and matching validator confirm only the check time; beta is
    # still merged, and alpha retains its replacement digest, count and fetch
    # time.
    current_plan = refresh_plan(state_dir)
    retry_at = stale_at + timedelta(minutes=5)
    retried = publish_generation(
        state_dir,
        [
            SourceUpdate(
                source_id="alpha",
                scope="domain",
                required=True,
                stale_after_seconds=3600,
                result="unchanged",
                checked_at=retry_at,
                condition_sent=True,
                conditional_etag='"alpha-2"',
            )
        ],
        created_at=retry_at,
        synthetic=False,
        refresh_plan=current_plan,
    )
    alpha = source_summary(retried, "alpha")
    assert alpha["last_result"] == "unchanged"
    assert alpha["checked_at"] == iso(retry_at)
    assert alpha["fetched_at"] == iso(alpha_at)
    assert alpha["count"] == 1
    assert retried["refresh_plan"] == {
        "expected_snapshot_id": current_plan.snapshot_id,
        "status": "current",
        "merged_sources": ["beta"],
    }
    assert source_sets(
        lookup(state_dir, "https://alpha-two.test/pay", retry_at)
    ) == {"alpha"}
    assert source_sets(
        lookup(state_dir, "https://beta-two.test/pay", retry_at)
    ) == {"beta"}


def test_refresh_plan_with_missing_previous_pointer_aborts_and_preserves_state(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    at = FIXTURE_CLOCK
    first = publish_generation(
        state_dir,
        [
            domain_update(checked_at=at, key="kept-cert.test", source_id="cert"),
            domain_update(
                checked_at=at, key="kept-phish.test", source_id="phishtank"
            ),
        ],
        created_at=at,
        synthetic=False,
    )
    plan = refresh_plan(state_dir)
    pointer_path = state_dir / "current.json"
    pointer_bytes = pointer_path.read_bytes()
    pointer_digest = hashlib.sha256(pointer_bytes).hexdigest()
    inventory = {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (state_dir / "snapshots").iterdir()
    }

    # The plan read this generation before fetching, then an external actor
    # removed the pointer.  A first-publication fallback would omit PhishTank.
    moved_pointer = state_dir / "current.json.removed"
    os.replace(pointer_path, moved_pointer)
    later = at + timedelta(minutes=5)
    with pytest.raises(
        SnapshotError, match="refresh_plan_previous_missing"
    ) as missing:
        publish_generation(
            state_dir,
            [
                domain_update(
                    checked_at=later, key="replacement-cert.test", source_id="cert"
                )
            ],
            created_at=later,
            synthetic=False,
            refresh_plan=plan,
        )
    assert "refresh_plan_previous_missing" in str(missing.value)

    # The failure preserved the absent pointer, the pointer bytes held aside,
    # and every immutable generation.  No replacement generation appeared.
    assert not pointer_path.exists()
    assert moved_pointer.read_bytes() == pointer_bytes
    assert hashlib.sha256(moved_pointer.read_bytes()).hexdigest() == pointer_digest
    assert {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (state_dir / "snapshots").iterdir()
    } == inventory
    assert GenerationStore(state_dir).open_snapshot() is None
    pinned = GenerationStore(state_dir).open_snapshot(first["snapshot_id"])
    assert pinned is not None
    try:
        assert source_sets(
            pinned.lookup(parse_url("https://kept-cert.test/pay"), later)
        ) == {"cert"}
        assert source_sets(
            pinned.lookup(parse_url("https://kept-phish.test/pay"), later)
        ) == {"phishtank"}
    finally:
        pinned.close()

    # The explicit recovery action is restoring the original pointer; then the
    # same-retry path retains both sources and no plan source is dropped.
    os.replace(moved_pointer, pointer_path)
    assert pointer_path.read_bytes() == pointer_bytes
    assert source_sets(
        lookup(state_dir, "https://kept-cert.test/pay", later)
    ) == {"cert"}
    assert source_sets(
        lookup(state_dir, "https://kept-phish.test/pay", later)
    ) == {"phishtank"}

    retried = publish_generation(
        state_dir,
        [
            domain_update(
                checked_at=later, key="replacement-cert.test", source_id="cert"
            )
        ],
        created_at=later,
        synthetic=False,
        refresh_plan=plan,
    )
    assert retried["refresh_plan"] == {
        "expected_snapshot_id": first["snapshot_id"],
        "status": "current",
        "merged_sources": ["phishtank"],
    }
    assert source_summary(retried, "phishtank")["count"] == 1
    assert source_sets(
        lookup(state_dir, "https://replacement-cert.test/pay", later)
    ) == {"cert"}
    assert lookup(state_dir, "https://kept-cert.test/pay", later) == ()
    assert source_sets(
        lookup(state_dir, "https://kept-phish.test/pay", later)
    ) == {"phishtank"}
    assert current_source_names(state_dir) == ["cert", "phishtank"]


# ---------------------------------------------------------------------------
# 18. Process-safe writer lock: serialization, delay and crash recovery
# ---------------------------------------------------------------------------


_WRITER_SCRIPT = r"""
import json
import sys
import time
from datetime import datetime
from pathlib import Path

from threat_provider import store

config = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))

def log(event):
    with open(config["events"], "a", encoding="utf-8") as handle:
        handle.write(event + "\n")
        handle.flush()

original_build = store._build_database

def delayed_build(path, generation, sources):
    log(config["label"] + "-build-enter")
    if config["hold_seconds"]:
        time.sleep(config["hold_seconds"])
    original_build(path, generation, sources)
    log(config["label"] + "-build-exit")

store._build_database = delayed_build

checked_at = datetime.fromisoformat(config["checked_at"].replace("Z", "+00:00"))
store.publish_generation(
    config["state_dir"],
    [
        store.SourceUpdate(
            source_id="feed",
            scope="domain",
            required=True,
            stale_after_seconds=3600,
            result="downloaded",
            checked_at=checked_at,
            fetched_at=checked_at,
            entries=(store.EntryInput(key=config["key"]),),
            content_sha256=config["digest"],
            content_bytes=10,
        )
    ],
    created_at=checked_at,
    synthetic=False,
    lock_timeout=config["lock_timeout"],
)
"""


_CRASH_SCRIPT = r"""
import json
import os
import sys
import time
from pathlib import Path

from threat_provider.store import _writer_lock

config = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
with _writer_lock(Path(config["state_dir"]), timeout=5.0):
    Path(config["marker"]).write_text("locked", encoding="utf-8")
    time.sleep(config["hold_seconds"])
    os._exit(7)
"""


def _write_script_config(tmp_path: Path, name: str, payload: dict[str, Any]) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _spawn_python(script: str, config_path: Path) -> subprocess.Popen[str]:
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.Popen(
        [sys.executable, "-c", script, str(config_path)],
        cwd=str(REPO_ROOT),
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def test_two_process_writers_serialize_and_keep_the_newer_observation(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    events = tmp_path / "events.log"
    older_at = FIXTURE_CLOCK
    newer_at = FIXTURE_CLOCK + timedelta(minutes=10)

    older_config = _write_script_config(
        tmp_path,
        "older.json",
        {
            "state_dir": str(state_dir),
            "events": str(events),
            "label": "older",
            "checked_at": iso(older_at),
            "key": "older.bulk.test",
            "digest": "a" * 64,
            "hold_seconds": 1.5,
            "lock_timeout": 10.0,
        },
    )
    newer_config = _write_script_config(
        tmp_path,
        "newer.json",
        {
            "state_dir": str(state_dir),
            "events": str(events),
            "label": "newer",
            "checked_at": iso(newer_at),
            "key": "newer.bulk.test",
            "digest": "b" * 64,
            "hold_seconds": 0,
            "lock_timeout": 10.0,
        },
    )

    processes: list[subprocess.Popen[str]] = []
    try:
        processes.append(_spawn_python(_WRITER_SCRIPT, older_config))
        wait_for(
            lambda: events.exists() and "older-build-enter" in events.read_text(
                encoding="utf-8"
            )
        )
        processes.append(_spawn_python(_WRITER_SCRIPT, newer_config))
        for process in processes:
            stdout, stderr = process.communicate(timeout=30)
            assert process.returncode == 0, (stdout, stderr)
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()

    assert events.read_text(encoding="utf-8").splitlines() == [
        "older-build-enter",
        "older-build-exit",
        "newer-build-enter",
        "newer-build-exit",
    ]

    # A third process observes even earlier evidence after the newer
    # generation is already published.  It must be rejected, not reverse the
    # newer record.
    delayed_config = _write_script_config(
        tmp_path,
        "delayed.json",
        {
            "state_dir": str(state_dir),
            "events": str(events),
            "label": "delayed",
            "checked_at": iso(FIXTURE_CLOCK + timedelta(minutes=5)),
            "key": "delayed.bulk.test",
            "digest": "c" * 64,
            "hold_seconds": 0,
            "lock_timeout": 10.0,
        },
    )
    delayed = _spawn_python(_WRITER_SCRIPT, delayed_config)
    stdout, stderr = delayed.communicate(timeout=30)
    assert delayed.returncode != 0, stdout
    assert "source_checked_at_regressed" in stderr

    snapshot = GenerationStore(state_dir).open_snapshot()
    assert snapshot is not None
    try:
        details = snapshot.source_details()
        assert len(details) == 1
        assert details[0].checked_at == newer_at
        rows = snapshot.connection.execute(
            "SELECT key FROM entries ORDER BY key"
        ).fetchall()
        assert [row[0] for row in rows] == ["newer.bulk.test"]
    finally:
        snapshot.close()


def test_os_writer_lock_times_out_then_recovers_after_a_crash(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    marker = tmp_path / "locked.marker"
    crash_config = _write_script_config(
        tmp_path,
        "crash.json",
        {
            "state_dir": str(state_dir),
            "marker": str(marker),
            "hold_seconds": 1.2,
        },
    )
    process = _spawn_python(_CRASH_SCRIPT, crash_config)
    try:
        wait_for(lambda: marker.exists())
        with pytest.raises(SnapshotError, match="writer_lock_timeout"):
            publish_generation(
                state_dir,
                [domain_update(checked_at=FIXTURE_CLOCK, key="blocked.test")],
                created_at=FIXTURE_CLOCK,
                synthetic=False,
                lock_timeout=0.3,
            )
        stdout, stderr = process.communicate(timeout=20)
        assert process.returncode == 7, (stdout, stderr)
    finally:
        if process.poll() is None:
            process.kill()

    started = time.perf_counter()
    summary = publish_generation(
        state_dir,
        [domain_update(checked_at=FIXTURE_CLOCK, key="after-crash.test")],
        created_at=FIXTURE_CLOCK,
        synthetic=False,
        lock_timeout=3.0,
    )
    elapsed = time.perf_counter() - started
    assert summary["published"] is True
    assert elapsed < 2.5

    # The path is retained for diagnostics, but the OS lock (released when the
    # crashed process exited) is what allowed this acquisition.
    lock_path = state_dir / ".sync.lock"
    assert lock_path.exists()
    assert str(os.getpid()) in lock_path.read_text(encoding="ascii")


# ---------------------------------------------------------------------------
# 19. Scaled cached-open and lookup microcheck
# ---------------------------------------------------------------------------


def test_large_generation_cached_open_and_lookup_microcheck(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    at = FIXTURE_CLOCK
    row_count = 100_000
    entries = tuple(
        EntryInput(key=f"host{index}.bulk.test") for index in range(row_count)
    )
    publish_generation(
        state_dir,
        [
            SourceUpdate(
                source_id="bulk",
                scope="domain",
                required=True,
                stale_after_seconds=86400,
                result="downloaded",
                checked_at=at,
                fetched_at=at,
                entries=entries,
                content_sha256="d" * 64,
                content_bytes=1,
            )
        ],
        created_at=at,
        synthetic=True,
        fixture_clock=at,
    )

    store = GenerationStore(state_dir, clock=lambda: at)
    started = time.perf_counter()
    first = store.open_snapshot()
    first_open_ms = (time.perf_counter() - started) * 1000.0
    assert first is not None
    first.close()

    cached_times: list[float] = []
    for _ in range(5):
        started = time.perf_counter()
        snapshot = store.open_snapshot()
        cached_times.append((time.perf_counter() - started) * 1000.0)
        assert snapshot is not None
        snapshot.close()

    snapshot = store.open_snapshot()
    assert snapshot is not None
    parsed = parse_url("https://host50000.bulk.test/invoice")
    lookup_times: list[float] = []
    try:
        for _ in range(5):
            started = time.perf_counter()
            matches = snapshot.lookup(parsed, at)
            lookup_times.append((time.perf_counter() - started) * 1000.0)
            assert source_sets(matches) == {"bulk"}
    finally:
        snapshot.close()

    cached_open_median = statistics.median(cached_times)
    lookup_median = statistics.median(lookup_times)
    print(
        f"100k-row microcheck: first_open={first_open_ms:.2f} ms, "
        f"cached_open_median={cached_open_median:.2f} ms, "
        f"lookup_median={lookup_median:.2f} ms"
    )
    assert cached_open_median < first_open_ms
    assert len(store._validated) == 1
