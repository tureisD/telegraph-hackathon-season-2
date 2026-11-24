"""Offline acceptance tests for the operational feed refresh path.

Every record and host is synthetic or from the reserved ``.test`` space.  The
default suite injects a fake vendor opener and makes no network request.  The
single live test is skipped unless ``TELEGRAPH_LIVE_FEED_TESTS=1`` is set.
"""

from __future__ import annotations

import bz2
import dataclasses
import gzip
import hashlib
import http.client
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import pytest

from threat_provider import feeds
from threat_provider import store as store_module
from threat_provider.store import GenerationStore, SnapshotError
from threat_provider.urls import parse_url
from tools.sync_feeds import FeedSyncError, main, sync_from_fixtures, sync_operational

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = REPO_ROOT / "fixtures" / "feeds" / "demo"
NOW = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
CERT_ENDPOINT = feeds.CERT_CONFIG.endpoint
PHISHTANK_KEY = "synthetic-app-key-123"
LIVE_FEED_TESTS = os.environ.get("TELEGRAPH_LIVE_FEED_TESTS") == "1"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class MutableClock:
    def __init__(self, value: datetime = NOW) -> None:
        self.value = value

    def __call__(self) -> datetime:
        return self.value

    def advance(self, delta: timedelta) -> None:
        self.value = self.value + delta


def cert_config(**overrides: Any) -> feeds.SourceConfig:
    values = {
        "min_entries": 1,
        "max_entries": 100,
        "max_compressed_bytes": 4096,
        "max_decompressed_bytes": 65536,
        "max_drop_fraction": None,
    }
    values.update(overrides)
    return dataclasses.replace(feeds.CERT_CONFIG, **values)


def phishtank_config(**overrides: Any) -> feeds.SourceConfig:
    values = {
        "min_entries": 1,
        "max_entries": 2000,
        "max_compressed_bytes": 2_000_000,
        "max_decompressed_bytes": 8_000_000,
        "max_drop_fraction": None,
    }
    values.update(overrides)
    return dataclasses.replace(feeds.PHISHTANK_CONFIG, **values)


def default_configs() -> dict[str, feeds.SourceConfig]:
    return {"cert": cert_config(), "phishtank": phishtank_config()}


def cert_body(domains: list[str]) -> bytes:
    return ("\n".join(domains) + "\n").encode("utf-8")


def phish_record(url: str, phish_id: int = 900001) -> dict[str, Any]:
    return {
        "phish_id": phish_id,
        "url": url,
        "submission_time": "2026-11-21T10:00:00+00:00",
        "verified": "yes",
        "online": "yes",
    }


def phish_body(records: list[dict[str, Any]]) -> bytes:
    return json.dumps(records).encode("utf-8")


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


def http_error_304(etag: str | None = None) -> urllib.error.HTTPError:
    headers = {"ETag": etag} if etag is not None else {}
    return urllib.error.HTTPError(
        CERT_ENDPOINT,
        304,
        "Not Modified",
        headers,
        io.BytesIO(b""),
    )


class FakeVendor:
    """A scripted vendor transport that never opens a socket."""

    def __init__(self) -> None:
        self._scripts: dict[str, list[Any]] = {}
        self.requests: list[tuple[str, urllib.request.Request]] = []

    def script(self, source_id: str, item: Any) -> None:
        self._scripts.setdefault(source_id, []).append(item)

    def opener_factory(
        self, config: feeds.SourceConfig
    ) -> Callable[[urllib.request.Request, float], FakeResponse]:
        def opener(request: urllib.request.Request, timeout: float) -> FakeResponse:
            assert timeout > 0
            self.requests.append((config.source_id, request))
            try:
                item = self._scripts[config.source_id].pop(0)
            except (KeyError, IndexError):
                raise AssertionError(f"unexpected fetch for {config.source_id}") from None
            if isinstance(item, BaseException):
                raise item
            if callable(item):
                return item(request)
            return item

        return opener


def vendor_response(
    source_id: str,
    value: str,
    etag: str | None = None,
) -> FakeResponse:
    """Build a fake 200 for a CERT domain or a PhishTank exact URL."""

    if source_id == "cert":
        headers = {"Content-Type": "text/plain"}
        if etag is not None:
            headers["ETag"] = etag
        return FakeResponse(cert_body([value]), headers=headers)
    headers = {"Content-Type": "application/json"}
    if etag is not None:
        headers["ETag"] = etag
    return FakeResponse(phish_body([phish_record(value)]), headers=headers)


def source_summary(summary: dict[str, Any], source_id: str) -> dict[str, Any]:
    assert summary.get("published") is True, summary
    for source in summary["sources"]:
        if source["source_id"] == source_id:
            return source
    raise AssertionError(f"missing summary source {source_id}")


def lookup_keys(
    state_dir: Path,
    url: str,
    at: datetime,
    *,
    snapshot_id: str | None = None,
) -> set[str]:
    store = GenerationStore(state_dir)
    snapshot = store.open_snapshot(snapshot_id)
    assert snapshot is not None
    try:
        matches = snapshot.lookup(parse_url(url), at)
        return {match.key for match in matches}
    finally:
        snapshot.close()


def read_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def metadata_source(summary: dict[str, Any], source_id: str) -> dict[str, Any]:
    with Path(summary["metadata_path"]).open("r", encoding="utf-8") as handle:
        metadata = json.load(handle)
    for source in metadata["sources"]:
        if source["source_id"] == source_id:
            return source
    raise AssertionError(f"missing metadata source {source_id}")


def current_source_ids(state_dir: Path) -> list[str]:
    snapshot = GenerationStore(state_dir).open_snapshot()
    assert snapshot is not None
    try:
        return [record.source_id for record in snapshot.source_details()]
    finally:
        snapshot.close()


def write_json(path: Path, payload: dict[str, Any]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")


def snapshot_inventory(state_dir: Path) -> dict[str, str]:
    return {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (state_dir / "snapshots").iterdir()
    }


_FRESH_REFRESH_SCRIPT = r"""
import dataclasses
import json
import os
import sys
from pathlib import Path

from threat_provider import feeds
from tools.sync_feeds import main, sync_operational

state_dir = Path(sys.argv[1])
action = sys.argv[2]
backup = Path(sys.argv[3]) if len(sys.argv) > 3 else None

active = {
    "cert": dataclasses.replace(
        feeds.CERT_CONFIG,
        min_entries=1,
        max_entries=100,
        max_compressed_bytes=4096,
        max_decompressed_bytes=65536,
        max_drop_fraction=None,
    ),
    "phishtank": dataclasses.replace(
        feeds.PHISHTANK_CONFIG,
        min_entries=1,
        max_entries=2000,
        max_compressed_bytes=2_000_000,
        max_decompressed_bytes=8_000_000,
        max_drop_fraction=None,
    ),
}
feeds.LIVE_CONFIGS.update(active)
moved = {"done": False}


def fake_download(source, **kwargs):
    if backup is not None and source.source_id == "cert" and not moved["done"]:
        os.replace(state_dir / "current.json", backup)
        moved["done"] = True
    fetched_at = kwargs["clock"]()
    if source.source_id == "cert":
        value = "seed-cert.test" if action == "seed" else "scheduled-cert.test"
        content = (value + "\n").encode("utf-8")
        content_type = "text/plain"
        etag = '"fresh-cert"'
    else:
        content = json.dumps(
            [
                {
                    "phish_id": 700001,
                    "url": "https://fresh-phish.test/pay",
                    "submission_time": "2026-11-21T10:00:00+00:00",
                    "verified": "yes",
                    "online": "yes",
                }
            ]
        ).encode("utf-8")
        content_type = "application/json"
        etag = '"fresh-phish"'
    return feeds.DownloadResult(
        source_id=source.source_id,
        endpoint=source.endpoint,
        not_modified=False,
        content=content,
        content_sha256=feeds._sha256(content),
        content_bytes=len(content),
        etag=etag,
        fetched_at=fetched_at,
        content_type=content_type,
    )


feeds.download_source = fake_download

if action == "seed":
    summary = sync_operational(
        state_dir,
        sources=["cert", "phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key="synthetic-app-key-123",
        configs=active,
    )
    print(json.dumps(summary, sort_keys=True))
    raise SystemExit(0 if summary.get("published") is True else 1)

raise SystemExit(
    main(
        [
            "--mode",
            "operational",
            "--state-dir",
            str(state_dir),
            "--source",
            "cert",
            "--allow-network",
        ]
    )
)
"""


def run_fresh_refresh(
    state_dir: Path,
    action: str,
    *,
    backup: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-c", _FRESH_REFRESH_SCRIPT, str(state_dir), action]
    if backup is not None:
        command.append(str(backup))
    return subprocess.run(
        command,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )


# ---------------------------------------------------------------------------
# End-to-end fake vendor: 200 -> actual urllib 304 -> timeout -> recovery
# ---------------------------------------------------------------------------


def test_operational_200_304_timeout_recovery_and_removal(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    clock = MutableClock()
    vendor = FakeVendor()

    vendor.script(
        "cert",
        FakeResponse(
            cert_body(["alpha.test", "beta.test"]),
            headers={"Content-Type": "text/plain", "ETag": '"v1"'},
        ),
    )
    first = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert first["synthetic"] is False
    assert first["coverage"] == "cert-only"
    assert source_summary(first, "cert")["attempt"] == "downloaded"
    assert source_summary(first, "cert")["count"] == 2
    assert lookup_keys(state_dir, "https://alpha.test/pay", NOW) == {"alpha.test"}

    clock.advance(timedelta(minutes=5))
    vendor.script("cert", http_error_304('"v1"'))
    second = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    cert = source_summary(second, "cert")
    assert cert["attempt"] == "unchanged"
    assert cert["last_result"] == "unchanged"
    assert cert["checked_at"] == iso(NOW + timedelta(minutes=5))
    assert cert["fetched_at"] == iso(NOW)
    assert cert["count"] == 2
    request = vendor.requests[-1][1]
    assert request.get_header("If-none-match") == '"v1"'

    clock.advance(timedelta(minutes=5))
    vendor.script("cert", TimeoutError("synthetic timeout"))
    third = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    cert = source_summary(third, "cert")
    assert cert["attempt"] == "failed"
    assert cert["last_result"] == "retained_after_error"
    assert cert["error_category"] == feeds.NETWORK_ERROR
    assert cert["checked_at"] == iso(NOW + timedelta(minutes=5))
    assert cert["fetched_at"] == iso(NOW)
    assert cert["count"] == 2
    assert lookup_keys(
        state_dir, "https://beta.test/pay", NOW + timedelta(minutes=10)
    ) == {"beta.test"}

    clock.advance(timedelta(minutes=5))
    vendor.script(
        "cert",
        FakeResponse(
            cert_body(["alpha.test", "gamma.test"]),
            headers={"Content-Type": "text/plain", "ETag": '"v2"'},
        ),
    )
    fourth = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    cert = source_summary(fourth, "cert")
    assert cert["attempt"] == "downloaded"
    assert cert["count"] == 2
    assert cert["checked_at"] == iso(NOW + timedelta(minutes=15))
    at = NOW + timedelta(minutes=15)
    assert lookup_keys(state_dir, "https://alpha.test/pay", at) == {"alpha.test"}
    assert lookup_keys(state_dir, "https://gamma.test/pay", at) == {"gamma.test"}
    assert lookup_keys(state_dir, "https://beta.test/pay", at) == set()


def test_304_without_prior_source_never_publishes_a_fresh_source(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    vendor = FakeVendor()
    vendor.script("cert", http_error_304('"orphan-etag"'))

    with pytest.raises(FeedSyncError) as caught:
        sync_operational(
            state_dir,
            sources=["cert"],
            allow_network=True,
            opener_factory=vendor.opener_factory,
            configs=default_configs(),
        )

    assert caught.value.category == "no_publishable_source"
    report = caught.value.summary["sources"][0]
    assert report["source_id"] == "cert"
    assert report["attempt"] == "failed"
    # No prior source means no conditional request could be sent.  The new
    # transport contract reports the unconditional 304 before the updater can
    # consider a retained representation.
    assert report["error_category"] == feeds.UNCONDITIONAL_NOT_MODIFIED
    assert not (state_dir / "current.json").exists()


def test_overlapping_first_publications_preserve_both_sources(
    tmp_path: Path,
) -> None:
    """Reproduce the empty-state race: CERT overlaps a PhishTank publish."""

    state_dir = tmp_path / "state"
    clock = MutableClock()
    vendor = FakeVendor()
    cert_started = threading.Event()
    cert_release = threading.Event()

    def gated_cert(request: urllib.request.Request) -> FakeResponse:
        assert request.get_header("If-none-match") is None
        cert_started.set()
        assert cert_release.wait(10)
        return FakeResponse(
            cert_body(["cert-new.test"]),
            headers={"Content-Type": "text/plain", "ETag": '"cert-1"'},
        )

    vendor.script("cert", gated_cert)
    vendor.script(
        "phishtank",
        FakeResponse(
            phish_body([phish_record("https://checkout.test/a")]),
            headers={"Content-Type": "application/json", "ETag": '"phish-1"'},
        ),
    )

    outcome: dict[str, Any] = {}

    def cert_job() -> None:
        try:
            outcome["summary"] = sync_operational(
                state_dir,
                sources=["cert"],
                allow_network=True,
                clock=clock,
                opener_factory=vendor.opener_factory,
                configs=default_configs(),
            )
        except BaseException as exc:  # pragma: no cover - asserted below
            outcome["error"] = exc

    thread = threading.Thread(target=cert_job)
    thread.start()
    assert cert_started.wait(10)
    phish_summary = sync_operational(
        state_dir,
        sources=["phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key=PHISHTANK_KEY,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    cert_release.set()
    thread.join(20)
    assert not thread.is_alive()
    assert "error" not in outcome, outcome["error"]
    cert_summary = outcome["summary"]
    assert cert_summary["published"] is True
    assert phish_summary["published"] is True

    # CERT read an empty generation, but its publication merged the source the
    # PhishTank job added while the CERT request was in flight.
    assert cert_summary["refresh_plan"]["status"] == "merged"
    assert cert_summary["refresh_plan"]["merged_sources"] == ["phishtank"]
    phish = source_summary(cert_summary, "phishtank")
    assert phish["attempt"] == "merged"
    assert phish["last_result"] == "downloaded"
    assert phish["count"] == 1
    assert phish["checked_at"] == iso(NOW)
    assert current_source_ids(state_dir) == ["cert", "phishtank"]
    assert lookup_keys(state_dir, "https://cert-new.test/pay", NOW) == {
        "cert-new.test"
    }
    assert lookup_keys(state_dir, "https://checkout.test/a", NOW) == {
        "https://checkout.test/a"
    }


@pytest.mark.parametrize(
    ("first_source", "second_source"),
    [("cert", "phishtank"), ("phishtank", "cert")],
)
def test_overlapping_updates_on_existing_state_keep_both_sources(
    tmp_path: Path,
    first_source: str,
    second_source: str,
) -> None:
    state_dir = tmp_path / "state"
    initial_clock = MutableClock()
    vendor = FakeVendor()
    vendor.script("cert", vendor_response("cert", "alpha.test", '"cert-0"'))
    vendor.script(
        "phishtank",
        vendor_response("phishtank", "https://checkout.test/a", '"phish-0"'),
    )
    first = sync_operational(
        state_dir,
        sources=["cert", "phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key=PHISHTANK_KEY,
        clock=initial_clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert first["published"] is True

    later = initial_clock.value + timedelta(minutes=5)
    first_clock = MutableClock(later)
    second_clock = MutableClock(later)
    started = threading.Event()
    release = threading.Event()

    def value_for(source_id: str, name: str) -> str:
        if source_id == "cert":
            return f"{name}.test"
        return f"https://{name}.test/pay"

    first_value = value_for(first_source, "first-new")
    second_value = value_for(second_source, "second-new")

    def gated(request: urllib.request.Request) -> FakeResponse:
        started.set()
        assert release.wait(10)
        return vendor_response(first_source, first_value, f'"{first_source}-1"')

    vendor.script(first_source, gated)
    vendor.script(
        second_source,
        vendor_response(second_source, second_value, f'"{second_source}-1"'),
    )

    outcome: dict[str, Any] = {}

    def first_job() -> None:
        try:
            outcome["summary"] = sync_operational(
                state_dir,
                sources=[first_source],
                allow_network=True,
                allow_phishtank=True,
                phishtank_key=PHISHTANK_KEY,
                clock=first_clock,
                opener_factory=vendor.opener_factory,
                configs=default_configs(),
            )
        except BaseException as exc:  # pragma: no cover - asserted below
            outcome["error"] = exc

    thread = threading.Thread(target=first_job)
    thread.start()
    assert started.wait(10)
    second = sync_operational(
        state_dir,
        sources=[second_source],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key=PHISHTANK_KEY,
        clock=second_clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    release.set()
    thread.join(20)
    assert not thread.is_alive()
    assert "error" not in outcome, outcome["error"]
    first_summary = outcome["summary"]
    assert first_summary["published"] is True
    assert second["published"] is True

    # The first job's plan was stale, so the publisher retained the second
    # job's newer state for the source it did not refresh.
    assert first_summary["refresh_plan"]["status"] == "merged"
    carried = source_summary(first_summary, second_source)
    assert carried["checked_at"] == iso(later)
    assert carried["fetched_at"] == iso(later)
    assert carried["count"] == 1
    # The first job did not select this source, so it reports the documented
    # source_not_selected marker while retaining the newer published evidence.
    assert carried["last_result"] == "retained_after_error"
    assert carried["error_category"] == "source_not_selected"
    assert (
        metadata_source(first_summary, second_source)["content_sha256"]
        == metadata_source(second, second_source)["content_sha256"]
    )

    snapshot = GenerationStore(state_dir).open_snapshot()
    assert snapshot is not None
    try:
        details = {record.source_id: record for record in snapshot.source_details()}
        assert set(details) == {"cert", "phishtank"}
        assert details[first_source].checked_at == later
        assert details[second_source].checked_at == later
        assert details[first_source].entry_count == 1
        assert details[second_source].entry_count == 1
    finally:
        snapshot.close()

    first_probe = (
        f"https://{first_value}/pay" if first_source == "cert" else first_value
    )
    second_probe = (
        f"https://{second_value}/pay" if second_source == "cert" else second_value
    )
    assert lookup_keys(state_dir, first_probe, later) == {first_value}
    assert lookup_keys(state_dir, second_probe, later) == {second_value}
    assert lookup_keys(state_dir, "https://alpha.test/pay", later) == set()
    assert lookup_keys(state_dir, "https://checkout.test/a", later) == set()


def test_same_source_replacement_during_conditional_request_requires_retry(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    initial_clock = MutableClock()
    vendor = FakeVendor()
    vendor.script("cert", vendor_response("cert", "alpha.test", '"cert-0"'))
    vendor.script(
        "phishtank",
        vendor_response("phishtank", "https://checkout.test/a", '"phish-0"'),
    )
    initial = sync_operational(
        state_dir,
        sources=["cert", "phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key=PHISHTANK_KEY,
        clock=initial_clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert initial["published"] is True

    later = initial_clock.value + timedelta(minutes=10)
    request_clock = MutableClock(initial_clock.value + timedelta(minutes=5))
    started = threading.Event()
    release = threading.Event()

    def gated_304(request: urllib.request.Request) -> None:
        assert request.get_header("If-none-match") == '"cert-0"'
        started.set()
        assert release.wait(10)
        raise http_error_304('"cert-0"')

    vendor.script("cert", gated_304)
    outcome: dict[str, Any] = {}

    def request_job() -> None:
        try:
            outcome["summary"] = sync_operational(
                state_dir,
                sources=["cert"],
                allow_network=True,
                clock=request_clock,
                opener_factory=vendor.opener_factory,
                configs=default_configs(),
            )
        except BaseException as exc:  # pragma: no cover - asserted below
            outcome["error"] = exc

    thread = threading.Thread(target=request_job)
    thread.start()
    assert started.wait(10)

    # A newer full replacement of the same source lands before the conditional
    # request returns.
    replacement_clock = MutableClock(later)
    vendor.script("cert", vendor_response("cert", "beta.test", '"cert-1"'))
    replacement = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=replacement_clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    replacement_meta = metadata_source(replacement, "cert")
    pointer_after_replacement = read_json(state_dir / "current.json")

    release.set()
    thread.join(20)
    assert not thread.is_alive()
    stale = outcome.get("error")
    assert isinstance(stale, FeedSyncError)
    assert stale.category == "refresh_plan_stale"
    assert stale.summary["refresh_plan"]["status"] == "stale"
    # The rejected 304 published nothing.
    assert read_json(state_dir / "current.json") == pointer_after_replacement
    assert lookup_keys(state_dir, "https://beta.test/pay", later) == {"beta.test"}
    assert lookup_keys(state_dir, "https://checkout.test/a", later) == {
        "https://checkout.test/a"
    }
    assert lookup_keys(state_dir, "https://alpha.test/pay", later) == set()

    # The scheduler reruns the source against the replacement generation and
    # converges; the 304 now confirms a representation that is still retained.
    retry_at = later + timedelta(minutes=5)
    retry_clock = MutableClock(retry_at)
    vendor.script("cert", http_error_304('"cert-1"'))
    retried = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=retry_clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    cert = source_summary(retried, "cert")
    assert cert["attempt"] == "unchanged"
    assert cert["last_result"] == "unchanged"
    assert cert["checked_at"] == iso(retry_at)
    assert cert["fetched_at"] == iso(later)
    assert cert["count"] == 1
    cert_meta = metadata_source(retried, "cert")
    assert cert_meta["content_sha256"] == replacement_meta["content_sha256"]
    assert cert_meta["content_bytes"] == replacement_meta["content_bytes"]
    assert cert_meta["etag"] == '"cert-1"'
    assert cert_meta["count"] == 1
    phish = source_summary(retried, "phishtank")
    assert phish["checked_at"] == iso(initial_clock.value)
    assert phish["last_result"] == "retained_after_error"
    assert current_source_ids(state_dir) == ["cert", "phishtank"]
    assert lookup_keys(state_dir, "https://beta.test/pay", retry_at) == {"beta.test"}
    assert lookup_keys(state_dir, "https://checkout.test/a", retry_at) == {
        "https://checkout.test/a"
    }


def test_downloader_rejects_unconditional_and_mismatched_304_shapes() -> None:
    def unconditional_response(
        request: urllib.request.Request, timeout: float
    ) -> FakeResponse:
        return FakeResponse(status=304, headers={})

    def unconditional_error(
        request: urllib.request.Request, timeout: float
    ) -> None:
        raise http_error_304(None)

    with pytest.raises(feeds.FeedError) as response_error:
        feeds.download_source(cert_config(), opener=unconditional_response)
    assert response_error.value.category == feeds.UNCONDITIONAL_NOT_MODIFIED

    with pytest.raises(feeds.FeedError) as exception_error:
        feeds.download_source(cert_config(), opener=unconditional_error)
    assert exception_error.value.category == feeds.UNCONDITIONAL_NOT_MODIFIED

    def matching_response(
        request: urllib.request.Request, timeout: float
    ) -> FakeResponse:
        assert request.get_header("If-none-match") == '"etag-1"'
        return FakeResponse(
            status=304,
            headers={"ETag": '"etag-1"'},
        )

    result = feeds.download_source(
        cert_config(), etag='"etag-1"', opener=matching_response
    )
    assert result.not_modified is True
    assert result.condition_sent is True
    assert result.sent_etag == '"etag-1"'
    assert result.etag == '"etag-1"'

    def matching_error(
        request: urllib.request.Request, timeout: float
    ) -> None:
        assert request.get_header("If-none-match") == '"etag-1"'
        raise http_error_304('"etag-1"')

    result = feeds.download_source(
        cert_config(), etag='"etag-1"', opener=matching_error
    )
    assert result.not_modified is True
    assert result.condition_sent is True
    assert result.sent_etag == '"etag-1"'

    def mismatched_response(
        request: urllib.request.Request, timeout: float
    ) -> FakeResponse:
        assert request.get_header("If-none-match") == '"etag-1"'
        return FakeResponse(status=304, headers={"ETag": '"etag-2"'})

    with pytest.raises(feeds.FeedError) as mismatch:
        feeds.download_source(
            cert_config(), etag='"etag-1"', opener=mismatched_response
        )
    assert mismatch.value.category == feeds.UNVERIFIED_NOT_MODIFIED

    def mismatched_error(
        request: urllib.request.Request, timeout: float
    ) -> None:
        assert request.get_header("If-none-match") == '"etag-1"'
        raise http_error_304('"etag-2"')

    with pytest.raises(feeds.FeedError) as mismatch_error:
        feeds.download_source(
            cert_config(), etag='"etag-1"', opener=mismatched_error
        )
    assert mismatch_error.value.category == feeds.UNVERIFIED_NOT_MODIFIED


def test_200_without_validators_then_304_does_not_advance_or_publish_freshness(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    clock = MutableClock()
    vendor = FakeVendor()
    vendor.script("cert", vendor_response("cert", "alpha.test"))
    first = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    first_meta = metadata_source(first, "cert")
    first_pointer = read_json(state_dir / "current.json")

    clock.advance(timedelta(minutes=5))
    vendor.script("cert", FakeResponse(status=304, headers={}))
    second = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    cert = source_summary(second, "cert")
    assert cert["attempt"] == "failed"
    assert cert["error_category"] == feeds.UNCONDITIONAL_NOT_MODIFIED
    assert cert["last_result"] == "retained_after_error"
    assert cert["checked_at"] == iso(NOW)
    assert cert["fetched_at"] == iso(NOW)
    assert cert["count"] == 1

    second_meta = metadata_source(second, "cert")
    assert second_meta["content_sha256"] == first_meta["content_sha256"]
    assert second_meta["content_bytes"] == first_meta["content_bytes"]
    assert second_meta["fetched_at"] == iso(NOW)
    assert second_meta["checked_at"] == iso(NOW)
    assert second_meta["count"] == 1
    assert second_meta["etag"] is None
    request = vendor.requests[-1][1]
    assert request.get_header("If-none-match") is None
    assert request.get_header("If-modified-since") is None

    # The retained source is still usable until its original TTL expires; the
    # failed check merely records the error and leaves its age running.
    assert lookup_keys(state_dir, "https://alpha.test/pay", clock.value) == {
        "alpha.test"
    }
    pointer = read_json(state_dir / "current.json")
    assert pointer["snapshot_id"] != first_pointer["snapshot_id"]
    assert pointer["synthetic"] is False


def test_legitimate_normal_response_304_retains_identity_and_advanced_check(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    clock = MutableClock()
    vendor = FakeVendor()
    last_modified = "Sat, 22 Nov 2026 01:59:00 GMT"
    vendor.script(
        "cert",
        FakeResponse(
            cert_body(["alpha.test", "beta.test"]),
            headers={
                "Content-Type": "text/plain",
                "ETag": '"v1"',
                "Last-Modified": last_modified,
            },
        ),
    )
    first = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    first_meta = metadata_source(first, "cert")
    first_pointer = read_json(state_dir / "current.json")

    clock.advance(timedelta(minutes=5))
    vendor.script(
        "cert",
        FakeResponse(
            status=304,
            headers={"ETag": '"v1"', "Last-Modified": last_modified},
        ),
    )
    second = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    request = vendor.requests[-1][1]
    assert request.get_header("If-none-match") == '"v1"'
    assert request.get_header("If-modified-since") == last_modified
    cert = source_summary(second, "cert")
    assert cert["attempt"] == "unchanged"
    assert cert["last_result"] == "unchanged"
    assert cert["checked_at"] == iso(NOW + timedelta(minutes=5))
    assert cert["fetched_at"] == iso(NOW)
    assert cert["count"] == 2

    second_meta = metadata_source(second, "cert")
    assert second_meta["content_sha256"] == first_meta["content_sha256"]
    assert second_meta["content_bytes"] == first_meta["content_bytes"]
    assert second_meta["etag"] == '"v1"'
    assert second_meta["last_modified"] == last_modified
    assert second_meta["fetched_at"] == iso(NOW)
    assert second_meta["checked_at"] == iso(NOW + timedelta(minutes=5))
    assert second_meta["count"] == 2

    second_pointer = read_json(state_dir / "current.json")
    assert second_pointer["snapshot_id"] != first_pointer["snapshot_id"]
    assert second_pointer["synthetic"] is False
    assert lookup_keys(
        state_dir, "https://beta.test/pay", NOW + timedelta(minutes=5)
    ) == {"beta.test"}


def test_timeout_at_exact_expiry_retains_rows_but_serves_no_match(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    clock = MutableClock()
    vendor = FakeVendor()
    config = cert_config(stale_after_seconds=300)
    vendor.script(
        "cert",
        FakeResponse(
            cert_body(["alpha.test", "beta.test"]),
            headers={"Content-Type": "text/plain", "ETag": '"v1"'},
        ),
    )
    first = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs={"cert": config},
    )
    first_meta = metadata_source(first, "cert")
    first_pointer = read_json(state_dir / "current.json")

    expiry = NOW + timedelta(seconds=300)
    clock.value = expiry
    vendor.script("cert", TimeoutError("synthetic timeout at expiry"))
    expired = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs={"cert": config},
    )
    cert = source_summary(expired, "cert")
    assert cert["attempt"] == "failed"
    assert cert["last_result"] == "retained_after_error"
    assert cert["error_category"] == feeds.NETWORK_ERROR
    assert cert["checked_at"] == iso(NOW)
    assert cert["fetched_at"] == iso(NOW)
    assert cert["count"] == 2

    expired_meta = metadata_source(expired, "cert")
    assert expired_meta["content_sha256"] == first_meta["content_sha256"]
    assert expired_meta["count"] == 2
    assert expired_meta["checked_at"] == iso(NOW)
    assert expired_meta["fetched_at"] == iso(NOW)
    expired_pointer = read_json(state_dir / "current.json")
    assert expired_pointer["snapshot_id"] != first_pointer["snapshot_id"]
    assert expired_pointer["synthetic"] is False

    snapshot = GenerationStore(state_dir, clock=lambda: expiry).open_snapshot()
    assert snapshot is not None
    try:
        health = {item.source_id: item for item in snapshot.source_health(expiry)}
        assert health["cert"].status == "stale"
        assert health["cert"].age_seconds == 300
        assert snapshot.lookup(parse_url("https://alpha.test/pay"), expiry) == ()
        # Expiry is applied at lookup time; the rows remain in the snapshot.
        count = snapshot.connection.execute("SELECT COUNT(*) FROM entries").fetchone()
        assert count[0] == 2
    finally:
        snapshot.close()
    assert GenerationStore(
        state_dir, clock=lambda: expiry
    ).readiness().reasons == ("no_usable_required_source",)
    assert lookup_keys(
        state_dir,
        "https://alpha.test/pay",
        expiry - timedelta(seconds=1),
    ) == {"alpha.test"}


def test_fixture_sync_refuses_operational_state_without_pointer_change(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_dir = tmp_path / "state"
    clock = MutableClock()
    vendor = FakeVendor()
    vendor.script(
        "cert",
        FakeResponse(
            cert_body(["operational.test"]),
            headers={"Content-Type": "text/plain", "ETag": '"cert-1"'},
        ),
    )
    operational = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    pointer_before = read_json(state_dir / "current.json")
    assert operational["synthetic"] is False

    with pytest.raises(FeedSyncError) as caught:
        sync_from_fixtures(DEMO_DIR, state_dir)
    assert caught.value.category == "operational_state_rejected"
    assert caught.value.summary["prior_generation"] == "operational"
    assert read_json(state_dir / "current.json") == pointer_before
    assert lookup_keys(state_dir, "https://operational.test/pay", NOW) == {
        "operational.test"
    }

    # Newer fixture timestamps do not change the rule.
    fixture_dir = tmp_path / "fixture"
    shutil.copytree(DEMO_DIR, fixture_dir)
    meta = read_json(fixture_dir / "meta.json")
    newer = iso(NOW + timedelta(hours=1))
    meta["fixture_clock"] = newer
    for source in meta["sources"]:
        source["checked_at"] = newer
    write_json(fixture_dir / "meta.json", meta)
    with pytest.raises(FeedSyncError) as newer_fixture:
        sync_from_fixtures(fixture_dir, state_dir)
    assert newer_fixture.value.category == "operational_state_rejected"
    assert read_json(state_dir / "current.json") == pointer_before

    code = main(["--fixture-dir", str(fixture_dir), "--state-dir", str(state_dir)])
    assert code == 2
    payload = json.loads(capsys.readouterr().err)
    assert payload["category"] == "operational_state_rejected"
    assert payload["published"] is False
    assert read_json(state_dir / "current.json") == pointer_before

    # An empty state remains the normal demo path, with a deterministic id.
    empty_state = tmp_path / "empty-state"
    demo = sync_from_fixtures(DEMO_DIR, empty_state)
    assert demo["published"] is True
    assert demo["synthetic"] is True
    assert demo["snapshot_id"] == "snap-20261121T120000Z-01d6f6e9d9"


# ---------------------------------------------------------------------------
# Partial failure and retention
# ---------------------------------------------------------------------------


def test_partial_failure_publishes_mixed_retained_and_replaced_sources(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    clock = MutableClock()
    vendor = FakeVendor()
    vendor.script(
        "cert",
        FakeResponse(
            cert_body(["alpha.test", "beta.test"]),
            headers={"Content-Type": "text/plain", "ETag": '"cert-1"'},
        ),
    )
    vendor.script(
        "phishtank",
        FakeResponse(
            phish_body([phish_record("https://checkout.test/a")]),
            headers={"Content-Type": "application/json", "ETag": '"phish-1"'},
        ),
    )
    first = sync_operational(
        state_dir,
        sources=["cert", "phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key=PHISHTANK_KEY,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert first["coverage"] == "cert+phishtank"
    assert source_summary(first, "cert")["count"] == 2
    assert source_summary(first, "phishtank")["count"] == 1
    first_phish = source_summary(first, "phishtank")

    clock.advance(timedelta(hours=1))
    vendor.script(
        "cert",
        FakeResponse(
            cert_body(["alpha.test", "gamma.test"]),
            headers={"Content-Type": "text/plain", "ETag": '"cert-2"'},
        ),
    )
    vendor.script("phishtank", TimeoutError("synthetic timeout"))
    second = sync_operational(
        state_dir,
        sources=["cert", "phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key=PHISHTANK_KEY,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    cert = source_summary(second, "cert")
    phish = source_summary(second, "phishtank")
    assert cert["attempt"] == "downloaded"
    assert cert["count"] == 2
    assert phish["attempt"] == "failed"
    assert phish["last_result"] == "retained_after_error"
    assert phish["checked_at"] == first_phish["checked_at"]
    assert phish["fetched_at"] == first_phish["fetched_at"]
    assert phish["count"] == 1
    assert lookup_keys(
        state_dir, "https://checkout.test/a", clock.value
    ) == {"https://checkout.test/a"}

    clock.advance(timedelta(hours=1))
    vendor.script("cert", TimeoutError("synthetic timeout"))
    vendor.script("phishtank", TimeoutError("synthetic timeout"))
    third = sync_operational(
        state_dir,
        sources=["cert", "phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key=PHISHTANK_KEY,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert third["warnings"] == ["all_attempted_sources_failed"]
    assert source_summary(third, "cert")["checked_at"] == cert["checked_at"]
    assert source_summary(third, "phishtank")["checked_at"] == phish["checked_at"]
    assert lookup_keys(
        state_dir, "https://checkout.test/a", clock.value
    ) == {"https://checkout.test/a"}


def test_total_failure_without_prior_does_not_publish(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vendor = FakeVendor()
    vendor.script("cert", TimeoutError("synthetic timeout"))
    vendor.script("phishtank", TimeoutError("synthetic timeout"))

    with pytest.raises(FeedSyncError) as caught:
        sync_operational(
            state_dir,
            sources=["cert", "phishtank"],
            allow_network=True,
            allow_phishtank=True,
            phishtank_key=PHISHTANK_KEY,
            opener_factory=vendor.opener_factory,
            configs=default_configs(),
        )

    assert caught.value.category == "no_publishable_source"
    assert not (state_dir / "current.json").exists()
    assert not (state_dir / "snapshots").exists() or not any(
        (state_dir / "snapshots").glob("snap-*.sqlite")
    )


def test_count_drop_is_advisory_not_a_rejection(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    clock = MutableClock()
    vendor = FakeVendor()
    vendor.script(
        "cert",
        FakeResponse(
            cert_body(["a.test", "b.test", "c.test", "d.test", "e.test"]),
            headers={"Content-Type": "text/plain"},
        ),
    )
    first = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert source_summary(first, "cert")["count"] == 5

    clock.advance(timedelta(minutes=5))
    vendor.script(
        "cert",
        FakeResponse(
            cert_body(["a.test"]),
            headers={"Content-Type": "text/plain"},
        ),
    )
    second = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs={"cert": cert_config(max_drop_fraction=0.5)},
    )
    cert = source_summary(second, "cert")
    assert cert["attempt"] == "downloaded"
    assert cert["last_result"] == "downloaded"
    assert cert["count"] == 1
    assert cert["advisory"] == "anomalous_count_drop"
    assert lookup_keys(state_dir, "https://a.test/pay", clock.value) == {"a.test"}


def test_phishtank_disabled_does_not_block_a_cert_refresh(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vendor = FakeVendor()
    vendor.script(
        "cert",
        FakeResponse(
            cert_body(["alpha.test"]),
            headers={"Content-Type": "text/plain"},
        ),
    )
    summary = sync_operational(
        state_dir,
        sources=["cert", "phishtank"],
        allow_network=True,
        allow_phishtank=False,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert summary["coverage"] == "cert-only"
    assert summary["source_state"] == {"cert": "enabled", "phishtank": "disabled"}
    assert summary["disabled_sources"] == [
        {"source_id": "phishtank", "reason": "explicit_opt_in_required"}
    ]
    cert = source_summary(summary, "cert")
    phish = source_summary(summary, "phishtank")
    assert cert["attempt"] == "downloaded"
    assert phish["attempt"] == "disabled"
    assert [source_id for source_id, _ in vendor.requests] == ["cert"]
    assert "PhishTank disabled" in summary["coverage_note"]


def test_phishtank_permission_switch_enables_without_a_key(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vendor = FakeVendor()
    vendor.script(
        "phishtank",
        FakeResponse(
            phish_body([phish_record("https://checkout.test/a")]),
            headers={"Content-Type": "application/json"},
        ),
    )
    summary = sync_operational(
        state_dir,
        sources=["phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_access_confirmed=True,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert summary["coverage"] == "phishtank-only"
    assert source_summary(summary, "phishtank")["attempt"] == "downloaded"
    assert vendor.requests[0][1].full_url == feeds.PHISHTANK_CONFIG.endpoint


def test_cert_only_run_retains_previous_phishtank_records(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    clock = MutableClock()
    vendor = FakeVendor()
    vendor.script(
        "cert",
        FakeResponse(
            cert_body(["alpha.test"]),
            headers={"Content-Type": "text/plain", "ETag": '"cert-1"'},
        ),
    )
    vendor.script(
        "phishtank",
        FakeResponse(
            phish_body([phish_record("https://checkout.test/a")]),
            headers={"Content-Type": "application/json", "ETag": '"phish-1"'},
        ),
    )
    first = sync_operational(
        state_dir,
        sources=["cert", "phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key=PHISHTANK_KEY,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    first_phish = source_summary(first, "phishtank")

    clock.advance(timedelta(minutes=5))
    vendor.script(
        "cert",
        FakeResponse(
            cert_body(["alpha.test", "beta.test"]),
            headers={"Content-Type": "text/plain", "ETag": '"cert-2"'},
        ),
    )
    second = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert second["coverage"] == "cert-only"
    phish = source_summary(second, "phishtank")
    assert phish["attempt"] == "not_selected"
    assert phish["last_result"] == "retained_after_error"
    assert phish["error_category"] == "source_not_selected"
    assert phish["checked_at"] == first_phish["checked_at"]
    assert phish["count"] == 1
    assert lookup_keys(
        state_dir, "https://checkout.test/a", clock.value
    ) == {"https://checkout.test/a"}


# ---------------------------------------------------------------------------
# Mode boundaries and permissions
# ---------------------------------------------------------------------------


def test_operational_cert_only_summary_and_real_provenance(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vendor = FakeVendor()
    vendor.script(
        "cert",
        FakeResponse(
            cert_body(["alpha.test"]),
            headers={"Content-Type": "text/plain", "ETag": '"cert-1"'},
        ),
    )
    summary = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )

    assert summary["published"] is True
    assert summary["synthetic"] is False
    assert summary["mode"] == "operational"
    assert summary["coverage"] == "cert-only"
    assert "CERT-only coverage" in summary["coverage_note"]
    assert summary["disabled_sources"] == []
    assert summary["source_state"] == {"cert": "enabled"}

    pointer = read_json(state_dir / "current.json")
    assert pointer["synthetic"] is False
    assert pointer["fixture_clock"] is None
    store = GenerationStore(state_dir)
    snapshot = store.open_snapshot()
    assert snapshot is not None
    try:
        assert snapshot.synthetic is False
        assert snapshot.fixture_clock is None
    finally:
        snapshot.close()


def test_operational_rejects_synthetic_state_without_network(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    demo = sync_from_fixtures(DEMO_DIR, state_dir)
    vendor = FakeVendor()
    vendor.script("cert", FakeResponse(cert_body(["alpha.test"])))

    with pytest.raises(FeedSyncError) as caught:
        sync_operational(
            state_dir,
            sources=["cert"],
            allow_network=True,
            opener_factory=vendor.opener_factory,
            configs=default_configs(),
        )

    assert caught.value.category == "synthetic_state_rejected"
    assert caught.value.summary["prior_generation"] == "synthetic"
    assert vendor.requests == []
    assert read_json(state_dir / "current.json")["snapshot_id"] == demo["snapshot_id"]


def test_delayed_writer_cannot_replace_a_newer_observation(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vendor = FakeVendor()
    newer_clock = MutableClock(NOW + timedelta(minutes=10))
    vendor.script(
        "cert",
        FakeResponse(
            cert_body(["alpha.test"]),
            headers={"Content-Type": "text/plain"},
        ),
    )
    first = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=newer_clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    first_snapshot = first["snapshot_id"]

    older_clock = MutableClock(NOW)
    vendor.script(
        "cert",
        FakeResponse(
            cert_body(["beta.test"]),
            headers={"Content-Type": "text/plain"},
        ),
    )
    with pytest.raises(FeedSyncError) as caught:
        sync_operational(
            state_dir,
            sources=["cert"],
            allow_network=True,
            clock=older_clock,
            opener_factory=vendor.opener_factory,
            configs=default_configs(),
        )

    assert caught.value.category == "store_rejected_generation"
    assert read_json(state_dir / "current.json")["snapshot_id"] == first_snapshot
    assert lookup_keys(state_dir, "https://alpha.test/pay", newer_clock.value) == {
        "alpha.test"
    }
    assert lookup_keys(state_dir, "https://beta.test/pay", newer_clock.value) == set()
    assert len(vendor.requests) == 2


def test_network_requires_explicit_flag_and_makes_no_request(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vendor = FakeVendor()
    vendor.script("cert", FakeResponse(cert_body(["alpha.test"])))

    with pytest.raises(FeedSyncError) as caught:
        sync_operational(
            state_dir,
            sources=["cert"],
            allow_network=False,
            opener_factory=vendor.opener_factory,
            configs=default_configs(),
        )

    assert caught.value.category == "network_not_allowed"
    assert vendor.requests == []
    assert not (state_dir / "current.json").exists()


def test_phishtank_is_disabled_without_opt_in_and_permission(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vendor = FakeVendor()

    with pytest.raises(FeedSyncError) as no_opt_in:
        sync_operational(
            state_dir,
            sources=["phishtank"],
            allow_network=True,
            opener_factory=vendor.opener_factory,
            configs=default_configs(),
        )
    assert no_opt_in.value.category == "no_source_attempted"
    assert no_opt_in.value.summary["source_state"] == {"phishtank": "disabled"}
    assert no_opt_in.value.summary["disabled_sources"] == [
        {"source_id": "phishtank", "reason": "explicit_opt_in_required"}
    ]
    assert vendor.requests == []

    with pytest.raises(FeedSyncError) as no_permission:
        sync_operational(
            state_dir,
            sources=["phishtank"],
            allow_network=True,
            allow_phishtank=True,
            opener_factory=vendor.opener_factory,
            configs=default_configs(),
        )
    assert no_permission.value.category == "no_source_attempted"
    assert no_permission.value.summary["disabled_sources"] == [
        {"source_id": "phishtank", "reason": "no_configured_key_or_permission"}
    ]
    assert "PhishTank disabled" in no_permission.value.summary["coverage_note"]
    assert vendor.requests == []


def test_phishtank_enabled_summary_never_contains_the_key_or_feed_keys(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    vendor = FakeVendor()
    vendor.script(
        "cert",
        FakeResponse(
            cert_body(["alpha.test"]),
            headers={"Content-Type": "text/plain", "ETag": '"cert-1"'},
        ),
    )
    vendor.script(
        "phishtank",
        FakeResponse(
            phish_body([phish_record("https://checkout.test/a")]),
            headers={"Content-Type": "application/json"},
        ),
    )
    summary = sync_operational(
        state_dir,
        sources=["cert", "phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key=PHISHTANK_KEY,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )

    assert summary["coverage"] == "cert+phishtank"
    assert summary["source_state"] == {"cert": "enabled", "phishtank": "enabled"}
    rendered = json.dumps(summary)
    assert PHISHTANK_KEY not in rendered
    assert "checkout.test" not in rendered
    assert "alpha.test" not in rendered
    assert "/data/" not in rendered
    assert any(
        "/data/synthetic-app-key-123/online-valid.json" in request.full_url
        for source_id, request in vendor.requests
        if source_id == "phishtank"
    )


def test_operational_cli_rejects_fixture_data_and_network_without_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_dir = tmp_path / "state"

    code = main(
        [
            "--mode",
            "operational",
            "--state-dir",
            str(state_dir),
            "--source",
            "cert",
            "--fixture-dir",
            str(DEMO_DIR),
            "--allow-network",
        ]
    )
    assert code == 2
    payload = json.loads(capsys.readouterr().err)
    assert payload["category"] == "fixture_dir_not_allowed"
    assert payload["published"] is False
    assert not (state_dir / "current.json").exists()

    code = main(
        ["--mode", "operational", "--state-dir", str(state_dir), "--source", "cert"]
    )
    assert code == 2
    payload = json.loads(capsys.readouterr().err)
    assert payload["category"] == "network_not_allowed"
    assert payload["published"] is False
    assert not (state_dir / "current.json").exists()

    code = main(
        ["--mode", "operational", "--state-dir", str(state_dir), "--allow-network"]
    )
    assert code == 2
    payload = json.loads(capsys.readouterr().err)
    assert payload["category"] == "source_selection_required"
    assert not (state_dir / "current.json").exists()


def test_operational_cli_reports_phishtank_disabled_without_fetching(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_dir = tmp_path / "state"
    code = main(
        [
            "--mode",
            "operational",
            "--state-dir",
            str(state_dir),
            "--source",
            "phishtank",
            "--allow-network",
        ]
    )
    assert code == 2
    payload = json.loads(capsys.readouterr().err)
    assert payload["category"] == "no_source_attempted"
    assert payload["source_state"]["phishtank"] == "disabled"
    assert payload["disabled_sources"] == [
        {"source_id": "phishtank", "reason": "explicit_opt_in_required"}
    ]
    assert "PhishTank disabled" in payload["coverage_note"]
    assert not (state_dir / "current.json").exists()


def test_operational_cli_publishes_with_a_fake_transport(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state_dir = tmp_path / "state"
    body = cert_body(["cli-alpha.test", "cli-beta.test"])
    monkeypatch.setitem(feeds.LIVE_CONFIGS, "cert", cert_config())

    def fake_download(source: feeds.SourceConfig, **kwargs: Any) -> feeds.DownloadResult:
        assert kwargs["opener"] is None
        fetched_at = kwargs["clock"]()
        return feeds.DownloadResult(
            source_id=source.source_id,
            endpoint=source.endpoint,
            not_modified=False,
            content=body,
            content_sha256=feeds._sha256(body),
            content_bytes=len(body),
            etag='"cli-etag"',
            fetched_at=fetched_at,
            content_type="text/plain",
        )

    monkeypatch.setattr(feeds, "download_source", fake_download)
    code = main(
        [
            "--mode",
            "operational",
            "--state-dir",
            str(state_dir),
            "--source",
            "cert",
            "--allow-network",
        ]
    )

    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["published"] is True
    assert summary["synthetic"] is False
    assert summary["coverage"] == "cert-only"
    assert source_summary(summary, "cert")["attempt"] == "downloaded"
    assert read_json(state_dir / "current.json")["synthetic"] is False
    assert lookup_keys(
        state_dir, "https://cli-alpha.test/pay", datetime.now(timezone.utc)
    ) == {"cli-alpha.test"}


def test_publication_read_failure_aborts_cli_without_pointer_change_and_retry_succeeds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state_dir = tmp_path / "state"
    seed_clock = MutableClock(datetime.now(timezone.utc) - timedelta(minutes=1))
    vendor = FakeVendor()
    vendor.script("cert", vendor_response("cert", "seed-cert.test", '"seed-cert"'))
    vendor.script(
        "phishtank",
        vendor_response("phishtank", "https://seed-phish.test/pay", '"seed-phish"'),
    )
    seeded = sync_operational(
        state_dir,
        sources=["cert", "phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key=PHISHTANK_KEY,
        clock=seed_clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert seeded["published"] is True
    assert source_summary(seeded, "cert")["count"] == 1
    assert source_summary(seeded, "phishtank")["count"] == 1

    pointer_path = state_dir / "current.json"
    pointer_before_bytes = pointer_path.read_bytes()
    pointer_before_digest = hashlib.sha256(pointer_before_bytes).hexdigest()
    pointer_before = json.loads(pointer_before_bytes)
    lookup_at = datetime.now(timezone.utc)
    assert lookup_keys(state_dir, "https://seed-cert.test/pay", lookup_at) == {
        "seed-cert.test"
    }
    assert lookup_keys(
        state_dir, "https://seed-phish.test/pay", lookup_at
    ) == {"https://seed-phish.test/pay"}

    body = cert_body(["after-retry.test"])

    def fake_download(source: feeds.SourceConfig, **kwargs: Any) -> feeds.DownloadResult:
        fetched_at = kwargs["clock"]()
        return feeds.DownloadResult(
            source_id=source.source_id,
            endpoint=source.endpoint,
            not_modified=False,
            content=body,
            content_sha256=feeds._sha256(body),
            content_bytes=len(body),
            etag='"retry-etag"',
            fetched_at=fetched_at,
            content_type="text/plain",
        )

    monkeypatch.setattr(feeds, "download_source", fake_download)
    monkeypatch.setitem(feeds.LIVE_CONFIGS, "cert", cert_config())

    original_open = store_module._open_snapshot

    def failing_open(state_dir_arg: Path) -> None:
        raise SnapshotError("injected_transient_generation_read")

    monkeypatch.setattr(store_module, "_open_snapshot", failing_open)
    cli_args = [
        "--mode",
        "operational",
        "--state-dir",
        str(state_dir),
        "--source",
        "cert",
        "--allow-network",
    ]
    code = main(cli_args)
    assert code == 2
    failure = json.loads(capsys.readouterr().err)
    assert failure["published"] is False
    assert failure["category"] == "prior_generation_unreadable"
    assert failure["prior_generation"] == "unreadable"
    assert failure["publication"] == "aborted"
    assert failure["retry"] == "rerun_refresh"
    assert "injected_transient_generation_read" not in json.dumps(failure)

    # The failed publication changed neither the pointer nor either source.
    assert pointer_path.read_bytes() == pointer_before_bytes
    assert hashlib.sha256(pointer_path.read_bytes()).hexdigest() == pointer_before_digest
    pointer_after = read_json(pointer_path)
    assert pointer_after["snapshot_id"] == pointer_before["snapshot_id"]
    assert pointer_after["database_sha256"] == pointer_before["database_sha256"]
    assert pointer_after["metadata_path"] == pointer_before["metadata_path"]
    assert current_source_ids(state_dir) == ["cert", "phishtank"]
    snapshot = GenerationStore(state_dir).open_snapshot()
    assert snapshot is not None
    try:
        counts = {
            record.source_id: record.entry_count
            for record in snapshot.source_details()
        }
        assert counts == {"cert": 1, "phishtank": 1}
    finally:
        snapshot.close()
    assert lookup_keys(state_dir, "https://seed-cert.test/pay", lookup_at) == {
        "seed-cert.test"
    }
    assert lookup_keys(
        state_dir, "https://seed-phish.test/pay", lookup_at
    ) == {"https://seed-phish.test/pay"}

    # Restoring the reader gives the scheduler's retry its normal path.
    monkeypatch.setattr(store_module, "_open_snapshot", original_open)
    code = main(cli_args)
    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["published"] is True
    cert = source_summary(summary, "cert")
    assert cert["attempt"] == "downloaded"
    assert cert["count"] == 1
    phish = source_summary(summary, "phishtank")
    assert phish["attempt"] == "not_selected"
    assert phish["count"] == 1
    retry_at = datetime.now(timezone.utc)
    assert lookup_keys(state_dir, "https://after-retry.test/pay", retry_at) == {
        "after-retry.test"
    }
    assert lookup_keys(
        state_dir, "https://seed-phish.test/pay", retry_at
    ) == {"https://seed-phish.test/pay"}
    assert lookup_keys(state_dir, "https://seed-cert.test/pay", retry_at) == set()
    assert current_source_ids(state_dir) == ["cert", "phishtank"]


def test_removed_pointer_during_fetch_aborts_without_replacement_and_retry_keeps_both_sources(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    seed_clock = MutableClock()
    vendor = FakeVendor()
    vendor.script("cert", vendor_response("cert", "seed-cert.test", '"seed-cert"'))
    vendor.script(
        "phishtank",
        vendor_response("phishtank", "https://seed-phish.test/pay", '"seed-phish"'),
    )
    seeded = sync_operational(
        state_dir,
        sources=["cert", "phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key=PHISHTANK_KEY,
        clock=seed_clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert seeded["published"] is True
    assert source_summary(seeded, "cert")["count"] == 1
    assert source_summary(seeded, "phishtank")["count"] == 1

    pointer_path = state_dir / "current.json"
    pointer_bytes = pointer_path.read_bytes()
    pointer_digest = hashlib.sha256(pointer_bytes).hexdigest()
    pointer_payload = json.loads(pointer_bytes)
    inventory = {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (state_dir / "snapshots").iterdir()
    }
    moved_pointer = state_dir / "current.json.removed"

    def remove_pointer_and_download(
        request: urllib.request.Request,
    ) -> FakeResponse:
        # The updater captured its refresh plan before this vendor callback.
        os.replace(pointer_path, moved_pointer)
        return vendor_response("cert", "staged-cert.test", '"cert-2"')

    vendor.script("cert", remove_pointer_and_download)
    refresh_clock = MutableClock(NOW + timedelta(minutes=5))
    with pytest.raises(FeedSyncError) as caught:
        sync_operational(
            state_dir,
            sources=["cert"],
            allow_network=True,
            clock=refresh_clock,
            opener_factory=vendor.opener_factory,
            configs=default_configs(),
        )

    failure = caught.value
    assert failure.category == "refresh_plan_previous_missing"
    summary = failure.summary
    assert summary["published"] is False
    assert summary["prior_generation"] == "missing"
    assert summary["publication"] == "aborted"
    assert summary["retry"] == "restore_current_pointer"
    assert summary["recovery"] == "explicit_pointer_restoration"
    assert summary["refresh_plan"] == {
        "expected_snapshot_id": seeded["snapshot_id"],
        "status": "previous_missing",
    }
    assert "seed-phish.test" not in json.dumps(summary)
    assert "https://staged-cert.test/pay" not in json.dumps(summary)

    # No replacement pointer appeared and every immutable generation is
    # unchanged.  Both lookups are absent only because the pointer is absent.
    assert not pointer_path.exists()
    assert moved_pointer.read_bytes() == pointer_bytes
    assert hashlib.sha256(moved_pointer.read_bytes()).hexdigest() == pointer_digest
    assert {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (state_dir / "snapshots").iterdir()
    } == inventory
    assert GenerationStore(state_dir).open_snapshot() is None
    # The immutable generation still holds both sources; only the current
    # pointer is absent, so an explicit pin can still read the exact evidence.
    assert lookup_keys(
        state_dir,
        "https://seed-cert.test/pay",
        seed_clock.value,
        snapshot_id=seeded["snapshot_id"],
    ) == {"seed-cert.test"}
    assert lookup_keys(
        state_dir,
        "https://seed-phish.test/pay",
        seed_clock.value,
        snapshot_id=seeded["snapshot_id"],
    ) == {"https://seed-phish.test/pay"}

    # Explicit recovery restores the exact pointer, then both retained sources
    # are answerable again before the retry publishes.
    os.replace(moved_pointer, pointer_path)
    assert pointer_path.read_bytes() == pointer_bytes
    assert read_json(pointer_path)["snapshot_id"] == pointer_payload["snapshot_id"]
    assert lookup_keys(
        state_dir, "https://seed-cert.test/pay", seed_clock.value
    ) == {"seed-cert.test"}
    assert lookup_keys(
        state_dir, "https://seed-phish.test/pay", seed_clock.value
    ) == {"https://seed-phish.test/pay"}

    vendor.script("cert", vendor_response("cert", "retry-cert.test", '"cert-3"'))
    retry_clock = MutableClock(NOW + timedelta(minutes=10))
    retried = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=retry_clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert retried["published"] is True
    cert = source_summary(retried, "cert")
    assert cert["attempt"] == "downloaded"
    assert cert["count"] == 1
    phish = source_summary(retried, "phishtank")
    assert phish["attempt"] == "not_selected"
    assert phish["count"] == 1
    assert current_source_ids(state_dir) == ["cert", "phishtank"]
    assert lookup_keys(
        state_dir, "https://retry-cert.test/pay", retry_clock.value
    ) == {"retry-cert.test"}
    assert lookup_keys(
        state_dir, "https://seed-cert.test/pay", retry_clock.value
    ) == set()
    assert lookup_keys(
        state_dir, "https://seed-phish.test/pay", retry_clock.value
    ) == {"https://seed-phish.test/pay"}


def test_cli_removed_pointer_exits_2_and_restore_then_retry_keeps_both_sources(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state_dir = tmp_path / "state"
    seed_clock = MutableClock(datetime.now(timezone.utc) - timedelta(minutes=1))
    vendor = FakeVendor()
    vendor.script("cert", vendor_response("cert", "cli-seed-cert.test", '"cert-seed"'))
    vendor.script(
        "phishtank",
        vendor_response(
            "phishtank", "https://cli-seed-phish.test/pay", '"phish-seed"'
        ),
    )
    seeded = sync_operational(
        state_dir,
        sources=["cert", "phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key=PHISHTANK_KEY,
        clock=seed_clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert seeded["published"] is True

    pointer_path = state_dir / "current.json"
    pointer_bytes = pointer_path.read_bytes()
    pointer_digest = hashlib.sha256(pointer_bytes).hexdigest()
    inventory = {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (state_dir / "snapshots").iterdir()
    }
    moved_pointer = state_dir / "current.json.removed"
    body = cert_body(["cli-after-retry.test"])
    state = {"remove_pointer": True}

    def fake_download(source: feeds.SourceConfig, **kwargs: Any) -> feeds.DownloadResult:
        if state["remove_pointer"]:
            os.replace(pointer_path, moved_pointer)
        fetched_at = kwargs["clock"]()
        return feeds.DownloadResult(
            source_id=source.source_id,
            endpoint=source.endpoint,
            not_modified=False,
            content=body,
            content_sha256=feeds._sha256(body),
            content_bytes=len(body),
            etag='"cli-retry-etag"',
            fetched_at=fetched_at,
            content_type="text/plain",
        )

    monkeypatch.setattr(feeds, "download_source", fake_download)
    monkeypatch.setitem(feeds.LIVE_CONFIGS, "cert", cert_config())
    cli_args = [
        "--mode",
        "operational",
        "--state-dir",
        str(state_dir),
        "--source",
        "cert",
        "--allow-network",
    ]

    code = main(cli_args)
    assert code == 2
    failure = json.loads(capsys.readouterr().err)
    assert failure["published"] is False
    assert failure["category"] == "refresh_plan_previous_missing"
    assert failure["prior_generation"] == "missing"
    assert failure["publication"] == "aborted"
    assert failure["retry"] == "restore_current_pointer"
    assert failure["recovery"] == "explicit_pointer_restoration"
    assert failure["refresh_plan"] == {
        "expected_snapshot_id": seeded["snapshot_id"],
        "status": "previous_missing",
    }
    serialized = json.dumps(failure)
    assert str(state_dir) not in serialized
    assert "cli-seed-phish.test" not in serialized
    assert "cli-seed-cert.test" not in serialized

    assert not pointer_path.exists()
    assert moved_pointer.read_bytes() == pointer_bytes
    assert hashlib.sha256(moved_pointer.read_bytes()).hexdigest() == pointer_digest
    assert {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (state_dir / "snapshots").iterdir()
    } == inventory
    assert GenerationStore(state_dir).open_snapshot() is None
    assert lookup_keys(
        state_dir,
        "https://cli-seed-cert.test/pay",
        seed_clock.value,
        snapshot_id=seeded["snapshot_id"],
    ) == {"cli-seed-cert.test"}
    assert lookup_keys(
        state_dir,
        "https://cli-seed-phish.test/pay",
        seed_clock.value,
        snapshot_id=seeded["snapshot_id"],
    ) == {"https://cli-seed-phish.test/pay"}

    # Exact recovery: restore the pointer, verify both source lookups, then
    # retry the same CLI and confirm PhishTank survives the CERT-only refresh.
    os.replace(moved_pointer, pointer_path)
    assert pointer_path.read_bytes() == pointer_bytes
    assert lookup_keys(
        state_dir, "https://cli-seed-cert.test/pay", seed_clock.value
    ) == {"cli-seed-cert.test"}
    assert lookup_keys(
        state_dir, "https://cli-seed-phish.test/pay", seed_clock.value
    ) == {"https://cli-seed-phish.test/pay"}

    state["remove_pointer"] = False
    code = main(cli_args)
    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["published"] is True
    cert = source_summary(summary, "cert")
    assert cert["attempt"] == "downloaded"
    assert cert["count"] == 1
    phish = source_summary(summary, "phishtank")
    assert phish["attempt"] == "not_selected"
    assert phish["count"] == 1
    retry_at = datetime.now(timezone.utc)
    assert current_source_ids(state_dir) == ["cert", "phishtank"]
    assert lookup_keys(
        state_dir, "https://cli-after-retry.test/pay", retry_at
    ) == {"cli-after-retry.test"}
    assert lookup_keys(
        state_dir, "https://cli-seed-phish.test/pay", retry_at
    ) == {"https://cli-seed-phish.test/pay"}


def test_interrupted_first_pointer_publication_recovers_in_a_clean_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state_dir = tmp_path / "first-publication"
    clock = MutableClock()
    vendor = FakeVendor()
    vendor.script("cert", vendor_response("cert", "initial-cert.test", '"cert-0"'))
    vendor.script(
        "phishtank",
        vendor_response("phishtank", "https://initial-phish.test/pay", '"phish-0"'),
    )

    original_write = store_module._write_json_atomic

    def fail_first_pointer_write(path: Path, payload: dict[str, Any]) -> None:
        if Path(path).name == "current.json":
            # The build has already published the immutable database and
            # metadata; only the first current pointer is interrupted.
            assert list((state_dir / "snapshots").glob("snap-*.sqlite"))
            assert list((state_dir / "snapshots").glob("snap-*.json"))
            raise OSError("injected_first_pointer_write_failure")
        original_write(path, payload)

    monkeypatch.setattr(store_module, "_write_json_atomic", fail_first_pointer_write)
    with pytest.raises(FeedSyncError) as caught:
        sync_operational(
            state_dir,
            sources=["cert", "phishtank"],
            allow_network=True,
            allow_phishtank=True,
            phishtank_key=PHISHTANK_KEY,
            clock=clock,
            opener_factory=vendor.opener_factory,
            configs=default_configs(),
        )
    assert caught.value.category == "store_rejected_generation"

    pointer_path = state_dir / "current.json"
    assert not pointer_path.exists()
    assert len(vendor.requests) == 2
    inventory = snapshot_inventory(state_dir)
    assert len(inventory) == 2
    assert sorted(Path(name).suffix for name in inventory) == [".json", ".sqlite"]
    assert not any(name.startswith(".staging-") for name in inventory)
    assert GenerationStore(state_dir).open_snapshot() is None
    assert GenerationStore(state_dir).readiness().reasons == ("no_generation",)
    assert GenerationStore(state_dir).has_published_generations() is True

    # An ordinary refresh must not choose the newest immutable file as the
    # authoritative pointer.  It refuses before fetching and preserves the
    # ambiguous state exactly.
    monkeypatch.setattr(store_module, "_write_json_atomic", original_write)
    with pytest.raises(FeedSyncError) as blocked:
        sync_operational(
            state_dir,
            sources=["cert"],
            allow_network=True,
            clock=clock,
            opener_factory=vendor.opener_factory,
            configs=default_configs(),
        )
    assert blocked.value.category == "refresh_plan_previous_missing"
    assert blocked.value.summary["prior_generation"] == "missing"
    assert blocked.value.summary["publication"] == "aborted"
    assert blocked.value.summary["retry"] == "restore_current_pointer"
    assert blocked.value.summary["recovery"] == "explicit_pointer_restoration"
    assert (
        blocked.value.summary["recovery_if_never_published"]
        == "initialize_clean_state"
    )
    assert blocked.value.summary["refresh_plan"] == {
        "expected_snapshot_id": None,
        "status": "previous_missing",
    }
    assert len(vendor.requests) == 2
    assert not pointer_path.exists()
    assert snapshot_inventory(state_dir) == inventory

    # A never-published store has no known-good pointer bytes to restore.  The
    # documented recovery is a separate clean state directory; the ambiguous
    # old directory stays byte-for-byte intact and is never reinterpreted.
    recovered_state = tmp_path / "operational-clean"
    recovery_clock = MutableClock(NOW + timedelta(minutes=5))
    vendor.script("cert", vendor_response("cert", "recovered-cert.test", '"cert-1"'))
    vendor.script(
        "phishtank",
        vendor_response(
            "phishtank", "https://recovered-phish.test/pay", '"phish-1"'
        ),
    )
    recovered = sync_operational(
        recovered_state,
        sources=["cert", "phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key=PHISHTANK_KEY,
        clock=recovery_clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert recovered["published"] is True
    assert (recovered_state / "current.json").is_file()
    recovered_inventory = snapshot_inventory(recovered_state)
    assert len(recovered_inventory) == 2
    assert sorted(Path(name).suffix for name in recovered_inventory) == [
        ".json",
        ".sqlite",
    ]
    assert not any(name.startswith(".staging-") for name in recovered_inventory)
    recovered_store = GenerationStore(recovered_state, clock=recovery_clock)
    readiness = recovered_store.readiness()
    assert readiness.reasons == ()
    assert readiness.snapshot_id == recovered["snapshot_id"]
    assert current_source_ids(recovered_state) == ["cert", "phishtank"]
    assert lookup_keys(
        recovered_state, "https://recovered-cert.test/pay", recovery_clock.value
    ) == {"recovered-cert.test"}
    assert lookup_keys(
        recovered_state, "https://recovered-phish.test/pay", recovery_clock.value
    ) == {"https://recovered-phish.test/pay"}

    # Recovery never adopts or edits the ambiguous first-publication state.
    assert not pointer_path.exists()
    assert GenerationStore(state_dir).open_snapshot() is None
    assert snapshot_inventory(state_dir) == inventory


def test_fresh_process_pointer_loss_survives_two_retries_then_restores(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    backup = tmp_path / "current.json.removed"

    seeded = run_fresh_refresh(state_dir, "seed")
    assert seeded.returncode == 0, seeded.stderr
    seeded_summary = json.loads(seeded.stdout)
    assert seeded_summary["published"] is True
    assert seeded_summary["synthetic"] is False
    assert source_summary(seeded_summary, "cert")["count"] == 1
    assert source_summary(seeded_summary, "phishtank")["count"] == 1
    assert current_source_ids(state_dir) == ["cert", "phishtank"]
    seeded_at = datetime.now(timezone.utc)
    assert lookup_keys(state_dir, "https://seed-cert.test/pay", seeded_at) == {
        "seed-cert.test"
    }
    assert lookup_keys(
        state_dir, "https://fresh-phish.test/pay", seeded_at
    ) == {"https://fresh-phish.test/pay"}

    pointer_path = state_dir / "current.json"
    pointer_bytes = pointer_path.read_bytes()
    pointer_digest = hashlib.sha256(pointer_bytes).hexdigest()
    inventory = snapshot_inventory(state_dir)
    assert not any(name.startswith(".staging-") for name in inventory)

    # A separate scheduled process reads the pointer before fetching, then its
    # vendor callback moves the pointer aside before the publication lock.
    failed = run_fresh_refresh(state_dir, "refresh", backup=backup)
    assert failed.returncode == 2, failed.stderr
    assert failed.stdout == ""
    failure = json.loads(failed.stderr)
    assert failure["published"] is False
    assert failure["category"] == "refresh_plan_previous_missing"
    assert failure["prior_generation"] == "missing"
    assert failure["publication"] == "aborted"
    assert failure["retry"] == "restore_current_pointer"
    assert failure["recovery"] == "explicit_pointer_restoration"
    assert failure["refresh_plan"] == {
        "expected_snapshot_id": seeded_summary["snapshot_id"],
        "status": "previous_missing",
    }
    serialized = json.dumps(failure)
    assert str(state_dir) not in serialized
    assert "seed-cert.test" not in serialized
    assert "fresh-phish.test" not in serialized
    assert "scheduled-cert.test" not in serialized

    assert not pointer_path.exists()
    assert backup.read_bytes() == pointer_bytes
    assert hashlib.sha256(backup.read_bytes()).hexdigest() == pointer_digest
    assert snapshot_inventory(state_dir) == inventory
    assert GenerationStore(state_dir).open_snapshot() is None
    assert lookup_keys(
        state_dir,
        "https://seed-cert.test/pay",
        seeded_at,
        snapshot_id=seeded_summary["snapshot_id"],
    ) == {"seed-cert.test"}
    assert lookup_keys(
        state_dir,
        "https://fresh-phish.test/pay",
        seeded_at,
        snapshot_id=seeded_summary["snapshot_id"],
    ) == {"https://fresh-phish.test/pay"}

    # Two fresh scheduled retries run before the operator restores the pointer.
    # Neither may initialize a replacement generation over recoverable evidence.
    for _ in range(2):
        retried_without_pointer = run_fresh_refresh(state_dir, "refresh")
        assert retried_without_pointer.returncode == 2
        assert retried_without_pointer.stdout == ""
        retry_failure = json.loads(retried_without_pointer.stderr)
        assert retry_failure["category"] == "refresh_plan_previous_missing"
        assert retry_failure["prior_generation"] == "missing"
        assert retry_failure["publication"] == "aborted"
        assert retry_failure["retry"] == "restore_current_pointer"
        assert retry_failure["recovery"] == "explicit_pointer_restoration"
        assert (
            retry_failure["recovery_if_never_published"]
            == "initialize_clean_state"
        )
        assert retry_failure["refresh_plan"] == {
            "expected_snapshot_id": None,
            "status": "previous_missing",
        }
        assert not pointer_path.exists()
        assert backup.read_bytes() == pointer_bytes
        assert hashlib.sha256(backup.read_bytes()).hexdigest() == pointer_digest
        assert snapshot_inventory(state_dir) == inventory
        assert not any(name.startswith(".staging-") for name in inventory)
        assert GenerationStore(state_dir).open_snapshot() is None

    # Explicit restoration of the original bytes is the only recovery step.
    os.replace(backup, pointer_path)
    assert pointer_path.read_bytes() == pointer_bytes
    assert lookup_keys(state_dir, "https://seed-cert.test/pay", seeded_at) == {
        "seed-cert.test"
    }
    assert lookup_keys(
        state_dir, "https://fresh-phish.test/pay", seeded_at
    ) == {"https://fresh-phish.test/pay"}

    restored = run_fresh_refresh(state_dir, "refresh")
    assert restored.returncode == 0, restored.stderr
    restored_summary = json.loads(restored.stdout)
    assert restored_summary["published"] is True
    cert = source_summary(restored_summary, "cert")
    assert cert["attempt"] == "downloaded"
    assert cert["count"] == 1
    phish = source_summary(restored_summary, "phishtank")
    assert phish["attempt"] == "not_selected"
    assert phish["count"] == 1
    assert current_source_ids(state_dir) == ["cert", "phishtank"]
    retry_at = datetime.now(timezone.utc)
    assert lookup_keys(
        state_dir, "https://scheduled-cert.test/pay", retry_at
    ) == {"scheduled-cert.test"}
    assert lookup_keys(
        state_dir, "https://seed-cert.test/pay", retry_at
    ) == set()
    assert lookup_keys(
        state_dir, "https://fresh-phish.test/pay", retry_at
    ) == {"https://fresh-phish.test/pay"}


def test_fresh_process_empty_store_initializes(tmp_path: Path) -> None:
    state_dir = tmp_path / "empty-state"
    assert not state_dir.exists()

    initialized = run_fresh_refresh(state_dir, "refresh")
    assert initialized.returncode == 0, initialized.stderr
    summary = json.loads(initialized.stdout)
    assert summary["published"] is True
    assert summary["synthetic"] is False
    assert source_summary(summary, "cert")["attempt"] == "downloaded"
    assert source_summary(summary, "cert")["count"] == 1
    assert current_source_ids(state_dir) == ["cert"]
    assert (state_dir / "current.json").is_file()
    at = datetime.now(timezone.utc)
    assert lookup_keys(
        state_dir, "https://scheduled-cert.test/pay", at
    ) == {"scheduled-cert.test"}


def test_fixture_cli_reports_publication_read_failure_without_publishing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state_dir = tmp_path / "state"
    original_open = store_module._open_snapshot

    def failing_open(state_dir_arg: Path) -> None:
        raise SnapshotError("injected_transient_generation_read")

    monkeypatch.setattr(store_module, "_open_snapshot", failing_open)
    cli_args = ["--fixture-dir", str(DEMO_DIR), "--state-dir", str(state_dir)]
    code = main(cli_args)
    assert code == 2
    failure = json.loads(capsys.readouterr().err)
    assert failure["published"] is False
    assert failure["category"] == "prior_generation_unreadable"
    assert failure["prior_generation"] == "unreadable"
    assert failure["publication"] == "aborted"
    assert failure["retry"] == "rerun_refresh"
    assert "injected_transient_generation_read" not in json.dumps(failure)
    assert not (state_dir / "current.json").exists()

    monkeypatch.setattr(store_module, "_open_snapshot", original_open)
    code = main(cli_args)
    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["published"] is True
    assert summary["synthetic"] is True
    assert read_json(state_dir / "current.json")["snapshot_id"] == summary["snapshot_id"]


def test_fixture_mode_command_stays_offline_and_unchanged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_dir = tmp_path / "demo-state"
    code = main(["--fixture-dir", str(DEMO_DIR), "--state-dir", str(state_dir)])
    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["published"] is True
    assert summary["synthetic"] is True
    assert read_json(state_dir / "current.json")["synthetic"] is True

    code = main(
        [
            "--mode",
            "fixture",
            "--fixture-dir",
            str(DEMO_DIR),
            "--state-dir",
            str(tmp_path / "other-state"),
            "--allow-network",
        ]
    )
    assert code == 2
    payload = json.loads(capsys.readouterr().err)
    assert payload["category"] == "network_not_allowed_in_fixture_mode"


# ---------------------------------------------------------------------------
# Transport formats and bounded decoding
# ---------------------------------------------------------------------------


def test_operational_accepts_gzip_and_bzip2_and_retains_on_corruption(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    clock = MutableClock()
    vendor = FakeVendor()
    vendor.script(
        "cert",
        FakeResponse(
            gzip.compress(cert_body(["alpha.test", "beta.test"])),
            headers={"Content-Type": "text/plain", "Content-Encoding": "gzip"},
        ),
    )
    first = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert source_summary(first, "cert")["count"] == 2

    clock.advance(timedelta(minutes=5))
    vendor.script(
        "cert",
        FakeResponse(
            bz2.compress(cert_body(["alpha.test", "gamma.test"])),
            headers={"Content-Type": "text/plain", "Content-Encoding": "bzip2"},
        ),
    )
    second = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert source_summary(second, "cert")["attempt"] == "downloaded"
    assert source_summary(second, "cert")["count"] == 2

    clock.advance(timedelta(minutes=5))
    vendor.script(
        "cert",
        FakeResponse(
            b"this is not a gzip stream",
            headers={"Content-Type": "text/plain", "Content-Encoding": "gzip"},
        ),
    )
    third = sync_operational(
        state_dir,
        sources=["cert"],
        allow_network=True,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    cert = source_summary(third, "cert")
    assert cert["attempt"] == "failed"
    assert cert["error_category"] == feeds.CORRUPT_GZIP
    assert cert["checked_at"] == iso(NOW + timedelta(minutes=5))
    assert cert["count"] == 2


def test_downloader_supports_bzip2_and_rejects_corrupt_or_oversize() -> None:
    body = cert_body(["alpha.test"])
    compressed = bz2.compress(body)
    result = feeds.download_source(
        cert_config(),
        opener=lambda request, timeout: FakeResponse(
            compressed,
            headers={
                "Content-Type": "text/plain",
                "Content-Encoding": "bzip2",
            },
        ),
    )
    assert result.content == body
    assert result.content_sha256 == feeds._sha256(body)

    # Bzip2 magic is recognised even when the header is absent.
    result = feeds.download_source(
        cert_config(),
        opener=lambda request, timeout: FakeResponse(
            compressed, headers={"Content-Type": "text/plain"}
        ),
    )
    assert result.content == body

    with pytest.raises(feeds.FeedError) as corrupt:
        feeds.download_source(
            cert_config(),
            opener=lambda request, timeout: FakeResponse(
                b"BZh definitely not bzip2",
                headers={
                    "Content-Type": "text/plain",
                    "Content-Encoding": "bzip2",
                },
            ),
        )
    assert corrupt.value.category == feeds.CORRUPT_BZIP2

    small = cert_config(max_compressed_bytes=128, max_decompressed_bytes=256)
    bomb = bz2.compress(b"a" * 4096)
    assert len(bomb) <= small.max_compressed_bytes
    with pytest.raises(feeds.FeedError) as oversize:
        feeds.download_source(
            small,
            opener=lambda request, timeout: FakeResponse(
                bomb,
                headers={
                    "Content-Type": "text/plain",
                    "Content-Encoding": "bzip2",
                },
            ),
        )
    assert oversize.value.category == feeds.OVERSIZE_DECOMPRESSED

    with pytest.raises(feeds.FeedError) as compressed_limit:
        feeds.download_source(
            small,
            opener=lambda request, timeout: FakeResponse(
                b"a" * (small.max_compressed_bytes + 1),
                headers={"Content-Type": "text/plain"},
            ),
        )
    assert compressed_limit.value.category == feeds.OVERSIZE_COMPRESSED


def test_download_result_repr_does_not_expose_an_app_key() -> None:
    endpoint = (
        f"https://data.phishtank.com/data/{PHISHTANK_KEY}/online-valid.json"
    )
    result = feeds.download_source(
        phishtank_config(),
        endpoint=endpoint,
        opener=lambda request, timeout: FakeResponse(
            phish_body([phish_record("https://checkout.test/a")]),
            headers={"Content-Type": "application/json"},
        ),
    )
    assert PHISHTANK_KEY not in repr(result)
    assert PHISHTANK_KEY not in json.dumps(
        {
            "source_id": result.source_id,
            "not_modified": result.not_modified,
            "content_sha256": result.content_sha256,
            "content_bytes": result.content_bytes,
        }
    )


def test_downloader_rejects_wrong_content_type_empty_and_truncated() -> None:
    with pytest.raises(feeds.FeedError) as wrong_type:
        feeds.download_source(
            cert_config(),
            opener=lambda request, timeout: FakeResponse(
                b"<html></html>", headers={"Content-Type": "text/html"}
            ),
        )
    assert wrong_type.value.category == feeds.WRONG_CONTENT_TYPE

    with pytest.raises(feeds.FeedError) as empty:
        feeds.download_source(
            cert_config(),
            opener=lambda request, timeout: FakeResponse(
                b"", headers={"Content-Type": "text/plain"}
            ),
        )
    assert empty.value.category == feeds.EMPTY_FEED

    class TruncatedResponse(FakeResponse):
        def read(self, amount: int = -1) -> bytes:
            raise http.client.IncompleteRead(b"partial")

    with pytest.raises(feeds.FeedError) as truncated_transport:
        feeds.download_source(
            cert_config(),
            opener=lambda request, timeout: TruncatedResponse(
                headers={"Content-Type": "text/plain"}
            ),
        )
    assert truncated_transport.value.category == feeds.NETWORK_ERROR

    with pytest.raises(feeds.FeedError) as truncated:
        feeds.parse_feed(
            "phishtank",
            b'[{"phish_id": 1, "url": "https://checkout.test/a", "verified": "yes"',
        )
    assert truncated.value.category == feeds.INVALID_JSON


def test_redirect_handler_rejects_hosts_outside_the_vendor_allowlist() -> None:
    handler = feeds._AllowedRedirectHandler(feeds.CERT_CONFIG)
    request = urllib.request.Request(CERT_ENDPOINT)
    with pytest.raises(feeds.FeedError) as blocked:
        handler.redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "https://evil.test/domains/v2/domains.txt",
        )
    assert blocked.value.category == feeds.ENDPOINT_NOT_ALLOWED

    allowed = handler.redirect_request(
        request,
        None,
        302,
        "Found",
        {},
        "https://hole.cert.pl/domains/v2/domains.txt",
    )
    assert isinstance(allowed, urllib.request.Request)

    same_host = handler.redirect_request(
        request,
        None,
        302,
        "Found",
        {},
        "https://hole.cert.pl/domains/v2/mirror/domains.txt",
    )
    assert isinstance(same_host, urllib.request.Request)


# ---------------------------------------------------------------------------
# Invalid individual PhishTank rows
# ---------------------------------------------------------------------------


def test_phishtank_invalid_row_threshold_skips_and_reports(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    clock = MutableClock()
    vendor = FakeVendor()
    vendor.script(
        "phishtank",
        FakeResponse(
            phish_body([phish_record("https://checkout.test/a", 1)]),
            headers={"Content-Type": "application/json"},
        ),
    )
    first = sync_operational(
        state_dir,
        sources=["phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key=PHISHTANK_KEY,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    assert source_summary(first, "phishtank")["count"] == 1

    # 11 invalid rows out of 1,000 exceeds max(10, 1%) and rejects the download.
    clock.advance(timedelta(hours=1))
    invalid = [
        phish_record("javascript:alert(1)", index) for index in range(1, 12)
    ]
    valid = [
        phish_record(f"https://valid.test/{index}", index + 100)
        for index in range(1, 990)
    ]
    vendor.script(
        "phishtank",
        FakeResponse(phish_body(invalid + valid), headers={"Content-Type": "application/json"}),
    )
    second = sync_operational(
        state_dir,
        sources=["phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key=PHISHTANK_KEY,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    phish = source_summary(second, "phishtank")
    assert phish["attempt"] == "failed"
    assert phish["error_category"] == feeds.TOO_MANY_INVALID_ROWS
    assert phish["invalid_rows"] == 11
    assert phish["total_rows"] == 1000
    assert phish["count"] == 1
    assert lookup_keys(
        state_dir, "https://checkout.test/a", clock.value
    ) == {"https://checkout.test/a"}

    # 5 invalid rows out of 10 is within the allowance: skip and report them.
    clock.advance(timedelta(hours=1))
    mixed = [
        phish_record("javascript:alert(1)", index) for index in range(1, 6)
    ] + [
        phish_record(f"https://valid.test/{index}", index + 500)
        for index in range(1, 6)
    ]
    vendor.script(
        "phishtank",
        FakeResponse(phish_body(mixed), headers={"Content-Type": "application/json"}),
    )
    third = sync_operational(
        state_dir,
        sources=["phishtank"],
        allow_network=True,
        allow_phishtank=True,
        phishtank_key=PHISHTANK_KEY,
        clock=clock,
        opener_factory=vendor.opener_factory,
        configs=default_configs(),
    )
    phish = source_summary(third, "phishtank")
    assert phish["attempt"] == "downloaded"
    assert phish["count"] == 5
    assert phish["invalid_rows"] == 5
    assert phish["total_rows"] == 10
    assert phish["invalid_rows_allowed"] == 10
    assert lookup_keys(state_dir, "https://checkout.test/a", clock.value) == set()


def test_operational_rejects_unknown_source_and_bad_key(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    with pytest.raises(FeedSyncError) as unknown:
        sync_operational(
            state_dir,
            sources=["not-a-source"],
            allow_network=True,
        )
    assert unknown.value.category == "unsupported_source"

    with pytest.raises(FeedSyncError) as bad_key:
        sync_operational(
            state_dir,
            sources=["phishtank"],
            allow_network=True,
            allow_phishtank=True,
            phishtank_key="bad/key",
        )
    assert bad_key.value.category == "phishtank_key_invalid"
    assert "bad/key" not in json.dumps(bad_key.value.summary)
    assert not (state_dir / "current.json").exists()


# ---------------------------------------------------------------------------
# Opt-in live check (never part of the default suite)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not LIVE_FEED_TESTS,
    reason="set TELEGRAPH_LIVE_FEED_TESTS=1 to permit one live read-only CERT check",
)
def test_live_cert_download_is_opt_in_only() -> None:
    result = feeds.download_source(feeds.CERT_CONFIG, timeout=30.0)
    assert result.not_modified is False
    assert result.content is not None
    assert result.content_sha256 is not None
    assert result.content_bytes > 0
