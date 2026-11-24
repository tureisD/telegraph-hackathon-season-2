"""Realistic synthetic snapshot benchmark for the Telegraph Provider (W07).

This tool builds a temporary, synthetically sized generation in a temporary
directory.  It never adds large fixtures to Git and never contacts a feed.

Default scale targets at least 100,000 domain rows and 40,000 exact-URL rows.
The measured stages are:

* entry generation and initial publication;
* first validated snapshot open (digest and SQLite integrity validation);
* cached opens and exact/domain/miss lookups;
* refresh/replacement with a new generation;
* the first request on the new generation through the real FastAPI app;
* source removal after publication;
* failed-refresh retention and freshness behavior;
* expiry at the documented stale boundary and a readiness outage;
* a reader restart (new store instance), a pinned old generation for rollback,
  and a fresh Uvicorn process that serves the current generation;
* sampled peak RSS for the benchmark and the service process.

The report never records entry keys, submitted URLs, request bodies or
response bodies.  Sizes and durations are recorded as measured; no target is
invented.  The benchmark uses ``GenerationStore.open_snapshot()`` and does not
depend on the optional ``snapshot_id=`` keyword another owner may add; it
measures current-pointer validation and cache invalidation directly.

Documented full run::

    .\\.venv\\Scripts\\python.exe -m tools.bench_snapshot \
        --report .local/bench-snapshot.json

Opt-in quick run used by the default tests::

    .\\.venv\\Scripts\\python.exe -m tools.bench_snapshot \
        --domains 2000 --urls 800 --samples 20 --no-http

Exit codes
----------
0  every structural and decision check passed
2  invalid input or unavailable dependency
3  at least one measured check failed
"""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from threat_provider.api import create_app
from threat_provider.store import (
    EntryInput,
    GenerationStore,
    SnapshotError,
    SourceUpdate,
    publish_generation,
)
from threat_provider.urls import parse_url
from tools import load_test

TOOL_NAME = "telegraph-bench-snapshot"
TOOL_VERSION = "0.2.0"
REPORT_SCHEMA_VERSION = 1

DEFAULT_DOMAINS = 100_000
DEFAULT_URLS = 40_000
DEFAULT_SAMPLES = 200

CERT_STALE_SECONDS = 30 * 60
PHISHTANK_STALE_SECONDS = 3 * 60 * 60
BASE_INSTANT = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
DOMAIN_PREFIX = "d"
URL_PREFIX = "u"
BENCH_SUFFIX = "bench.test"

EXIT_OK = 0
EXIT_INPUT_ERROR = 2
EXIT_CHECK_FAILURE = 3


class BenchInputError(ValueError):
    """Invalid configuration or an unavailable local dependency."""


@dataclass(frozen=True)
class BenchConfig:
    domains: int = DEFAULT_DOMAINS
    urls: int = DEFAULT_URLS
    samples: int = DEFAULT_SAMPLES
    work_dir: str | None = None
    keep_work_dir: bool = False
    http_smoke: bool = True
    timeout_ms: int = 5000


# ---------------------------------------------------------------------------
# Synthetic sizing
# ---------------------------------------------------------------------------


def domain_keys(count: int, *, omit: Sequence[int] = ()) -> tuple[str, ...]:
    """Return deterministic synthetic domain keys on a reserved name."""

    if count < 0:
        raise ValueError("count must be non-negative")
    skipped = set(omit)
    return tuple(
        f"{DOMAIN_PREFIX}{index:06d}.{BENCH_SUFFIX}"
        for index in range(count)
        if index not in skipped
    )


def url_keys(count: int, *, omit: Sequence[int] = ()) -> tuple[str, ...]:
    """Return deterministic synthetic exact-URL keys on a reserved name."""

    if count < 0:
        raise ValueError("count must be non-negative")
    skipped = set(omit)
    return tuple(
        f"https://{URL_PREFIX}{index:06d}.{BENCH_SUFFIX}/pay"
        for index in range(count)
        if index not in skipped
    )


def _digest(label: str, domains: int, urls: int, version: str) -> str:
    payload = f"{label}:{domains}:{urls}:{version}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def build_updates(
    domains: int,
    urls: int,
    *,
    at: datetime,
    version: str,
    domain_omit: Sequence[int] = (),
    url_omit: Sequence[int] = (),
) -> tuple[SourceUpdate, ...]:
    """Build one CERT/PhishTank synthetic update pair without network access."""

    domain_entries = tuple(
        EntryInput(key=key) for key in domain_keys(domains, omit=domain_omit)
    )
    url_entries = tuple(
        EntryInput(key=key) for key in url_keys(urls, omit=url_omit)
    )
    return (
        SourceUpdate(
            source_id="cert",
            scope="domain",
            required=True,
            stale_after_seconds=CERT_STALE_SECONDS,
            result="downloaded",
            checked_at=at,
            fetched_at=at,
            entries=domain_entries,
            content_sha256=_digest("cert", domains, urls, version),
            content_bytes=len(domain_entries) * 40,
        ),
        SourceUpdate(
            source_id="phishtank",
            scope="exact_url",
            required=True,
            stale_after_seconds=PHISHTANK_STALE_SECONDS,
            result="downloaded",
            checked_at=at,
            fetched_at=at,
            entries=url_entries,
            content_sha256=_digest("phishtank", domains, urls, version),
            content_bytes=len(url_entries) * 80,
        ),
    )


# ---------------------------------------------------------------------------
# Timing helpers
# ---------------------------------------------------------------------------


def timed(operation: Callable[[], Any]) -> tuple[Any, float]:
    """Run one operation and return ``(result, elapsed_ms)``."""

    started = time.perf_counter()
    result = operation()
    return result, (time.perf_counter() - started) * 1000.0


def repeat_timed(
    operation: Callable[[], Any], samples: int
) -> dict[str, Any]:
    """Run one operation repeatedly and summarize its latency."""

    durations: list[float] = []
    for _ in range(max(1, samples)):
        _result, elapsed = timed(operation)
        durations.append(elapsed)
    return load_test.summarize_latency(durations)


def _check(name: str, passed: bool, detail: Any) -> dict[str, Any]:
    return {"name": name, "passed": bool(passed), "detail": detail}


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


class _ProcessEntry32(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_ulong),
        ("cntUsage", ctypes.c_ulong),
        ("th32ProcessID", ctypes.c_ulong),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", ctypes.c_ulong),
        ("cntThreads", ctypes.c_ulong),
        ("th32ParentProcessID", ctypes.c_ulong),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", ctypes.c_ulong),
        ("szExeFile", ctypes.c_char * 260),
    ]


def _windows_processes() -> list[tuple[int, int, str]]:
    """Return ``(pid, parent_pid, exe_name)`` from a Toolhelp snapshot."""

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    kernel32.Process32First.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_ProcessEntry32),
    ]
    kernel32.Process32First.restype = ctypes.c_bool
    kernel32.Process32Next.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_ProcessEntry32),
    ]
    kernel32.Process32Next.restype = ctypes.c_bool
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]

    snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
    if not snapshot or snapshot == ctypes.c_void_p(-1).value:
        return []
    entries: list[tuple[int, int, str]] = []
    try:
        entry = _ProcessEntry32()
        entry.dwSize = ctypes.sizeof(_ProcessEntry32)
        present = kernel32.Process32First(snapshot, ctypes.byref(entry))
        while present:
            name = entry.szExeFile.decode("ascii", "replace")
            entries.append(
                (
                    int(entry.th32ProcessID),
                    int(entry.th32ParentProcessID),
                    name,
                )
            )
            entry.dwSize = ctypes.sizeof(_ProcessEntry32)
            present = kernel32.Process32Next(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return entries


def find_serving_child(parent_pid: int) -> int | None:
    """Find the real interpreter behind a Windows venv launcher.

    On Windows a ``.venv\\Scripts\\python.exe`` launcher can spawn the actual
    interpreter as a child.  RSS and termination must target that child.  On
    Linux the started PID is already the serving process.
    """

    if not sys.platform.startswith("win"):
        return None
    entries = _windows_processes()
    by_parent: dict[int, list[tuple[int, str]]] = {}
    for pid, parent, name in entries:
        by_parent.setdefault(parent, []).append((pid, name))
    frontier = [parent_pid]
    seen = {parent_pid}
    for _depth in range(3):
        next_frontier: list[int] = []
        for current in frontier:
            for pid, name in by_parent.get(current, []):
                if pid in seen:
                    continue
                seen.add(pid)
                if "python" in name.lower():
                    return pid
                next_frontier.append(pid)
        frontier = next_frontier
        if not frontier:
            break
    return None


def _stop_process_tree(
    *targets: int | subprocess.Popen[Any] | None,
) -> None:
    """Stop the benchmark's own child process and any known serving child.

    The cross-platform helper in :mod:`tools.load_test` uses Windows process
    handles and ``Popen.wait()``.  It never calls ``os.kill(pid, 0)`` on
    Windows, where signal zero is ``CTRL_C_EVENT`` and can interrupt the
    caller instead of probing existence.
    """

    load_test.stop_process_tree(*targets, timeout_s=5.0)


def _published_counts(summary: Mapping[str, Any]) -> dict[str, int]:
    result: dict[str, int] = {}
    for source in summary.get("sources", []):
        if isinstance(source, dict) and isinstance(source.get("source_id"), str):
            count = source.get("count")
            result[source["source_id"]] = count if type(count) is int else -1
    return result


def _database_bytes(summary: Mapping[str, Any]) -> int | None:
    path = summary.get("path")
    if not isinstance(path, str):
        return None
    try:
        return Path(path).stat().st_size
    except OSError:
        return None


# ---------------------------------------------------------------------------
# In-process first request and fresh-process HTTP smoke
# ---------------------------------------------------------------------------


def first_request_on_generation(
    store: GenerationStore,
    *,
    url: str,
    clock: datetime,
    timeout_ms: int,
) -> dict[str, Any]:
    """Send the first HTTP request through a fresh app over the given store."""

    app = create_app(
        store=store,
        clock=lambda: clock,
        mode="demo",
        pinned_clock=True,
    )

    async def post_once() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://bench.invalid",
            timeout=httpx.Timeout(timeout_ms / 1000.0),
            trust_env=False,
        ) as client:
            return await client.post(
                "/v1/url-reputation", json={"url": url}
            )

    started = time.perf_counter()
    response = asyncio.run(post_once())
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    try:
        body = response.json()
    except ValueError:
        body = None
    verdict = body.get("verdict") if isinstance(body, dict) else None
    detections = body.get("detections") if isinstance(body, dict) else None
    return {
        "status_code": response.status_code,
        "verdict": verdict if isinstance(verdict, str) else None,
        "detections": detections if type(detections) is int else None,
        "latency_ms": round(elapsed_ms, 3),
    }


def http_restart_on_current_generation(
    state_dir: Path,
    *,
    url: str,
    clock: datetime,
    timeout_ms: int,
) -> dict[str, Any]:
    """Start a fresh Uvicorn process and measure readiness plus first request."""

    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env["THREAT_PROVIDER_MODE"] = "demo"
    env["THREAT_PROVIDER_STATE_DIR"] = str(state_dir)
    env["THREAT_PROVIDER_AS_OF"] = clock.isoformat().replace("+00:00", "Z")
    timeout_s = max(1.0, timeout_ms / 1000.0)
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "threat_provider.api:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "error",
            "--no-access-log",
        ],
        cwd=str(load_test.REPO_ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    started = time.perf_counter()
    serving_pid = process.pid
    if sys.platform.startswith("win"):
        child_deadline = time.monotonic() + timeout_s
        while time.monotonic() < child_deadline:
            child = find_serving_child(process.pid)
            if child is not None:
                serving_pid = child
                break
            if process.poll() is not None:
                break
            time.sleep(0.02)
    health_seconds: float | None = None
    readiness: dict[str, Any] = {
        "status_code": None,
        "ready": None,
        "latency_ms": None,
    }
    first: dict[str, Any] = {
        "status_code": None,
        "verdict": None,
        "latency_ms": None,
    }
    server_rss: dict[str, Any] = {"peak_mib": None, "reason": "not_sampled"}
    sampler = load_test.RssSampler(server_pid=serving_pid, interval_s=0.05)
    sampler.start()
    try:
        with httpx.Client(
            base_url=base_url,
            timeout=httpx.Timeout(timeout_s),
            trust_env=False,
            follow_redirects=False,
        ) as client:
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    return {
                        "started": False,
                        "reason": "process_exited",
                        "health_seconds": None,
                        "readiness": readiness,
                        "first_request": first,
                        "rss": sampler.result(),
                    }
                try:
                    response = client.get("/healthz")
                except httpx.HTTPError:
                    time.sleep(0.02)
                    continue
                if response.status_code == 200:
                    health_seconds = time.perf_counter() - started
                    break
                time.sleep(0.02)
            if health_seconds is None:
                return {
                    "started": False,
                    "reason": "health_timeout",
                    "health_seconds": None,
                    "readiness": readiness,
                    "first_request": first,
                    "rss": sampler.result(),
                }

            readiness_started = time.perf_counter()
            ready = client.get("/readyz")
            readiness = {
                "status_code": ready.status_code,
                "ready": ready.status_code == 200,
                "latency_ms": round(
                    (time.perf_counter() - readiness_started) * 1000.0, 3
                ),
            }
            request_started = time.perf_counter()
            response = client.post(
                "/v1/url-reputation", json={"url": url}
            )
            elapsed_ms = (time.perf_counter() - request_started) * 1000.0
            try:
                body = response.json()
            except ValueError:
                body = None
            first = {
                "status_code": response.status_code,
                "verdict": (
                    body.get("verdict") if isinstance(body, dict) else None
                ),
                "latency_ms": round(elapsed_ms, 3),
            }
    except httpx.HTTPError as exc:
        return {
            "started": False,
            "reason": f"http_{type(exc).__name__}",
            "health_seconds": health_seconds,
            "readiness": readiness,
            "first_request": first,
            "rss": sampler.result(),
        }
    finally:
        sampler.stop()
        try:
            direct_reading = load_test.read_rss_bytes(serving_pid)
        except load_test.RssUnavailable:
            direct_reading = None
        _stop_process_tree(serving_pid, process)
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)
    server_rss = sampler.result()["server"]
    if direct_reading is not None:
        peak = server_rss.get("peak_bytes")
        if peak is None or direct_reading > peak:
            server_rss["peak_bytes"] = direct_reading
            server_rss["peak_mib"] = round(
                direct_reading / (1024 * 1024), 3
            )
            server_rss["metric"] = "sampled_working_set_peak_with_final_read"
    server_rss["serving_pid"] = serving_pid
    return {
        "started": True,
        "reason": None,
        "health_seconds": round(health_seconds or 0.0, 3),
        "readiness": readiness,
        "first_request": first,
        "rss": server_rss,
    }


# ---------------------------------------------------------------------------
# Benchmark
# ---------------------------------------------------------------------------


def _resolve_work_dir(config: BenchConfig) -> tuple[Path, bool]:
    if config.work_dir:
        root = Path(config.work_dir)
        root.mkdir(parents=True, exist_ok=True)
        # Never delete a directory the operator named explicitly.
        return root, False
    root = Path(tempfile.mkdtemp(prefix="telegraph-bench-"))
    return root, not config.keep_work_dir


def run_benchmark(config: BenchConfig) -> dict[str, Any]:
    """Run the full benchmark and return a sanitized report."""

    if config.domains <= 0 or config.urls <= 0:
        raise BenchInputError("domains and urls must be positive")
    if not 1 <= config.samples <= 1_000_000:
        raise BenchInputError("samples must be between 1 and 1000000")

    started_at = load_test._utc_now_iso()
    fingerprint = load_test.repository_fingerprint()
    work_root, cleanup = _resolve_work_dir(config)
    state_dir = work_root / "state"
    state_dir.mkdir(parents=True, exist_ok=True)

    checks: list[dict[str, Any]] = []
    stages: dict[str, Any] = {}
    lookups: dict[str, Any] = {}
    rss_sampler = load_test.RssSampler(
        server_pid=os.getpid(), interval_s=0.05
    )
    rss_sampler.start()
    http_result: dict[str, Any] = {
        "enabled": config.http_smoke,
        "started": False,
        "reason": "not_run",
    }
    try:
        # 1. Generate and publish the initial realistic generation.
        updates, generate_ms = timed(
            lambda: build_updates(
                config.domains,
                config.urls,
                at=BASE_INSTANT,
                version="v1",
            )
        )
        initial, publish_ms = timed(
            lambda: publish_generation(
                state_dir,
                updates,
                created_at=BASE_INSTANT,
                synthetic=True,
                fixture_clock=BASE_INSTANT,
                keep_generations=8,
            )
        )
        initial_counts = _published_counts(initial)
        initial_bytes = _database_bytes(initial)
        stages["generate_entries"] = {
            "elapsed_ms": round(generate_ms, 3),
            "domain_rows": len(updates[0].entries),
            "exact_url_rows": len(updates[1].entries),
        }
        stages["publish_initial"] = {
            "elapsed_ms": round(publish_ms, 3),
            "snapshot_id": initial.get("snapshot_id"),
            "database_bytes": initial_bytes,
            "source_counts": initial_counts,
        }
        checks.append(
            _check(
                "initial_publish_counts",
                initial_counts.get("cert", 0) >= config.domains
                and initial_counts.get("phishtank", 0) >= config.urls,
                initial_counts,
            )
        )

        store = GenerationStore(state_dir, clock=lambda: BASE_INSTANT)
        refresh_instant = BASE_INSTANT + timedelta(seconds=1)
        removal_instant = BASE_INSTANT + timedelta(seconds=2)
        outage_instant = BASE_INSTANT + timedelta(seconds=3)
        expired_at = outage_instant + timedelta(
            seconds=PHISHTANK_STALE_SECONDS + 1
        )

        def open_and_close() -> str | None:
            snapshot = store.open_snapshot()
            if snapshot is None:
                return None
            snapshot_id = snapshot.snapshot_id
            snapshot.close()
            return snapshot_id

        first_open_id, first_open_ms = timed(open_and_close)
        stages["first_validated_open"] = {
            "elapsed_ms": round(first_open_ms, 3),
            "snapshot_id": first_open_id,
        }
        checks.append(
            _check(
                "first_validated_open",
                first_open_id == initial.get("snapshot_id"),
                {"snapshot_id": first_open_id},
            )
        )
        stages["cached_opens"] = repeat_timed(open_and_close, config.samples)

        # 2. Lookup timing on one pinned snapshot.
        snapshot = store.open_snapshot()
        if snapshot is None:
            raise BenchmarkError("snapshot_missing_after_publish")
        try:
            domain_source = domain_keys(config.domains)
            url_source = url_keys(config.urls)
            lookup_cases = {
                "exact_url_hit": parse_url(url_source[1]),
                "domain_descendant_hit": parse_url(
                    f"https://sub.{domain_source[2]}/checkout"
                ),
                "clean_miss": parse_url("https://absent.bench.test/pay"),
            }
            expected = {
                "exact_url_hit": 1,
                "domain_descendant_hit": 1,
                "clean_miss": 0,
            }
            for name, parsed in lookup_cases.items():
                summary = repeat_timed(
                    lambda parsed=parsed: snapshot.lookup(parsed, BASE_INSTANT),
                    config.samples,
                )
                matches = snapshot.lookup(parsed, BASE_INSTANT)
                summary["match_count"] = len(matches)
                summary["expected_matches"] = expected[name]
                lookups[name] = summary
                checks.append(
                    _check(
                        f"lookup_{name}_matches",
                        len(matches) == expected[name],
                        {"match_count": len(matches)},
                    )
                )
        finally:
            snapshot.close()

        # 3. Refresh/replacement and the first request on the new generation.
        long_lived_store = store
        new_domain = f"fresh-{os.getpid()}.{BENCH_SUFFIX}"
        refresh_updates = build_updates(
            config.domains,
            config.urls,
            at=refresh_instant,
            version="v2",
        )
        refresh_updates = (
            SourceUpdate(
                **{
                    **_source_kwargs(refresh_updates[0]),
                    "entries": refresh_updates[0].entries
                    + (EntryInput(key=new_domain),),
                }
            ),
            refresh_updates[1],
        )
        refreshed, refresh_ms = timed(
            lambda: publish_generation(
                state_dir,
                refresh_updates,
                created_at=refresh_instant,
                synthetic=True,
                fixture_clock=BASE_INSTANT,
                keep_generations=8,
            )
        )
        stages["publish_refresh_replace"] = {
            "elapsed_ms": round(refresh_ms, 3),
            "snapshot_id": refreshed.get("snapshot_id"),
            "database_bytes": _database_bytes(refreshed),
        }
        checks.append(
            _check(
                "refresh_published_new_generation",
                refreshed.get("snapshot_id") != initial.get("snapshot_id"),
                {"snapshot_id": refreshed.get("snapshot_id")},
            )
        )

        first_request = first_request_on_generation(
            long_lived_store,
            url=f"https://{new_domain}/pay",
            clock=refresh_instant,
            timeout_ms=config.timeout_ms,
        )
        stages["first_request_on_new_generation"] = first_request
        checks.append(
            _check(
                "first_request_sees_new_generation",
                first_request["status_code"] == 200
                and first_request["verdict"] == "Malicious"
                and first_request["detections"] == 1,
                first_request,
            )
        )

        refreshed_open_id, refreshed_open_ms = timed(open_and_close)
        stages["first_open_after_refresh"] = {
            "elapsed_ms": round(refreshed_open_ms, 3),
            "snapshot_id": refreshed_open_id,
        }
        checks.append(
            _check(
                "refresh_validation_cache_invalidated",
                refreshed_open_id == refreshed.get("snapshot_id"),
                {"snapshot_id": refreshed_open_id},
            )
        )

        # 4. Removal appears after publication.
        removal_updates = build_updates(
            config.domains,
            config.urls,
            at=removal_instant,
            version="v3",
            domain_omit=(0,),
            url_omit=(0,),
        )
        removed, removal_ms = timed(
            lambda: publish_generation(
                state_dir,
                removal_updates,
                created_at=removal_instant,
                synthetic=True,
                fixture_clock=BASE_INSTANT,
                keep_generations=8,
            )
        )
        stages["publish_removal"] = {
            "elapsed_ms": round(removal_ms, 3),
            "snapshot_id": removed.get("snapshot_id"),
        }
        removal_snapshot = GenerationStore(
            state_dir, clock=lambda: removal_instant
        ).open_snapshot()
        if removal_snapshot is None:
            raise BenchmarkError("snapshot_missing_after_removal")
        try:
            removed_url_matches = removal_snapshot.lookup(
                parse_url(url_keys(config.urls)[0]), removal_instant
            )
            removed_domain_matches = removal_snapshot.lookup(
                parse_url(f"https://{domain_keys(config.domains)[0]}/x"),
                removal_instant,
            )
        finally:
            removal_snapshot.close()
        checks.append(
            _check(
                "removal_visible_after_publication",
                len(removed_url_matches) == 0 and len(removed_domain_matches) == 0,
                {
                    "exact_url_matches": len(removed_url_matches),
                    "domain_matches": len(removed_domain_matches),
                },
            )
        )

        # 5. Failed refresh retains entries and does not advance freshness.
        outage_updates = (
            SourceUpdate(
                **{
                    **_source_kwargs(removal_updates[0]),
                    "result": "unchanged",
                    "checked_at": outage_instant,
                    "entries": (),
                }
            ),
            SourceUpdate(
                **{
                    **_source_kwargs(removal_updates[1]),
                    "result": "failed",
                    "checked_at": None,
                    "entries": (),
                    "error_category": "synthetic_outage",
                    "attempted_at": outage_instant,
                }
            ),
        )
        outage, outage_ms = timed(
            lambda: publish_generation(
                state_dir,
                outage_updates,
                created_at=outage_instant,
                synthetic=True,
                fixture_clock=BASE_INSTANT,
                keep_generations=8,
            )
        )
        outage_snapshot = GenerationStore(
            state_dir, clock=lambda: outage_instant
        ).open_snapshot()
        if outage_snapshot is None:
            raise BenchmarkError("snapshot_missing_after_outage")
        try:
            phishtank = next(
                (
                    record
                    for record in outage_snapshot.source_details()
                    if record.source_id == "phishtank"
                ),
                None,
            )
            outage_hit = outage_snapshot.lookup(
                parse_url(url_keys(config.urls)[1]), outage_instant
            )
        finally:
            outage_snapshot.close()
        stages["publish_failed_refresh"] = {
            "elapsed_ms": round(outage_ms, 3),
            "snapshot_id": outage.get("snapshot_id"),
        }
        outage_retained = (
            phishtank is not None
            and phishtank.last_result == "retained_after_error"
            and phishtank.checked_at == removal_instant
            and phishtank.entry_count >= config.urls - 1
        )
        checks.append(
            _check(
                "outage_retains_entries_and_freshness",
                outage_retained and len(outage_hit) == 1,
                {
                    "last_result": (
                        phishtank.last_result if phishtank is not None else None
                    ),
                    "checked_at": (
                        phishtank.checked_at.isoformat()
                        if phishtank is not None and phishtank.checked_at
                        else None
                    ),
                    "entry_count": (
                        phishtank.entry_count if phishtank is not None else None
                    ),
                    "hit_matches": len(outage_hit),
                },
            )
        )

        # 6. Expiry changes the evidence and readiness at the stale boundary.
        expiry_snapshot = GenerationStore(
            state_dir, clock=lambda: expired_at
        ).open_snapshot()
        if expiry_snapshot is None:
            raise BenchmarkError("snapshot_missing_at_expiry")
        try:
            expired_hit = expiry_snapshot.lookup(
                parse_url(url_keys(config.urls)[1]), expired_at
            )
        finally:
            expiry_snapshot.close()
        expired_store = GenerationStore(state_dir, clock=lambda: expired_at)
        readiness, readiness_ms = timed(expired_store.readiness)
        stages["expiry"] = {
            "instant": expired_at.isoformat().replace("+00:00", "Z"),
            "expired_matches": len(expired_hit),
            "readiness_seconds": round(readiness_ms / 1000.0, 6),
            "readiness_reasons": list(readiness.reasons),
        }
        checks.append(
            _check(
                "expiry_abstains_at_stale_boundary",
                len(expired_hit) == 0
                and "no_usable_required_source" in readiness.reasons,
                {
                    "expired_matches": len(expired_hit),
                    "readiness_reasons": list(readiness.reasons),
                },
            )
        )

        # 7. Reader restart and first lookup on the current generation.
        restart_store = GenerationStore(state_dir, clock=lambda: outage_instant)
        restart_snapshot, restart_open_ms = timed(restart_store.open_snapshot)
        if restart_snapshot is None:
            raise BenchmarkError("snapshot_missing_after_restart")
        try:
            restart_hit, restart_lookup_ms = timed(
                lambda: restart_snapshot.lookup(
                    parse_url(url_keys(config.urls)[1]), outage_instant
                )
            )
        finally:
            restart_snapshot.close()
        stages["reader_restart"] = {
            "first_open_ms": round(restart_open_ms, 3),
            "first_lookup_ms": round(restart_lookup_ms, 3),
            "match_count": len(restart_hit),
        }
        checks.append(
            _check(
                "reader_restart_serves_generation",
                len(restart_hit) == 1,
                {"match_count": len(restart_hit)},
            )
        )

        # 8. A pinned old generation remains openable for rollback, and the
        # generation-id inventory lists retained generations.
        generation_ids = restart_store.generation_ids()
        pinned_snapshot, pinned_open_ms = timed(
            lambda: restart_store.open_snapshot(
                snapshot_id=str(initial.get("snapshot_id"))
            )
        )
        if pinned_snapshot is None:
            raise BenchmarkError("pinned_old_generation_missing")
        try:
            pinned_hit, pinned_lookup_ms = timed(
                lambda: pinned_snapshot.lookup(
                    parse_url(url_keys(config.urls)[0]), BASE_INSTANT
                )
            )
        finally:
            pinned_snapshot.close()
        stages["pinned_old_generation"] = {
            "open_ms": round(pinned_open_ms, 3),
            "lookup_ms": round(pinned_lookup_ms, 3),
            "generation_count": len(generation_ids),
            "match_count": len(pinned_hit),
        }
        checks.append(
            _check(
                "pinned_old_generation_openable",
                len(generation_ids) >= 4 and len(pinned_hit) == 1,
                {
                    "generation_count": len(generation_ids),
                    "match_count": len(pinned_hit),
                },
            )
        )

        # 9. Fresh Uvicorn process over the current generation.
        if config.http_smoke:
            http_result = http_restart_on_current_generation(
                state_dir,
                url=url_keys(config.urls)[1],
                clock=outage_instant,
                timeout_ms=config.timeout_ms,
            )
            http_result["enabled"] = True
            stages["fresh_http_process"] = http_result
            checks.append(
                _check(
                    "fresh_http_process_ready_and_correct",
                    http_result.get("started") is True
                    and http_result.get("readiness", {}).get("ready") is True
                    and http_result.get("first_request", {}).get("status_code")
                    == 200
                    and http_result.get("first_request", {}).get("verdict")
                    == "Malicious",
                    {
                        "started": http_result.get("started"),
                        "reason": http_result.get("reason"),
                        "readiness": http_result.get("readiness"),
                        "first_request": http_result.get("first_request"),
                    },
                )
            )
    except (SnapshotError, OSError, ValueError, BenchmarkError) as exc:
        raise BenchInputError(
            f"benchmark_failed_{type(exc).__name__}"
        ) from None
    finally:
        rss_sampler.stop()
        if cleanup:
            try:
                import shutil

                shutil.rmtree(work_root)
            except OSError:
                pass

    finished_at = load_test._utc_now_iso()
    passed = all(item["passed"] for item in checks)
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "tool": {
            "name": TOOL_NAME,
            "version": TOOL_VERSION,
            "python_version": sys.version.split()[0],
            "httpx_version": httpx.__version__,
        },
        "generated_at_utc": finished_at,
        "started_at_utc": started_at,
        "source_fingerprint": fingerprint,
        "parameters": {
            "domains": config.domains,
            "urls": config.urls,
            "samples": config.samples,
            "http_smoke": config.http_smoke,
            "cert_stale_seconds": CERT_STALE_SECONDS,
            "phishtank_stale_seconds": PHISHTANK_STALE_SECONDS,
            "fixture_instant": BASE_INSTANT.isoformat().replace("+00:00", "Z"),
        },
        "host": load_test._host_spec(),
        "stages": stages,
        "lookups": lookups,
        "checks": checks,
        "rss": {
            "benchmark_process": rss_sampler.result()["driver"],
            "service_process": (
                http_result.get("rss") if config.http_smoke else None
            ),
        },
        "passed": passed,
        "exit_code": EXIT_OK if passed else EXIT_CHECK_FAILURE,
        "notes": [
            "All rows are synthetic reserved .test entries in a temporary "
            "directory; no feed was contacted and no large fixture is added "
            "to Git.",
            "Publish timings include staging, SQLite build, integrity "
            "verification, digesting and atomic pointer replacement.",
            "First validated open includes pointer validation, database "
            "digest and SQLite integrity checks. Cached opens reuse the "
            "validated immutable metadata.",
            "Entry keys, URLs, request bodies and response bodies are not "
            "recorded.",
        ],
    }


class BenchmarkError(RuntimeError):
    """An internal benchmark invariant failed."""


def _source_kwargs(update: SourceUpdate) -> dict[str, Any]:
    """Return constructor kwargs for a variant of an existing update."""

    return {
        "source_id": update.source_id,
        "scope": update.scope,
        "required": update.required,
        "stale_after_seconds": update.stale_after_seconds,
        "result": update.result,
        "checked_at": update.checked_at,
        "fetched_at": update.fetched_at,
        "entries": update.entries,
        "content_sha256": update.content_sha256,
        "content_bytes": update.content_bytes,
        "etag": update.etag,
        "last_modified": update.last_modified,
        "error_category": update.error_category,
        "attempted_at": update.attempted_at,
    }


# ---------------------------------------------------------------------------
# CLI and output
# ---------------------------------------------------------------------------


def _summary_lines(report: Mapping[str, Any]) -> list[str]:
    stages = report["stages"]
    fingerprint = report["source_fingerprint"]
    checks = report["checks"]
    failed = [item["name"] for item in checks if not item["passed"]]
    lines = [
        f"{TOOL_NAME} {TOOL_VERSION} schema {report['schema_version']}: "
        f"source fingerprint {fingerprint['aggregate_sha256']} "
        f"({fingerprint['file_count']} files)",
        "dataset: "
        f"{stages['generate_entries']['domain_rows']} domain rows, "
        f"{stages['generate_entries']['exact_url_rows']} exact-URL rows; "
        f"database {stages['publish_initial']['database_bytes']} bytes",
        "publish ms: "
        f"initial={stages['publish_initial']['elapsed_ms']} "
        f"refresh={stages['publish_refresh_replace']['elapsed_ms']} "
        f"removal={stages['publish_removal']['elapsed_ms']} "
        f"failed-refresh={stages['publish_failed_refresh']['elapsed_ms']}",
        "open ms: "
        f"first={stages['first_validated_open']['elapsed_ms']} "
        f"cached p50={stages['cached_opens']['p50_ms']} "
        f"p95={stages['cached_opens']['p95_ms']}",
        "lookup p95 ms: "
        + ", ".join(
            f"{name}={summary['p95_ms']}"
            for name, summary in report["lookups"].items()
        ),
        "first request on new generation: "
        f"status={stages['first_request_on_new_generation']['status_code']} "
        f"verdict={stages['first_request_on_new_generation']['verdict']} "
        f"latency={stages['first_request_on_new_generation']['latency_ms']} ms",
        "expiry: "
        f"matches={stages['expiry']['expired_matches']} "
        f"reasons={stages['expiry']['readiness_reasons']}",
        "reader restart: "
        f"open={stages['reader_restart']['first_open_ms']} ms "
        f"lookup={stages['reader_restart']['first_lookup_ms']} ms "
        f"matches={stages['reader_restart']['match_count']}",
        "pinned old generation: "
        f"open={stages['pinned_old_generation']['open_ms']} ms "
        f"lookup={stages['pinned_old_generation']['lookup_ms']} ms "
        f"generations={stages['pinned_old_generation']['generation_count']} "
        f"matches={stages['pinned_old_generation']['match_count']}",
    ]
    if report["parameters"]["http_smoke"]:
        fresh = stages.get("fresh_http_process", {})
        lines.append(
            "fresh HTTP process: "
            f"started={fresh.get('started')} "
            f"health={fresh.get('health_seconds')}s "
            f"ready={fresh.get('readiness', {}).get('ready')} "
            f"first={fresh.get('first_request', {}).get('status_code')} "
            f"{fresh.get('first_request', {}).get('verdict')} "
            f"{fresh.get('first_request', {}).get('latency_ms')} ms"
        )
    bench_rss = report["rss"]["benchmark_process"]
    lines.append(
        "RSS: benchmark peak "
        f"{bench_rss.get('peak_mib')} MiB"
        + (
            "; service peak "
            f"{report['rss']['service_process'].get('peak_mib')} MiB"
            if report["rss"].get("service_process")
            else ""
        )
    )
    lines.append(
        f"checks: {len(checks) - len(failed)}/{len(checks)} passed"
        + (f"; failed: {', '.join(failed)}" if failed else "")
    )
    lines.append(f"exit code: {report['exit_code']}")
    return lines


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tools.bench_snapshot",
        description=(
            "Build a temporary realistic synthetic generation and benchmark "
            "publish, validated open, lookups, refresh, removal, outage, "
            "expiry, restart and first request."
        ),
        epilog=(
            "The default targets 100,000 domain rows and 40,000 exact-URL "
            "rows. Use --domains/--urls for a smaller local check and "
            "--no-http to skip the fresh Uvicorn process. No fixture is added "
            "to the repository.\n\n"
            "Exit codes: 0 = all checks passed; 2 = invalid input or an "
            "unavailable dependency; 3 = at least one check failed."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--domains",
        type=int,
        default=DEFAULT_DOMAINS,
        help=f"synthetic domain rows (default: {DEFAULT_DOMAINS})",
    )
    parser.add_argument(
        "--urls",
        type=int,
        default=DEFAULT_URLS,
        help=f"synthetic exact-URL rows (default: {DEFAULT_URLS})",
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=DEFAULT_SAMPLES,
        help=(
            "repetitions for cached opens and each lookup case "
            f"(default: {DEFAULT_SAMPLES})"
        ),
    )
    parser.add_argument(
        "--work-dir",
        default=None,
        help="optional directory for the temporary state; default is a temp dir",
    )
    parser.add_argument(
        "--keep-work-dir",
        action="store_true",
        help=(
            "keep the automatically created temporary state directory for "
            "inspection; a directory passed with --work-dir is never deleted"
        ),
    )
    parser.add_argument(
        "--no-http",
        action="store_true",
        help="skip the fresh Uvicorn process smoke",
    )
    parser.add_argument(
        "--timeout-ms",
        type=int,
        default=5000,
        help="HTTP timeout in milliseconds (default: 5000)",
    )
    parser.add_argument(
        "--report",
        default=None,
        help="write the sanitized JSON report to this path (optional)",
    )
    return parser


def _validate_args(
    parser: argparse.ArgumentParser, args: argparse.Namespace
) -> None:
    if args.domains <= 0:
        parser.error("--domains must be positive")
    if args.urls <= 0:
        parser.error("--urls must be positive")
    if not 1 <= args.samples <= 1_000_000:
        parser.error("--samples must be between 1 and 1000000")
    if not 1 <= args.timeout_ms <= 600_000:
        parser.error("--timeout-ms must be between 1 and 600000")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    _validate_args(parser, args)

    config = BenchConfig(
        domains=args.domains,
        urls=args.urls,
        samples=args.samples,
        work_dir=args.work_dir,
        keep_work_dir=args.keep_work_dir,
        http_smoke=not args.no_http,
        timeout_ms=args.timeout_ms,
    )
    try:
        report = run_benchmark(config)
    except BenchInputError as exc:
        print(f"benchmark input error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    if args.report:
        try:
            load_test._write_report(args.report, report)
        except OSError as exc:
            print(
                f"benchmark input error: cannot write report "
                f"({type(exc).__name__})",
                file=sys.stderr,
            )
            return EXIT_INPUT_ERROR

    for line in _summary_lines(report):
        print(line)
    if args.report:
        print(f"report: {args.report}")
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
