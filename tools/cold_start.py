"""Freshly started-process cold measurement for the Telegraph Provider (W07).

This tool measures a service process that the operator starts immediately
before the run.  It is deliberately separate from ``tools.load_test``: the
first responses of an already-running load window are an early-window sample,
not evidence of a cold process start.

Documented sequence
-------------------
1. Stop any previous provider process and note the time.
2. Publish and validate the snapshot the service will load.
3. Start the provider now, on loopback, in demo mode for the synthetic
   snapshot::

       $env:THREAT_PROVIDER_MODE = "demo"
       $env:THREAT_PROVIDER_STATE_DIR = ".local/demo"
       $env:THREAT_PROVIDER_AS_OF = "2026-11-21T12:00:00Z"
       .\\.venv\\Scripts\\python.exe -m uvicorn threat_provider.api:app \
           --host 127.0.0.1 --port 8000

4. Immediately run this tool with the serving process ID::

       .\\.venv\\Scripts\\python.exe -m tools.cold_start \
           --base-url http://127.0.0.1:8000 --server-pid <serving-pid> \
           --samples 50 --report .local/cold-start.json

The tool reads the process creation time from the OS.  If that is unavailable,
pass ``--server-started-at`` with the recorded start instant.  If the process
is older than ``--max-uptime-seconds`` (default 30) the tool refuses the run:
an older process is not a cold-start measurement.  On Windows a
``.venv\\Scripts\\python.exe`` launcher can spawn the real interpreter; pass the
child listener PID (for example from ``Get-NetTCPConnection -LocalPort 8000``).

Measurements
------------
* readiness (``/healthz`` then ``/readyz``) and its latency;
* the first inference request, using a fresh HTTP connection;
* the first N sequential requests (default 50) on the declared synthetic mix
  imported from ``tools.load_test``;
* p50/p95/p99 and failures for those sequential requests;
* sampled server and driver RSS;
* the exact deterministic source fingerprint.

Exit codes
----------
0  fresh process, ready, and every measured response matched its expectation
2  invalid input, unreachable service, missing process-start evidence or a
   process that is not fresh
3  readiness failure or a wrong/malformed/transport-failed measured response
"""

from __future__ import annotations

import argparse
import ctypes
import json
import math
import os
import platform
import sys
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx

from threat_provider.feeds import isoformat_utc, parse_iso8601_utc
from tools import load_test

TOOL_NAME = "telegraph-cold-start"
TOOL_VERSION = "0.1.0"
REPORT_SCHEMA_VERSION = 1

DEFAULT_SAMPLES = 50
DEFAULT_MAX_UPTIME_SECONDS = 30.0

EXIT_OK = 0
EXIT_INPUT_ERROR = 2
EXIT_MEASUREMENT_FAILURE = 3


class ColdStartInputError(ValueError):
    """Invalid command input, unreachable service or unproven freshness."""


class ProcessStartUnavailable(RuntimeError):
    """The OS process creation time cannot be read for this process."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# ---------------------------------------------------------------------------
# Process start time
# ---------------------------------------------------------------------------


def read_process_start_time(pid: int) -> datetime:
    """Return the OS creation time of ``pid`` in UTC.

    Raises ``ProcessStartUnavailable`` with a short reason instead of leaking
    an OS message.  Linux and Windows are supported; other platforms require
    ``--server-started-at``.
    """

    if pid <= 0:
        raise ProcessStartUnavailable("invalid_pid")
    if sys.platform.startswith("linux"):
        return _linux_process_start_time(pid)
    if sys.platform == "win32":
        return _windows_process_start_time(pid)
    raise ProcessStartUnavailable("unsupported_platform")


def _linux_process_start_time(pid: int) -> datetime:
    try:
        with open("/proc/stat", encoding="utf-8") as handle:
            btime = next(
                int(line.split()[1])
                for line in handle
                if line.startswith("btime ")
            )
        with open(f"/proc/{pid}/stat", encoding="utf-8") as handle:
            stat = handle.read()
    except FileNotFoundError:
        raise ProcessStartUnavailable("process_not_found") from None
    except PermissionError:
        raise ProcessStartUnavailable("permission_denied") from None
    except (OSError, StopIteration, ValueError):
        raise ProcessStartUnavailable("start_time_unreadable") from None
    try:
        fields = stat[stat.rfind(")") + 2 :].split()
        ticks = int(fields[19])  # field 22 overall, starttime
        clock_ticks = int(os_sysconf_clk_tck())
    except (IndexError, ValueError):
        raise ProcessStartUnavailable("start_time_malformed") from None
    return datetime.fromtimestamp(
        btime + ticks / clock_ticks, tz=timezone.utc
    )


def os_sysconf_clk_tck() -> int:
    value = getattr(os, "sysconf", None)
    if value is None:
        raise ValueError("sysconf unavailable")
    try:
        return int(value("SC_CLK_TCK"))
    except (AttributeError, OSError, ValueError):
        return 100


class _FileTime(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", ctypes.c_ulong),
        ("dwHighDateTime", ctypes.c_ulong),
    ]


def _windows_process_start_time(pid: int) -> datetime:
    try:
        from ctypes import wintypes
    except ImportError:  # pragma: no cover - always present on win32
        raise ProcessStartUnavailable("unsupported_platform") from None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except (AttributeError, OSError):
        raise ProcessStartUnavailable("helper_unavailable") from None

    process_query_limited_information = 0x1000
    kernel32.OpenProcess.argtypes = [
        wintypes.DWORD,
        wintypes.BOOL,
        wintypes.DWORD,
    ]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_FileTime),
        ctypes.POINTER(_FileTime),
        ctypes.POINTER(_FileTime),
        ctypes.POINTER(_FileTime),
    ]
    kernel32.GetProcessTimes.restype = wintypes.BOOL

    handle = kernel32.OpenProcess(
        process_query_limited_information, False, int(pid)
    )
    if not handle:
        error = ctypes.get_last_error()
        if error == 5:
            raise ProcessStartUnavailable("permission_denied")
        if error in (87, 1168):
            raise ProcessStartUnavailable("process_not_found")
        raise ProcessStartUnavailable("open_failed")
    try:
        creation = _FileTime()
        exit_time = _FileTime()
        kernel = _FileTime()
        user = _FileTime()
        if not kernel32.GetProcessTimes(
            handle,
            ctypes.byref(creation),
            ctypes.byref(exit_time),
            ctypes.byref(kernel),
            ctypes.byref(user),
        ):
            raise ProcessStartUnavailable("start_time_unreadable")
        value = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
    finally:
        kernel32.CloseHandle(handle)
    # FILETIME is 100 ns intervals since 1601-01-01 UTC.
    seconds = value / 10_000_000 - 11_644_473_600
    return datetime.fromtimestamp(seconds, tz=timezone.utc)


def resolve_process_freshness(
    *,
    pid: int | None,
    supplied_started_at: str | None,
    max_uptime_seconds: float,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Prove the measured process is fresh, or raise a clear input error."""

    instant = now or datetime.now(timezone.utc)
    if supplied_started_at:
        try:
            started = parse_iso8601_utc(
                supplied_started_at, field_name="server_started_at"
            )
        except ValueError:
            raise ColdStartInputError("server_started_at_invalid") from None
        evidence = "operator_supplied"
    elif pid is not None:
        try:
            started = read_process_start_time(pid)
        except ProcessStartUnavailable as exc:
            raise ColdStartInputError(
                f"process_start_time_unavailable_{exc.reason}"
            ) from None
        evidence = "process_start_time"
    else:
        raise ColdStartInputError(
            "cold_start_requires_process_start_evidence"
        )

    uptime = (instant - started).total_seconds()
    if uptime < -5.0:
        raise ColdStartInputError("server_started_at_in_future")
    fresh = 0.0 <= uptime <= max_uptime_seconds
    return {
        "pid": pid,
        "started_at_utc": isoformat_utc(started),
        "start_evidence": evidence,
        "uptime_seconds_at_check": round(max(0.0, uptime), 3),
        "max_uptime_seconds": max_uptime_seconds,
        "fresh_process": fresh,
    }


# ---------------------------------------------------------------------------
# HTTP measurements
# ---------------------------------------------------------------------------


def _client(base_url: str, timeout_ms: int) -> httpx.Client:
    return httpx.Client(
        base_url=base_url,
        timeout=httpx.Timeout(timeout_ms / 1000.0),
        trust_env=False,
        follow_redirects=False,
        limits=httpx.Limits(max_connections=1, max_keepalive_connections=1),
        headers={"user-agent": f"{TOOL_NAME}/{TOOL_VERSION}"},
    )


def _ready_payload(body: Any, status_code: int) -> dict[str, Any]:
    result: dict[str, Any] = {
        "status_code": status_code,
        "ready": False,
        "mode": None,
        "pinned_clock": None,
        "synthetic": None,
        "degraded": None,
        "reasons": [],
        "sources": [],
    }
    if not isinstance(body, dict):
        result["body_error"] = "not_json_object"
        return result
    result["ready"] = status_code == 200 and body.get("status") == "ready"
    mode = body.get("mode")
    if isinstance(mode, str):
        result["mode"] = load_test._safe_reason(mode)
    pinned_clock = body.get("pinned_clock")
    if isinstance(pinned_clock, bool):
        result["pinned_clock"] = pinned_clock
    synthetic = body.get("synthetic")
    if isinstance(synthetic, bool):
        result["synthetic"] = synthetic
    degraded = body.get("degraded")
    if isinstance(degraded, bool):
        result["degraded"] = degraded
    raw_reasons = body.get("reasons")
    if isinstance(raw_reasons, list):
        result["reasons"] = [
            reason
            for reason in (
                load_test._safe_reason(item) for item in raw_reasons[:8]
            )
            if reason is not None
        ]
    raw_sources = body.get("sources")
    if isinstance(raw_sources, list):
        for item in raw_sources[:16]:
            if not isinstance(item, dict):
                continue
            source_id = load_test._safe_reason(item.get("source_id"))
            status = load_test._safe_reason(item.get("status"))
            if source_id is None or status is None:
                continue
            required = item.get("required")
            age_seconds = item.get("age_seconds")
            result["sources"].append(
                {
                    "source_id": source_id,
                    "status": status,
                    "required": required if isinstance(required, bool) else None,
                    "age_seconds": (
                        age_seconds if type(age_seconds) is int else None
                    ),
                }
            )
    return result


def check_readiness(base_url: str, *, timeout_ms: int) -> dict[str, Any]:
    """Require liveness then record readiness and its latency."""

    try:
        with _client(base_url, timeout_ms) as client:
            started = time.perf_counter()
            try:
                health = client.get("/healthz")
            except httpx.HTTPError as exc:
                raise ColdStartInputError(
                    f"base_unreachable_{type(exc).__name__}"
                ) from None
            if health.status_code != 200:
                raise ColdStartInputError("healthz_status")
            try:
                health_body = health.json()
            except ValueError:
                health_body = None
            if (
                not isinstance(health_body, dict)
                or health_body.get("status") != "ok"
            ):
                raise ColdStartInputError("healthz_body")

            started = time.perf_counter()
            try:
                response = client.get("/readyz")
            except httpx.HTTPError as exc:
                raise ColdStartInputError(
                    f"readyz_unreachable_{type(exc).__name__}"
                ) from None
            latency_ms = (time.perf_counter() - started) * 1000.0
            try:
                body = response.json()
            except ValueError:
                body = None
    except ColdStartInputError:
        raise
    except httpx.HTTPError as exc:
        raise ColdStartInputError(
            f"base_unreachable_{type(exc).__name__}"
        ) from None

    payload = _ready_payload(body, response.status_code)
    payload["latency_ms"] = round(latency_ms, 3)
    return payload


def measure_sequential_requests(
    base_url: str,
    *,
    samples: int,
    timeout_ms: int,
) -> dict[str, Any]:
    """Measure the first request and the first N sequential requests.

    A fresh client and connection are used, so the first inference request
    includes connection establishment.  The same client serves the remaining
    sequential samples.
    """

    cycle = load_test.build_cycle()
    failures: Counter[str] = Counter()
    latencies: list[float] = []
    rows: list[dict[str, Any]] = []
    first: dict[str, Any] | None = None
    transport_failures = 0

    with _client(base_url, timeout_ms) as client:
        for index in range(max(1, samples)):
            spec = cycle[index % len(cycle)]
            payload = load_test.payload_for(spec, index)
            started = time.perf_counter()
            try:
                response = client.post(spec.route, json=payload)
            except Exception as exc:  # noqa: BLE001 - classify, never kill
                latency_ms = (time.perf_counter() - started) * 1000.0
                failure, detail = load_test.classify_transport_error(exc)
                failures[failure] += 1
                transport_failures += 1
                latencies.append(latency_ms)
                row = {
                    "sequence": index,
                    "fixture_id": spec.fixture_id,
                    "expected_status": spec.expected_status,
                    "status_code": None,
                    "latency_ms": round(latency_ms, 3),
                    "passed": False,
                    "failure": failure,
                    "detail": detail,
                }
            else:
                latency_ms = (time.perf_counter() - started) * 1000.0
                classification = load_test.classify_response(
                    spec, response.status_code, response.content
                )
                if classification.failure is not None:
                    failures[classification.failure] += 1
                latencies.append(latency_ms)
                row = {
                    "sequence": index,
                    "fixture_id": spec.fixture_id,
                    "expected_status": spec.expected_status,
                    "status_code": response.status_code,
                    "latency_ms": round(latency_ms, 3),
                    "passed": classification.failure is None,
                    "failure": classification.failure,
                    "detail": classification.detail,
                }
            rows.append(row)
            if index == 0:
                first = dict(row)

    first_n = min(10, len(latencies))
    return {
        "attempted": len(rows),
        "completed": len(rows) - transport_failures,
        "failed": sum(failures.values()),
        "failure_counts": {
            category: failures.get(category, 0)
            for category in load_test.FAILURE_CATEGORIES
        },
        "first_request": first,
        "first_10_latency_ms": load_test.summarize_latency(
            latencies[:first_n]
        ),
        "first_n_latency_ms": load_test.summarize_latency(latencies),
        "samples": rows,
    }


# ---------------------------------------------------------------------------
# Run and report
# ---------------------------------------------------------------------------


def _rss_reading(pid: int | None) -> dict[str, Any]:
    if pid is None:
        return {"peak_bytes": None, "peak_mib": None, "reason": "not_requested"}
    try:
        value = load_test.read_rss_bytes(pid)
    except load_test.RssUnavailable as exc:
        return {"peak_bytes": None, "peak_mib": None, "reason": exc.reason}
    return {
        "peak_bytes": value,
        "peak_mib": round(value / (1024 * 1024), 3),
        "reason": None,
    }


def run_cold_start(
    *,
    base_url: str,
    samples: int,
    server_pid: int | None,
    server_started_at: str | None,
    max_uptime_seconds: float,
    timeout_ms: int,
    allow_remote: bool,
) -> dict[str, Any]:
    """Run freshness proof, readiness and the sequential measurement."""

    normalized, warning = load_test.validate_base_url(
        base_url, allow_remote=allow_remote
    )
    if warning:
        print(warning, file=sys.stderr)

    freshness = resolve_process_freshness(
        pid=server_pid,
        supplied_started_at=server_started_at,
        max_uptime_seconds=max_uptime_seconds,
    )
    if not freshness["fresh_process"]:
        raise ColdStartInputError("process_not_fresh")
    started_at = load_test._utc_now_iso()
    fingerprint = load_test.repository_fingerprint()

    readiness = check_readiness(normalized, timeout_ms=timeout_ms)
    if not readiness["ready"]:
        return {
            "schema_version": REPORT_SCHEMA_VERSION,
            "tool": {
                "name": TOOL_NAME,
                "version": TOOL_VERSION,
                "python_version": platform.python_version(),
                "httpx_version": httpx.__version__,
            },
            "generated_at_utc": load_test._utc_now_iso(),
            "started_at_utc": started_at,
            "finished_at_utc": load_test._utc_now_iso(),
            "source_fingerprint": fingerprint,
            "base_url": normalized,
            "authorization_note": (
                "loopback-only local run"
                if load_test._is_loopback_host(
                    urlsplit(normalized).hostname or ""
                )
                else "non-loopback base explicitly allowed by --allow-remote; "
                "external runs are not authorized by this tool"
            ),
            "process": freshness,
            "readiness": readiness,
            "measurement": None,
            "rss": {
                "server": _rss_reading(server_pid),
                "driver": _rss_reading(os.getpid()),
            },
            "exit_code": EXIT_MEASUREMENT_FAILURE,
            "notes": [
                "Readiness did not return HTTP 200 with status=ready, so no "
                "cold inference measurement was attempted.",
            ],
        }

    sampler = load_test.RssSampler(
        server_pid=server_pid,
        interval_s=load_test.DEFAULT_RSS_INTERVAL_S,
    )
    sampler.start()
    try:
        measurement = measure_sequential_requests(
            normalized, samples=samples, timeout_ms=timeout_ms
        )
    finally:
        sampler.stop()
    finished_at = load_test._utc_now_iso()

    measurement["first_request"]["fresh_connection"] = True
    failed = measurement["failed"]
    exit_code = EXIT_OK if failed == 0 else EXIT_MEASUREMENT_FAILURE
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "tool": {
            "name": TOOL_NAME,
            "version": TOOL_VERSION,
            "python_version": platform.python_version(),
            "httpx_version": httpx.__version__,
        },
        "generated_at_utc": finished_at,
        "started_at_utc": started_at,
        "finished_at_utc": finished_at,
        "source_fingerprint": fingerprint,
        "base_url": normalized,
        "authorization_note": (
            "loopback-only local run"
            if load_test._is_loopback_host(urlsplit(normalized).hostname or "")
            else "non-loopback base explicitly allowed by --allow-remote; "
            "external runs are not authorized by this tool"
        ),
        "process": freshness,
        "readiness": readiness,
        "measurement": measurement,
        "rss": sampler.result(),
        "exit_code": exit_code,
        "notes": [
            "This report is a cold-process measurement only because the "
            "process was proven younger than --max-uptime-seconds at the "
            "start of the run.",
            "The first inference request uses a new HTTP connection. Later "
            "samples reuse it sequentially; no concurrency is applied.",
            "Request bodies, response bodies, submitted URLs and query values "
            "are not recorded.",
        ],
    }


def _summary_lines(report: Mapping[str, Any]) -> list[str]:
    process = report["process"]
    readiness = report["readiness"]
    measurement = report.get("measurement")
    fingerprint = report["source_fingerprint"]
    server = report["rss"]["server"]
    lines = [
        f"{TOOL_NAME} {TOOL_VERSION} schema {report['schema_version']}: "
        f"source fingerprint {fingerprint['aggregate_sha256']} "
        f"({fingerprint['file_count']} files)",
        "process: "
        f"pid={process['pid']} started={process['started_at_utc']} "
        f"evidence={process['start_evidence']} "
        f"uptime={process['uptime_seconds_at_check']}s "
        f"fresh={process['fresh_process']}",
        "readiness: "
        f"HTTP {readiness['status_code']} ready={readiness['ready']} "
        f"mode={readiness.get('mode')} synthetic={readiness['synthetic']} "
        f"latency={readiness['latency_ms']} ms "
        f"reasons={readiness['reasons']}",
    ]
    if measurement is None:
        lines.append("measurement: not attempted (readiness failed)")
    else:
        first = measurement["first_request"]
        first_n = measurement["first_n_latency_ms"]
        lines.extend(
            [
                "first request: "
                f"{first['fixture_id']} status={first['status_code']} "
                f"latency={first['latency_ms']} ms passed={first['passed']}",
                "first N sequential: "
                f"n={first_n['count']} p50={first_n['p50_ms']} "
                f"p95={first_n['p95_ms']} p99={first_n['p99_ms']} ms "
                f"failed={measurement['failed']}",
            ]
        )
    server_rss = (
        f"{server['peak_mib']} MiB (pid {server['pid']})"
        if server.get("peak_mib") is not None
        else f"unavailable ({server.get('reason')})"
    )
    lines.extend(
        [
            f"server RSS: {server_rss}",
            f"exit code: {report['exit_code']}",
        ]
    )
    return lines


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tools.cold_start",
        description=(
            "Measure a freshly started Provider process: readiness, first "
            "request, first N sequential requests, RSS and source fingerprint."
        ),
        epilog=(
            "Start the service immediately before this command and pass the "
            "serving process ID (or --server-started-at). The tool refuses a "
            "process older than --max-uptime-seconds so an early sample from "
            "an already-running service is never called cold.\n\n"
            "Exit codes: 0 = fresh, ready and every response matched; "
            "2 = invalid input, unreachable service, missing freshness "
            "evidence or a non-fresh process; 3 = readiness failure or a "
            "wrong/malformed/failed measured response."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8000",
        help="service base URL (default: http://127.0.0.1:8000)",
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=DEFAULT_SAMPLES,
        help=(
            "sequential requests to measure after readiness, including the "
            f"first (default: {DEFAULT_SAMPLES}; max: 1000)"
        ),
    )
    parser.add_argument(
        "--server-pid",
        type=int,
        default=None,
        help=(
            "serving process id; used for OS start-time proof and sampled "
            "server RSS"
        ),
    )
    parser.add_argument(
        "--server-started-at",
        default=None,
        help=(
            "ISO-8601 UTC start instant recorded by the operator; used only "
            "when the OS process start time is unavailable"
        ),
    )
    parser.add_argument(
        "--max-uptime-seconds",
        type=float,
        default=DEFAULT_MAX_UPTIME_SECONDS,
        help=(
            "maximum age of the process at measurement start "
            f"(default: {DEFAULT_MAX_UPTIME_SECONDS:g})"
        ),
    )
    parser.add_argument(
        "--timeout-ms",
        type=int,
        default=3000,
        help="per-request timeout in milliseconds (default: 3000)",
    )
    parser.add_argument(
        "--report",
        default=None,
        help="write the sanitized JSON report to this path (optional)",
    )
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help=(
            "allow a non-loopback base; prints a warning because external runs "
            "are not authorized by this tool"
        ),
    )
    return parser


def _validate_args(
    parser: argparse.ArgumentParser, args: argparse.Namespace
) -> None:
    if not 1 <= args.samples <= 1000:
        parser.error("--samples must be between 1 and 1000")
    if args.server_pid is not None and args.server_pid <= 0:
        parser.error("--server-pid must be positive")
    if not math.isfinite(args.max_uptime_seconds) or args.max_uptime_seconds <= 0:
        parser.error("--max-uptime-seconds must be a finite positive number")
    if not 1 <= args.timeout_ms <= 600_000:
        parser.error("--timeout-ms must be between 1 and 600000")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    _validate_args(parser, args)

    try:
        report = run_cold_start(
            base_url=args.base_url,
            samples=args.samples,
            server_pid=args.server_pid,
            server_started_at=args.server_started_at,
            max_uptime_seconds=args.max_uptime_seconds,
            timeout_ms=args.timeout_ms,
            allow_remote=args.allow_remote,
        )
    except ColdStartInputError as exc:
        print(f"cold start input error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    if args.report:
        try:
            load_test._write_report(args.report, report)
        except OSError as exc:
            print(
                "cold start input error: cannot write report "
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
