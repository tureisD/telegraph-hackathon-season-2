"""Portable W07 recovery-window evidence against real loopback Uvicorn.

The runner takes a fresh state/output directory, publishes the synthetic demo
fixture, and exercises the documented recovery behavior through the real HTTP
surface:

* normal readiness and both inference routes;
* a secret-marker log check for a credential-bearing synthetic URL;
* expiry at the fixture clock's stale boundary;
* failed-refresh retention of the last good generation;
* deletion propagation after a successful replacement publication;
* a restart that restores a healthy, working process.

Only the committed synthetic demo fixture and reserved ``.test`` inputs are
used.  Submitted URLs are never fetched.  Every Uvicorn process is started and
stopped by this tool, and the sanitized JSON report records only allowlisted
status and typed fields - no request body, response body, URL, query value or
secret marker.

Documented command::

    python -m tools.recovery_check \
        --state-dir .local/phase3/recovery-state \
        --report .local/phase3/recovery-final.json

The state directory must not exist or must be empty.  This prevents a fixture
refresh from being pointed at an operational state directory.  The default
report path is ``<state-dir>/recovery-report.json``.

Exit codes
----------
0  every recovery check passed and all owned processes stopped
1  an unexpected runtime failure (the report may not exist)
2  invalid input, a non-fresh state directory or an invalid fixture
3  at least one recovery check failed
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from threat_provider.store import GenerationStore
from threat_provider.urls import parse_url
from tools import load_test
from tools.sync_feeds import sync_from_fixtures

TOOL_NAME = "telegraph-recovery-check"
TOOL_VERSION = "0.1.0"
REPORT_SCHEMA_VERSION = 1

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FIXTURE_DIR = REPO_ROOT / "fixtures" / "feeds" / "demo"
FIXTURE_CLOCK = "2026-11-21T12:00:00Z"
EXPIRED_CLOCK = "2026-11-21T16:00:00Z"
BASE_INSTANT = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
EXPIRED_INSTANT = datetime(2026, 11, 21, 16, 0, tzinfo=timezone.utc)
DEFAULT_TIMEOUT_SECONDS = 20.0

# Synthetic marker used only to prove that a credential-bearing URL is absent
# from service logs.  It is never a real credential and is never serialized.
SECRET_MARKER = "SYNTHETIC-RECOVERY-MARKER-DO-NOT-LOG"

EXIT_OK = 0
EXIT_RUNTIME_FAILURE = 1
EXIT_INPUT_ERROR = 2
EXIT_CHECK_FAILURE = 3


class RecoveryInputError(ValueError):
    """Invalid command input, state directory or fixture."""


class RecoveryError(RuntimeError):
    """An unexpected runtime failure while collecting recovery evidence."""


@dataclass(frozen=True)
class RecoveryConfig:
    state_dir: Path
    report_path: Path
    fixture_dir: Path = DEFAULT_FIXTURE_DIR
    timeout_s: float = DEFAULT_TIMEOUT_SECONDS


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------


def validate_state_dir(path: str | Path) -> Path:
    """Return a resolved fresh state directory or raise a named error."""

    try:
        candidate = Path(path).expanduser().resolve()
    except OSError:
        raise RecoveryInputError("state_dir_invalid") from None
    if candidate == REPO_ROOT:
        raise RecoveryInputError("state_dir_is_repository_root")
    if candidate.exists():
        if not candidate.is_dir():
            raise RecoveryInputError("state_dir_not_directory")
        if any(candidate.iterdir()):
            raise RecoveryInputError("state_dir_not_fresh")
    return candidate


def validate_fixture_dir(path: str | Path) -> Path:
    """Require a synthetic fixture directory with a valid ``meta.json``."""

    try:
        candidate = Path(path).expanduser().resolve()
    except OSError:
        raise RecoveryInputError("fixture_dir_invalid") from None
    meta_path = candidate / "meta.json"
    if not candidate.is_dir() or not meta_path.is_file():
        raise RecoveryInputError("fixture_dir_invalid")
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise RecoveryInputError("fixture_meta_invalid") from None
    if not isinstance(meta, dict) or meta.get("synthetic") is not True:
        raise RecoveryInputError("fixture_not_synthetic")
    clock = meta.get("fixture_clock")
    if not isinstance(clock, str) or not clock:
        raise RecoveryInputError("fixture_clock_missing")
    return candidate


# ---------------------------------------------------------------------------
# Sanitized detail helpers
# ---------------------------------------------------------------------------


def _safe_reason(value: Any, limit: int = 64) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = re.sub(r"[^a-z0-9_-]", "_", value.lower())[:limit].strip("_")
    return cleaned or None


def _response_detail(
    status_code: int, body: Mapping[str, Any] | None
) -> dict[str, Any]:
    detail: dict[str, Any] = {"status_code": status_code}
    if not isinstance(body, Mapping):
        return detail
    verdict = body.get("verdict")
    if isinstance(verdict, str) and verdict in load_test.ENUM_VERDICTS:
        detail["verdict"] = verdict
    detections = body.get("detections")
    if type(detections) is int:
        detail["detections"] = detections
    safe = body.get("safe")
    if type(safe) is bool:
        detail["safe"] = safe
    detail["has_safe_field"] = "safe" in body
    error = body.get("error")
    if isinstance(error, Mapping):
        code = _safe_reason(error.get("code"))
        if code is not None:
            detail["error_code"] = code
    return detail


def _readiness_detail(
    status_code: int, body: Mapping[str, Any] | None
) -> dict[str, Any]:
    detail: dict[str, Any] = {"status_code": status_code}
    if not isinstance(body, Mapping):
        return detail
    status = _safe_reason(body.get("status"))
    if status is not None:
        detail["status"] = status
    mode = _safe_reason(body.get("mode"))
    if mode is not None:
        detail["mode"] = mode
    synthetic = body.get("synthetic")
    if isinstance(synthetic, bool):
        detail["synthetic"] = synthetic
    reasons = body.get("reasons")
    if isinstance(reasons, list):
        detail["reasons"] = [
            reason
            for reason in (_safe_reason(item) for item in reasons[:8])
            if reason is not None
        ]
    return detail


def _check(name: str, passed: bool, detail: Any) -> dict[str, Any]:
    return {"name": name, "passed": bool(passed), "detail": detail}


def _utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


# ---------------------------------------------------------------------------
# Loopback service lifecycle
# ---------------------------------------------------------------------------


def _free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _wait_health(
    process: subprocess.Popen[Any], base_url: str, timeout_s: float
) -> None:
    deadline = time.monotonic() + timeout_s
    last_error: str | None = None
    with httpx.Client(
        base_url=base_url, timeout=1.0, trust_env=False
    ) as client:
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RecoveryError("service_exited_before_health")
            try:
                response = client.get("/healthz")
            except httpx.HTTPError as exc:
                last_error = type(exc).__name__
                time.sleep(0.05)
                continue
            if response.status_code == 200:
                return
            time.sleep(0.05)
    del last_error  # The class name is not serialized into the report.
    raise RecoveryError("service_health_timeout")


def start_service(
    *,
    state_dir: Path,
    as_of: str,
    log_dir: Path,
    name: str,
    timeout_s: float,
) -> tuple[subprocess.Popen[Any], str]:
    """Start one owned loopback Uvicorn process and wait for liveness."""

    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    log_dir.mkdir(parents=True, exist_ok=True)
    out_path = log_dir / f"{name}.out"
    err_path = log_dir / f"{name}.err"
    env = os.environ.copy()
    env["THREAT_PROVIDER_MODE"] = "demo"
    env["THREAT_PROVIDER_STATE_DIR"] = str(state_dir)
    env["THREAT_PROVIDER_AS_OF"] = as_of
    try:
        with out_path.open("w", encoding="utf-8") as out, err_path.open(
            "w", encoding="utf-8"
        ) as err:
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
                    "info",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                stdout=out,
                stderr=err,
            )
    except OSError:
        raise RecoveryError("service_start_failed") from None
    try:
        _wait_health(process, base_url, timeout_s)
    except RecoveryError:
        stop_service(process)
        raise
    return process, base_url


def stop_service(process: subprocess.Popen[Any]) -> None:
    """Stop one process this runner started and reap it."""

    load_test.stop_process_tree(process, timeout_s=10.0)


def _read_logs(log_dir: Path, name: str) -> str:
    parts: list[str] = []
    for suffix in ("out", "err"):
        path = log_dir / f"{name}.{suffix}"
        try:
            parts.append(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    return "".join(parts)


def _post(
    base_url: str, path: str, url: str
) -> tuple[int, Mapping[str, Any] | None]:
    try:
        response = httpx.post(
            f"{base_url}{path}",
            json={"url": url},
            timeout=5.0,
            trust_env=False,
        )
    except httpx.HTTPError:
        raise RecoveryError("service_request_failed") from None
    try:
        body = response.json()
    except ValueError:
        body = None
    return response.status_code, body if isinstance(body, dict) else None


def _readyz(base_url: str) -> tuple[int, Mapping[str, Any] | None]:
    try:
        response = httpx.get(
            f"{base_url}/readyz", timeout=5.0, trust_env=False
        )
    except httpx.HTTPError:
        raise RecoveryError("service_request_failed") from None
    try:
        body = response.json()
    except ValueError:
        body = None
    return response.status_code, body if isinstance(body, dict) else None


# ---------------------------------------------------------------------------
# Store helpers
# ---------------------------------------------------------------------------


def _publish(fixture_dir: Path, state_dir: Path, label: str) -> dict[str, Any]:
    try:
        summary = sync_from_fixtures(fixture_dir, state_dir)
    except Exception as exc:  # noqa: BLE001 - keep type name, never the text
        raise RecoveryError(f"{label}_failed_{type(exc).__name__}") from None
    if not isinstance(summary, dict):
        raise RecoveryError(f"{label}_summary_invalid")
    return summary


def _source_record(state_dir: Path, source_id: str) -> dict[str, Any]:
    snapshot = GenerationStore(state_dir).open_snapshot()
    if snapshot is None:
        raise RecoveryError("snapshot_missing")
    try:
        for record in snapshot.source_details():
            if record.source_id == source_id:
                return {
                    "entry_count": record.entry_count,
                    "last_result": record.last_result,
                    "checked_at": record.checked_at,
                }
    finally:
        snapshot.close()
    raise RecoveryError("source_record_missing")


def _lookup_sources(
    state_dir: Path, url: str, instant: datetime
) -> set[str]:
    snapshot = GenerationStore(state_dir).open_snapshot()
    if snapshot is None:
        raise RecoveryError("snapshot_missing")
    try:
        matches = snapshot.lookup(parse_url(url), instant)
    finally:
        snapshot.close()
    return {match.source_id for match in matches}


def _snapshot_id(summary: Mapping[str, Any]) -> str | None:
    value = summary.get("snapshot_id")
    return value if isinstance(value, str) else None


def _iso_instant(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Recovery sequence
# ---------------------------------------------------------------------------


def run_recovery(config: RecoveryConfig) -> dict[str, Any]:
    """Run the complete recovery sequence and return a sanitized report."""

    fixture_dir = validate_fixture_dir(config.fixture_dir)
    state_root = validate_state_dir(config.state_dir)
    state_root.mkdir(parents=True, exist_ok=True)
    work_dir = state_root / "work"
    store_dir = work_dir / "state"
    log_dir = work_dir / "logs"
    failed_fixture = work_dir / "fixtures-failed"
    deleted_fixture = work_dir / "fixtures-deleted"
    work_dir.mkdir(parents=True, exist_ok=True)
    shutil.copytree(fixture_dir, failed_fixture)
    shutil.copytree(fixture_dir, deleted_fixture)

    started_at = _utc_now_iso()
    checks: list[dict[str, Any]] = []
    stopped: list[bool] = []
    snapshot_ids: dict[str, str | None] = {}
    source_fingerprint = load_test.repository_fingerprint()

    initial = _publish(fixture_dir, store_dir, "initial_publish")
    snapshot_ids["base"] = _snapshot_id(initial)
    before_refresh = _source_record(store_dir, "phishtank")

    # 1. Normal service, both routes, log hygiene.
    process, base_url = start_service(
        state_dir=store_dir,
        as_of=FIXTURE_CLOCK,
        log_dir=log_dir,
        name="normal",
        timeout_s=config.timeout_s,
    )
    try:
        status, body = _readyz(base_url)
        checks.append(
            _check(
                "normal_readyz_200",
                status == 200
                and isinstance(body, Mapping)
                and body.get("status") == "ready",
                _readiness_detail(status, body),
            )
        )
        status, body = _post(
            base_url, "/v1/url-reputation", "https://checkout.test/a"
        )
        checks.append(
            _check(
                "normal_enum_malicious",
                status == 200
                and isinstance(body, Mapping)
                and body.get("verdict") == "Malicious"
                and body.get("detections") == 1,
                _response_detail(status, body),
            )
        )
        status, body = _post(
            base_url, "/v1/url-verdict", "https://checkout.test/a"
        )
        checks.append(
            _check(
                "normal_boolean_false",
                status == 200
                and isinstance(body, Mapping)
                and body.get("safe") is False,
                _response_detail(status, body),
            )
        )
        status, body = _post(
            base_url, "/v1/url-reputation", "https://merchant.test/pay"
        )
        checks.append(
            _check(
                "normal_enum_unknown",
                status == 200
                and isinstance(body, Mapping)
                and body.get("verdict") == "Unknown"
                and body.get("detections") == 0,
                _response_detail(status, body),
            )
        )
        status, body = _post(
            base_url, "/v1/url-verdict", "https://merchant.test/pay"
        )
        checks.append(
            _check(
                "normal_boolean_409",
                status == 409
                and isinstance(body, Mapping)
                and "safe" not in body,
                _response_detail(status, body),
            )
        )
        status, body = _post(
            base_url,
            "/v1/url-reputation",
            f"https://user:{SECRET_MARKER}@merchant.test/pay",
        )
        checks.append(
            _check(
                "credentials_422",
                status == 422,
                _response_detail(status, body),
            )
        )
    finally:
        stop_service(process)
        stopped.append(process.poll() is not None)

    normal_log = _read_logs(log_dir, "normal")
    checks.append(
        _check(
            "secret_marker_absent_from_logs",
            SECRET_MARKER not in normal_log,
            {
                "marker_present": SECRET_MARKER in normal_log,
                "log_bytes": len(normal_log),
            },
        )
    )

    # 2. Expiry at the documented stale boundary.
    process, base_url = start_service(
        state_dir=store_dir,
        as_of=EXPIRED_CLOCK,
        log_dir=log_dir,
        name="expired",
        timeout_s=config.timeout_s,
    )
    try:
        status, body = _readyz(base_url)
        reasons = body.get("reasons") if isinstance(body, Mapping) else None
        checks.append(
            _check(
                "expired_readyz_503",
                status == 503
                and isinstance(reasons, list)
                and "no_usable_required_source" in reasons,
                _readiness_detail(status, body),
            )
        )
        status, body = _post(
            base_url, "/v1/url-reputation", "https://checkout.test/a"
        )
        checks.append(
            _check(
                "expired_enum_unknown",
                status == 200
                and isinstance(body, Mapping)
                and body.get("verdict") == "Unknown"
                and body.get("detections") == 0,
                _response_detail(status, body),
            )
        )
        status, body = _post(
            base_url, "/v1/url-verdict", "https://checkout.test/a"
        )
        checks.append(
            _check(
                "expired_boolean_409",
                status == 409
                and isinstance(body, Mapping)
                and "safe" not in body,
                _response_detail(status, body),
            )
        )
    finally:
        stop_service(process)
        stopped.append(process.poll() is not None)

    # 3. A failed refresh retains the last good generation and its check time.
    bad_file = failed_fixture / "phishtank_online.json"
    bad_file.write_text("{ this is not valid json", encoding="utf-8")
    failed = _publish(failed_fixture, store_dir, "failed_refresh")
    snapshot_ids["failed_refresh"] = _snapshot_id(failed)
    after_refresh = _source_record(store_dir, "phishtank")
    checks.append(
        _check(
            "failed_refresh_retains_entries",
            after_refresh["entry_count"] == before_refresh["entry_count"]
            and after_refresh["entry_count"] > 0
            and after_refresh["last_result"] == "retained_after_error"
            and after_refresh["checked_at"] == before_refresh["checked_at"],
            {
                "entry_count": after_refresh["entry_count"],
                "last_result": after_refresh["last_result"],
                "checked_at": _iso_instant(after_refresh["checked_at"]),
            },
        )
    )
    retained_sources = _lookup_sources(
        store_dir, "https://checkout.test/a", BASE_INSTANT
    )
    checks.append(
        _check(
            "failed_refresh_still_serves_hit",
            retained_sources == {"phishtank"},
            {"sources": sorted(retained_sources)},
        )
    )

    # 4. A successful replacement removes an absent entry after publication.
    records = json.loads(
        (deleted_fixture / "phishtank_online.json").read_text(encoding="utf-8")
    )
    kept = [
        item
        for item in records
        if not (
            isinstance(item, Mapping)
            and item.get("url") == "https://checkout.test/a"
        )
    ]
    (deleted_fixture / "phishtank_online.json").write_text(
        json.dumps(kept, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    deleted = _publish(deleted_fixture, store_dir, "deletion_publish")
    snapshot_ids["deletion"] = _snapshot_id(deleted)
    process, base_url = start_service(
        state_dir=store_dir,
        as_of=FIXTURE_CLOCK,
        log_dir=log_dir,
        name="deleted",
        timeout_s=config.timeout_s,
    )
    try:
        status, body = _post(
            base_url, "/v1/url-reputation", "https://checkout.test/a"
        )
        checks.append(
            _check(
                "deletion_after_publication",
                status == 200
                and isinstance(body, Mapping)
                and body.get("verdict") == "Unknown"
                and body.get("detections") == 0,
                _response_detail(status, body),
            )
        )
        status, body = _post(
            base_url, "/v1/url-reputation", "https://both.test/pay"
        )
        checks.append(
            _check(
                "deletion_does_not_remove_other_source",
                status == 200
                and isinstance(body, Mapping)
                and body.get("verdict") == "Malicious"
                and body.get("detections") == 2,
                _response_detail(status, body),
            )
        )
    finally:
        stop_service(process)
        stopped.append(process.poll() is not None)

    # 5. Restart restores a healthy process and the restored data.
    _publish(fixture_dir, store_dir, "restart_publish")
    restart_started = time.monotonic()
    process, base_url = start_service(
        state_dir=store_dir,
        as_of=FIXTURE_CLOCK,
        log_dir=log_dir,
        name="restart",
        timeout_s=config.timeout_s,
    )
    restart_seconds = round(time.monotonic() - restart_started, 3)
    try:
        status, body = _readyz(base_url)
        checks.append(
            _check(
                "restart_readyz_200",
                status == 200
                and isinstance(body, Mapping)
                and body.get("status") == "ready",
                _readiness_detail(status, body),
            )
        )
        status, body = _post(
            base_url, "/v1/url-reputation", "https://checkout.test/a"
        )
        checks.append(
            _check(
                "restart_decision_restored",
                status == 200
                and isinstance(body, Mapping)
                and body.get("verdict") == "Malicious"
                and body.get("detections") == 1,
                _response_detail(status, body),
            )
        )
    finally:
        stop_service(process)
        stopped.append(process.poll() is not None)

    checks.append(
        _check(
            "owned_processes_stopped",
            len(stopped) == 4 and all(stopped),
            {"started": len(stopped), "stopped": sum(stopped)},
        )
    )

    fixture_label = (
        "fixtures/feeds/demo"
        if fixture_dir == DEFAULT_FIXTURE_DIR.resolve()
        else "operator-supplied-synthetic-fixture"
    )
    return build_report(
        started_at=started_at,
        finished_at=_utc_now_iso(),
        fixture_clock=FIXTURE_CLOCK,
        expired_clock=EXPIRED_CLOCK,
        fixture_label=fixture_label,
        source_fingerprint=source_fingerprint,
        checks=checks,
        snapshot_ids=snapshot_ids,
        restart_to_healthy_seconds=restart_seconds,
    )


def build_report(
    *,
    started_at: str,
    finished_at: str,
    fixture_clock: str,
    expired_clock: str,
    fixture_label: str,
    source_fingerprint: Mapping[str, Any],
    checks: Sequence[Mapping[str, Any]],
    snapshot_ids: Mapping[str, Any],
    restart_to_healthy_seconds: float,
) -> dict[str, Any]:
    """Build the sanitized recovery report schema used by the runner/tests."""

    normalized_checks = [
        {
            "name": str(item.get("name")),
            "passed": item.get("passed") is True,
            "detail": item.get("detail"),
        }
        for item in checks
    ]
    passed_count = sum(1 for item in normalized_checks if item["passed"])
    passed = passed_count == len(normalized_checks) and bool(normalized_checks)
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "tool": {
            "name": TOOL_NAME,
            "version": TOOL_VERSION,
            "python_version": sys.version.split()[0],
        },
        "evidence_mode": "synthetic_local_http",
        "started_at_utc": started_at,
        "finished_at_utc": finished_at,
        "fixture": {
            "path": fixture_label,
            "fixture_clock": fixture_clock,
            "expired_clock": expired_clock,
            "synthetic": True,
        },
        "parameters": {
            "loopback_only": True,
            "state_directory_must_be_fresh": True,
        },
        "source_fingerprint": dict(source_fingerprint),
        "snapshot_ids": {
            key: (value if isinstance(value, str) else None)
            for key, value in snapshot_ids.items()
        },
        "restart_to_healthy_seconds": restart_to_healthy_seconds,
        "checks": normalized_checks,
        "check_count": len(normalized_checks),
        "passed_count": passed_count,
        "passed": passed,
        "exit_code": EXIT_OK if passed else EXIT_CHECK_FAILURE,
        "notes": [
            "Synthetic demo fixture and reserved .test inputs only; no "
            "submitted URL or indicator was fetched.",
            "All Uvicorn processes are loopback-only and are stopped by this "
            "tool. The report records allowlisted status and typed fields, "
            "never request bodies, response bodies, URLs, query values or the "
            "secret marker.",
            "This is local synthetic recovery evidence, not operational, "
            "blind-quality or independently observed evidence.",
        ],
    }


def _write_report(path: str | Path, report: Mapping[str, Any]) -> None:
    target = Path(path)
    if target.parent and str(target.parent) not in ("", "."):
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _summary_lines(report: Mapping[str, Any]) -> list[str]:
    fingerprint = report["source_fingerprint"]
    return [
        f"{TOOL_NAME} {TOOL_VERSION} schema {report['schema_version']}: "
        f"{report['passed_count']}/{report['check_count']} checks passed",
        f"fixture: {report['fixture']['path']} "
        f"clock={report['fixture']['fixture_clock']} "
        f"expired={report['fixture']['expired_clock']}",
        f"restart to healthy: {report['restart_to_healthy_seconds']} s",
        f"source fingerprint: {fingerprint['aggregate_sha256']} "
        f"(rule v{fingerprint.get('rule_version')}, "
        f"{fingerprint['file_count']} files)",
        f"correctness: {'passed' if report['passed'] else 'FAILED'}",
        f"exit code: {report['exit_code']}",
    ]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tools.recovery_check",
        description=(
            "Publish the synthetic demo fixture into a fresh state directory "
            "and exercise expiry, failed-refresh retention, deletion, restart "
            "and log hygiene through real loopback Uvicorn processes."
        ),
        epilog=(
            "The state directory must not exist or must be empty. The report "
            "is sanitized and defaults to <state-dir>/recovery-report.json.\n\n"
            "Exit codes: 0 = all checks passed and all owned processes "
            "stopped; 1 = unexpected runtime failure; 2 = invalid input, "
            "non-fresh state directory or invalid fixture; 3 = at least one "
            "check failed."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--state-dir",
        required=True,
        help=(
            "fresh directory for the generated store, fixture copies and "
            "service logs; it must not exist or must be empty"
        ),
    )
    parser.add_argument(
        "--report",
        default=None,
        help=(
            "sanitized JSON report path (default: "
            "<state-dir>/recovery-report.json)"
        ),
    )
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=(
            "seconds to wait for each loopback service to become healthy "
            f"(default: {DEFAULT_TIMEOUT_SECONDS:g})"
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if (
        not math.isfinite(args.timeout_seconds)
        or args.timeout_seconds <= 0
        or args.timeout_seconds > 600
    ):
        parser.error("--timeout-seconds must be in (0, 600]")

    try:
        state_root = validate_state_dir(args.state_dir)
        report_path = (
            Path(args.report).expanduser()
            if args.report
            else state_root / "recovery-report.json"
        )
        config = RecoveryConfig(
            state_dir=state_root,
            report_path=report_path,
            timeout_s=args.timeout_seconds,
        )
        report = run_recovery(config)
    except RecoveryInputError as exc:
        print(f"recovery input error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    except RecoveryError as exc:
        print(f"recovery failed: {exc}", file=sys.stderr)
        return EXIT_RUNTIME_FAILURE

    try:
        _write_report(report_path, report)
    except OSError as exc:
        print(
            "recovery input error: cannot write report "
            f"({type(exc).__name__})",
            file=sys.stderr,
        )
        return EXIT_INPUT_ERROR

    for line in _summary_lines(report):
        print(line)
    print(f"report: {report_path}")
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
