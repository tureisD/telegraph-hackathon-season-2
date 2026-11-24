"""Offline tests for the portable recovery runner.

These tests never start Uvicorn and never touch the network.  They cover
argument and state-directory validation, fixture validation, the sanitized
report schema and owned-process cleanup.  The full loopback recovery sequence
is exercised separately by the documented command.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tools import load_test, recovery_check


def _synthetic_fixture(tmp_path: Path, *, synthetic: bool = True) -> Path:
    root = tmp_path / "fixture"
    root.mkdir()
    (root / "meta.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "synthetic": synthetic,
                "fixture_clock": "2026-11-21T12:00:00Z",
                "sources": [],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "cert_domains.txt").write_text("example.test\n", encoding="utf-8")
    (root / "phishtank_online.json").write_text("[]\n", encoding="utf-8")
    return root


def _report() -> dict:
    return recovery_check.build_report(
        started_at="2026-11-22T00:00:00.000Z",
        finished_at="2026-11-22T00:00:05.000Z",
        fixture_clock=recovery_check.FIXTURE_CLOCK,
        expired_clock=recovery_check.EXPIRED_CLOCK,
        fixture_label="fixtures/feeds/demo",
        source_fingerprint=load_test.repository_fingerprint(),
        checks=[
            recovery_check._check(
                "synthetic_check", True, {"status_code": 200, "safe": False}
            )
        ],
        snapshot_ids={"base": "snap-synthetic"},
        restart_to_healthy_seconds=0.5,
    )


# ---------------------------------------------------------------------------
# Argument and state validation
# ---------------------------------------------------------------------------


def test_parser_requires_state_dir() -> None:
    with pytest.raises(SystemExit) as caught:
        recovery_check.main([])
    assert caught.value.code == 2


def test_timeout_must_be_finite_and_bounded(tmp_path: Path) -> None:
    state = tmp_path / "state"
    with pytest.raises(SystemExit) as caught:
        recovery_check.main(
            ["--state-dir", str(state), "--timeout-seconds", "0"]
        )
    assert caught.value.code == 2
    with pytest.raises(SystemExit) as caught:
        recovery_check.main(
            ["--state-dir", str(state), "--timeout-seconds", "601"]
        )
    assert caught.value.code == 2


def test_state_dir_must_be_fresh(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "state"
    state.mkdir()
    (state / "current.json").write_text("{}\n", encoding="utf-8")
    report = tmp_path / "recovery.json"
    code = recovery_check.main(
        ["--state-dir", str(state), "--report", str(report)]
    )
    assert code == recovery_check.EXIT_INPUT_ERROR
    assert "state_dir_not_fresh" in capsys.readouterr().err
    assert not report.exists()


def test_state_dir_must_not_be_a_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "state"
    state.write_text("not a directory\n", encoding="utf-8")
    code = recovery_check.main(["--state-dir", str(state)])
    assert code == recovery_check.EXIT_INPUT_ERROR
    assert "state_dir_not_directory" in capsys.readouterr().err


def test_state_dir_cannot_be_the_repository_root(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = recovery_check.main(["--state-dir", str(recovery_check.REPO_ROOT)])
    assert code == recovery_check.EXIT_INPUT_ERROR
    assert "state_dir_is_repository_root" in capsys.readouterr().err


def test_fixture_must_be_synthetic(tmp_path: Path) -> None:
    fixture = _synthetic_fixture(tmp_path, synthetic=False)
    with pytest.raises(recovery_check.RecoveryInputError) as caught:
        recovery_check.validate_fixture_dir(fixture)
    assert str(caught.value) == "fixture_not_synthetic"


def test_fixture_meta_must_exist(tmp_path: Path) -> None:
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    with pytest.raises(recovery_check.RecoveryInputError) as caught:
        recovery_check.validate_fixture_dir(fixture)
    assert str(caught.value) == "fixture_dir_invalid"


# ---------------------------------------------------------------------------
# Sanitized details and report schema
# ---------------------------------------------------------------------------


def test_response_and_readiness_details_omit_urls_and_free_text() -> None:
    marker = recovery_check.SECRET_MARKER
    body = {
        "url": "https://checkout.test/a",
        "verdict": "Malicious",
        "detections": 1,
        "summary": f"synthetic detail containing {marker}",
        "safe": False,
        "error": {"code": "Bad Code!", "detail": marker},
    }
    detail = recovery_check._response_detail(200, body)
    assert detail["status_code"] == 200
    assert detail["verdict"] == "Malicious"
    assert detail["detections"] == 1
    assert detail["safe"] is False
    assert detail["has_safe_field"] is True
    assert detail["error_code"] == "bad_code"
    text = json.dumps(detail)
    assert "https://" not in text
    assert "checkout.test" not in text
    assert marker not in text

    readiness = recovery_check._readiness_detail(
        503,
        {
            "status": "not_ready",
            "mode": "demo",
            "synthetic": True,
            "reasons": ["no_usable_required_source", "Bad Reason!"],
            "detail": marker,
        },
    )
    assert readiness == {
        "status_code": 503,
        "status": "not_ready",
        "mode": "demo",
        "synthetic": True,
        "reasons": ["no_usable_required_source", "bad_reason"],
    }
    assert marker not in json.dumps(readiness)


def test_report_schema_is_sanitized_and_complete() -> None:
    report = _report()
    assert report["schema_version"] == recovery_check.REPORT_SCHEMA_VERSION
    assert report["tool"]["name"] == recovery_check.TOOL_NAME
    assert report["tool"]["version"] == recovery_check.TOOL_VERSION
    assert report["evidence_mode"] == "synthetic_local_http"
    assert report["fixture"]["synthetic"] is True
    assert report["fixture"]["fixture_clock"] == "2026-11-21T12:00:00Z"
    assert report["fixture"]["expired_clock"] == "2026-11-21T16:00:00Z"
    assert report["parameters"]["loopback_only"] is True
    assert report["snapshot_ids"] == {"base": "snap-synthetic"}
    assert report["check_count"] == 1
    assert report["passed_count"] == 1
    assert report["passed"] is True
    assert report["exit_code"] == recovery_check.EXIT_OK
    assert len(report["source_fingerprint"]["aggregate_sha256"]) == 64
    assert report["source_fingerprint"]["rule_version"] == 2

    text = json.dumps(report)
    assert recovery_check.SECRET_MARKER not in text
    assert "https://" not in text
    assert "checkout.test" not in text
    assert "request_body" not in text
    assert "response_body" not in text


def test_report_records_a_failed_check_as_exit_3() -> None:
    report = recovery_check.build_report(
        started_at="2026-11-22T00:00:00.000Z",
        finished_at="2026-11-22T00:00:01.000Z",
        fixture_clock=recovery_check.FIXTURE_CLOCK,
        expired_clock=recovery_check.EXPIRED_CLOCK,
        fixture_label="fixtures/feeds/demo",
        source_fingerprint=load_test.repository_fingerprint(),
        checks=[
            recovery_check._check("ok", True, {}),
            recovery_check._check("failed", False, {"status_code": 500}),
        ],
        snapshot_ids={},
        restart_to_healthy_seconds=0.0,
    )
    assert report["passed"] is False
    assert report["passed_count"] == 1
    assert report["check_count"] == 2
    assert report["exit_code"] == recovery_check.EXIT_CHECK_FAILURE


# ---------------------------------------------------------------------------
# CLI output and process cleanup
# ---------------------------------------------------------------------------


def test_main_writes_the_report_and_uses_the_default_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "state"
    report = _report()
    monkeypatch.setattr(
        recovery_check, "run_recovery", lambda config: report
    )
    code = recovery_check.main(["--state-dir", str(state)])
    assert code == recovery_check.EXIT_OK
    written = state / "recovery-report.json"
    assert written.is_file()
    assert json.loads(written.read_text(encoding="utf-8"))["schema_version"] == (
        recovery_check.REPORT_SCHEMA_VERSION
    )


def test_main_writes_an_explicit_report_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "state"
    target = tmp_path / "reports" / "recovery.json"
    monkeypatch.setattr(
        recovery_check, "run_recovery", lambda config: _report()
    )
    code = recovery_check.main(
        ["--state-dir", str(state), "--report", str(target)]
    )
    assert code == recovery_check.EXIT_OK
    assert target.is_file()


def test_stop_service_reaps_a_spawned_process() -> None:
    process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"]
    )
    try:
        recovery_check.stop_service(process)
        assert process.poll() is not None
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
