"""Offline tests for the W07 local load driver.

No test here uses the public network.  The end-to-end tests start a small
Uvicorn app on 127.0.0.1 with reserved ``.test`` inputs.  Unit tests cover
percentile math, expectation accounting, RSS sampling and the loopback guard.
The driver and these tests do not import the W04 service modules, so they run
before W04 is finished.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from deploy import check_static, probe
from tools import bench_snapshot, cold_start, load_test

MALICIOUS_BOOLEAN = {"https://checkout.test/a"}
MALICIOUS_ENUM = {
    "https://both.test/pay": 2,
    "https://shop.test/a": 1,
}

REQUIRED_CATEGORIES = {
    "fresh_exact_hit",
    "distinct_miss",
    "repeated_input",
    "malformed_input",
    "planned_inconclusive",
}


def _fixture(fixture_id: str) -> load_test.FixtureSpec:
    return next(
        spec for spec in load_test.FIXTURES if spec.fixture_id == fixture_id
    )


def _json_bytes(value: Any) -> bytes:
    return json.dumps(value).encode("utf-8")


# ---------------------------------------------------------------------------
# Fake W04-shaped ASGI service
# ---------------------------------------------------------------------------


def _valid_url(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if any(character.isspace() for character in value):
        return False
    parsed = urlsplit(value)
    return parsed.scheme in ("http", "https") and bool(parsed.hostname)


def _make_app(*, boolean_safe: bool = False) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> dict[str, Any]:
        return {
            "status": "ready",
            "snapshot_id": "synthetic-load-test",
            "policy_id": "synthetic-policy",
            "mode": "demo",
            "pinned_clock": True,
            "synthetic": True,
            "degraded": False,
            "sources": [
                {
                    "source_id": "cert",
                    "status": "fresh",
                    "required": True,
                    "age_seconds": 0,
                },
                {
                    "source_id": "phishtank",
                    "status": "fresh",
                    "required": True,
                    "age_seconds": 0,
                },
            ],
            "reasons": [],
        }

    async def request_url(request: Request) -> tuple[str | None, JSONResponse | None]:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001 - malformed JSON is a 422 request
            return None, JSONResponse(
                status_code=422, content={"error": {"code": "invalid_json"}}
            )
        if not isinstance(body, dict):
            return None, JSONResponse(
                status_code=422, content={"error": {"code": "invalid_json"}}
            )
        value = body.get("url")
        if not _valid_url(value):
            return None, JSONResponse(
                status_code=422, content={"error": {"code": "invalid_url"}}
            )
        return value, None

    @app.post("/v1/url-verdict")
    async def url_verdict(request: Request) -> JSONResponse:
        value, error = await request_url(request)
        if error is not None:
            return error
        assert value is not None
        if value in MALICIOUS_BOOLEAN:
            return JSONResponse(status_code=200, content={"safe": boolean_safe})
        return JSONResponse(
            status_code=409, content={"error": {"code": "inconclusive"}}
        )

    @app.post("/v1/url-reputation")
    async def url_reputation(request: Request) -> JSONResponse:
        value, error = await request_url(request)
        if error is not None:
            return error
        assert value is not None
        if value in MALICIOUS_ENUM:
            return JSONResponse(
                status_code=200,
                content={
                    "url": value,
                    "verdict": "Malicious",
                    "detections": MALICIOUS_ENUM[value],
                    "summary": "Synthetic fresh source match.",
                },
            )
        return JSONResponse(
            status_code=200,
            content={
                "url": value,
                "verdict": "Unknown",
                "detections": 0,
                "summary": "Synthetic insufficient evidence.",
            },
        )

    return app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


@contextlib.contextmanager
def _run_server(app: FastAPI) -> Iterator[str]:
    port = _free_port()
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="error",
        access_log=False,
        lifespan="off",
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        if not thread.is_alive():
            break
        time.sleep(0.01)
    if not server.started:
        server.should_exit = True
        thread.join(timeout=5)
        raise RuntimeError("uvicorn test server did not start")
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        assert not thread.is_alive()


@pytest.fixture(scope="module")
def fake_service() -> Iterator[str]:
    with _run_server(_make_app()) as base_url:
        yield base_url


# ---------------------------------------------------------------------------
# Percentile math
# ---------------------------------------------------------------------------


def test_percentiles_use_nearest_rank_on_a_hand_computed_sample() -> None:
    samples = [50.0, 10.0, 40.0, 20.0, 30.0]
    assert load_test.percentile(samples, 50) == 30.0
    assert load_test.percentile(samples, 95) == 50.0
    assert load_test.percentile(samples, 99) == 50.0
    assert load_test.percentile([1.0, 2.0, 3.0, 4.0], 50) == 2.0

    summary = load_test.summarize_latency(samples)
    assert summary["count"] == 5
    assert summary["p50_ms"] == 30.0
    assert summary["p95_ms"] == 50.0
    assert summary["p99_ms"] == 50.0
    assert summary["min_ms"] == 10.0
    assert summary["max_ms"] == 50.0
    assert summary["mean_ms"] == 30.0


def test_percentiles_handle_empty_and_single_samples() -> None:
    assert load_test.percentile([], 50) is None
    assert load_test.percentile([7.0], 50) == 7.0
    assert load_test.percentile([7.0], 99) == 7.0

    empty = load_test.summarize_latency([])
    assert empty["count"] == 0
    assert empty["p50_ms"] is None
    assert empty["p95_ms"] is None

    single = load_test.summarize_latency([7.0])
    assert single["count"] == 1
    assert single["p50_ms"] == 7.0
    assert single["p95_ms"] == 7.0
    assert single["p99_ms"] == 7.0


def test_percentile_rejects_an_invalid_probability() -> None:
    with pytest.raises(ValueError):
        load_test.percentile([1.0], 0)
    with pytest.raises(ValueError):
        load_test.percentile([1.0], 101)


# ---------------------------------------------------------------------------
# Declared mix and synthetic inputs
# ---------------------------------------------------------------------------


def test_declared_mix_covers_every_required_category_and_route() -> None:
    categories = {spec.category for spec in load_test.FIXTURES}
    assert REQUIRED_CATEGORIES <= categories

    cycle = load_test.build_cycle()
    assert len(cycle) == sum(spec.weight for spec in load_test.FIXTURES)
    assert any(spec.expected_status == 409 for spec in cycle)
    assert any(spec.expected_status == 422 for spec in cycle)
    assert any(spec.expected_status == 200 for spec in cycle)
    assert {spec.route for spec in cycle} == {
        "/v1/url-verdict",
        "/v1/url-reputation",
    }

    expected = {
        status: sum(1 for spec in cycle if spec.expected_status == status)
        for status in (200, 409, 422)
    }
    assert expected == {200: 13, 409: 3, 422: 4}


def test_unique_misses_are_deterministic_distinct_and_on_reserved_test_names() -> None:
    urls = [load_test.unique_miss_url(index) for index in range(100)]
    assert len(set(urls)) == 100
    assert load_test.unique_miss_url(42) == urls[42]
    for value in urls:
        parsed = urlsplit(value)
        assert parsed.scheme == "https"
        assert parsed.hostname is not None
        assert parsed.hostname.endswith(".load.test")
        assert parsed.query.startswith("case=")


def test_every_declared_url_uses_a_reserved_test_domain() -> None:
    for spec in load_test.FIXTURES:
        if spec.request_body is None:
            continue
        value = spec.request_body.get("url")
        if isinstance(value, str) and "://" in value:
            parsed = urlsplit(value)
            assert parsed.hostname is not None
            assert parsed.hostname.endswith(".test")


def test_payloads_are_per_fixture_copies() -> None:
    spec = _fixture("fresh_hit_boolean")
    first = load_test.payload_for(spec, 0)
    second = load_test.payload_for(spec, 1)
    assert first == second == {"url": "https://checkout.test/a"}
    assert first is not second

    unique = load_test.payload_for(_fixture("unique_miss_enum"), 7)
    assert unique["url"] == load_test.unique_miss_url(7)


# ---------------------------------------------------------------------------
# Expectation and accounting logic
# ---------------------------------------------------------------------------


def test_native_boolean_hit_is_accepted_and_string_or_integer_is_malformed() -> None:
    spec = _fixture("fresh_hit_boolean")
    assert load_test.classify_response(spec, 200, b'{"safe": false}').ok
    assert (
        load_test.classify_response(spec, 200, b'{"safe": "false"}').failure
        == load_test.FAILURE_MALFORMED_SUCCESS
    )
    assert (
        load_test.classify_response(spec, 200, b'{"safe": "true"}').failure
        == load_test.FAILURE_MALFORMED_SUCCESS
    )
    assert (
        load_test.classify_response(spec, 200, b'{"safe": 0}').failure
        == load_test.FAILURE_MALFORMED_SUCCESS
    )
    assert (
        load_test.classify_response(spec, 200, b"{}").failure
        == load_test.FAILURE_MALFORMED_SUCCESS
    )
    assert (
        load_test.classify_response(spec, 200, b"not json").failure
        == load_test.FAILURE_MALFORMED_SUCCESS
    )
    assert (
        load_test.classify_response(spec, 200, b'{"safe": true}').failure
        == load_test.FAILURE_WRONG_DECISION
    )


def test_enum_native_types_and_wrong_values_are_classified() -> None:
    spec = _fixture("fresh_hit_both_enum")
    good = {
        "url": "https://both.test/pay",
        "verdict": "Malicious",
        "detections": 2,
        "summary": "synthetic",
    }
    assert load_test.classify_response(spec, 200, _json_bytes(good)).ok

    cases = [
        ({**good, "detections": True}, load_test.FAILURE_MALFORMED_SUCCESS),
        ({**good, "detections": 2.0}, load_test.FAILURE_MALFORMED_SUCCESS),
        ({**good, "detections": "2"}, load_test.FAILURE_MALFORMED_SUCCESS),
        ({**good, "verdict": "Bogus"}, load_test.FAILURE_MALFORMED_SUCCESS),
        ({**good, "summary": 7}, load_test.FAILURE_MALFORMED_SUCCESS),
        ({k: v for k, v in good.items() if k != "summary"}, load_test.FAILURE_MALFORMED_SUCCESS),
        ({**good, "verdict": "Unknown", "detections": 0}, load_test.FAILURE_WRONG_DECISION),
        ({**good, "detections": 1}, load_test.FAILURE_WRONG_DECISION),
    ]
    for body, expected in cases:
        result = load_test.classify_response(spec, 200, _json_bytes(body))
        assert result.failure == expected, body

    unknown = load_test.classify_response(
        spec, 200, _json_bytes({**good, "verdict": "Unknown", "detections": 0})
    )
    assert unknown.review is True


def test_planned_409_and_422_are_expected_not_service_failures() -> None:
    inconclusive = _fixture("planned_inconclusive_boolean")
    invalid = _fixture("invalid_url_text")
    error_body = b'{"error":{"code":"inconclusive"}}'

    result_409 = load_test.classify_response(inconclusive, 409, error_body)
    assert result_409.failure is None
    assert result_409.review is True

    result_422 = load_test.classify_response(invalid, 422, error_body)
    assert result_422.failure is None
    assert result_422.review is False

    assert (
        load_test.classify_response(inconclusive, 200, b'{"safe": false}').failure
        == load_test.FAILURE_UNEXPECTED_STATUS
    )
    assert (
        load_test.classify_response(invalid, 200, b'{"safe": false}').failure
        == load_test.FAILURE_UNEXPECTED_STATUS
    )

    unexpected_409 = load_test.classify_response(
        _fixture("fresh_hit_boolean"), 409, error_body
    )
    assert unexpected_409.failure == load_test.FAILURE_UNEXPECTED_STATUS
    assert unexpected_409.review is True


def test_5xx_fabricated_verdict_and_timeout_categories() -> None:
    spec = _fixture("fresh_hit_boolean")
    assert (
        load_test.classify_response(spec, 500, b"{}").failure
        == load_test.FAILURE_SERVER_ERROR
    )
    assert (
        load_test.classify_response(
            _fixture("planned_inconclusive_boolean"),
            409,
            b'{"safe": false}',
        ).failure
        == load_test.FAILURE_WRONG_DECISION
    )

    failure, detail = load_test.classify_transport_error(
        httpx.ReadTimeout("synthetic timeout")
    )
    assert failure == load_test.FAILURE_TIMEOUT
    assert detail == "ReadTimeout"

    failure, detail = load_test.classify_transport_error(
        httpx.ConnectError("synthetic connection error")
    )
    assert failure == load_test.FAILURE_CONNECTION_ERROR
    assert detail == "ConnectError"


def test_accounting_separates_planned_from_actual_and_keeps_early_window() -> None:
    fixtures = [
        _fixture("planned_inconclusive_boolean"),
        _fixture("invalid_url_text"),
    ]
    stats = load_test.PhaseStats(
        fixtures, measured=True, early_window_limit=2
    )
    error_body = b'{"error":{"code":"synthetic"}}'

    for _ in range(10):
        spec, _sequence = stats.assign()
        classification = load_test.classify_response(
            spec, spec.expected_status, error_body
        )
        stats.record_response(spec, spec.expected_status, 1.0, classification)

    snapshot = stats.snapshot()
    assert snapshot["planned_409"] == 5
    assert snapshot["actual_409"] == 5
    assert snapshot["planned_422"] == 5
    assert snapshot["actual_422"] == 5
    assert snapshot["wrong_decisions"] == 0
    assert snapshot["unexpected_statuses"] == 0
    assert snapshot["failed"] == 0
    assert snapshot["latency_ms"]["early_window"]["count"] == 2
    assert snapshot["latency_ms"]["warm"]["count"] == 8
    assert snapshot["latency_ms"]["all_measured"]["count"] == 10

    spec, _sequence = stats.assign()
    assert spec.expected_status == 409
    wrong = load_test.classify_response(spec, 200, b'{"safe": false}')
    stats.record_response(spec, 200, 1.0, wrong)
    snapshot = stats.snapshot()
    assert snapshot["planned_409"] == 6
    assert snapshot["actual_409"] == 5
    assert snapshot["unexpected_statuses"] == 1
    assert snapshot["failed"] == 1
    assert snapshot["actual_statuses"]["200"] == 1


def test_transport_failure_is_not_counted_as_completed() -> None:
    stats = load_test.PhaseStats(
        [_fixture("planned_inconclusive_boolean")],
        measured=True,
        early_window_limit=2,
    )
    spec, _sequence = stats.assign()
    failure, detail = load_test.classify_transport_error(
        httpx.ReadTimeout("synthetic timeout")
    )
    stats.record_transport_failure(spec, failure, detail)
    snapshot = stats.snapshot()
    assert snapshot["attempted"] == 1
    assert snapshot["completed"] == 0
    assert snapshot["timeouts"] == 1
    assert snapshot["failed"] == 1
    assert snapshot["planned_409"] == 1
    assert snapshot["actual_409"] == 0
    assert snapshot["latency_ms"]["all_measured"]["count"] == 0


def test_review_rate_counts_409_and_enum_unknown() -> None:
    fixtures = [
        _fixture("planned_inconclusive_boolean"),
        _fixture("repeated_miss_enum"),
    ]
    stats = load_test.PhaseStats(fixtures, measured=True, early_window_limit=10)
    error_body = b'{"error":{"code":"inconclusive"}}'
    spec, _sequence = stats.assign()
    assert spec.expected_status == 409
    stats.record_response(
        spec, 409, 1.0, load_test.classify_response(spec, 409, error_body)
    )
    spec, _sequence = stats.assign()
    body = _json_bytes(
        {
            "url": "https://checkout.test/b",
            "verdict": "Unknown",
            "detections": 0,
            "summary": "synthetic",
        }
    )
    stats.record_response(
        spec, 200, 1.0, load_test.classify_response(spec, 200, body)
    )
    snapshot = stats.snapshot()
    assert snapshot["review_signals"] == 2
    assert snapshot["review_rate"] == 1.0


def test_target_and_exit_policy() -> None:
    slow = load_test.summarize_latency([200.0, 210.0])
    missed = load_test.evaluate_target(slow, slow, 150.0)
    assert missed["result"] == "missed"

    fast = load_test.summarize_latency([100.0, 150.0])
    met = load_test.evaluate_target(fast, fast, 150.0)
    assert met["result"] == "met"

    empty = load_test.summarize_latency([])
    assert load_test.evaluate_target(empty, empty, 150.0)["result"] == (
        "not_evaluated"
    )

    assert (
        load_test.compute_exit_code(
            correctness_passed=True, target_result="missed", fail_on_target=False
        )
        == 0
    )
    assert (
        load_test.compute_exit_code(
            correctness_passed=True, target_result="missed", fail_on_target=True
        )
        == 3
    )
    assert (
        load_test.compute_exit_code(
            correctness_passed=False, target_result="met", fail_on_target=False
        )
        == 3
    )


# ---------------------------------------------------------------------------
# URL guard and preflight input handling
# ---------------------------------------------------------------------------


def test_loopback_guard_accepts_only_loopback_by_default() -> None:
    for value in (
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://[::1]:8000",
        "http://127.0.0.1:8000/",
    ):
        normalized, warning = load_test.validate_base_url(
            value, allow_remote=False
        )
        assert warning is None
        assert not normalized.endswith("/")

    with pytest.raises(load_test.LoadTestInputError) as caught:
        load_test.validate_base_url("http://192.0.2.10:8000", allow_remote=False)
    assert str(caught.value) == "base_url_not_loopback"

    normalized, warning = load_test.validate_base_url(
        "http://192.0.2.10:8000", allow_remote=True
    )
    assert normalized == "http://192.0.2.10:8000"
    assert warning is not None
    assert "not authorized" in warning


@pytest.mark.parametrize(
    "value",
    [
        "ftp://127.0.0.1:8000",
        "http://user:placeholder@127.0.0.1:8000",
        "http://127.0.0.1:8000/v1",
        "http://127.0.0.1:8000/?token=placeholder",
        "http://127.0.0.1:8000/#fragment",
        "http://127.0.0.1:not-a-port",
    ],
)
def test_obviously_unsafe_base_urls_are_rejected(value: str) -> None:
    with pytest.raises(load_test.LoadTestInputError):
        load_test.validate_base_url(value, allow_remote=True)


def test_remote_guard_returns_exit_2_without_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> None:
        pytest.fail("preflight must not run for a rejected remote base")

    monkeypatch.setattr(load_test, "preflight", forbidden)
    # 192.0.2.0/24 is TEST-NET-1; the guard rejects it before preflight.
    code = load_test.main(
        [
            "--base-url",
            "http://192.0.2.10:8000",
            "--seconds",
            "0.1",
            "--warmup-seconds",
            "0",
            "--timeout-ms",
            "100",
        ]
    )
    assert code == 2


def test_allow_remote_warns_without_making_a_request(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> None:
        raise load_test.LoadTestInputError("synthetic_stop")

    monkeypatch.setattr(load_test, "preflight", forbidden)
    code = load_test.main(
        [
            "--base-url",
            "http://192.0.2.10:8000",
            "--allow-remote",
            "--seconds",
            "0.1",
            "--warmup-seconds",
            "0",
            "--timeout-ms",
            "100",
        ]
    )
    assert code == 2
    error = capsys.readouterr().err
    assert "not authorized" in error
    assert "synthetic_stop" in error


def test_unreachable_loopback_base_returns_exit_2() -> None:
    port = _free_port()
    code = load_test.main(
        [
            "--base-url",
            f"http://127.0.0.1:{port}",
            "--seconds",
            "0.2",
            "--warmup-seconds",
            "0",
            "--timeout-ms",
            "500",
        ]
    )
    assert code == 2


# ---------------------------------------------------------------------------
# RSS helpers
# ---------------------------------------------------------------------------


def test_rss_sampler_reads_the_current_process() -> None:
    try:
        value = load_test.read_rss_bytes(os.getpid())
    except load_test.RssUnavailable as exc:
        pytest.skip(f"RSS helper unavailable on this platform: {exc.reason}")

    assert value > 0

    sampler = load_test.RssSampler(
        server_pid=os.getpid(), interval_s=0.05
    )
    sampler.start()
    time.sleep(0.12)
    sampler.stop()
    result = sampler.result()
    assert result["driver"]["peak_bytes"] is not None
    assert result["driver"]["peak_bytes"] > 0
    assert result["server"]["peak_bytes"] is not None or result["server"]["reason"]


def test_rss_sampler_without_a_server_pid_reports_a_reason() -> None:
    sampler = load_test.RssSampler(server_pid=None, interval_s=0.05)
    sampler.start()
    sampler.stop()
    result = sampler.result()
    assert result["server"]["peak_bytes"] is None
    assert result["server"]["reason"] == "not_requested"
    assert result["driver"]["peak_bytes"] is not None


def test_rss_sampler_survives_an_unreadable_server_pid() -> None:
    sampler = load_test.RssSampler(server_pid=2_000_000_000, interval_s=0.02)
    sampler.start()
    sampler.stop()
    server = sampler.result()["server"]
    assert server["peak_bytes"] is None
    assert server["reason"]


def test_host_spec_has_the_required_identity_fields() -> None:
    host = load_test._host_spec()
    assert host["python_version"]
    assert host["os"]
    assert host["machine"]
    assert isinstance(host["cpu_count"], int)
    assert host["cpu_count"] >= 1


# ---------------------------------------------------------------------------
# End-to-end local runs
# ---------------------------------------------------------------------------


def test_end_to_end_report_is_complete_and_contains_no_request_bodies(
    fake_service: str, tmp_path: Path
) -> None:
    report_path = tmp_path / "load-report.json"
    code = load_test.main(
        [
            "--base-url",
            fake_service,
            "--concurrency",
            "3",
            "--seconds",
            "1",
            "--warmup-seconds",
            "0.15",
            "--early-window-samples",
            "5",
            "--timeout-ms",
            "2000",
            "--server-pid",
            str(os.getpid()),
            "--report",
            str(report_path),
        ]
    )
    assert code == 0

    text = report_path.read_text(encoding="utf-8")
    report = json.loads(text)

    assert report["schema_version"] == 2
    assert report["tool"]["name"] == load_test.TOOL_NAME
    assert report["tool"]["version"] == load_test.TOOL_VERSION
    fingerprint = report["source_fingerprint"]
    assert len(fingerprint["aggregate_sha256"]) == 64
    assert fingerprint["file_count"] > 0
    assert "tests/test_load.py" in {
        item["path"] for item in fingerprint["files"]
    }
    assert "CODE_REVIEW.md" not in {
        item["path"] for item in fingerprint["files"]
    }
    assert report["base_url"] == fake_service
    assert report["concurrency"] == 3
    assert report["remote_allowed"] is False
    assert report["started_at_utc"].endswith("Z")
    assert report["finished_at_utc"].endswith("Z")
    assert report["host"]["python_version"]
    assert isinstance(report["host"]["cpu_count"], int)

    preflight = report["preflight"]
    assert preflight["healthz_status"] == 200
    assert preflight["healthz_ok"] is True
    assert preflight["readyz_status"] == 200
    assert preflight["readyz_ready"] is True
    assert preflight["readyz_mode"] == "demo"
    assert preflight["readyz_pinned_clock"] is True
    assert preflight["readyz_synthetic"] is True
    assert preflight["readyz_degraded"] is False
    assert preflight["readyz_reasons"] == []
    assert {source["source_id"] for source in preflight["readyz_sources"]} == {
        "cert",
        "phishtank",
    }
    assert all(
        source["status"] == "fresh" and source["required"] is True
        for source in preflight["readyz_sources"]
    )

    timing = report["timing"]
    assert timing["early_window_sample_limit"] == 5
    assert "first 5 completed responses form the early window" in (
        timing["early_window_boundary"]
    )
    assert "not a cold-process measurement" in timing["early_window_boundary"]
    assert "already running" in timing["cold_process_note"]
    assert timing["measured_seconds_actual"] > 0
    assert report["throughput"]["measured_completed_per_second"] > 0

    counts = report["counts"]
    assert counts["completed"] > 0
    assert counts["attempted"] >= counts["completed"]
    assert counts["planned_409"] > 0
    assert counts["planned_422"] > 0
    assert counts["actual_409"] == counts["planned_409"]
    assert counts["actual_422"] == counts["planned_422"]
    assert counts["wrong_decisions"] == 0
    assert counts["malformed_successes"] == 0
    assert counts["server_errors"] == 0
    assert counts["timeouts"] == 0
    assert counts["connection_errors"] == 0
    assert counts["unexpected_statuses"] == 0
    assert counts["failed"] == 0
    assert counts["review_rate"] is not None
    assert 0 <= counts["review_rate"] <= 1

    early_window = report["latency_ms"]["early_window"]
    warm = report["latency_ms"]["warm"]
    assert "cold" not in report["latency_ms"]
    assert early_window["count"] == min(5, counts["completed"])
    assert warm["count"] == counts["completed"] - early_window["count"]
    assert early_window["p95_ms"] is not None
    assert report["latency_ms"]["all_measured"]["count"] == counts["completed"]

    assert report["mix"]["cycle_length"] == 20
    assert {spec["category"] for spec in report["mix"]["fixtures"]} >= (
        REQUIRED_CATEGORIES
    )
    assert len(report["per_fixture"]) == len(load_test.FIXTURES)
    assert all(
        item["planned_assigned"] >= item["completed"]
        for item in report["per_fixture"]
    )

    server_rss = report["rss"]["server"]
    assert server_rss["pid"] == os.getpid()
    assert server_rss["peak_bytes"] is not None or server_rss["reason"]
    assert report["rss"]["driver"]["peak_bytes"] is not None

    assert report["correctness"]["passed"] is True
    assert report["target"]["result"] in {"met", "missed", "not_evaluated"}
    assert report["exit_code"] == 0

    # Sanitized report: no submitted URL, query value or request/response body.
    assert "https://" not in text
    assert "checkout.test" not in text
    assert "merchant.test" not in text
    assert "load.test" not in text
    assert "case=" not in text
    assert '"body"' not in text
    assert '"payload"' not in text
    assert "Authorization" not in text
    assert "secret" not in text.lower()
    assert "synthetic fresh source match" not in text.lower()
    assert "synthetic insufficient evidence" not in text.lower()


def test_deployment_probe_checks_liveness_and_readiness(
    fake_service: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert probe.main(["--url", fake_service, "--path", "/healthz"]) == 0
    assert probe.main(["--url", fake_service, "--path", "/readyz"]) == 0
    output = capsys.readouterr().out
    assert "/healthz: HTTP 200 status=ok" in output
    assert "/readyz: HTTP 200 status=ready" in output
    assert "checkout.test" not in output


def test_static_deployment_check_passes_without_docker(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert check_static.main(["--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is True
    names = {item["name"] for item in payload["checks"]}
    assert "production_mode_default" in names
    assert "no_forwarded_as_of_in_production" in names
    assert "service_state_read_only" in names
    assert "image_non_root" in names


def test_wrong_boolean_decision_produces_exit_3(tmp_path: Path) -> None:
    report_path = tmp_path / "bad-report.json"
    with _run_server(_make_app(boolean_safe=True)) as base_url:
        code = load_test.main(
            [
                "--base-url",
                base_url,
                "--concurrency",
                "2",
                "--seconds",
                "0.6",
                "--warmup-seconds",
                "0",
                "--timeout-ms",
                "2000",
                "--report",
                str(report_path),
            ]
        )
    assert code == 3
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["counts"]["wrong_decisions"] > 0
    assert report["correctness"]["passed"] is False
    assert report["exit_code"] == 3


def test_target_miss_only_fails_when_enforced(tmp_path: Path) -> None:
    report_path = tmp_path / "target-report.json"
    with _run_server(_make_app()) as base_url:
        common = [
            "--base-url",
            base_url,
            "--concurrency",
            "2",
            "--seconds",
            "0.4",
            "--warmup-seconds",
            "0",
            "--timeout-ms",
            "2000",
            "--target-p95-ms",
            "0.0001",
            "--report",
            str(report_path),
        ]
        assert load_test.main(common) == 0
        report = json.loads(report_path.read_text(encoding="utf-8"))
        assert report["target"]["result"] == "missed"
        assert report["counts"]["failed"] == 0

        assert load_test.main([*common, "--fail-on-target"]) == 3
        report = json.loads(report_path.read_text(encoding="utf-8"))
        assert report["exit_code"] == 3


# ---------------------------------------------------------------------------
# Source fingerprint
# ---------------------------------------------------------------------------


def test_source_fingerprint_rule_is_deterministic_and_excludes_docs(
    tmp_path: Path,
) -> None:
    (tmp_path / "threat_provider").mkdir()
    (tmp_path / "threat_provider" / "api.py").write_text(
        "VALUE = 1\n", encoding="utf-8"
    )
    (tmp_path / "threat_provider" / "__pycache__").mkdir()
    (tmp_path / "threat_provider" / "__pycache__" / "api.py").write_text(
        "generated\n", encoding="utf-8"
    )
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_api.py").write_text(
        "def test_ok():\n    assert True\n", encoding="utf-8"
    )
    (tmp_path / "deploy").mkdir()
    (tmp_path / "deploy" / "Dockerfile").write_text(
        "FROM scratch\n", encoding="utf-8"
    )
    (tmp_path / "fixtures").mkdir()
    (tmp_path / "fixtures" / "demo.json").write_text(
        '{"synthetic": true}\n', encoding="utf-8"
    )
    (tmp_path / "pyproject.toml").write_text(
        "[project]\nname = 'x'\n", encoding="utf-8"
    )
    for excluded in ("README.md", "CODE_REVIEW.md", "AGENTS.md"):
        (tmp_path / excluded).write_text("documentation only\n", encoding="utf-8")
    (tmp_path / ".local").mkdir()
    (tmp_path / ".local" / "load-report.json").write_text(
        "{}\n", encoding="utf-8"
    )

    first = load_test.repository_fingerprint(tmp_path)
    second = load_test.repository_fingerprint(tmp_path)
    assert first["aggregate_sha256"] == second["aggregate_sha256"]
    paths = [item["path"] for item in first["files"]]
    assert paths == sorted(paths)
    assert paths == [
        "deploy/Dockerfile",
        "fixtures/demo.json",
        "pyproject.toml",
        "tests/test_api.py",
        "threat_provider/api.py",
    ]
    assert first["file_count"] == 5
    assert len(first["aggregate_sha256"]) == 64
    assert first["inclusion_rule"] == load_test.SOURCE_FINGERPRINT_RULE

    (tmp_path / "threat_provider" / "api.py").write_text(
        "VALUE = 2\n", encoding="utf-8"
    )
    changed = load_test.repository_fingerprint(tmp_path)
    assert changed["aggregate_sha256"] != first["aggregate_sha256"]


def test_fingerprint_binds_public_evaluation_and_feed_inputs(
    tmp_path: Path,
) -> None:
    (tmp_path / "fixtures" / "evaluation").mkdir(parents=True)
    (tmp_path / "fixtures" / "feeds" / "demo").mkdir(parents=True)
    manifest = tmp_path / "fixtures" / "evaluation" / "empirical.jsonl"
    manifest.write_text('{"case_id": "a"}\n', encoding="utf-8")
    cert = tmp_path / "fixtures" / "feeds" / "demo" / "cert_domains.txt"
    cert.write_text("example.test\n", encoding="utf-8")
    (tmp_path / "fixtures" / "evaluation" / "private-labels.jsonl").write_text(
        '{"case_id": "held-out"}\n', encoding="utf-8"
    )

    first = load_test.repository_fingerprint(tmp_path)
    paths = {item["path"] for item in first["files"]}
    assert "fixtures/evaluation/empirical.jsonl" in paths
    assert "fixtures/feeds/demo/cert_domains.txt" in paths
    assert "fixtures/evaluation/private-labels.jsonl" not in paths
    assert first["rule_version"] == 2
    assert "Version 2" in first["inclusion_rule"]
    public_inputs = first["public_inputs"]
    assert [item["path"] for item in public_inputs["evaluation_manifests"]] == [
        "fixtures/evaluation/empirical.jsonl"
    ]
    assert [item["path"] for item in public_inputs["feed_inputs"]] == [
        "fixtures/feeds/demo/cert_domains.txt"
    ]

    baseline_manifest_digest = public_inputs["evaluation_manifests"][0][
        "sha256"
    ]
    baseline_feed_digest = public_inputs["feed_inputs"][0]["sha256"]
    manifest.write_text('{"case_id": "b"}\n', encoding="utf-8")
    changed_manifest = load_test.repository_fingerprint(tmp_path)
    assert changed_manifest["aggregate_sha256"] != first["aggregate_sha256"]
    assert (
        changed_manifest["public_inputs"]["evaluation_manifests"][0]["sha256"]
        != baseline_manifest_digest
    )
    assert (
        changed_manifest["public_inputs"]["feed_inputs"][0]["sha256"]
        == baseline_feed_digest
    )

    cert.write_text("example.test\nexample2.test\n", encoding="utf-8")
    after_feed = load_test.repository_fingerprint(tmp_path)
    assert (
        after_feed["aggregate_sha256"]
        != changed_manifest["aggregate_sha256"]
    )
    assert (
        after_feed["public_inputs"]["feed_inputs"][0]["sha256"]
        != baseline_feed_digest
    )
    assert (
        after_feed["public_inputs"]["evaluation_manifests"][0]["sha256"]
        == changed_manifest["public_inputs"]["evaluation_manifests"][0][
            "sha256"
        ]
    )

    baseline = after_feed["aggregate_sha256"]
    (tmp_path / ".local").mkdir()
    (tmp_path / ".local" / "load-report.json").write_text(
        "{}\n", encoding="utf-8"
    )
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "bench.json").write_text("{}\n", encoding="utf-8")
    after_generated_output = load_test.repository_fingerprint(tmp_path)
    assert after_generated_output["aggregate_sha256"] == baseline


def test_repository_fingerprint_covers_the_executable_checkout() -> None:
    fingerprint = load_test.repository_fingerprint()
    paths = {item["path"] for item in fingerprint["files"]}
    for expected in (
        "threat_provider/api.py",
        "threat_provider/store.py",
        "tools/load_test.py",
        "tools/cold_start.py",
        "tools/bench_snapshot.py",
        "tools/recovery_check.py",
        "tests/test_load.py",
        "tests/test_recovery.py",
        "fixtures/evaluation/empirical.jsonl",
        "fixtures/feeds/demo/cert_domains.txt",
        "fixtures/evaluation/empirical-feeds/t2/cert_domains.txt",
        "deploy/Dockerfile",
        "deploy/docker-compose.yml",
        "pyproject.toml",
        "requirements.lock",
    ):
        assert expected in paths
    for excluded in ("README.md", "RELEASE.md", "CODE_REVIEW.md", "AGENTS.md"):
        assert excluded not in paths
    assert not any(path.startswith(".local/") for path in paths)
    assert not any("__pycache__" in path for path in paths)
    assert len(fingerprint["public_inputs"]["evaluation_manifests"]) >= 1
    assert len(fingerprint["public_inputs"]["feed_inputs"]) >= 2


def test_fingerprint_only_cli_prints_json_without_a_service(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert load_test.main(["--fingerprint-only"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["aggregate_sha256"]) == 64
    assert payload["file_count"] > 0
    assert payload["inclusion_rule"] == load_test.SOURCE_FINGERPRINT_RULE


# ---------------------------------------------------------------------------
# Cold-process measurement
# ---------------------------------------------------------------------------


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def test_cold_start_requires_process_start_evidence(fake_service: str) -> None:
    code = cold_start.main(
        ["--base-url", fake_service, "--samples", "1"]
    )
    assert code == 2


def test_cold_start_rejects_an_old_process(fake_service: str) -> None:
    started = (
        datetime.now(timezone.utc) - timedelta(seconds=120)
    ).isoformat()
    code = cold_start.main(
        [
            "--base-url",
            fake_service,
            "--samples",
            "1",
            "--server-started-at",
            started,
            "--max-uptime-seconds",
            "30",
        ]
    )
    assert code == 2


def test_cold_start_measures_first_request_and_sequential_samples(
    fake_service: str, tmp_path: Path
) -> None:
    report_path = tmp_path / "cold-start.json"
    code = cold_start.main(
        [
            "--base-url",
            fake_service,
            "--samples",
            "12",
            "--server-started-at",
            _now_iso(),
            "--max-uptime-seconds",
            "30",
            "--timeout-ms",
            "2000",
            "--report",
            str(report_path),
        ]
    )
    assert code == 0
    text = report_path.read_text(encoding="utf-8")
    report = json.loads(text)
    assert report["schema_version"] == cold_start.REPORT_SCHEMA_VERSION
    assert report["process"]["fresh_process"] is True
    assert report["process"]["start_evidence"] == "operator_supplied"
    assert report["readiness"]["status_code"] == 200
    assert report["readiness"]["ready"] is True
    assert report["readiness"]["mode"] == "demo"
    assert report["readiness"]["pinned_clock"] is True
    measurement = report["measurement"]
    assert measurement["first_request"]["sequence"] == 0
    assert measurement["first_request"]["passed"] is True
    assert measurement["first_request"]["status_code"] == 200
    assert measurement["first_n_latency_ms"]["count"] == 12
    assert measurement["first_10_latency_ms"]["count"] == 10
    assert measurement["failed"] == 0
    assert report["source_fingerprint"]["file_count"] > 0
    assert report["rss"]["server"]["reason"] == "not_requested"
    assert "https://" not in text
    assert "checkout.test" not in text


def test_cold_start_readiness_failure_is_exit_3(tmp_path: Path) -> None:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> JSONResponse:
        return JSONResponse(
            status_code=503,
            content={
                "status": "not_ready",
                "reasons": ["no_generation"],
                "synthetic": None,
            },
        )

    report_path = tmp_path / "cold-start-not-ready.json"
    with _run_server(app) as base_url:
        code = cold_start.main(
            [
                "--base-url",
                base_url,
                "--samples",
                "2",
                "--server-started-at",
                _now_iso(),
                "--report",
                str(report_path),
            ]
        )
    assert code == 3
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["readiness"]["ready"] is False
    assert report["readiness"]["reasons"] == ["no_generation"]
    assert report["measurement"] is None


# ---------------------------------------------------------------------------
# Realistic snapshot benchmark helpers
# ---------------------------------------------------------------------------


def test_benchmark_sizing_helpers_are_deterministic_and_reserved() -> None:
    domains = bench_snapshot.domain_keys(5)
    urls = bench_snapshot.url_keys(5)
    assert len(domains) == len(urls) == 5
    assert len(set(domains)) == len(set(urls)) == 5
    assert all(name.endswith(".bench.test") for name in domains)
    assert all(value.startswith("https://") for value in urls)
    assert all("bench.test" in value for value in urls)
    assert bench_snapshot.domain_keys(5, omit=(1, 3)) == (
        domains[0],
        domains[2],
        domains[4],
    )
    assert bench_snapshot.url_keys(5, omit=(0,))[0] == urls[1]


def test_benchmark_small_scale_end_to_end(tmp_path: Path) -> None:
    report = bench_snapshot.run_benchmark(
        bench_snapshot.BenchConfig(
            domains=80,
            urls=30,
            samples=3,
            work_dir=str(tmp_path / "bench-state"),
            http_smoke=False,
            timeout_ms=2000,
        )
    )
    assert report["passed"] is True, report["checks"]
    assert report["exit_code"] == 0
    assert report["source_fingerprint"]["file_count"] > 0
    assert report["parameters"]["domains"] == 80
    assert report["parameters"]["urls"] == 30
    assert report["stages"]["publish_initial"]["source_counts"] == {
        "cert": 80,
        "phishtank": 30,
    }
    assert report["stages"]["first_request_on_new_generation"]["verdict"] == (
        "Malicious"
    )
    assert report["stages"]["expiry"]["expired_matches"] == 0
    assert report["stages"]["reader_restart"]["match_count"] == 1
    assert report["stages"]["pinned_old_generation"]["match_count"] == 1
    assert "https://" not in json.dumps(report)
    assert "bench.test" not in json.dumps(report)
    assert (tmp_path / "bench-state").is_dir()


def test_benchmark_cleanup_stops_an_owned_process() -> None:
    process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"]
    )
    try:
        bench_snapshot._stop_process_tree(process)
        assert process.poll() is not None
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)


def test_stop_process_tree_accepts_a_bare_pid_without_signalling_the_caller() -> None:
    process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"]
    )
    try:
        load_test.stop_process_tree(process.pid)
        process.wait(timeout=10)
        assert process.poll() is not None
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)


def test_two_generation_fresh_state_example_publishes_both_pinned_snapshots(
    tmp_path: Path,
) -> None:
    from threat_provider.store import GenerationStore
    from tools.sync_feeds import sync_from_fixtures

    state = tmp_path / "empirical-state"
    demo = sync_from_fixtures("fixtures/feeds/demo", state)
    t2 = sync_from_fixtures(
        "fixtures/evaluation/empirical-feeds/t2", state
    )
    assert demo["snapshot_id"] == "snap-20261121T120000Z-01d6f6e9d9"
    assert t2["snapshot_id"] == "snap-20261122T120000Z-dfa182dbca"

    store = GenerationStore(state)
    retained = set(store.generation_ids())
    assert {demo["snapshot_id"], t2["snapshot_id"]} <= retained
    for snapshot_id in (demo["snapshot_id"], t2["snapshot_id"]):
        snapshot = store.open_snapshot(snapshot_id=str(snapshot_id))
        assert snapshot is not None
        snapshot.close()


def test_changed_t2_feed_text_changes_the_pinned_snapshot_identity(
    tmp_path: Path,
) -> None:
    from tools.sync_feeds import sync_from_fixtures

    fixture = tmp_path / "t2"
    shutil.copytree(
        Path("fixtures/evaluation/empirical-feeds/t2"), fixture
    )
    cert = fixture / "cert_domains.txt"
    original = cert.read_text(encoding="utf-8")
    cert.write_text(original + "changed-feed.test\n", encoding="utf-8")

    state = tmp_path / "state"
    sync_from_fixtures("fixtures/feeds/demo", state)
    changed = sync_from_fixtures(fixture, state)
    assert changed["snapshot_id"] != "snap-20261122T120000Z-dfa182dbca"
