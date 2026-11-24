"""W01 contract tests: app lifecycle surface and captured child schemas."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from threat_provider.api import ReadinessReport, SourceHealth, create_app
from threat_provider.intents import (
    BOOLEAN_INTENT,
    ENUM_INTENT,
    ENUM_VERDICTS,
    ContractError,
    load_capture,
    parse_capture,
    verify_boolean_intent,
    verify_enum_intent,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PROTOCOL_DIR = REPO_ROOT / "fixtures" / "protocol"
BOOLEAN_FIXTURE = PROTOCOL_DIR / "url_scan_verdict.json"
ENUM_FIXTURE = PROTOCOL_DIR / "url_safe_general.json"


class FakeStore:
    def __init__(self, report: ReadinessReport) -> None:
        self._report = report

    def readiness(self) -> ReadinessReport:
        return self._report


def client_for(**kwargs: Any) -> TestClient:
    return TestClient(create_app(**kwargs))


def capture_dict(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def parse_mutated(path: Path, mutate: Any) -> Any:
    data = capture_dict(path)
    mutate(data)
    return parse_capture(data)


def test_healthz_returns_exact_ok() -> None:
    response = client_for().get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_readyz_is_not_ready_with_no_store() -> None:
    response = client_for().get("/readyz")
    body = response.json()

    assert response.status_code == 503
    assert body["status"] == "not_ready"
    assert body["snapshot_id"] is None
    assert body["policy_id"] is None
    assert body["sources"] == []
    assert "no_store" in body["reasons"]
    assert "url" not in body


def test_readyz_is_ready_with_fresh_store_and_policy() -> None:
    report = ReadinessReport(
        snapshot_id="snap-demo-1",
        sources=(SourceHealth(source_id="demo", status="fresh", age_seconds=60),),
    )
    response = client_for(store=FakeStore(report), policy_id="baseline-1").get("/readyz")
    body = response.json()

    assert response.status_code == 200
    assert body["status"] == "ready"
    assert body["snapshot_id"] == "snap-demo-1"
    assert body["policy_id"] == "baseline-1"
    assert body["degraded"] is False
    assert body["sources"] == [
        {"source_id": "demo", "status": "fresh", "required": True, "age_seconds": 60}
    ]
    assert body["reasons"] == []


def test_readyz_reports_degraded_when_a_required_source_is_stale() -> None:
    report = ReadinessReport(
        snapshot_id="snap-demo-1",
        policy_id="baseline-1",
        sources=(
            SourceHealth(source_id="cert", status="fresh", age_seconds=30),
            SourceHealth(source_id="phishtank", status="stale", age_seconds=20_000),
        ),
    )
    response = client_for(store=FakeStore(report)).get("/readyz")
    body = response.json()

    assert response.status_code == 200
    assert body["status"] == "ready"
    assert body["degraded"] is True
    assert {source["source_id"]: source["status"] for source in body["sources"]} == {
        "cert": "fresh",
        "phishtank": "stale",
    }


def test_readyz_rejects_a_generation_without_any_usable_required_source() -> None:
    report = ReadinessReport(
        snapshot_id="snap-demo-1",
        policy_id="baseline-1",
        sources=(
            SourceHealth(source_id="cert", status="stale", age_seconds=2_000),
            SourceHealth(source_id="phishtank", status="error", age_seconds=None),
        ),
    )
    response = client_for(store=FakeStore(report)).get("/readyz")
    body = response.json()

    assert response.status_code == 503
    assert body["status"] == "not_ready"
    assert "no_usable_required_source" in body["reasons"]


def test_live_boolean_capture_verifies() -> None:
    capture = load_capture(BOOLEAN_FIXTURE)

    assert capture.intent_id == BOOLEAN_INTENT
    assert capture.capture_mode == "live"
    assert capture.source_url.startswith("https://devnode.telegraphprotocol.com/")
    datetime.fromisoformat(capture.retrieved_at.replace("Z", "+00:00"))
    verify_boolean_intent(capture, require_live=True)


def test_live_enum_capture_verifies() -> None:
    capture = load_capture(ENUM_FIXTURE)

    assert capture.intent_id == ENUM_INTENT
    assert capture.capture_mode == "live"
    assert capture.request_max_bytes == 256
    assert capture.response_fields[1].allowed == ENUM_VERDICTS
    verify_enum_intent(capture, require_live=True)


def test_projection_keeps_only_public_contract_metadata() -> None:
    expected_top_level = {
        "intent_id",
        "source_url",
        "retrieved_at",
        "capture_mode",
        "lifecycle",
        "contract_version",
        "request",
        "response",
        "onchain",
    }
    for path in (BOOLEAN_FIXTURE, ENUM_FIXTURE):
        assert set(capture_dict(path)) == expected_top_level


@pytest.mark.parametrize(
    ("fixture", "mutate", "message"),
    [
        (
            BOOLEAN_FIXTURE,
            lambda data: data["request"]["params"][0].update(name="link"),
            "request parameter 'url'",
        ),
        (
            BOOLEAN_FIXTURE,
            lambda data: data["request"]["params"][0].update(required=False),
            "required string",
        ),
        (
            BOOLEAN_FIXTURE,
            lambda data: data["response"]["fields"][0].update(type="string"),
            "type 'bool'",
        ),
        (
            BOOLEAN_FIXTURE,
            lambda data: data["response"]["fields"][0].update(name="is_safe"),
            "Boolean response fields",
        ),
        (
            ENUM_FIXTURE,
            lambda data: data["response"]["fields"][1]["allowed"].__setitem__(2, "malicious"),
            "verdict enum",
        ),
        (
            ENUM_FIXTURE,
            lambda data: data["response"]["fields"][1]["allowed"].remove("Unknown"),
            "verdict enum",
        ),
        (
            ENUM_FIXTURE,
            lambda data: data["response"]["fields"][2].update(range=[0, 500]),
            "detections",
        ),
        (
            ENUM_FIXTURE,
            lambda data: data["response"]["fields"][2].update(decimals=1),
            "zero decimals",
        ),
        (
            ENUM_FIXTURE,
            lambda data: data["request"]["params"][0].update(max_bytes=None),
            "byte limit",
        ),
    ],
)
def test_contract_drift_fails_verification(fixture: Path, mutate: Any, message: str) -> None:
    capture = parse_mutated(fixture, mutate)

    with pytest.raises(ContractError, match=message):
        if fixture == BOOLEAN_FIXTURE:
            verify_boolean_intent(capture)
        else:
            verify_enum_intent(capture)


def test_boolean_and_enum_verifiers_reject_the_other_intent() -> None:
    boolean = load_capture(BOOLEAN_FIXTURE)
    enum = load_capture(ENUM_FIXTURE)

    with pytest.raises(ContractError, match="expected intent"):
        verify_enum_intent(boolean)
    with pytest.raises(ContractError, match="expected intent"):
        verify_boolean_intent(enum)


def test_json_boolean_is_not_read_as_an_integer_bounds_value() -> None:
    with pytest.raises(ContractError, match="range bounds must be numbers"):
        parse_mutated(
            ENUM_FIXTURE,
            lambda data: data["response"]["fields"][2].update(range=[True, 1000]),
        )
