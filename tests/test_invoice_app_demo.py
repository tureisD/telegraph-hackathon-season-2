"""Tests for the buyer-side invoice-app reference adapter.

No default test contacts the public network.  The mapping, failure and privacy
tests use :class:`httpx.MockTransport`.  The local integration tests publish the
deterministic demo generation, start the real FastAPI application in mode
``demo`` on a loopback Uvicorn listener and run the adapter against it.
"""

from __future__ import annotations

import contextlib
import json
import os
import socket
import threading
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from threat_provider import urls as urls_module
from threat_provider.api import create_app
from threat_provider.store import GenerationStore
from tools.invoice_app_demo import (
    AdapterError,
    final_action_for,
    main as invoice_main,
    public_case_id,
    public_finding_name,
    run_case,
)
from tools.sync_feeds import sync_from_fixtures

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS_DIR = REPO_ROOT / "fixtures" / "workflows"
DEMO_FIXTURES_DIR = REPO_ROOT / "fixtures" / "feeds" / "demo"
DEMO_SNAPSHOT_ID = "snap-20261121T120000Z-01d6f6e9d9"
FIXTURE_CLOCK = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)

TOP_LEVEL_ALLOWED = {
    "tool",
    "record_version",
    "case_id",
    "evidence_mode",
    "run_mode",
    "run_mode_label",
    "projection",
    "provider",
    "other_findings",
    "final_action",
    "archived",
    "changed_from_archived",
    "comparison",
}
PROVIDER_ALLOWED = {
    "status",
    "http_status",
    "verdict",
    "detections",
    "website_finding",
    "error",
}
COMPARISON_ALLOWED = {
    "provider",
    "other_findings",
    "final_action",
    "changed_from_archived",
}
PRIVACY_MARKER = "INVOICE-PRIVACY-MARKER-4a1c"
PROCESSOR_URL = "https://processor.test/pay"


def _case_data(name: str) -> dict[str, Any]:
    return json.loads((WORKFLOWS_DIR / name).read_text(encoding="utf-8"))


def _write_case(tmp_path: Path, filename: str, data: dict[str, Any]) -> Path:
    path = tmp_path / filename
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def _enum_transport(
    verdict: str = "Unknown",
    *,
    detections: int = 0,
    seen: list[tuple[str, str]] | None = None,
) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        url = body["url"]
        if seen is not None:
            seen.append((request.url.path, url))
        return httpx.Response(
            200,
            json={
                "url": url,
                "verdict": verdict,
                "detections": detections,
                "summary": "Synthetic Provider summary.",
            },
        )

    return httpx.MockTransport(handler)


def _enum_by_url(
    responses: dict[str, tuple[int, dict[str, Any]]],
    seen: list[tuple[str, str]] | None = None,
) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        url = body["url"]
        if seen is not None:
            seen.append((request.url.path, url))
        status_code, payload = responses[url]
        response_payload = dict(payload)
        response_payload.setdefault("url", url)
        return httpx.Response(status_code, json=response_payload)

    return httpx.MockTransport(handler)


def _enum_payload(
    verdict: str, detections: int = 0, url: str | None = None
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "verdict": verdict,
        "detections": detections,
        "summary": "Synthetic Provider summary.",
    }
    if url is not None:
        payload["url"] = url
    return payload


def _fixed_response_transport(
    status_code: int,
    payload: dict[str, Any] | None = None,
    *,
    content: bytes | None = None,
) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if content is not None:
            return httpx.Response(
                status_code, content=content, headers={"content-type": "application/json"}
            )
        return httpx.Response(status_code, json=payload)

    return httpx.MockTransport(handler)


# ---------------------------------------------------------------------------
# Hand-computed buyer rule
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("website_finding", "other_statuses", "expected"),
    [
        ("pass", [], "RELEASE"),
        ("pass", ["pass"], "RELEASE"),
        ("pass", ["pass", "pass"], "RELEASE"),
        ("fail", [], "HOLD"),
        ("fail", ["pass", "pass"], "HOLD"),
        ("pass", ["fail", "pass"], "HOLD"),
        ("fail", ["unanswered"], "HOLD"),
        ("fail", ["review"], "HOLD"),
        ("review", [], "REVIEW"),
        ("review", ["pass"], "REVIEW"),
        ("pass", ["review", "pass"], "REVIEW"),
        ("pass", ["unanswered", "pass"], "REVIEW"),
        ("unanswered", ["pass"], "REVIEW"),
        ("pass", ["pass", "unanswered"], "REVIEW"),
    ],
)
def test_buyer_rule_is_hand_computed(
    website_finding: str, other_statuses: list[str], expected: str
) -> None:
    other = [
        {"name": f"finding-{index}", "status": status}
        for index, status in enumerate(other_statuses)
    ]
    assert final_action_for(website_finding, other) == expected


def test_no_website_finding_never_becomes_an_action() -> None:
    assert final_action_for(None, [{"name": "x", "status": "pass"}]) is None


def test_public_identifiers_never_echo_free_text() -> None:
    raw_case_id = f"case-{PRIVACY_MARKER}"
    public_id = public_case_id(raw_case_id)

    assert public_id.startswith("case-")
    assert PRIVACY_MARKER not in public_id
    assert public_case_id("swapped") != "swapped"
    assert public_case_id("swapped") == public_case_id("swapped")
    assert public_finding_name(0) == "finding-1"
    assert PRIVACY_MARKER not in public_finding_name(0)


# ---------------------------------------------------------------------------
# Enum projection mapping
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("verdict", "finding", "detections", "action"),
    [
        ("Safe", "pass", 0, "RELEASE"),
        ("Malicious", "fail", 1, "HOLD"),
        ("Suspicious", "review", 0, "REVIEW"),
        ("Unknown", "review", 0, "REVIEW"),
    ],
)
def test_enum_verdict_maps_to_website_finding_and_action(
    verdict: str, finding: str, detections: int, action: str
) -> None:
    outcome = run_case(
        WORKFLOWS_DIR / "processor.json",
        "http://provider.test",
        transport=_enum_transport(verdict, detections=detections),
    )

    assert outcome.exit_code == 0
    record = outcome.record
    assert record["projection"] == "enum"
    assert record["provider"] == {
        "status": "answered",
        "http_status": 200,
        "verdict": verdict,
        "detections": detections,
        "website_finding": finding,
    }
    assert record["final_action"] == action
    assert record["changed_from_archived"] is (action != "RELEASE")


@pytest.mark.parametrize(
    "response_url",
    [
        PROCESSOR_URL,
        "https://PROCESSOR.TEST:443/pay",
    ],
)
def test_enum_response_url_accepts_exact_canonical_identity(
    response_url: str,
) -> None:
    outcome = run_case(
        WORKFLOWS_DIR / "processor.json",
        "http://provider.test",
        transport=_fixed_response_transport(
            200, _enum_payload("Safe", url=response_url)
        ),
    )

    assert outcome.exit_code == 0
    assert outcome.record["provider"]["status"] == "answered"
    assert outcome.record["provider"]["website_finding"] == "pass"
    assert outcome.record["final_action"] == "RELEASE"


@pytest.mark.parametrize(
    "response_url",
    [
        "https://processor.test/other",
        "https://other.test/pay",
        "https://processor.test/pay?invoice=2",
    ],
)
def test_enum_different_response_url_is_unanswered(response_url: str) -> None:
    outcome = run_case(
        WORKFLOWS_DIR / "processor.json",
        "http://provider.test",
        transport=_fixed_response_transport(
            200, _enum_payload("Safe", url=response_url)
        ),
    )

    assert outcome.exit_code == 2
    provider = outcome.record["provider"]
    assert set(provider) == PROVIDER_ALLOWED
    assert provider["status"] == "unbound_response"
    assert provider["error"] == "url_mismatch"
    assert provider["verdict"] is None
    assert provider["website_finding"] == "unanswered"
    assert outcome.record["final_action"] == "REVIEW"
    assert outcome.record["final_action"] != "RELEASE"


@pytest.mark.parametrize(
    ("payload", "expected_error"),
    [
        (
            {"verdict": "Safe", "detections": 0, "summary": "s"},
            "url_missing",
        ),
        (
            {"url": 123, "verdict": "Safe", "detections": 0, "summary": "s"},
            "url_invalid",
        ),
        (
            {"url": "", "verdict": "Safe", "detections": 0, "summary": "s"},
            "url_invalid",
        ),
        (
            {"url": None, "verdict": "Safe", "detections": 0, "summary": "s"},
            "url_invalid",
        ),
        (
            {
                "url": "not a url",
                "verdict": "Safe",
                "detections": 0,
                "summary": "s",
            },
            "url_unparseable",
        ),
        (
            {
                "url": "https://",
                "verdict": "Safe",
                "detections": 0,
                "summary": "s",
            },
            "url_unparseable",
        ),
    ],
)
def test_enum_missing_or_bad_response_url_is_unanswered(
    payload: dict[str, Any], expected_error: str
) -> None:
    outcome = run_case(
        WORKFLOWS_DIR / "processor.json",
        "http://provider.test",
        transport=_fixed_response_transport(200, payload),
    )

    assert outcome.exit_code == 2
    provider = outcome.record["provider"]
    assert set(provider) == PROVIDER_ALLOWED
    assert provider["status"] == "unbound_response"
    assert provider["error"] == expected_error
    assert provider["verdict"] is None
    assert provider["website_finding"] == "unanswered"
    assert outcome.record["final_action"] == "REVIEW"


def test_enum_response_url_query_must_match(tmp_path: Path) -> None:
    data = _case_data("processor.json")
    data["url"] = "https://processor.test/pay?invoice=1"
    case_path = _write_case(tmp_path, "query-case.json", data)

    for response_url, expected_action in [
        ("https://processor.test/pay?invoice=1", "RELEASE"),
        ("https://PROCESSOR.TEST:443/pay?invoice=1", "RELEASE"),
        ("https://processor.test/pay?invoice=2", "REVIEW"),
        ("https://processor.test/pay", "REVIEW"),
    ]:
        outcome = run_case(
            case_path,
            "http://provider.test",
            transport=_fixed_response_transport(
                200, _enum_payload("Safe", url=response_url)
            ),
        )
        assert outcome.record["final_action"] == expected_action
        if expected_action == "REVIEW":
            assert outcome.exit_code == 2
            assert outcome.record["provider"]["error"] == "url_mismatch"
            assert outcome.record["provider"]["website_finding"] == "unanswered"


def test_safe_sibling_response_never_releases() -> None:
    seen: list[tuple[str, str]] = []
    responses = {
        "https://shop.test/a": (
            200,
            _enum_payload("Safe", url="https://shop.test/b"),
        ),
        "https://shop.test/b": (
            200,
            _enum_payload("Unknown", url="https://shop.test/b"),
        ),
    }

    outcome = run_case(
        WORKFLOWS_DIR / "sibling.json",
        "http://provider.test",
        transport=_enum_by_url(responses, seen),
    )

    assert outcome.exit_code == 2
    primary = outcome.record["provider"]
    assert primary["status"] == "unbound_response"
    assert primary["error"] == "url_mismatch"
    assert primary["website_finding"] == "unanswered"
    assert outcome.record["final_action"] == "REVIEW"
    assert outcome.record["final_action"] != "RELEASE"
    assert outcome.record["comparison"]["final_action"] == "REVIEW"
    assert seen == [
        ("/v1/url-reputation", "https://shop.test/a"),
        ("/v1/url-reputation", "https://shop.test/b"),
    ]


@pytest.mark.parametrize(
    ("http_status", "provider_status", "error"),
    [
        (422, "invalid_input", "invalid_input"),
        (503, "unavailable", "service_unavailable"),
        (500, "unexpected_status", "unexpected_http_status"),
        (404, "unexpected_status", "unexpected_http_status"),
    ],
)
def test_enum_failure_status_maps_to_unanswered_not_release(
    http_status: int, provider_status: str, error: str
) -> None:
    outcome = run_case(
        WORKFLOWS_DIR / "processor.json",
        "http://provider.test",
        transport=_fixed_response_transport(
            http_status, {"error": "synthetic", "reason_codes": ["synthetic"]}
        ),
    )

    assert outcome.exit_code == 2
    provider = outcome.record["provider"]
    assert set(provider) == PROVIDER_ALLOWED
    assert provider["status"] == provider_status
    assert provider["http_status"] == http_status
    assert provider["verdict"] is None
    assert provider["detections"] is None
    assert provider["website_finding"] == "unanswered"
    assert provider["error"] == error
    assert outcome.record["final_action"] == "REVIEW"
    assert outcome.record["changed_from_archived"] is True


def test_enum_connection_error_maps_to_unanswered_without_exception_text() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection failed for secret-host.test", request=request)

    outcome = run_case(
        WORKFLOWS_DIR / "processor.json",
        "http://provider.test",
        transport=httpx.MockTransport(handler),
    )

    assert outcome.exit_code == 2
    provider = outcome.record["provider"]
    assert provider["status"] == "unreachable"
    assert provider["http_status"] is None
    assert provider["website_finding"] == "unanswered"
    assert provider["error"] == "request_error"
    assert outcome.record["final_action"] == "REVIEW"
    assert "secret-host.test" not in json.dumps(outcome.record)


@pytest.mark.parametrize(
    ("payload", "expected_error"),
    [
        (
            {"detections": 0, "url": PROCESSOR_URL, "summary": "s"},
            "missing_or_unknown_verdict",
        ),
        (
            {
                "verdict": "Probably",
                "detections": 0,
                "url": PROCESSOR_URL,
                "summary": "s",
            },
            "missing_or_unknown_verdict",
        ),
        (
            {"verdict": 1, "detections": 0, "url": PROCESSOR_URL, "summary": "s"},
            "missing_or_unknown_verdict",
        ),
        (
            {
                "verdict": "Safe",
                "detections": "0",
                "url": PROCESSOR_URL,
                "summary": "s",
            },
            "invalid_detections",
        ),
        (
            {
                "verdict": "Safe",
                "detections": False,
                "url": PROCESSOR_URL,
                "summary": "s",
            },
            "invalid_detections",
        ),
        (
            {
                "verdict": "Safe",
                "detections": -1,
                "url": PROCESSOR_URL,
                "summary": "s",
            },
            "invalid_detections",
        ),
        (
            {
                "verdict": "Safe",
                "detections": 1001,
                "url": PROCESSOR_URL,
                "summary": "s",
            },
            "invalid_detections",
        ),
        (
            {"verdict": "Safe", "detections": 0, "url": PROCESSOR_URL},
            "missing_summary",
        ),
        (
            {
                "verdict": "Safe",
                "detections": 0,
                "url": PROCESSOR_URL,
                "summary": "",
            },
            "missing_summary",
        ),
        (
            {"url": PROCESSOR_URL, "safe": True},
            "missing_or_unknown_verdict",
        ),
    ],
)
def test_enum_malformed_success_has_no_final_action(
    payload: dict[str, Any], expected_error: str
) -> None:
    outcome = run_case(
        WORKFLOWS_DIR / "processor.json",
        "http://provider.test",
        transport=_fixed_response_transport(200, payload),
    )

    assert outcome.exit_code == 3
    provider = outcome.record["provider"]
    assert provider["status"] == "malformed"
    assert provider["http_status"] == 200
    assert provider["website_finding"] is None
    assert provider["error"] == expected_error
    assert outcome.record["final_action"] is None
    assert outcome.record["changed_from_archived"] is None


def test_enum_non_json_success_is_malformed() -> None:
    outcome = run_case(
        WORKFLOWS_DIR / "processor.json",
        "http://provider.test",
        transport=_fixed_response_transport(200, content=b"{not json"),
    )

    assert outcome.exit_code == 3
    assert outcome.record["provider"]["status"] == "malformed"
    assert outcome.record["provider"]["error"] == "invalid_json_object"
    assert outcome.record["final_action"] is None


def test_enum_zero_detections_remains_present_and_typed() -> None:
    outcome = run_case(
        WORKFLOWS_DIR / "processor.json",
        "http://provider.test",
        transport=_enum_transport("Unknown", detections=0),
    )

    assert outcome.exit_code == 0
    detections = outcome.record["provider"]["detections"]
    assert detections == 0
    assert type(detections) is int


# ---------------------------------------------------------------------------
# Optional Boolean projection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("http_status", "payload", "provider_status", "finding", "action", "exit_code"),
    [
        (200, {"safe": True}, "answered", "pass", "RELEASE", 0),
        (200, {"safe": False}, "answered", "fail", "HOLD", 0),
        (409, {"error": "inconclusive", "reason_codes": []}, "inconclusive", "review", "REVIEW", 0),
        (422, {"error": "invalid_request"}, "invalid_input", "unanswered", "REVIEW", 2),
        (503, {"error": "service_unavailable"}, "unavailable", "unanswered", "REVIEW", 2),
    ],
)
def test_boolean_projection_mapping(
    http_status: int,
    payload: dict[str, Any],
    provider_status: str,
    finding: str,
    action: str,
    exit_code: int,
) -> None:
    outcome = run_case(
        WORKFLOWS_DIR / "processor.json",
        "http://provider.test",
        projection="boolean",
        transport=_fixed_response_transport(http_status, payload),
    )

    assert outcome.exit_code == exit_code
    record = outcome.record
    assert record["projection"] == "boolean"
    assert record["provider"]["status"] == provider_status
    assert record["provider"]["website_finding"] == finding
    assert record["provider"]["verdict"] is None
    assert record["provider"]["detections"] is None
    assert record["final_action"] == action


@pytest.mark.parametrize(
    ("payload", "expected_error"),
    [
        ({"safe": "true"}, "invalid_boolean_type"),
        ({"safe": 1}, "invalid_boolean_type"),
        ({"safe": 0}, "invalid_boolean_type"),
        ({"safe": None}, "invalid_boolean_type"),
        ({}, "invalid_boolean_shape"),
        ({"safe": True, "uncertain": True}, "invalid_boolean_shape"),
        (
            {"safe": True, "url": "https://shop.test/b"},
            "invalid_boolean_shape",
        ),
        ({"verdict": "Safe"}, "invalid_boolean_shape"),
    ],
)
def test_boolean_malformed_success_has_no_final_action(
    payload: dict[str, Any], expected_error: str
) -> None:
    outcome = run_case(
        WORKFLOWS_DIR / "processor.json",
        "http://provider.test",
        projection="boolean",
        transport=_fixed_response_transport(200, payload),
    )

    assert outcome.exit_code == 3
    assert outcome.record["provider"]["status"] == "malformed"
    assert outcome.record["provider"]["error"] == expected_error
    assert outcome.record["final_action"] is None


def test_boolean_wrong_type_is_malformed() -> None:
    outcome = run_case(
        WORKFLOWS_DIR / "processor.json",
        "http://provider.test",
        projection="boolean",
        transport=_fixed_response_transport(200, {"safe": "false"}),
    )

    assert outcome.exit_code == 3
    assert outcome.record["provider"]["error"] == "invalid_boolean_type"
    assert outcome.record["final_action"] is None


def test_boolean_connection_error_is_unanswered() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout", request=request)

    outcome = run_case(
        WORKFLOWS_DIR / "processor.json",
        "http://provider.test",
        projection="boolean",
        transport=httpx.MockTransport(handler),
    )

    assert outcome.exit_code == 2
    assert outcome.record["provider"]["status"] == "unreachable"
    assert outcome.record["final_action"] == "REVIEW"


# ---------------------------------------------------------------------------
# Other findings, sibling comparison and privacy
# ---------------------------------------------------------------------------


def test_other_findings_are_preserved_and_can_force_hold(tmp_path: Path) -> None:
    data = _case_data("processor.json")
    data["other_findings"][0]["status"] = "fail"
    data["archived_final_action"] = "HOLD"
    case_path = _write_case(tmp_path, "other-fail.json", data)

    outcome = run_case(
        case_path,
        "http://provider.test",
        transport=_enum_transport("Safe"),
    )

    assert outcome.record["provider"]["website_finding"] == "pass"
    assert outcome.record["final_action"] == "HOLD"
    assert outcome.record["other_findings"] == [
        {"name": "finding-1", "status": "fail"},
        {"name": "finding-2", "status": "pass"},
    ]
    assert outcome.record["changed_from_archived"] is False
    assert all(
        set(finding) == {"name", "status"}
        for finding in outcome.record["other_findings"]
    )

    restricted = run_case(
        case_path,
        "http://provider.test",
        transport=_enum_transport("Safe"),
        include_restricted=True,
    ).record
    assert [finding["name"] for finding in restricted["other_findings"]] == [
        "Approved payment processor",
        "Invoice FX",
    ]
    assert restricted["case_id_restricted"] == "processor"


def test_unanswered_other_finding_prevents_release_on_a_safe_website() -> None:
    outcome = run_case(
        WORKFLOWS_DIR / "swapped.json",
        "http://provider.test",
        transport=_enum_transport("Safe"),
    )

    assert outcome.record["provider"]["website_finding"] == "pass"
    assert outcome.record["final_action"] == "REVIEW"
    assert outcome.record["other_findings"] == [
        {"name": "finding-1", "status": "pass"},
        {"name": "finding-2", "status": "pass"},
        {"name": "finding-3", "status": "pass"},
        {"name": "finding-4", "status": "unanswered"},
    ]

    restricted = run_case(
        WORKFLOWS_DIR / "swapped.json",
        "http://provider.test",
        transport=_enum_transport("Safe"),
        include_restricted=True,
    ).record
    assert [finding["name"] for finding in restricted["other_findings"]] == [
        "Registry record",
        "Sanctions: company",
        "Invoice FX",
        "Adverse media",
    ]


@pytest.mark.parametrize(
    ("primary_verdict", "comparison_verdict", "primary_action", "comparison_action"),
    [
        ("Malicious", "Unknown", "HOLD", "REVIEW"),
        ("Unknown", "Malicious", "REVIEW", "HOLD"),
        ("Malicious", "Malicious", "HOLD", "HOLD"),
        ("Safe", "Safe", "RELEASE", "RELEASE"),
    ],
)
def test_sibling_runs_both_urls_with_identical_other_findings(
    primary_verdict: str,
    comparison_verdict: str,
    primary_action: str,
    comparison_action: str,
) -> None:
    seen: list[tuple[str, str]] = []
    responses = {
        "https://shop.test/a": (200, _enum_payload(primary_verdict)),
        "https://shop.test/b": (200, _enum_payload(comparison_verdict)),
    }

    outcome = run_case(
        WORKFLOWS_DIR / "sibling.json",
        "http://provider.test",
        transport=_enum_by_url(responses, seen),
    )

    assert outcome.exit_code == 0
    record = outcome.record
    assert record["provider"]["website_finding"] == {
        "HOLD": "fail",
        "REVIEW": "review",
        "RELEASE": "pass",
    }[primary_action]
    assert record["final_action"] == primary_action
    assert record["comparison"] is not None
    assert record["comparison"]["final_action"] == comparison_action
    assert record["comparison"]["provider"]["website_finding"] == {
        "HOLD": "fail",
        "REVIEW": "review",
        "RELEASE": "pass",
    }[comparison_action]
    assert record["comparison"]["other_findings"] == record["other_findings"]
    assert record["comparison"]["changed_from_archived"] is (
        comparison_action != "RELEASE"
    )
    assert seen == [
        ("/v1/url-reputation", "https://shop.test/a"),
        ("/v1/url-reputation", "https://shop.test/b"),
    ]
    assert "shop.test" not in json.dumps(record)


def _privacy_case(tmp_path: Path) -> Path:
    data = _case_data("sibling.json")
    data["url"] = f"https://shop.test/a?token={PRIVACY_MARKER}"
    data["comparison_url"] = f"https://shop.test/b?token={PRIVACY_MARKER}"
    data["notes"] = f"Synthetic privacy note {PRIVACY_MARKER}."
    data["provenance"] = f"Synthetic privacy provenance {PRIVACY_MARKER}."
    for finding in data["other_findings"]:
        finding["provenance"] = f"{finding['provenance']} {PRIVACY_MARKER}."
    return _write_case(tmp_path, "privacy-case.json", data)


def test_default_record_is_allowlisted(tmp_path: Path) -> None:
    case_path = _privacy_case(tmp_path)
    seen: list[tuple[str, str]] = []
    outcome = run_case(
        case_path,
        "http://provider.test",
        transport=_enum_by_url(
            {
                f"https://shop.test/a?token={PRIVACY_MARKER}": (
                    200,
                    _enum_payload("Unknown"),
                ),
                f"https://shop.test/b?token={PRIVACY_MARKER}": (
                    200,
                    _enum_payload("Unknown"),
                ),
            },
            seen,
        ),
    )

    record = outcome.record
    serialized = json.dumps(record)
    assert PRIVACY_MARKER not in serialized
    assert "https://" not in serialized
    assert "http://" not in serialized
    assert set(record) == TOP_LEVEL_ALLOWED
    assert set(record["provider"]) == PROVIDER_ALLOWED - {"error"}
    assert set(record["comparison"]) == COMPARISON_ALLOWED
    assert all(
        set(finding) == {"name", "status"}
        for finding in record["other_findings"]
    )
    assert "url" not in record
    assert "comparison_url" not in record
    assert "notes" not in record
    assert "provenance" not in record
    assert record["final_action"] == "REVIEW"
    assert record["comparison"]["final_action"] == "REVIEW"
    assert all(path == "/v1/url-reputation" for path, _ in seen)


def test_include_restricted_adds_urls_and_notes_only_on_request(
    tmp_path: Path,
) -> None:
    case_path = _privacy_case(tmp_path)
    responses = {
        f"https://shop.test/a?token={PRIVACY_MARKER}": (200, _enum_payload("Unknown")),
        f"https://shop.test/b?token={PRIVACY_MARKER}": (200, _enum_payload("Unknown")),
    }
    outcome = run_case(
        case_path,
        "http://provider.test",
        transport=_enum_by_url(responses),
        include_restricted=True,
    )

    record = outcome.record
    assert record["url"] == f"https://shop.test/a?token={PRIVACY_MARKER}"
    assert record["comparison_url"] == f"https://shop.test/b?token={PRIVACY_MARKER}"
    assert PRIVACY_MARKER in record["notes"]
    assert PRIVACY_MARKER in record["provenance"]
    assert any(
        "provenance" in finding for finding in record["other_findings"]
    )


def _unsafe_public_case(tmp_path: Path) -> tuple[Path, str]:
    data = _case_data("sibling.json")
    raw_case_id = f"case-https://private.test/{PRIVACY_MARKER}"
    data["case_id"] = raw_case_id
    data["url"] = f"https://shop.test/a?token={PRIVACY_MARKER}"
    data["comparison_url"] = f"https://shop.test/b?token={PRIVACY_MARKER}"
    data["notes"] = f"Synthetic privacy note {PRIVACY_MARKER}."
    data["provenance"] = f"Synthetic privacy provenance {PRIVACY_MARKER}."
    data["other_findings"][0]["name"] = (
        f"Supplier https://private.test/{PRIVACY_MARKER}"
    )
    data["other_findings"][0]["provenance"] = (
        f"{data['other_findings'][0]['provenance']} {PRIVACY_MARKER}."
    )
    return _write_case(tmp_path, "unsafe-public-case.json", data), raw_case_id


def test_default_record_uses_safe_case_id_and_finding_categories(
    tmp_path: Path,
) -> None:
    case_path, raw_case_id = _unsafe_public_case(tmp_path)
    responses = {
        f"https://shop.test/a?token={PRIVACY_MARKER}": (200, _enum_payload("Unknown")),
        f"https://shop.test/b?token={PRIVACY_MARKER}": (200, _enum_payload("Unknown")),
    }

    outcome = run_case(
        case_path,
        "http://provider.test",
        transport=_enum_by_url(responses),
    )

    record = outcome.record
    serialized = json.dumps(record)
    assert PRIVACY_MARKER not in serialized
    assert "https://" not in serialized
    assert record["case_id"] != raw_case_id
    assert record["case_id"].startswith("case-")
    assert "private.test" not in record["case_id"]
    assert record["other_findings"][0] == {"name": "finding-1", "status": "pass"}
    assert record["other_findings"][1] == {"name": "finding-2", "status": "pass"}
    assert record["final_action"] == "REVIEW"

    restricted = run_case(
        case_path,
        "http://provider.test",
        transport=_enum_by_url(responses),
        include_restricted=True,
    ).record
    assert restricted["case_id_restricted"] == raw_case_id
    assert PRIVACY_MARKER in restricted["other_findings"][0]["name"]
    assert PRIVACY_MARKER in restricted["other_findings"][0]["provenance"]
    assert PRIVACY_MARKER in restricted["url"]
    assert PRIVACY_MARKER in restricted["notes"]
    assert PRIVACY_MARKER in restricted["provenance"]


def test_cli_marker_privacy_across_human_json_and_file(
    demo_base_url: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    case_path, _ = _unsafe_public_case(tmp_path)
    before = case_path.read_bytes()
    common = ["--case", str(case_path), "--base-url", demo_base_url]

    assert invoice_main(common) == 0
    human = capsys.readouterr()
    assert PRIVACY_MARKER not in human.out + human.err
    assert "case: case-" in human.out
    assert "finding-1: pass" in human.out
    assert "https://" not in human.out

    assert invoice_main([*common, "--json"]) == 0
    json_output = capsys.readouterr()
    assert PRIVACY_MARKER not in json_output.out + json_output.err
    parsed = json.loads(json_output.out)
    assert parsed["case_id"].startswith("case-")
    assert parsed["other_findings"][0]["name"] == "finding-1"

    out_path = tmp_path / "public-record.json"
    assert invoice_main([*common, "--json", "--out", str(out_path)]) == 0
    file_output = capsys.readouterr()
    assert PRIVACY_MARKER not in file_output.out + file_output.err
    text = out_path.read_text(encoding="utf-8")
    assert PRIVACY_MARKER not in text
    assert "https://" not in text
    assert case_path.read_bytes() == before


def test_cli_include_restricted_reveals_raw_identifiers_only_then(
    demo_base_url: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    case_path, raw_case_id = _unsafe_public_case(tmp_path)

    assert invoice_main(
        [
            "--case",
            str(case_path),
            "--base-url",
            demo_base_url,
            "--json",
            "--include-restricted",
        ]
    ) == 0
    captured = capsys.readouterr()
    assert "warning: --include-restricted" in captured.err
    assert PRIVACY_MARKER in captured.out
    assert raw_case_id in captured.out


def test_mock_transport_makes_no_network_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Warm the bundled suffix-list extractor before disabling sockets.
    urls_module.parse_url("https://processor.test/pay")

    def blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network access attempted during the adapter run")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)

    outcome = run_case(
        WORKFLOWS_DIR / "processor.json",
        "http://provider.test",
        transport=_enum_transport("Unknown"),
    )

    assert outcome.exit_code == 0
    assert outcome.record["final_action"] == "REVIEW"


@pytest.mark.parametrize(
    "base_url",
    [
        "",
        "provider.test",
        "ftp://provider.test",
        "http://user:secret@provider.test",
        "http://provider.test?token=secret",
        "http://provider.test#fragment",
        "http://provider test",
        " http://provider.test",
    ],
)
def test_invalid_base_url_is_an_input_error(base_url: str) -> None:
    with pytest.raises(AdapterError):
        run_case(
            WORKFLOWS_DIR / "processor.json",
            base_url,
            transport=_enum_transport("Unknown"),
        )


# ---------------------------------------------------------------------------
# CLI behavior
# ---------------------------------------------------------------------------


def test_cli_invalid_base_url_exits_2_without_echoing_credentials(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = invoice_main(
        [
            "--case",
            str(WORKFLOWS_DIR / "processor.json"),
            "--base-url",
            "http://user:secret@provider.test",
        ]
    )

    captured = capsys.readouterr()
    assert code == 2
    assert "adapter_error" in captured.err
    assert "secret" not in captured.err


def test_cli_missing_case_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = invoice_main(
        [
            "--case",
            str(tmp_path / "missing.json"),
            "--base-url",
            "http://provider.test",
        ]
    )

    captured = capsys.readouterr()
    assert code == 2
    assert "adapter_error" in captured.err


def _case_copy(tmp_path: Path) -> Path:
    return _write_case(tmp_path, "protected-case.json", _case_data("swapped.json"))


def _assert_out_rejected(
    case_path: Path,
    out_path: Path,
    capsys: pytest.CaptureFixture[str],
    expected_reason: str,
) -> None:
    before = case_path.read_bytes()
    code = invoice_main(
        [
            "--case",
            str(case_path),
            "--base-url",
            "http://127.0.0.1:9",
            "--timeout",
            "1",
            "--out",
            str(out_path),
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert "output path rejected" in captured.err
    assert expected_reason in captured.err
    # The output guard runs before any Provider request.
    assert "request_error" not in captured.err
    assert case_path.read_bytes() == before


def test_out_path_case_file_is_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case_path = _case_copy(tmp_path)
    _assert_out_rejected(
        case_path, case_path, capsys, "output_input_collision"
    )


def test_out_path_case_ancestor_directory_is_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case_path = _case_copy(tmp_path)
    _assert_out_rejected(
        case_path, case_path.parent, capsys, "output_is_directory"
    )


def test_out_path_case_alias_is_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case_path = _case_copy(tmp_path)
    sub = tmp_path / "sub"
    sub.mkdir()
    alias = sub / ".." / case_path.name
    _assert_out_rejected(
        case_path, alias, capsys, "output_input_collision"
    )


def test_out_path_hardlink_alias_is_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case_path = _case_copy(tmp_path)
    alias = tmp_path / "hardlink-alias.json"
    try:
        os.link(case_path, alias)
    except OSError:
        pytest.skip("hardlinks are not available on this filesystem")
    _assert_out_rejected(
        case_path, alias, capsys, "output_input_collision"
    )


def test_out_path_symlink_alias_is_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case_path = _case_copy(tmp_path)
    alias = tmp_path / "symlink-alias.json"
    try:
        alias.symlink_to(case_path)
    except OSError:
        pytest.skip("symlinks are not available for this user")
    _assert_out_rejected(
        case_path, alias, capsys, "output_input_collision"
    )


@pytest.mark.skipif(os.name != "nt", reason="case-insensitive filesystem only")
def test_out_path_case_insensitive_alias_is_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case_path = _case_copy(tmp_path)
    alias = Path(str(case_path).upper())
    _assert_out_rejected(
        case_path, alias, capsys, "output_input_collision"
    )


# ---------------------------------------------------------------------------
# Real local demo app (mode=demo) over loopback HTTP
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def _run_server(app: FastAPI) -> Iterator[str]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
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


@pytest.fixture(scope="session")
def demo_state_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    state_dir = tmp_path_factory.mktemp("invoice-demo-state")
    summary = sync_from_fixtures(DEMO_FIXTURES_DIR, state_dir)
    assert summary["snapshot_id"] == DEMO_SNAPSHOT_ID
    return state_dir


@pytest.fixture(scope="session")
def demo_base_url(demo_state_dir: Path) -> Iterator[str]:
    clock = lambda: FIXTURE_CLOCK  # noqa: E731 - a frozen test clock
    app = create_app(
        store=GenerationStore(demo_state_dir, clock=clock),
        mode="demo",
        clock=clock,
        pinned_clock=True,
    )
    with _run_server(app) as base_url:
        yield base_url


@pytest.mark.parametrize(
    ("name", "expected_action"),
    [
        ("swapped.json", "HOLD"),
        ("genuine.json", "REVIEW"),
        ("historical-swapped.json", "REVIEW"),
        ("processor.json", "REVIEW"),
        ("unknown.json", "REVIEW"),
    ],
)
def test_local_demo_enum_actions(
    demo_base_url: str, name: str, expected_action: str
) -> None:
    fixture = _case_data(name)
    outcome = run_case(WORKFLOWS_DIR / name, demo_base_url)

    record = outcome.record
    assert outcome.exit_code == 0
    assert record["tool"] == "tools.invoice_app_demo"
    assert record["run_mode"] == "local_reference_adapter"
    assert "not independent buyer evidence" in record["run_mode_label"]
    assert record["evidence_mode"] == fixture["evidence_mode"]
    assert record["provider"]["status"] == "answered"
    assert record["final_action"] == expected_action
    serialized = json.dumps(record)
    assert "https://" not in serialized
    assert "http://" not in serialized
    assert "siemens" not in serialized.lower()
    assert "checkout.test" not in serialized


def test_local_demo_swapped_hit_has_detection(demo_base_url: str) -> None:
    outcome = run_case(WORKFLOWS_DIR / "swapped.json", demo_base_url)

    assert outcome.record["provider"]["verdict"] == "Malicious"
    assert outcome.record["provider"]["detections"] == 1
    assert outcome.record["provider"]["website_finding"] == "fail"
    assert outcome.record["final_action"] == "HOLD"


def test_local_demo_sibling_hit_and_miss(demo_base_url: str) -> None:
    outcome = run_case(WORKFLOWS_DIR / "sibling.json", demo_base_url)

    assert outcome.exit_code == 0
    assert outcome.record["provider"]["verdict"] == "Malicious"
    assert outcome.record["final_action"] == "HOLD"
    comparison = outcome.record["comparison"]
    assert comparison is not None
    assert comparison["provider"]["verdict"] == "Unknown"
    assert comparison["final_action"] == "REVIEW"
    assert comparison["other_findings"] == outcome.record["other_findings"]


@pytest.mark.parametrize(
    ("name", "provider_status", "finding", "action", "exit_code"),
    [
        ("swapped.json", "answered", "fail", "HOLD", 0),
        ("genuine.json", "inconclusive", "review", "REVIEW", 0),
    ],
)
def test_local_demo_boolean_projection(
    demo_base_url: str,
    name: str,
    provider_status: str,
    finding: str,
    action: str,
    exit_code: int,
) -> None:
    outcome = run_case(
        WORKFLOWS_DIR / name,
        demo_base_url,
        projection="boolean",
    )

    assert outcome.exit_code == exit_code
    assert outcome.record["provider"]["status"] == provider_status
    assert outcome.record["provider"]["website_finding"] == finding
    assert outcome.record["final_action"] == action


def test_local_demo_cli_human_and_json(
    demo_base_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    common = [
        "--case",
        str(WORKFLOWS_DIR / "swapped.json"),
        "--base-url",
        demo_base_url,
    ]

    assert invoice_main(common) == 0
    human = capsys.readouterr()
    assert "case: case-" in human.out
    assert "finding-1: pass" in human.out
    assert "final_action: HOLD" in human.out
    assert "https://" not in human.out
    assert "http://" not in human.out

    assert invoice_main([*common, "--json"]) == 0
    captured = capsys.readouterr()
    record = json.loads(captured.out)
    assert record["final_action"] == "HOLD"
    assert "https://" not in captured.out


def test_local_demo_cli_boolean(demo_base_url: str, capsys: pytest.CaptureFixture[str]) -> None:
    code = invoice_main(
        [
            "--case",
            str(WORKFLOWS_DIR / "swapped.json"),
            "--base-url",
            demo_base_url,
            "--projection",
            "boolean",
            "--json",
        ]
    )

    captured = capsys.readouterr()
    assert code == 0
    record = json.loads(captured.out)
    assert record["provider"]["website_finding"] == "fail"
    assert record["final_action"] == "HOLD"


def test_local_demo_cli_out_file_is_allowlisted(
    demo_base_url: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_path = tmp_path / "invoice-record.json"
    code = invoice_main(
        [
            "--case",
            str(WORKFLOWS_DIR / "sibling.json"),
            "--base-url",
            demo_base_url,
            "--json",
            "--out",
            str(out_path),
        ]
    )

    capsys.readouterr()
    assert code == 0
    written = json.loads(out_path.read_text(encoding="utf-8"))
    assert set(written) == TOP_LEVEL_ALLOWED
    assert written["final_action"] == "HOLD"
    assert written["comparison"]["final_action"] == "REVIEW"
    assert "shop.test" not in out_path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# CLI exit code plumbing with a local fake Provider
# ---------------------------------------------------------------------------


def _fake_provider_app(
    *, status_code: int, payload: dict[str, Any] | None = None
) -> FastAPI:
    app = FastAPI()

    @app.post("/v1/url-reputation")
    async def url_reputation(request: Request) -> JSONResponse:
        return JSONResponse(status_code=status_code, content=payload or {})

    @app.post("/v1/url-verdict")
    async def url_verdict(request: Request) -> JSONResponse:
        return JSONResponse(status_code=status_code, content=payload or {})

    return app


@pytest.mark.parametrize(
    ("status_code", "payload", "expected_code", "expected_action"),
    [
        (503, {"error": "service_unavailable"}, 2, "REVIEW"),
        (422, {"error": "invalid_request"}, 2, "REVIEW"),
        (
            200,
            {
                "url": PROCESSOR_URL,
                "verdict": "Definitely",
                "detections": 0,
                "summary": "Synthetic.",
            },
            3,
            None,
        ),
    ],
)
def test_cli_exit_codes_for_provider_failures(
    status_code: int,
    payload: dict[str, Any],
    expected_code: int,
    expected_action: str | None,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with _run_server(_fake_provider_app(status_code=status_code, payload=payload)) as base:
        code = invoice_main(
            [
                "--case",
                str(WORKFLOWS_DIR / "processor.json"),
                "--base-url",
                base,
                "--json",
            ]
        )

    captured = capsys.readouterr()
    assert code == expected_code
    record = json.loads(captured.out)
    assert record["final_action"] == expected_action
    if expected_action is None:
        assert record["provider"]["status"] == "malformed"
    else:
        assert record["provider"]["website_finding"] == "unanswered"


@pytest.mark.parametrize(
    ("case_name", "payload", "expected_code", "expected_action", "expected_error"),
    [
        (
            "processor.json",
            {
                "url": PROCESSOR_URL,
                "verdict": "Safe",
                "detections": 0,
                "summary": "Synthetic exact echo.",
            },
            0,
            "RELEASE",
            None,
        ),
        (
            "sibling.json",
            {
                "url": "https://shop.test/b",
                "verdict": "Safe",
                "detections": 0,
                "summary": "Synthetic sibling echo.",
            },
            2,
            "REVIEW",
            "url_mismatch",
        ),
    ],
)
def test_cli_safe_response_binding_never_releases_a_sibling_echo(
    case_name: str,
    payload: dict[str, Any],
    expected_code: int,
    expected_action: str,
    expected_error: str | None,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with _run_server(_fake_provider_app(status_code=200, payload=payload)) as base:
        code = invoice_main(
            [
                "--case",
                str(WORKFLOWS_DIR / case_name),
                "--base-url",
                base,
                "--json",
            ]
        )

    captured = capsys.readouterr()
    assert code == expected_code
    record = json.loads(captured.out)
    assert record["final_action"] == expected_action
    if expected_error is None:
        assert record["provider"]["status"] == "answered"
        assert record["provider"]["website_finding"] == "pass"
    else:
        assert record["provider"]["status"] == "unbound_response"
        assert record["provider"]["error"] == expected_error
        assert record["provider"]["website_finding"] == "unanswered"
        assert record["final_action"] != "RELEASE"


def test_cli_503_does_not_invent_a_boolean(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with _run_server(
        _fake_provider_app(status_code=503, payload={"error": "service_unavailable"})
    ) as base:
        code = invoice_main(
            [
                "--case",
                str(WORKFLOWS_DIR / "processor.json"),
                "--base-url",
                base,
                "--projection",
                "boolean",
                "--json",
            ]
        )

    captured = capsys.readouterr()
    assert code == 2
    record = json.loads(captured.out)
    assert record["provider"]["website_finding"] == "unanswered"
    assert record["provider"]["verdict"] is None
    assert record["final_action"] == "REVIEW"


def test_cli_include_restricted_warns_and_only_then_adds_urls(
    demo_base_url: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case_path = _privacy_case(tmp_path)
    common = ["--case", str(case_path), "--base-url", demo_base_url]

    assert invoice_main([*common, "--json"]) == 0
    default = capsys.readouterr()
    assert PRIVACY_MARKER not in default.out
    assert PRIVACY_MARKER not in default.err
    assert "warning: --include-restricted" not in default.err

    assert invoice_main([*common, "--json", "--include-restricted"]) == 0
    restricted = capsys.readouterr()
    assert PRIVACY_MARKER in restricted.out
    assert "warning: --include-restricted" in restricted.err
