"""Offline tests for the buyer-side enum integration layer.

No default test contacts the public network.  The Provider is either a fake
:class:`httpx.MockTransport` or an in-process ASGI bridge to the real FastAPI
application in ``mode=demo``.  The submitted URLs are synthetic reserved
``.test`` hosts.

The response-URL binding itself belongs to APP-1's reference adapter.  These
tests exercise its public result through the integration layer, including the
unbound sibling-path answer that must never become RELEASE.
"""

from __future__ import annotations

import json
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import httpx
import pytest
from fastapi.testclient import TestClient

import tools.buyer_enum_integration as integration
from threat_provider import urls as urls_module
from threat_provider.api import create_app
from threat_provider.store import GenerationStore
from tools.buyer_enum_integration import (
    BINDING_EXACT,
    BINDING_MALFORMED,
    BINDING_MISMATCH,
    BINDING_NOT_ANSWERED,
    INTEGRATION_MODE,
    INTEGRATION_MODE_LABEL,
    IntegrationError,
    app_decision_from_adapter,
    integrate_case,
    main as integration_main,
    print_record,
)
from tools.invoice_app_demo import AdapterOutcome, public_case_id, run_case
from tools.sync_feeds import sync_from_fixtures

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = REPO_ROOT / "fixtures" / "buyer_enum"
WORKFLOWS_DIR = REPO_ROOT / "fixtures" / "workflows"
DEMO_FIXTURES_DIR = REPO_ROOT / "fixtures" / "feeds" / "demo"
DEMO_SNAPSHOT_ID = "snap-20261121T120000Z-01d6f6e9d9"
FIXTURE_CLOCK = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)

TOP_LEVEL_ALLOWED = {
    "tool",
    "record_version",
    "integration_mode",
    "integration_mode_label",
    "case_id",
    "evidence_mode",
    "projection",
    "answer_binding",
    "provider",
    "website_finding",
    "other_findings",
    "final_action",
    "decision_basis",
    "comparison",
}
SIDE_ALLOWED = {
    "answer_binding",
    "provider",
    "website_finding",
    "other_findings",
    "final_action",
    "decision_basis",
}
PROVIDER_ALLOWED = {
    "status",
    "http_status",
    "verdict",
    "website_finding",
    "error",
}

URL_MARKER = "BUYER-ENUM-URL-MARKER-7c2e"
NOTES_MARKER = "BUYER-ENUM-NOTES-MARKER-9b13"
PROVENANCE_MARKER = "BUYER-ENUM-PROVENANCE-MARKER-2a44"
FINDING_MARKER = "BUYER-ENUM-FINDING-MARKER-5d91"
SUMMARY_MARKER = "BUYER-ENUM-SUMMARY-MARKER-1e77"
CAMPAIGN_MARKER = "BUYER-ENUM-CAMPAIGN-MARKER-3f08"
GROUP_MARKER = "BUYER-ENUM-GROUP-MARKER-6a55"
IDENTITY_MARKER = "APP2-PRIVATE-IDENTITY-MARKER-4e71"


def _case_data(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def _enum_payload(
    verdict: str,
    *,
    url: str,
    detections: int = 0,
    summary: str = "Synthetic Provider summary.",
) -> dict[str, Any]:
    return {
        "url": url,
        "verdict": verdict,
        "detections": detections,
        "summary": summary,
    }


def _enum_transport(
    *,
    verdict: str = "Unknown",
    responses: dict[str, tuple[int, dict[str, Any]]] | None = None,
    detections: int = 0,
    echo: str | None = None,
    echo_map: dict[str, str] | None = None,
    summary: str = "Synthetic Provider summary.",
    seen: list[str] | None = None,
) -> httpx.MockTransport:
    """A fake enum Provider; by default it echoes the submitted URL."""

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        url = body["url"]
        if seen is not None:
            seen.append(url)
        if responses is not None and url in responses:
            status_code, payload = responses[url]
            return httpx.Response(status_code, json=payload)
        echoed = (echo_map or {}).get(url)
        if echoed is None:
            echoed = url if echo is None else echo
        return httpx.Response(
            200,
            json=_enum_payload(
                verdict,
                url=echoed,
                detections=detections,
                summary=summary,
            ),
        )

    return httpx.MockTransport(handler)


def _fixed_transport(
    status_code: int, payload: dict[str, Any] | None = None
) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, json=payload or {})

    return httpx.MockTransport(handler)


def _malformed_transport(
    payload_for: Any,
    *,
    content: bytes | None = None,
) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if content is not None:
            return httpx.Response(
                200,
                content=content,
                headers={"content-type": "application/json"},
            )
        body = json.loads(request.content)
        return httpx.Response(200, json=payload_for(body["url"]))

    return httpx.MockTransport(handler)


def _adapter_record(**overrides: Any) -> dict[str, Any]:
    """A plausible sanitized reference-adapter record for pure-layer tests."""

    record: dict[str, Any] = {
        "tool": "tools.invoice_app_demo",
        "record_version": 1,
        "case_id": "case-0123456789ab",
        "evidence_mode": "synthetic",
        "run_mode": "local_reference_adapter",
        "run_mode_label": "local reference adapter; not independent buyer evidence",
        "projection": "enum",
        "provider": {
            "status": "answered",
            "http_status": 200,
            "verdict": "Safe",
            "detections": 0,
            "website_finding": "pass",
        },
        "other_findings": [
            {"name": "finding-1", "status": "pass"},
            {"name": "finding-2", "status": "pass"},
        ],
        "final_action": "RELEASE",
        "archived": {"website_finding": "safe", "final_action": "RELEASE"},
        "changed_from_archived": False,
        "comparison": None,
    }
    record.update(overrides)
    return record


def _boolean_adapter_record(safe: bool) -> dict[str, Any]:
    """Return the real adapter record for the Boolean route."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"safe": safe})

    outcome = run_case(
        FIXTURES_DIR / "genuine-processor.json",
        "http://provider.test",
        projection="boolean",
        transport=httpx.MockTransport(handler),
    )
    return outcome.record


# ---------------------------------------------------------------------------
# Exact hit, genuine processor and sibling binding
# ---------------------------------------------------------------------------


def test_exact_hit_malicious_holds_and_keeps_other_findings() -> None:
    outcome = integrate_case(
        FIXTURES_DIR / "exact-hit.json",
        "http://provider.test",
        transport=_enum_transport(verdict="Malicious", detections=1),
    )

    assert outcome.exit_code == 0
    record = outcome.record
    assert record["case_id"] == public_case_id("buyer-enum-exact-hit")
    assert record["case_id"].startswith("case-")
    assert record["evidence_mode"] == "synthetic"
    assert record["integration_mode"] == INTEGRATION_MODE
    assert record["answer_binding"] == BINDING_EXACT
    assert record["provider"] == {
        "status": "answered",
        "http_status": 200,
        "verdict": "Malicious",
        "website_finding": "fail",
    }
    assert record["website_finding"] == "fail"
    assert record["final_action"] == "HOLD"
    assert record["decision_basis"] == "provider_answer"
    assert [finding["status"] for finding in record["other_findings"]] == [
        "pass",
        "pass",
    ]
    assert [finding["name"] for finding in record["other_findings"]] == [
        "finding-1",
        "finding-2",
    ]


def test_bound_genuine_processor_safe_releases() -> None:
    outcome = integrate_case(
        FIXTURES_DIR / "genuine-processor.json",
        "http://provider.test",
        transport=_enum_transport(verdict="Safe"),
    )

    assert outcome.exit_code == 0
    assert outcome.record["answer_binding"] == BINDING_EXACT
    assert outcome.record["provider"]["verdict"] == "Safe"
    assert outcome.record["website_finding"] == "pass"
    assert outcome.record["final_action"] == "RELEASE"
    assert all(
        finding["status"] == "pass"
        for finding in outcome.record["other_findings"]
    )


def test_genuine_processor_safe_with_a_wrong_echo_reviews() -> None:
    outcome = integrate_case(
        FIXTURES_DIR / "genuine-processor.json",
        "http://provider.test",
        transport=_enum_transport(
            verdict="Safe",
            echo="https://payments-gateway.test/checkout/other",
        ),
    )

    assert outcome.exit_code == 2
    record = outcome.record
    assert record["answer_binding"] == BINDING_MISMATCH
    assert record["provider"]["status"] == "unbound_response"
    assert record["provider"]["error"] == "url_mismatch"
    assert record["provider"]["verdict"] is None
    assert record["website_finding"] == "unanswered"
    assert record["final_action"] == "REVIEW"
    assert record["final_action"] != "RELEASE"


def test_sibling_path_echo_never_releases_the_requested_url() -> None:
    seen: list[str] = []
    transport = _enum_transport(
        verdict="Safe",
        echo_map={
            "https://merchant-store.test/pay/a": "https://merchant-store.test/pay/b",
            "https://merchant-store.test/pay/b": "https://merchant-store.test/pay/a",
        },
        seen=seen,
    )

    outcome = integrate_case(
        FIXTURES_DIR / "sibling.json",
        "http://provider.test",
        transport=transport,
    )

    record = outcome.record
    assert outcome.exit_code == 2
    assert record["answer_binding"] == BINDING_MISMATCH
    assert record["provider"]["status"] == "unbound_response"
    assert record["provider"]["error"] == "url_mismatch"
    assert record["provider"]["verdict"] is None
    assert record["provider"]["website_finding"] is None
    assert record["website_finding"] == "unanswered"
    assert record["final_action"] == "REVIEW"
    assert record["decision_basis"] == "response_url_mismatch"
    assert "RELEASE" not in {
        record["final_action"],
        record["comparison"]["final_action"] if record["comparison"] else None,
    }
    # Both requests received the other sibling's echo, so neither is bound.
    assert record["comparison"] is not None
    assert record["comparison"]["answer_binding"] == BINDING_MISMATCH
    assert record["comparison"]["final_action"] == "REVIEW"
    assert seen == [
        "https://merchant-store.test/pay/a",
        "https://merchant-store.test/pay/b",
    ]


def test_same_host_siblings_hold_and_review_with_identical_findings() -> None:
    responses = {
        "https://merchant-store.test/pay/a": (
            200,
            _enum_payload(
                "Malicious", url="https://merchant-store.test/pay/a", detections=1
            ),
        ),
        "https://merchant-store.test/pay/b": (
            200,
            _enum_payload("Unknown", url="https://merchant-store.test/pay/b"),
        ),
    }

    outcome = integrate_case(
        FIXTURES_DIR / "sibling.json",
        "http://provider.test",
        transport=_enum_transport(responses=responses, seen=None),
    )

    record = outcome.record
    assert outcome.exit_code == 0
    assert record["provider"]["verdict"] == "Malicious"
    assert record["website_finding"] == "fail"
    assert record["final_action"] == "HOLD"
    assert record["comparison"] is not None
    assert record["comparison"]["provider"]["verdict"] == "Unknown"
    assert record["comparison"]["website_finding"] == "review"
    assert record["comparison"]["final_action"] == "REVIEW"
    assert record["comparison"]["other_findings"] == record["other_findings"]
    assert record["comparison"]["answer_binding"] == BINDING_EXACT


# ---------------------------------------------------------------------------
# Uncertainty, outage and malformed success
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "verdict"),
    [
        ("unknown.json", "Unknown"),
        ("suspicious.json", "Suspicious"),
    ],
)
def test_uncertainty_reviews(name: str, verdict: str) -> None:
    outcome = integrate_case(
        FIXTURES_DIR / name,
        "http://provider.test",
        transport=_enum_transport(verdict=verdict),
    )

    assert outcome.exit_code == 0
    record = outcome.record
    assert record["answer_binding"] == BINDING_EXACT
    assert record["provider"]["verdict"] == verdict
    assert record["website_finding"] == "review"
    assert record["final_action"] == "REVIEW"
    assert record["decision_basis"] == "provider_answer"


@pytest.mark.parametrize(
    ("http_status", "provider_status", "error", "basis"),
    [
        (422, "invalid_input", "invalid_input", "provider_invalid_input"),
        (503, "unavailable", "service_unavailable", "provider_unavailable"),
        (500, "unexpected_status", "unexpected_http_status", "provider_unavailable"),
    ],
)
def test_provider_failure_is_unanswered_review_without_a_verdict(
    http_status: int, provider_status: str, error: str, basis: str
) -> None:
    outcome = integrate_case(
        FIXTURES_DIR / "genuine-processor.json",
        "http://provider.test",
        transport=_fixed_transport(
            http_status, {"error": "synthetic", "reason_codes": ["synthetic"]}
        ),
    )

    assert outcome.exit_code == 2
    record = outcome.record
    assert record["answer_binding"] == BINDING_NOT_ANSWERED
    assert record["provider"] == {
        "status": provider_status,
        "http_status": http_status,
        "verdict": None,
        "website_finding": "unanswered",
        "error": error,
    }
    assert record["website_finding"] == "unanswered"
    assert record["final_action"] == "REVIEW"
    assert record["decision_basis"] == basis


def test_connection_error_is_unanswered_and_does_not_echo_exception_text() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(
            "connection failed for secret-provider.test", request=request
        )

    outcome = integrate_case(
        FIXTURES_DIR / "genuine-processor.json",
        "http://provider.test",
        transport=httpx.MockTransport(handler),
    )

    assert outcome.exit_code == 2
    record = outcome.record
    assert record["provider"]["status"] == "unreachable"
    assert record["provider"]["http_status"] is None
    assert record["provider"]["verdict"] is None
    assert record["provider"]["error"] == "request_error"
    assert record["website_finding"] == "unanswered"
    assert record["final_action"] == "REVIEW"
    assert "secret-provider.test" not in json.dumps(record)


@pytest.mark.parametrize(
    ("payload_for", "expected_error"),
    [
        (
            lambda url: {
                "url": url,
                "verdict": "Definitely",
                "detections": 0,
                "summary": "Synthetic.",
            },
            "missing_or_unknown_verdict",
        ),
        (
            lambda url: {
                "url": url,
                "detections": 0,
                "summary": "Synthetic.",
            },
            "missing_or_unknown_verdict",
        ),
        (
            lambda url: {
                "url": url,
                "verdict": 1,
                "detections": 0,
                "summary": "Synthetic.",
            },
            "missing_or_unknown_verdict",
        ),
        (
            lambda url: {
                "url": url,
                "verdict": "Safe",
                "detections": "0",
                "summary": "Synthetic.",
            },
            "invalid_detections",
        ),
        (
            lambda url: {
                "url": url,
                "verdict": "Safe",
                "detections": False,
                "summary": "Synthetic.",
            },
            "invalid_detections",
        ),
        (
            lambda url: {
                "url": url,
                "verdict": "Safe",
                "detections": 1001,
                "summary": "Synthetic.",
            },
            "invalid_detections",
        ),
        (
            lambda url: {
                "url": url,
                "verdict": "Safe",
                "detections": 0,
            },
            "missing_summary",
        ),
    ],
)
def test_malformed_success_has_no_final_action(
    payload_for: Any, expected_error: str
) -> None:
    outcome = integrate_case(
        FIXTURES_DIR / "genuine-processor.json",
        "http://provider.test",
        transport=_malformed_transport(payload_for),
    )

    assert outcome.exit_code == 2
    record = outcome.record
    assert record["answer_binding"] == BINDING_MALFORMED
    assert record["provider"]["status"] == "malformed"
    assert record["provider"]["verdict"] is None
    assert record["provider"]["website_finding"] is None
    assert record["provider"]["error"] == expected_error
    assert record["website_finding"] is None
    assert record["final_action"] is None
    assert record["decision_basis"] == "malformed_success"


def test_non_json_success_has_no_final_action() -> None:
    outcome = integrate_case(
        FIXTURES_DIR / "genuine-processor.json",
        "http://provider.test",
        transport=_malformed_transport(None, content=b"{not json"),
    )

    assert outcome.exit_code == 2
    record = outcome.record
    assert record["answer_binding"] == BINDING_MALFORMED
    assert record["provider"]["status"] == "malformed"
    assert record["provider"]["error"] == "invalid_json_object"
    assert record["final_action"] is None


@pytest.mark.parametrize(
    ("payload_for", "expected_error"),
    [
        (
            lambda url: {
                "verdict": "Safe",
                "detections": 0,
                "summary": "Synthetic.",
            },
            "url_missing",
        ),
        (
            lambda url: {
                "url": "",
                "verdict": "Safe",
                "detections": 0,
                "summary": "Synthetic.",
            },
            "url_invalid",
        ),
        (
            lambda url: {
                "url": "not a URL",
                "verdict": "Safe",
                "detections": 0,
                "summary": "Synthetic.",
            },
            "url_unparseable",
        ),
    ],
)
def test_missing_or_invalid_echoed_url_is_unbound_review(
    payload_for: Any, expected_error: str
) -> None:
    outcome = integrate_case(
        FIXTURES_DIR / "genuine-processor.json",
        "http://provider.test",
        transport=_malformed_transport(payload_for),
    )

    assert outcome.exit_code == 2
    record = outcome.record
    assert record["answer_binding"] == BINDING_MISMATCH
    assert record["provider"]["status"] == "unbound_response"
    assert record["provider"]["error"] == expected_error
    assert record["provider"]["verdict"] is None
    assert record["website_finding"] == "unanswered"
    assert record["final_action"] == "REVIEW"
    assert record["final_action"] != "RELEASE"


def test_zero_detections_remains_a_valid_bound_answer() -> None:
    outcome = integrate_case(
        FIXTURES_DIR / "genuine-processor.json",
        "http://provider.test",
        transport=_enum_transport(verdict="Safe", detections=0),
    )

    assert outcome.exit_code == 0
    assert outcome.record["provider"]["verdict"] == "Safe"
    assert outcome.record["website_finding"] == "pass"
    assert outcome.record["final_action"] == "RELEASE"


# ---------------------------------------------------------------------------
# Other invoice findings stay in the buyer workflow
# ---------------------------------------------------------------------------


def test_other_finding_fail_forces_hold_even_when_website_passes() -> None:
    outcome = integrate_case(
        FIXTURES_DIR / "other-finding-fail.json",
        "http://provider.test",
        transport=_enum_transport(verdict="Safe"),
    )

    record = outcome.record
    assert record["provider"]["website_finding"] == "pass"
    assert record["final_action"] == "HOLD"
    assert [finding["status"] for finding in record["other_findings"]] == [
        "fail",
        "pass",
    ]
    assert [finding["name"] for finding in record["other_findings"]] == [
        "finding-1",
        "finding-2",
    ]
    assert all(set(finding) == {"name", "status"} for finding in record["other_findings"])


def test_unanswered_other_finding_forces_review_even_when_website_passes() -> None:
    outcome = integrate_case(
        FIXTURES_DIR / "other-finding-unanswered.json",
        "http://provider.test",
        transport=_enum_transport(verdict="Safe"),
    )

    record = outcome.record
    assert record["provider"]["website_finding"] == "pass"
    assert record["final_action"] == "REVIEW"
    assert [finding["status"] for finding in record["other_findings"]] == [
        "pass",
        "unanswered",
    ]
    assert [finding["name"] for finding in record["other_findings"]] == [
        "finding-1",
        "finding-2",
    ]


# ---------------------------------------------------------------------------
# Public allowlist and privacy
# ---------------------------------------------------------------------------


def _privacy_case(tmp_path: Path) -> Path:
    data = _case_data("genuine-processor.json")
    data["case_id"] = "buyer-enum-privacy"
    data["url"] = f"https://payments-gateway.test/checkout/8842?token={URL_MARKER}"
    data["notes"] = f"Synthetic privacy note {NOTES_MARKER}."
    data["provenance"] = f"Synthetic privacy provenance {PROVENANCE_MARKER}."
    for finding in data["other_findings"]:
        finding["provenance"] = f"{finding['provenance']} {FINDING_MARKER}."
    path = tmp_path / "privacy-case.json"
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def test_default_record_is_allowlisted_and_marker_free(tmp_path: Path) -> None:
    case_path = _privacy_case(tmp_path)
    outcome = integrate_case(
        case_path,
        "http://provider.test",
        transport=_enum_transport(verdict="Safe", summary=SUMMARY_MARKER),
    )

    record = outcome.record
    serialized = json.dumps(record)
    for marker in (
        URL_MARKER,
        NOTES_MARKER,
        PROVENANCE_MARKER,
        FINDING_MARKER,
        SUMMARY_MARKER,
        CAMPAIGN_MARKER,
        GROUP_MARKER,
    ):
        assert marker not in serialized
    assert "http://" not in serialized
    assert "https://" not in serialized
    assert "detections" not in serialized
    assert "case_sha256" not in record
    assert "archived" not in record
    assert "changed_from_archived" not in record
    assert set(record) == TOP_LEVEL_ALLOWED
    assert set(record["provider"]) <= PROVIDER_ALLOWED
    assert record["comparison"] is None
    assert all(
        set(finding) == {"name", "status"} for finding in record["other_findings"]
    )
    assert record["final_action"] == "RELEASE"


def test_human_summary_has_no_urls_or_free_text(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case_path = _privacy_case(tmp_path)
    outcome = integrate_case(
        case_path,
        "http://provider.test",
        transport=_enum_transport(verdict="Safe", summary=SUMMARY_MARKER),
    )

    print_record(outcome.record)
    captured = capsys.readouterr()
    for marker in (
        URL_MARKER,
        NOTES_MARKER,
        PROVENANCE_MARKER,
        FINDING_MARKER,
        SUMMARY_MARKER,
    ):
        assert marker not in captured.out
    assert "http://" not in captured.out
    assert "https://" not in captured.out
    assert f"case: {public_case_id('buyer-enum-privacy')}" in captured.out
    assert "integration_mode: buyer_enum_integration" in captured.out
    assert "not independent app consumption" in captured.out
    assert "final_action: RELEASE" in captured.out


def test_adapter_record_extras_are_not_copied() -> None:
    record = _adapter_record()
    record["url"] = f"https://private-provider.test/pay?token={URL_MARKER}"
    record["case_id_restricted"] = f"https://private-provider.test/pay?token={URL_MARKER}"
    record["notes"] = NOTES_MARKER
    record["provenance"] = PROVENANCE_MARKER
    record["case_sha256"] = "0" * 64
    record["campaign"] = CAMPAIGN_MARKER
    record["group"] = GROUP_MARKER
    record["provider"]["url"] = URL_MARKER
    record["provider"]["summary"] = SUMMARY_MARKER
    record["provider"]["detections"] = 0
    record["other_findings"][0]["provenance"] = FINDING_MARKER
    record["comparison"] = {
        "provider": {
            "status": "answered",
            "http_status": 200,
            "verdict": "Unknown",
            "detections": 0,
            "website_finding": "review",
            "url": f"https://private-provider.test/b?token={URL_MARKER}",
            "summary": SUMMARY_MARKER,
        },
        "other_findings": [dict(finding) for finding in record["other_findings"]],
        "final_action": "REVIEW",
        "changed_from_archived": True,
        "url": f"https://private-provider.test/b?token={URL_MARKER}",
        "notes": NOTES_MARKER,
    }

    outcome = app_decision_from_adapter(record)
    serialized = json.dumps(outcome.record)
    for marker in (
        URL_MARKER,
        NOTES_MARKER,
        PROVENANCE_MARKER,
        FINDING_MARKER,
        SUMMARY_MARKER,
        CAMPAIGN_MARKER,
        GROUP_MARKER,
    ):
        assert marker not in serialized
    assert "http://" not in serialized
    assert "https://" not in serialized
    assert set(outcome.record) == TOP_LEVEL_ALLOWED
    assert set(outcome.record["provider"]) <= PROVIDER_ALLOWED
    assert outcome.record["comparison"] is not None
    assert set(outcome.record["comparison"]) == SIDE_ALLOWED
    assert set(outcome.record["comparison"]["provider"]) <= PROVIDER_ALLOWED
    assert outcome.record["final_action"] == "RELEASE"
    assert outcome.record["comparison"]["final_action"] == "REVIEW"


# ---------------------------------------------------------------------------
# Public identity projection: opaque case IDs and positional finding names
# ---------------------------------------------------------------------------


def test_valid_opaque_adapter_identity_is_retained() -> None:
    record = _adapter_record()

    outcome = app_decision_from_adapter(record)

    assert outcome.record["case_id"] == "case-0123456789ab"
    assert [finding["name"] for finding in outcome.record["other_findings"]] == [
        "finding-1",
        "finding-2",
    ]


def test_real_adapter_public_identity_is_retained() -> None:
    outcome = integrate_case(
        FIXTURES_DIR / "exact-hit.json",
        "http://provider.test",
        transport=_enum_transport(verdict="Malicious", detections=1),
    )

    assert outcome.record["case_id"] == public_case_id("buyer-enum-exact-hit")
    assert [finding["name"] for finding in outcome.record["other_findings"]] == [
        "finding-1",
        "finding-2",
    ]


def test_empty_case_id_is_rejected() -> None:
    record = _adapter_record()
    record["case_id"] = ""

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "case_id_invalid"


def test_empty_finding_name_is_rejected() -> None:
    record = _adapter_record()
    record["other_findings"][0]["name"] = ""

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "finding_name_invalid"


def test_case_id_marker_is_reprojected_without_echo() -> None:
    record = _adapter_record()
    record["case_id"] = f"https://private.test/{IDENTITY_MARKER}"

    outcome = app_decision_from_adapter(record)

    serialized = json.dumps(outcome.record)
    assert outcome.record["case_id"] == public_case_id(record["case_id"])
    assert outcome.record["case_id"] != record["case_id"]
    assert IDENTITY_MARKER not in serialized
    assert "https://" not in serialized
    assert outcome.record["final_action"] == "RELEASE"


def test_finding_name_marker_is_reprojected_positionally() -> None:
    record = _adapter_record()
    record["other_findings"][0]["name"] = f"Processor {IDENTITY_MARKER}"
    record["other_findings"][1]["name"] = f"FX {IDENTITY_MARKER}"

    outcome = app_decision_from_adapter(record)

    serialized = json.dumps(outcome.record)
    assert IDENTITY_MARKER not in serialized
    assert [finding["name"] for finding in outcome.record["other_findings"]] == [
        "finding-1",
        "finding-2",
    ]
    assert [finding["status"] for finding in outcome.record["other_findings"]] == [
        "pass",
        "pass",
    ]
    assert outcome.record["final_action"] == "RELEASE"


def test_human_summary_uses_projected_public_identity(
    capsys: pytest.CaptureFixture[str],
) -> None:
    record = _adapter_record()
    record["case_id"] = f"https://private.test/{IDENTITY_MARKER}"
    record["other_findings"][0]["name"] = IDENTITY_MARKER

    outcome = app_decision_from_adapter(record)
    print_record(outcome.record)
    captured = capsys.readouterr()

    assert IDENTITY_MARKER not in captured.out
    assert "https://" not in captured.out
    assert f"case: {public_case_id(record['case_id'])}" in captured.out
    assert "finding-1: pass" in captured.out
    assert "final_action: RELEASE" in captured.out


def test_comparison_identical_marker_names_are_reprojected() -> None:
    record = _adapter_record()
    record["other_findings"][0]["name"] = f"{IDENTITY_MARKER}-a"
    record["other_findings"][1]["name"] = f"{IDENTITY_MARKER}-b"
    record["comparison"] = {
        "provider": {
            "status": "answered",
            "http_status": 200,
            "verdict": "Unknown",
            "detections": 0,
            "website_finding": "review",
        },
        "other_findings": [dict(finding) for finding in record["other_findings"]],
    }

    outcome = app_decision_from_adapter(record)

    serialized = json.dumps(outcome.record)
    assert IDENTITY_MARKER not in serialized
    assert outcome.record["comparison"] is not None
    assert [
        finding["name"]
        for finding in outcome.record["comparison"]["other_findings"]
    ] == ["finding-1", "finding-2"]
    assert outcome.record["comparison"]["final_action"] == "REVIEW"


def test_comparison_with_a_different_marker_name_is_rejected_without_echo() -> None:
    record = _adapter_record()
    record["other_findings"][0]["name"] = f"{IDENTITY_MARKER}-primary"
    record["comparison"] = {
        "provider": {
            "status": "answered",
            "http_status": 200,
            "verdict": "Unknown",
            "detections": 0,
            "website_finding": "review",
        },
        "other_findings": [
            {"name": f"{IDENTITY_MARKER}-comparison", "status": "pass"},
            {"name": "finding-2", "status": "pass"},
        ],
    }

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "comparison_findings_mismatch"
    assert IDENTITY_MARKER not in str(exc_info.value)


def test_comparison_case_id_extra_is_not_copied() -> None:
    record = _adapter_record()
    record["comparison"] = {
        "provider": {
            "status": "answered",
            "http_status": 200,
            "verdict": "Unknown",
            "detections": 0,
            "website_finding": "review",
        },
        "other_findings": [dict(finding) for finding in record["other_findings"]],
        "case_id": f"https://private.test/{IDENTITY_MARKER}",
    }

    outcome = app_decision_from_adapter(record)

    assert outcome.record["comparison"] is not None
    assert "case_id" not in outcome.record["comparison"]
    assert IDENTITY_MARKER not in json.dumps(outcome.record)


def test_rejection_error_does_not_echo_identity_markers() -> None:
    record = _adapter_record()
    record["case_id"] = f"https://private.test/{IDENTITY_MARKER}"
    record["other_findings"][0]["name"] = f"Processor {IDENTITY_MARKER}"
    record["provider"]["verdict"] = "Malicious"  # contradictory with pass

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "answered_finding_mismatch"
    assert IDENTITY_MARKER not in str(exc_info.value)


def test_answered_record_with_url_match_false_is_rejected() -> None:
    record = _adapter_record()
    record["provider"]["url_match"] = False

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "provider_contract_inconsistent"


# ---------------------------------------------------------------------------
# Adapter projection and answered-enum contract validation
# ---------------------------------------------------------------------------


def test_non_object_adapter_record_is_rejected() -> None:
    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter([])  # type: ignore[arg-type]

    assert exc_info.value.code == "adapter_record_invalid"


def test_missing_enum_projection_is_rejected() -> None:
    record = _adapter_record()
    del record["projection"]

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "projection_not_supported"


def test_non_object_provider_is_rejected() -> None:
    record = _adapter_record(provider=None)

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "provider_contract_invalid"


@pytest.mark.parametrize("safe", [True, False])
def test_boolean_adapter_record_cannot_yield_an_action(safe: bool) -> None:
    record = _boolean_adapter_record(safe)

    assert record["projection"] == "boolean"
    assert record["provider"]["verdict"] is None
    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "projection_not_supported"


@pytest.mark.parametrize("safe", [True, False])
def test_boolean_record_forged_to_enum_is_rejected(safe: bool) -> None:
    record = _boolean_adapter_record(safe)
    record["projection"] = "enum"

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "answered_verdict_missing"


@pytest.mark.parametrize(
    ("verdict", "finding"),
    [
        ("Malicious", "pass"),
        ("Safe", "fail"),
        ("Unknown", "pass"),
        ("Suspicious", "fail"),
    ],
)
def test_contradictory_enum_verdict_and_finding_is_rejected(
    verdict: str, finding: str
) -> None:
    record = _adapter_record()
    record["provider"]["verdict"] = verdict
    record["provider"]["website_finding"] = finding

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "answered_finding_mismatch"


def test_answered_record_requires_http_200() -> None:
    record = _adapter_record()
    record["provider"]["http_status"] = 503

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "answered_http_status_invalid"


def test_answered_record_rejects_an_error_category() -> None:
    record = _adapter_record()
    record["provider"]["error"] = "url_mismatch"

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "answered_error_present"


def test_answered_record_requires_a_verdict() -> None:
    record = _adapter_record()
    record["provider"]["verdict"] = None

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "answered_verdict_missing"


def test_answered_record_requires_the_mapped_finding() -> None:
    record = _adapter_record()
    record["provider"]["website_finding"] = None

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "answered_finding_mismatch"


def test_unknown_enum_verdict_is_rejected() -> None:
    record = _adapter_record()
    record["provider"]["verdict"] = "Probably"

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "provider_verdict_invalid"


def test_non_answered_record_cannot_carry_a_verdict() -> None:
    record = _adapter_record()
    record["provider"] = {
        "status": "unbound_response",
        "http_status": 200,
        "verdict": "Safe",
        "website_finding": "unanswered",
        "error": "url_mismatch",
        "detections": None,
    }

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "non_answered_verdict_present"


def test_unbound_record_requires_the_unanswered_finding() -> None:
    record = _adapter_record()
    record["provider"] = {
        "status": "unbound_response",
        "http_status": 200,
        "verdict": None,
        "website_finding": "pass",
        "error": "url_mismatch",
        "detections": None,
    }

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "non_answered_finding_mismatch"


def test_outage_record_requires_the_matching_error() -> None:
    record = _adapter_record()
    record["provider"] = {
        "status": "unavailable",
        "http_status": 503,
        "verdict": None,
        "website_finding": "unanswered",
        "error": "request_error",
        "detections": None,
    }

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "non_answered_error_mismatch"


def test_malformed_record_requires_no_provider_finding() -> None:
    record = _adapter_record()
    record["provider"] = {
        "status": "malformed",
        "http_status": 200,
        "verdict": None,
        "website_finding": "pass",
        "error": "invalid_json_object",
        "detections": None,
    }

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "non_answered_finding_mismatch"


def test_comparison_side_is_validated_for_contradictions() -> None:
    record = _adapter_record()
    record["comparison"] = {
        "provider": {
            "status": "answered",
            "http_status": 200,
            "verdict": "Malicious",
            "detections": 0,
            "website_finding": "pass",
        },
        "other_findings": [dict(finding) for finding in record["other_findings"]],
    }

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "answered_finding_mismatch"


def test_comparison_side_rejects_a_boolean_shaped_provider() -> None:
    record = _adapter_record()
    record["comparison"] = {
        "provider": {
            "status": "answered",
            "http_status": 200,
            "verdict": None,
            "detections": None,
            "website_finding": "pass",
        },
        "other_findings": [dict(finding) for finding in record["other_findings"]],
    }

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "answered_verdict_missing"


# ---------------------------------------------------------------------------
# Adapter contract failures are fail-closed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("record", "code"),
    [
        (
            _adapter_record(
                provider={
                    "status": "surprise",
                    "http_status": 200,
                    "verdict": "Safe",
                    "website_finding": "pass",
                }
            ),
            "provider_status_not_supported",
        ),
        (
            _adapter_record(
                provider={
                    "status": "answered",
                    "http_status": 200,
                    "verdict": "Safe",
                    "website_finding": None,
                }
            ),
            "answered_finding_mismatch",
        ),
        (
            _adapter_record(
                other_findings=[{"name": "finding-1", "status": "unknown"}]
            ),
            "other_findings_invalid",
        ),
    ],
)
def test_invalid_adapter_record_raises_without_an_action(
    record: dict[str, Any], code: str
) -> None:
    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == code


def test_comparison_cannot_change_the_held_fixed_findings() -> None:
    record = _adapter_record()
    record["comparison"] = {
        "provider": {
            "status": "answered",
            "http_status": 200,
            "verdict": "Safe",
            "website_finding": "pass",
        },
        "other_findings": [
            {"name": "finding-1", "status": "fail"},
            {"name": "finding-2", "status": "pass"},
        ],
        "final_action": "HOLD",
    }

    with pytest.raises(IntegrationError) as exc_info:
        app_decision_from_adapter(record)

    assert exc_info.value.code == "comparison_findings_mismatch"


# ---------------------------------------------------------------------------
# CLI output and the case/output boundary
# ---------------------------------------------------------------------------


def test_cli_json_and_out_file_are_allowlisted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    record = _adapter_record()
    record["url"] = f"https://private-provider.test/pay?token={URL_MARKER}"
    record["notes"] = NOTES_MARKER
    record["provenance"] = PROVENANCE_MARKER
    record["provider"]["summary"] = SUMMARY_MARKER
    record["other_findings"][0]["provenance"] = FINDING_MARKER

    def fake_run_case(*args: Any, **kwargs: Any) -> AdapterOutcome:
        return AdapterOutcome(record=record, exit_code=0)

    monkeypatch.setattr(integration, "run_case", fake_run_case)
    out_path = tmp_path / "app-record.json"
    code = integration_main(
        [
            "--case",
            str(FIXTURES_DIR / "genuine-processor.json"),
            "--base-url",
            "http://provider.test",
            "--json",
            "--out",
            str(out_path),
        ]
    )

    captured = capsys.readouterr()
    assert code == 0
    printed = json.loads(captured.out)
    written = json.loads(out_path.read_text(encoding="utf-8"))
    assert printed == written
    assert set(printed) == TOP_LEVEL_ALLOWED
    for marker in (URL_MARKER, NOTES_MARKER, PROVENANCE_MARKER, FINDING_MARKER, SUMMARY_MARKER):
        assert marker not in captured.out
        assert marker not in out_path.read_text(encoding="utf-8")
    assert "http://" not in captured.out
    assert "https://" not in captured.out


def test_cli_json_projects_marker_identity(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    record = _adapter_record()
    record["case_id"] = f"https://private.test/{IDENTITY_MARKER}"
    record["other_findings"][0]["name"] = f"Processor {IDENTITY_MARKER}"

    def fake_run_case(*args: Any, **kwargs: Any) -> AdapterOutcome:
        return AdapterOutcome(record=record, exit_code=0)

    monkeypatch.setattr(integration, "run_case", fake_run_case)
    code = integration_main(
        [
            "--case",
            str(FIXTURES_DIR / "genuine-processor.json"),
            "--base-url",
            "http://provider.test",
            "--json",
        ]
    )

    captured = capsys.readouterr()
    assert code == 0
    assert IDENTITY_MARKER not in captured.out
    assert "https://" not in captured.out
    parsed = json.loads(captured.out)
    assert parsed["case_id"] == public_case_id(record["case_id"])
    assert parsed["other_findings"][0]["name"] == "finding-1"
    assert parsed["final_action"] == "RELEASE"


def test_cli_error_projects_marker_identity_without_echo(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    record = _adapter_record()
    record["case_id"] = f"https://private.test/{IDENTITY_MARKER}"
    record["other_findings"][0]["name"] = f"Processor {IDENTITY_MARKER}"
    record["provider"]["verdict"] = "Malicious"  # contradictory with pass

    def fake_run_case(*args: Any, **kwargs: Any) -> AdapterOutcome:
        return AdapterOutcome(record=record, exit_code=0)

    monkeypatch.setattr(integration, "run_case", fake_run_case)
    code = integration_main(
        [
            "--case",
            str(FIXTURES_DIR / "genuine-processor.json"),
            "--base-url",
            "http://provider.test",
        ]
    )

    captured = capsys.readouterr()
    assert code == 2
    assert (
        "integration_error: adapter_contract:answered_finding_mismatch"
        in captured.err
    )
    assert IDENTITY_MARKER not in captured.err
    assert IDENTITY_MARKER not in captured.out
    assert captured.out == ""


def test_cli_rejects_out_path_that_aliases_the_case(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    case_path = tmp_path / "case.json"
    case_path.write_text(json.dumps(_case_data("genuine-processor.json")), encoding="utf-8")
    original = case_path.read_bytes()

    def unexpected(*args: Any, **kwargs: Any) -> AdapterOutcome:
        raise AssertionError("the adapter must not run when the output aliases the case")

    monkeypatch.setattr(integration, "run_case", unexpected)
    code = integration_main(
        [
            "--case",
            str(case_path),
            "--base-url",
            "http://provider.test",
            "--out",
            str(case_path),
        ]
    )

    captured = capsys.readouterr()
    assert code == 2
    assert "integration_error: output_layout" in captured.err
    assert case_path.read_bytes() == original


def test_cli_help_is_available(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        integration_main(["--help"])

    assert exc_info.value.code == 0
    assert "Buyer-side enum integration" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# No network, and the real FastAPI envelope through in-process ASGI
# ---------------------------------------------------------------------------


def test_mock_transport_makes_no_network_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Warm the bundled suffix-list extractor before disabling sockets.
    urls_module.parse_url("https://payments-gateway.test/checkout/8842")

    def blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network access attempted during the integration run")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)

    outcome = integrate_case(
        FIXTURES_DIR / "genuine-processor.json",
        "http://provider.test",
        transport=_enum_transport(verdict="Safe"),
    )

    assert outcome.exit_code == 0
    assert outcome.record["final_action"] == "RELEASE"


def _asgi_bridge(client: httpx.Client) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        response = client.post(
            request.url.path,
            content=request.content,
            headers={
                "content-type": request.headers.get(
                    "content-type", "application/json"
                )
            },
        )
        return httpx.Response(
            response.status_code,
            headers={
                "content-type": response.headers.get(
                    "content-type", "application/json"
                )
            },
            content=response.content,
            request=request,
        )

    return httpx.MockTransport(handler)


@pytest.fixture(scope="session")
def demo_asgi_transport(
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[httpx.MockTransport]:
    state_dir = tmp_path_factory.mktemp("buyer-enum-demo-state")
    summary = sync_from_fixtures(DEMO_FIXTURES_DIR, state_dir)
    assert summary["snapshot_id"] == DEMO_SNAPSHOT_ID
    clock = lambda: FIXTURE_CLOCK  # noqa: E731 - a frozen test clock
    app = create_app(
        store=GenerationStore(state_dir, clock=clock),
        mode="demo",
        clock=clock,
        pinned_clock=True,
    )
    client = TestClient(app)
    try:
        yield _asgi_bridge(client)
    finally:
        client.close()


def test_real_demo_app_envelope_exact_hit(
    demo_asgi_transport: httpx.MockTransport,
) -> None:
    outcome = integrate_case(
        WORKFLOWS_DIR / "swapped.json",
        "http://provider.test",
        transport=demo_asgi_transport,
    )

    assert outcome.exit_code == 0
    record = outcome.record
    assert record["answer_binding"] == BINDING_EXACT
    assert record["provider"]["status"] == "answered"
    assert record["provider"]["verdict"] == "Malicious"
    assert record["website_finding"] == "fail"
    assert record["final_action"] == "HOLD"


def test_real_demo_app_envelope_same_host_siblings(
    demo_asgi_transport: httpx.MockTransport,
) -> None:
    outcome = integrate_case(
        WORKFLOWS_DIR / "sibling.json",
        "http://provider.test",
        transport=demo_asgi_transport,
    )

    assert outcome.exit_code == 0
    record = outcome.record
    assert record["provider"]["verdict"] == "Malicious"
    assert record["final_action"] == "HOLD"
    assert record["comparison"] is not None
    assert record["comparison"]["provider"]["verdict"] == "Unknown"
    assert record["comparison"]["final_action"] == "REVIEW"
    assert "https://" not in json.dumps(record)
