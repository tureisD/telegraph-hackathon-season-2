"""Buyer-side enum integration for the invoice-review workflow.

This module is the APP-2 integration layer.  It consumes the existing reference
adapter in :mod:`tools.invoice_app_demo`; the adapter owns the workflow case
loader, the HTTP client and transport seam, the response-URL binding, the enum
mapping and the published buyer rule.  This layer turns the adapter's sanitized
record into the app's website finding and final action, adds the explicit
reference-only label and rebuilds a strict public allowlist.

What is reused
--------------
* the workflow case schema and loader (through ``run_case``);
* the configured Provider base URL and injected transport (through
  ``run_case(..., transport=...)``);
* the enum result mapping ``ENUM_TO_FINDING``;
* the published buyer rule through ``final_action_for``/``buyer_action``;
* the adapter's opaque ``public_case_id`` and positional
  ``public_finding_name`` projection.

What this layer adds
--------------------
* the app-facing decision, including treating an unbound success or an
  unavailable Provider as ``unanswered`` -> ``REVIEW``;
* strict validation of the supplied adapter record: only the enum projection is
  accepted, and an answered result must carry HTTP 200, a known verdict, the
  matching enum website finding and no error;
* safe public projection of a case ID or finding name that is not already in
  the adapter's opaque/positional form;
* fixed ``answer_binding``, ``decision_basis`` and rejection codes.

Evidence boundary
-----------------
This is a **local reference integration**.  It is not independent app
consumption, not a buyer-issued ``HOLD``, not a routed Telegraph request or
receipt and not payment authorization.  A ``HOLD`` here is the app's local
action under its published rule.  The Provider answer is only the website
finding; supplier identity, processor approval, sanctions, adverse media and
the authority to pay remain buyer-side checks.

Response-URL binding dependency
-------------------------------
The adapter must never produce an answered result for a response whose echoed
URL does not canonically match the submitted URL.  APP-1 owns that check.  The
reference adapter reports an unbound echo as status ``unbound_response`` with
``url_missing``, ``url_invalid``, ``url_unparseable`` or ``url_mismatch``.  This
layer treats any of those as unbound evidence and refers the invoice.  The
status is authoritative; an answered record that also says
``url_match: false`` is contradictory and is rejected.

Exit codes
----------
* 0 = every requested Provider answer was bound (including ``Unknown`` or
  ``Suspicious``) and an app action exists
* 2 = an unavailable or unbound Provider answer, a malformed success body with
  no app action, an input error, an unsupported or contradictory adapter record,
  or an output-layout error
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from evaluation.output import publish_outputs_atomically
from tools.invoice_app_demo import (
    DEFAULT_TIMEOUT_SECONDS,
    DETECTIONS_MAX,
    ENUM_TO_FINDING,
    PROJECTION_ENUM,
    STATUS_ANSWERED,
    STATUS_INVALID_INPUT,
    STATUS_MALFORMED,
    STATUS_UNAVAILABLE,
    STATUS_UNBOUND,
    STATUS_UNEXPECTED,
    STATUS_UNREACHABLE,
    AdapterError,
    final_action_for,
    public_case_id,
    public_finding_name,
    run_case,
    validate_output_path,
)
from tools.replay import (
    EVIDENCE_MODES,
    FINDING_STATUSES,
    ReplayError,
)

__all__ = [
    "BINDING_EXACT",
    "BINDING_MALFORMED",
    "BINDING_MISMATCH",
    "BINDING_NOT_ANSWERED",
    "BINDINGS",
    "IntegrationError",
    "IntegrationOutcome",
    "app_decision_from_adapter",
    "integrate_case",
    "main",
    "print_record",
]

TOOL = "tools.buyer_enum_integration"
RECORD_VERSION = 1
INTEGRATION_MODE = "buyer_enum_integration"
INTEGRATION_MODE_LABEL = (
    "local buyer-side enum integration; not independent app consumption, "
    "not a buyer-issued HOLD, not a routed receipt and not payment authorization"
)

#: Values of ``answer_binding`` in the public record.
BINDING_EXACT = "exact_url"
BINDING_MISMATCH = "response_url_mismatch"
BINDING_NOT_ANSWERED = "not_answered"
BINDING_MALFORMED = "malformed_success"
BINDINGS = frozenset(
    {BINDING_EXACT, BINDING_MISMATCH, BINDING_NOT_ANSWERED, BINDING_MALFORMED}
)

#: Fixed ``decision_basis`` categories.  They carry no Provider or case data.
BASIS_PROVIDER_ANSWER = "provider_answer"
BASIS_MISMATCH = "response_url_mismatch"
BASIS_INVALID_INPUT = "provider_invalid_input"
BASIS_UNAVAILABLE = "provider_unavailable"
BASIS_MALFORMED = "malformed_success"

#: Adapter status values supported by this enum-only entry point.
#: ``inconclusive`` is a Boolean-route status and is deliberately absent.
PROVIDER_STATUSES = frozenset(
    {
        STATUS_ANSWERED,
        STATUS_INVALID_INPUT,
        STATUS_UNAVAILABLE,
        STATUS_UNREACHABLE,
        STATUS_MALFORMED,
        STATUS_UNBOUND,
        STATUS_UNEXPECTED,
    }
)

ENUM_VERDICTS = frozenset(ENUM_TO_FINDING)

#: The adapter's unbound-response error categories.  The status is
#: ``unbound_response``; the error says why the echo could not be used.
UNBOUND_ERRORS = frozenset(
    {
        "url_missing",
        "url_invalid",
        "url_unparseable",
        "url_mismatch",
    }
)

#: Enum malformed-success error categories.  Boolean-only malformed categories
#: are excluded so a Boolean record cannot pass as an enum record.
ENUM_MALFORMED_ERRORS = frozenset(
    {
        "invalid_json_object",
        "missing_or_unknown_verdict",
        "invalid_detections",
        "missing_summary",
        "missing_url",  # legacy adapter spelling
    }
)

#: Fixed adapter error categories.  Rejecting an unknown value keeps arbitrary
#: adapter text (which could carry a URL or marker) out of the rejection path.
PROVIDER_ERRORS = frozenset(
    {
        "invalid_input",
        "service_unavailable",
        "unexpected_http_status",
        "request_error",
        "invalid_json_object",
        "missing_or_unknown_verdict",
        "invalid_detections",
        "missing_url",
        "missing_summary",
        "invalid_boolean_shape",
        "invalid_boolean_type",
        *UNBOUND_ERRORS,
        "response_url_mismatch",
        "response_url_not_bound",
        "unbound_response",
    }
)

#: The adapter's public case ID shape: ``case-`` plus a 12-character lowercase
#: SHA-256 prefix.  A conforming value is retained; anything else is re-projected
#: through the adapter's ``public_case_id``.
PUBLIC_CASE_ID_PATTERN = re.compile(r"case-[0-9a-f]{12}\Z")


class IntegrationError(RuntimeError):
    """The adapter record cannot yield an app decision.

    ``code`` is a small fixed rejection category suitable for tests, CLI
    diagnostics and handoffs.  It never contains a supplied value.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class IntegrationOutcome:
    """A JSON-ready allowlisted app record and its command exit code."""

    record: dict[str, Any]
    exit_code: int


@dataclass(frozen=True)
class _ProviderView:
    """The validated, small projection of one adapter Provider result."""

    status: str
    http_status: int | None
    verdict: str | None
    finding: str | None
    error: str | None
    detections: int | None


def _mapping(value: Any, field: str, code: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise IntegrationError(code, f"{field} must be an object")
    return value


def _read_case_id(value: Any) -> str:
    """Return an opaque public case ID without copying free text."""

    if not isinstance(value, str) or value.strip() == "":
        raise IntegrationError("case_id_invalid", "case_id must be a non-empty string")
    if PUBLIC_CASE_ID_PATTERN.fullmatch(value):
        return value
    # The adapter's public helper hashes arbitrary input.  Reuse it instead of
    # defining a second opaque-ID scheme.
    return public_case_id(value)


def _read_findings(value: Any) -> list[dict[str, str]]:
    """Validate raw other findings and keep their values for comparison."""

    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        raise IntegrationError("other_findings_invalid", "other_findings must be a list")
    findings: list[dict[str, str]] = []
    for index, item in enumerate(value):
        finding = _mapping(
            item, f"other_findings[{index}]", "other_findings_invalid"
        )
        name = finding.get("name")
        if not isinstance(name, str) or name.strip() == "":
            raise IntegrationError(
                "finding_name_invalid",
                f"other_findings[{index}].name must be a non-empty string",
            )
        status = finding.get("status")
        if not isinstance(status, str) or status not in FINDING_STATUSES:
            raise IntegrationError(
                "other_findings_invalid",
                f"other_findings[{index}].status is not a known finding status",
            )
        findings.append({"name": name, "status": status})
    return findings


def _project_findings(raw_findings: Sequence[Mapping[str, str]]) -> list[dict[str, str]]:
    """Keep only positional public categories and validated statuses.

    The adapter already emits ``finding-<index + 1>``.  A conforming name is
    retained exactly; any other non-empty name is replaced by that positional
    category.  Raw names therefore never reach the public record.
    """

    projected: list[dict[str, str]] = []
    for index, finding in enumerate(raw_findings):
        expected = public_finding_name(index)
        name = finding["name"] if finding["name"] == expected else expected
        projected.append({"name": name, "status": finding["status"]})
    return projected


def _read_provider(value: Any) -> _ProviderView:
    provider = _mapping(value, "provider", "provider_contract_invalid")

    status = provider.get("status")
    if not isinstance(status, str) or status not in PROVIDER_STATUSES:
        raise IntegrationError(
            "provider_status_not_supported",
            "provider.status is not a supported enum status",
        )

    http_status = provider.get("http_status")
    if http_status is not None and type(http_status) is not int:
        raise IntegrationError(
            "provider_http_status_invalid",
            "provider.http_status must be an integer or null",
        )

    verdict = provider.get("verdict")
    if verdict is not None and (
        not isinstance(verdict, str) or verdict not in ENUM_VERDICTS
    ):
        raise IntegrationError(
            "provider_verdict_invalid",
            "provider.verdict is not a known enum verdict",
        )

    finding = provider.get("website_finding")
    if finding is not None and (
        not isinstance(finding, str) or finding not in FINDING_STATUSES
    ):
        raise IntegrationError(
            "provider_finding_invalid",
            "provider.website_finding is not a known finding",
        )

    error = provider.get("error")
    if error is not None:
        if not isinstance(error, str) or error not in PROVIDER_ERRORS:
            raise IntegrationError(
                "provider_error_invalid",
                "provider.error is not a known adapter category",
            )

    detections = provider.get("detections")
    if detections is not None and (
        type(detections) is not int or not 0 <= detections <= DETECTIONS_MAX
    ):
        raise IntegrationError(
            "provider_detections_invalid",
            "provider.detections must be an integer or null",
        )

    # The status is authoritative.  An answered record that also asserts a
    # failed URL match is contradictory; do not let an extra hint override a
    # validated enum answer.
    if status == STATUS_ANSWERED and provider.get("url_match") is False:
        raise IntegrationError(
            "provider_contract_inconsistent",
            "an answered result cannot also report url_match=false",
        )

    return _ProviderView(
        status=status,
        http_status=http_status,
        verdict=verdict,
        finding=finding,
        error=error,
        detections=detections,
    )


def _validate_contract(view: _ProviderView) -> None:
    """Reject an adapter record that is not a consistent enum contract."""

    if view.status == STATUS_ANSWERED:
        if view.http_status != 200:
            raise IntegrationError(
                "answered_http_status_invalid",
                "an answered enum result must use HTTP 200",
            )
        if view.verdict is None:
            raise IntegrationError(
                "answered_verdict_missing",
                "an answered enum result must carry a verdict",
            )
        expected = ENUM_TO_FINDING[view.verdict]
        if view.finding != expected:
            raise IntegrationError(
                "answered_finding_mismatch",
                "the website finding does not match the enum verdict",
            )
        if view.error is not None:
            raise IntegrationError(
                "answered_error_present",
                "an answered enum result must not carry an error",
            )
        return

    if view.verdict is not None:
        raise IntegrationError(
            "non_answered_verdict_present",
            "a non-answered result must not carry a verdict",
        )

    if view.status == STATUS_UNBOUND:
        expected_http = 200
        expected_finding = "unanswered"
        allowed_errors = UNBOUND_ERRORS
    elif view.status == STATUS_INVALID_INPUT:
        expected_http = 422
        expected_finding = "unanswered"
        allowed_errors = frozenset({"invalid_input"})
    elif view.status == STATUS_UNAVAILABLE:
        expected_http = 503
        expected_finding = "unanswered"
        allowed_errors = frozenset({"service_unavailable"})
    elif view.status == STATUS_UNREACHABLE:
        expected_http = None
        expected_finding = "unanswered"
        allowed_errors = frozenset({"request_error"})
    elif view.status == STATUS_MALFORMED:
        expected_http = 200
        expected_finding = None
        allowed_errors = ENUM_MALFORMED_ERRORS
    else:  # STATUS_UNEXPECTED
        if (
            type(view.http_status) is not int
            or not 100 <= view.http_status <= 599
            or view.http_status in {200, 422, 503}
        ):
            raise IntegrationError(
                "non_answered_http_status_mismatch",
                "an unexpected-status result must carry a different HTTP status",
            )
        expected_http = view.http_status
        expected_finding = "unanswered"
        allowed_errors = frozenset({"unexpected_http_status"})

    if view.http_status != expected_http:
        raise IntegrationError(
            "non_answered_http_status_mismatch",
            "the HTTP status does not match the adapter status",
        )
    if view.finding != expected_finding:
        raise IntegrationError(
            "non_answered_finding_mismatch",
            "the website finding does not match the adapter status",
        )
    if view.error not in allowed_errors:
        raise IntegrationError(
            "non_answered_error_mismatch",
            "the error category does not match the adapter status",
        )


def _binding(view: _ProviderView) -> str:
    if view.status == STATUS_ANSWERED:
        return BINDING_EXACT
    if view.status == STATUS_UNBOUND:
        return BINDING_MISMATCH
    if view.status == STATUS_MALFORMED:
        return BINDING_MALFORMED
    return BINDING_NOT_ANSWERED


def _app_finding(view: _ProviderView, binding: str) -> str | None:
    """Resolve the finding the app uses from the validated enum contract."""

    if binding == BINDING_EXACT:
        if view.verdict is None:  # validated above; keeps the type checker honest
            raise IntegrationError(
                "answered_verdict_missing",
                "an answered enum result must carry a verdict",
            )
        return ENUM_TO_FINDING[view.verdict]
    if binding in {BINDING_MISMATCH, BINDING_NOT_ANSWERED}:
        return "unanswered"
    return None


def _final_action(
    website_finding: str | None, other_findings: Sequence[Mapping[str, str]]
) -> str | None:
    if website_finding is None:
        return None
    try:
        # Reuse the reference adapter's published buyer rule.
        return final_action_for(website_finding, other_findings)
    except ReplayError:
        raise IntegrationError(
            "other_findings_invalid",
            "other findings cannot produce a buyer action",
        ) from None


def _decision_basis(binding: str, status: str) -> str:
    if binding == BINDING_EXACT:
        return BASIS_PROVIDER_ANSWER
    if binding == BINDING_MISMATCH:
        return BASIS_MISMATCH
    if binding == BINDING_NOT_ANSWERED:
        # Keep an unsupported input distinct from a service outage even at
        # this app-level category; provider.status/error carry the detail too.
        return (
            BASIS_INVALID_INPUT
            if status == STATUS_INVALID_INPUT
            else BASIS_UNAVAILABLE
        )
    return BASIS_MALFORMED


def _provider_public(
    view: _ProviderView, binding: str, app_finding: str | None
) -> dict[str, Any]:
    """Rebuild the small Provider projection; never copy adapter extras."""

    if binding == BINDING_EXACT:
        public_finding = app_finding
    elif binding == BINDING_NOT_ANSWERED:
        public_finding = "unanswered"
    else:
        # An unbound or malformed success has no usable Provider finding.
        public_finding = None

    record: dict[str, Any] = {
        "status": view.status,
        "http_status": view.http_status,
        # An unbound verdict is not safe to expose as if the app could use it.
        "verdict": view.verdict if binding == BINDING_EXACT else None,
        "website_finding": public_finding,
    }
    if view.error is not None:
        record["error"] = view.error
    return record


def _side(
    provider_value: Any, public_findings: Sequence[Mapping[str, str]]
) -> dict[str, Any]:
    view = _read_provider(provider_value)
    _validate_contract(view)
    binding = _binding(view)
    app_finding = _app_finding(view, binding)
    action = _final_action(app_finding, public_findings)
    return {
        "answer_binding": binding,
        "provider": _provider_public(view, binding, app_finding),
        "website_finding": app_finding,
        "other_findings": [dict(item) for item in public_findings],
        "final_action": action,
        "decision_basis": _decision_basis(binding, view.status),
    }


def _exit_code(record: Mapping[str, Any]) -> int:
    sides = [record]
    comparison = record.get("comparison")
    if comparison is not None:
        sides.append(comparison)
    if any(side["final_action"] is None for side in sides):
        return 2
    if any(side["answer_binding"] != BINDING_EXACT for side in sides):
        return 2
    return 0


def app_decision_from_adapter(
    adapter_record: Mapping[str, Any],
) -> IntegrationOutcome:
    """Translate one sanitized enum adapter record into the app decision.

    The supplied record must declare ``projection: enum``.  A Boolean record is
    rejected before any action, as is an answered enum record whose HTTP status,
    verdict, website finding or error is inconsistent.  The comparison side is
    validated with the same rules.

    The adapter record's own ``final_action``, archived fields, detections,
    summary and free text are ignored.  The app action is recomputed from the
    validated enum mapping and the preserved other findings with the published
    buyer rule.  A response URL mismatch or an unavailable Provider becomes
    ``unanswered`` -> ``REVIEW``; a generic malformed success has no action.
    """

    if not isinstance(adapter_record, Mapping):
        raise IntegrationError("adapter_record_invalid", "adapter record must be an object")

    projection = adapter_record.get("projection")
    if not isinstance(projection, str) or projection != PROJECTION_ENUM:
        raise IntegrationError(
            "projection_not_supported",
            "adapter projection must be enum",
        )

    case_id = _read_case_id(adapter_record.get("case_id"))
    evidence_mode = adapter_record.get("evidence_mode")
    if not isinstance(evidence_mode, str) or evidence_mode not in EVIDENCE_MODES:
        raise IntegrationError(
            "evidence_mode_invalid",
            "evidence_mode must be synthetic or archived",
        )

    raw_findings = _read_findings(adapter_record.get("other_findings"))
    public_findings = _project_findings(raw_findings)
    primary = _side(adapter_record.get("provider"), public_findings)

    comparison_record = adapter_record.get("comparison")
    comparison: dict[str, Any] | None = None
    if comparison_record is not None:
        comparison_mapping = _mapping(
            comparison_record, "comparison", "comparison_contract_invalid"
        )
        if "other_findings" in comparison_mapping:
            comparison_findings = _read_findings(
                comparison_mapping["other_findings"]
            )
            if comparison_findings != raw_findings:
                raise IntegrationError(
                    "comparison_findings_mismatch",
                    "comparison other findings differ from the primary",
                )
        comparison = _side(comparison_mapping.get("provider"), public_findings)

    record: dict[str, Any] = {
        "tool": TOOL,
        "record_version": RECORD_VERSION,
        "integration_mode": INTEGRATION_MODE,
        "integration_mode_label": INTEGRATION_MODE_LABEL,
        "case_id": case_id,
        "evidence_mode": evidence_mode,
        "projection": PROJECTION_ENUM,
        **primary,
        "comparison": comparison,
    }
    return IntegrationOutcome(record=record, exit_code=_exit_code(record))


def integrate_case(
    case_path: str | Path,
    base_url: str,
    *,
    transport: httpx.BaseTransport | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> IntegrationOutcome:
    """Run one workflow case through the reference adapter and the app layer.

    ``transport`` is the adapter's public offline seam.  Pass
    :class:`httpx.MockTransport` (or an in-process ASGI bridge) for tests; the
    default adapter transport contacts only ``base_url`` and never the
    submitted URL.
    """

    adapter_outcome = run_case(
        case_path,
        base_url,
        projection=PROJECTION_ENUM,
        transport=transport,
        timeout=timeout,
    )
    return app_decision_from_adapter(adapter_outcome.record)


def _format_optional(value: Any) -> str:
    return "<none>" if value is None else str(value)


def _format_provider(prefix: str, provider: Mapping[str, Any]) -> list[str]:
    lines = [
        f"{prefix}provider_status: {provider['status']}",
        f"{prefix}provider_http_status: {_format_optional(provider['http_status'])}",
        f"{prefix}provider_verdict: {_format_optional(provider['verdict'])}",
        f"{prefix}provider_finding: {_format_optional(provider['website_finding'])}",
    ]
    if provider.get("error"):
        lines.append(f"{prefix}provider_error: {provider['error']}")
    return lines


def print_record(record: Mapping[str, Any]) -> None:
    """Print the sanitized human summary.  No URL or free text is included."""

    print(f"case: {record['case_id']}")
    print(f"evidence_mode: {record['evidence_mode']}")
    print(
        f"integration_mode: {record['integration_mode']} "
        f"({record['integration_mode_label']})"
    )
    print(f"projection: {record['projection']}")
    print(f"answer_binding: {record['answer_binding']}")
    for line in _format_provider("", record["provider"]):
        print(line)
    print(f"website_finding: {_format_optional(record['website_finding'])}")
    other_findings = record["other_findings"]
    if other_findings:
        print("other_findings:")
        for finding in other_findings:
            print(f"  {finding['name']}: {finding['status']}")
    else:
        print("other_findings: none")
    print(f"final_action: {_format_optional(record['final_action'])}")
    print(f"decision_basis: {record['decision_basis']}")
    comparison = record["comparison"]
    if comparison is not None:
        print("comparison:")
        print(f"  answer_binding: {comparison['answer_binding']}")
        for line in _format_provider("  ", comparison["provider"]):
            print(line)
        print(
            "  website_finding: "
            f"{_format_optional(comparison['website_finding'])}"
        )
        print("  other_findings: same as primary")
        print("  scope: comparison URL only; not the invoice final action")
        print(f"  final_action: {_format_optional(comparison['final_action'])}")
        print(f"  decision_basis: {comparison['decision_basis']}")


def _write_record(path: str | Path, record: Mapping[str, Any]) -> None:
    text = json.dumps(record, indent=2, sort_keys=True) + "\n"
    publish_outputs_atomically([(path, text)])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Buyer-side enum integration: run one workflow case through the "
            "reference adapter, preserve its other invoice findings and report "
            "the app final action. This is reference-only evidence."
        ),
        epilog=(
            "Exit codes: 0 a bound Provider answer produced an app action "
            "(including Unknown/Suspicious -> REVIEW); 2 an unavailable or "
            "unbound answer, a malformed success with no action, an input or "
            "an output-layout error."
        ),
    )
    parser.add_argument("--case", required=True, help="workflow case JSON file")
    parser.add_argument(
        "--base-url",
        required=True,
        help="running Provider base URL, for example http://127.0.0.1:8000",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help="Provider request timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the allowlisted JSON record instead of the human summary",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="write the allowlisted JSON record to this path",
    )
    args = parser.parse_args(argv)

    if args.out:
        try:
            # Reuse the reference adapter's public case/output guard.
            validate_output_path(args.out, args.case)
        except AdapterError:
            print("integration_error: output_layout", file=sys.stderr)
            return 2

    try:
        outcome = integrate_case(
            args.case,
            args.base_url,
            timeout=args.timeout,
        )
    except (AdapterError, ReplayError):
        print("integration_error: invalid_local_input", file=sys.stderr)
        return 2
    except IntegrationError as exc:
        # The code is a fixed identifier; the rejected value is never printed.
        print(f"integration_error: adapter_contract:{exc.code}", file=sys.stderr)
        return 2

    record = outcome.record
    if args.out:
        try:
            _write_record(args.out, record)
        except OSError:
            print("integration_error: output_write_failed", file=sys.stderr)
            return 2

    if args.json:
        print(json.dumps(record, indent=2, sort_keys=True))
    else:
        print_record(record)
    return outcome.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
