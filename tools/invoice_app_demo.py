"""Buyer-side reference adapter for an invoice-review app.

The adapter loads one buyer workflow case from ``fixtures/workflows``, sends the
case's submitted URL to a running Provider over the documented HTTP wire
contract, maps the Provider answer to a website finding and applies the
published buyer rule while the other invoice findings are held fixed.  It never
fetches the submitted URL, never resolves its host and never calls a live
Telegraph node.

Evidence boundary
-----------------
This is a **local reference integration**.  It is not an independent buyer run,
not a routed request, not a Provider-issued buyer action and not payment
authorization.  A ``HOLD`` in this record is the app's local action, not proof
that a buyer issued a hold.

Wire mapping
------------
The enum route is the advised path because it carries uncertainty explicitly::

    POST /v1/url-reputation  {"url": "..."}

    HTTP 200 Safe       -> website finding ``pass``
    HTTP 200 Malicious  -> website finding ``fail``
    HTTP 200 Suspicious -> website finding ``review``
    HTTP 200 Unknown    -> website finding ``review``
    HTTP 422            -> website finding ``unanswered`` (invalid input)
    HTTP 503            -> website finding ``unanswered`` (service unavailable)
    transport failure   -> website finding ``unanswered``

Every enum ``200`` must also echo the requested URL in ``url``.  The adapter
canonicalizes that value with the serving parser and compares it exactly with
the canonical serialized request URL, including path and query.  A missing,
invalid, unparseable or different URL discards the verdict and yields an
``unbound_response`` -> website finding ``unanswered`` (review), never a pass.

The optional Boolean projection uses ``POST /v1/url-verdict``::

    HTTP 200 {"safe": true}  -> ``pass``
    HTTP 200 {"safe": false} -> ``fail``
    HTTP 409                 -> ``review``
    HTTP 422                 -> ``unanswered``
    HTTP 503                 -> ``unanswered``
    transport failure        -> ``unanswered``

A Boolean answer alone does not carry the distinction between ``Suspicious``
and ``Unknown``, and the Boolean response has no URL echo.  It therefore cannot
prove response-to-request binding.  Use it only when separate end-to-end
uncertainty and binding evidence exists; the enum route is advised.

Buyer rule (attributed to Supplier Mind's published decision code)
------------------------------------------------------------------
Any ``fail`` -> ``HOLD``.  Otherwise any ``review`` or ``unanswered`` ->
``REVIEW``.  Otherwise ``RELEASE``.  A Provider ``HOLD`` is not a buyer-issued
hold and never authorizes payment.

Report privacy
--------------
The default human summary, ``--json`` record and ``--out`` file are
allowlist-based.  They contain an opaque case identifier (a hash of the fixture
ID), evidence mode, Provider status, verdict, website finding, detections when
available, positional finding categories and statuses, the final action and the
archived comparison.  They omit the submitted URL, comparison URL, request
body, free-text notes/provenance, raw case IDs, raw finding names and the
Provider response ``url``/``summary`` fields.  ``--include-restricted`` is a
local debugging opt-in that adds the raw identifiers; its output must not be
shared or committed.

``--out`` is validated with the shared evaluation output guard before any
Provider request or write.  It must not be the case file, an existing directory
(including an ancestor of the case) or a symlink/hardlink/case-insensitive
alias of the case.  Publication is atomic, so a failed write leaves the case
bytes unchanged.

Exit codes
----------
* 0 = a completed Provider answer produced a record (including enum
  ``Suspicious``/``Unknown`` and Boolean ``409``)
* 2 = invalid local input, an unbound enum response (URL missing, invalid or
  different), Provider ``422``, Provider ``503``, an unexpected status or an
  unreachable Provider
* 3 = the Provider returned HTTP 200 with a malformed field-level success body
  (wrong type, unknown verdict, missing summary/detections or non-JSON body);
  no final action is invented
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from evaluation.output import (
    OutputLayoutError,
    publish_outputs_atomically,
    validate_output_layout,
)
from threat_provider.urls import URLInputError, parse_url
from tools.replay import Case, ReplayError, buyer_action, load_case

TOOL = "tools.invoice_app_demo"
RECORD_VERSION = 1
RUN_MODE = "local_reference_adapter"
RUN_MODE_LABEL = "local reference adapter; not independent buyer evidence"

PROJECTION_ENUM = "enum"
PROJECTION_BOOLEAN = "boolean"
PROJECTIONS = (PROJECTION_ENUM, PROJECTION_BOOLEAN)
ENDPOINTS = {
    PROJECTION_ENUM: "/v1/url-reputation",
    PROJECTION_BOOLEAN: "/v1/url-verdict",
}

ENUM_VERDICTS = frozenset({"Safe", "Malicious", "Suspicious", "Unknown"})
ENUM_TO_FINDING = {
    "Safe": "pass",
    "Malicious": "fail",
    "Suspicious": "review",
    "Unknown": "review",
}
DETECTIONS_MAX = 1000

STATUS_ANSWERED = "answered"
STATUS_INCONCLUSIVE = "inconclusive"
STATUS_INVALID_INPUT = "invalid_input"
STATUS_UNAVAILABLE = "unavailable"
STATUS_UNREACHABLE = "unreachable"
STATUS_MALFORMED = "malformed"
STATUS_UNBOUND = "unbound_response"
STATUS_UNEXPECTED = "unexpected_status"

FAILURE_STATUSES = frozenset(
    {
        STATUS_INVALID_INPUT,
        STATUS_UNAVAILABLE,
        STATUS_UNREACHABLE,
        STATUS_UNBOUND,
        STATUS_UNEXPECTED,
    }
)

DEFAULT_TIMEOUT_SECONDS = 10.0


class AdapterError(RuntimeError):
    """The adapter cannot build a valid record from its local inputs."""


@dataclass(frozen=True)
class ProviderResult:
    """The small, sanitized projection of one Provider HTTP exchange."""

    status: str
    http_status: int | None
    verdict: str | None
    detections: int | None
    website_finding: str | None
    error: str | None = None


@dataclass(frozen=True)
class AdapterOutcome:
    """A JSON-ready allowlisted record and its command exit code."""

    record: dict[str, Any]
    exit_code: int


def _normalise_base_url(value: str) -> str:
    """Validate the configured Provider base and remove a trailing slash."""

    if not isinstance(value, str) or not value.strip():
        raise AdapterError("base_url must be a non-empty http(s) URL")
    if any(character.isspace() for character in value):
        raise AdapterError("base_url must not contain whitespace")
    try:
        parts = urlsplit(value)
    except ValueError:
        raise AdapterError("base_url is not a valid URL") from None
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise AdapterError("base_url must be an absolute http(s) URL")
    if parts.username is not None or parts.password is not None:
        raise AdapterError("base_url must not contain credentials")
    if parts.query or parts.fragment:
        raise AdapterError("base_url must not contain a query or fragment")
    return value.rstrip("/")


def public_case_id(raw: str) -> str:
    """Return a stable opaque public case label for an arbitrary fixture ID."""

    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"case-{digest}"


def public_finding_name(index: int) -> str:
    """Return a positional public finding category, never free-text input."""

    return f"finding-{index + 1}"


def validate_output_path(
    out_path: str | Path,
    case_path: str | Path,
) -> None:
    """Reject an output destination that aliases or contains the case file.

    The shared evaluation guard resolves both paths, checks case-insensitive
    and symlink/hardlink identity, and rejects an output that is an existing
    directory (including an ancestor of the case).  It is read-only and runs
    before the adapter creates, truncates or publishes anything.
    """

    try:
        validate_output_layout(
            outputs=[("output", out_path)],
            protected_files=[("case", case_path)],
        )
    except (OutputLayoutError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", "invalid_output_layout")
        raise AdapterError(f"output path rejected: {reason}") from None


def _publish_record(out_path: str | Path, record: Mapping[str, Any]) -> None:
    payload = json.dumps(record, indent=2, sort_keys=True) + "\n"
    try:
        publish_outputs_atomically([(out_path, payload)])
    except OSError:
        raise AdapterError("could not publish the output file") from None


def _malformed(http_status: int, error: str) -> ProviderResult:
    return ProviderResult(
        status=STATUS_MALFORMED,
        http_status=http_status,
        verdict=None,
        detections=None,
        website_finding=None,
        error=error,
    )


def _unanswered(status: str, http_status: int | None, error: str) -> ProviderResult:
    return ProviderResult(
        status=status,
        http_status=http_status,
        verdict=None,
        detections=None,
        website_finding="unanswered",
        error=error,
    )


def _decoded_object(response: httpx.Response) -> Mapping[str, Any] | None:
    """Return a JSON object, or ``None`` for a non-JSON or non-object body."""

    try:
        payload = response.json()
    except ValueError:
        return None
    if not isinstance(payload, Mapping):
        return None
    return payload


def _classify_enum(response: httpx.Response, expected_url: str) -> ProviderResult:
    if response.status_code == 422:
        return _unanswered(STATUS_INVALID_INPUT, 422, "invalid_input")
    if response.status_code == 503:
        return _unanswered(STATUS_UNAVAILABLE, 503, "service_unavailable")
    if response.status_code != 200:
        return _unanswered(
            STATUS_UNEXPECTED, response.status_code, "unexpected_http_status"
        )

    payload = _decoded_object(response)
    if payload is None:
        return _malformed(200, "invalid_json_object")

    # The enum answer is accepted only for the URL that was requested.  Compare
    # the serving parser's canonical serialized identity, including path and
    # query.  A missing, invalid or different URL discards the verdict.
    if "url" not in payload:
        return _unanswered(STATUS_UNBOUND, 200, "url_missing")
    response_url = payload["url"]
    if not isinstance(response_url, str) or response_url == "":
        return _unanswered(STATUS_UNBOUND, 200, "url_invalid")
    try:
        canonical_response_url = parse_url(response_url).url
    except URLInputError:
        return _unanswered(STATUS_UNBOUND, 200, "url_unparseable")
    if canonical_response_url != expected_url:
        return _unanswered(STATUS_UNBOUND, 200, "url_mismatch")

    verdict = payload.get("verdict")
    if not isinstance(verdict, str) or verdict not in ENUM_VERDICTS:
        return _malformed(200, "missing_or_unknown_verdict")
    detections = payload.get("detections")
    if type(detections) is not int or not 0 <= detections <= DETECTIONS_MAX:
        return _malformed(200, "invalid_detections")
    if not isinstance(payload.get("summary"), str) or payload["summary"] == "":
        return _malformed(200, "missing_summary")

    return ProviderResult(
        status=STATUS_ANSWERED,
        http_status=200,
        verdict=verdict,
        detections=detections,
        website_finding=ENUM_TO_FINDING[verdict],
    )


def _classify_boolean(response: httpx.Response) -> ProviderResult:
    if response.status_code == 409:
        return ProviderResult(
            status=STATUS_INCONCLUSIVE,
            http_status=409,
            verdict=None,
            detections=None,
            website_finding="review",
        )
    if response.status_code == 422:
        return _unanswered(STATUS_INVALID_INPUT, 422, "invalid_input")
    if response.status_code == 503:
        return _unanswered(STATUS_UNAVAILABLE, 503, "service_unavailable")
    if response.status_code != 200:
        return _unanswered(
            STATUS_UNEXPECTED, response.status_code, "unexpected_http_status"
        )

    payload = _decoded_object(response)
    if payload is None:
        return _malformed(200, "invalid_json_object")
    # The Boolean trial contract is exactly {"safe": true} or {"safe": false}.
    if set(payload) != {"safe"}:
        return _malformed(200, "invalid_boolean_shape")
    safe = payload["safe"]
    if type(safe) is not bool:
        return _malformed(200, "invalid_boolean_type")
    return ProviderResult(
        status=STATUS_ANSWERED,
        http_status=200,
        verdict=None,
        detections=None,
        website_finding="pass" if safe else "fail",
    )


def _call_provider(
    client: httpx.Client,
    endpoint: str,
    url: str,
    projection: str,
) -> ProviderResult:
    try:
        response = client.post(endpoint, json={"url": url})
    except (httpx.HTTPError, httpx.InvalidURL):
        # Never include exception text: it can contain the configured base or
        # the submitted URL.  The category is enough for the buyer record.
        return _unanswered(STATUS_UNREACHABLE, None, "request_error")
    if projection == PROJECTION_ENUM:
        return _classify_enum(response, url)
    return _classify_boolean(response)


def final_action_for(
    website_finding: str | None,
    other_findings: tuple[Mapping[str, str], ...] | list[Mapping[str, str]],
) -> str | None:
    """Apply the published buyer rule to the website and other findings.

    Returns ``None`` when the Provider did not produce a usable website
    finding.  A malformed success never becomes a release.
    """

    if website_finding is None:
        return None
    findings = [{"status": website_finding}]
    findings.extend({"status": finding["status"]} for finding in other_findings)
    return buyer_action(findings)


def _public_other_findings(
    case: Case, *, include_restricted: bool
) -> list[dict[str, str]]:
    if include_restricted:
        return [dict(finding) for finding in case.other_findings]
    return [
        {
            "name": public_finding_name(index),
            "status": finding["status"],
        }
        for index, finding in enumerate(case.other_findings)
    ]


def _provider_record(result: ProviderResult) -> dict[str, Any]:
    record: dict[str, Any] = {
        "status": result.status,
        "http_status": result.http_status,
        "verdict": result.verdict,
        "detections": result.detections,
        "website_finding": result.website_finding,
    }
    if result.error is not None:
        record["error"] = result.error
    return record


def _changed(final_action: str | None, archived_action: str | None) -> bool | None:
    if final_action is None or archived_action is None:
        return None
    return final_action != archived_action


def _exit_code(primary: ProviderResult, comparison: ProviderResult | None) -> int:
    results = [primary] if comparison is None else [primary, comparison]
    if any(result.status == STATUS_MALFORMED for result in results):
        return 3
    if any(result.status in FAILURE_STATUSES for result in results):
        return 2
    return 0


def run_case(
    case_path: str | Path,
    base_url: str,
    *,
    projection: str = PROJECTION_ENUM,
    transport: httpx.BaseTransport | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    include_restricted: bool = False,
) -> AdapterOutcome:
    """Run one workflow case against a Provider and return its buyer record.

    ``transport`` is the test seam: pass :class:`httpx.MockTransport` for an
    offline test.  The default transport only contacts ``base_url`` and never
    the submitted URL.
    """

    if projection not in PROJECTIONS:
        raise AdapterError(f"projection must be one of {list(PROJECTIONS)}")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or timeout <= 0
    ):
        raise AdapterError("timeout must be a positive number of seconds")

    normalised_base = _normalise_base_url(base_url)
    case = load_case(Path(case_path))
    endpoint = ENDPOINTS[projection]

    try:
        client = httpx.Client(
            base_url=normalised_base,
            transport=transport,
            timeout=timeout,
            follow_redirects=False,
            # Ignore ambient proxy variables so the configured base is the only
            # network destination the adapter contacts by default.
            trust_env=False,
        )
    except (httpx.InvalidURL, ValueError):
        raise AdapterError("base_url is not a valid Provider URL") from None

    with client:
        primary = _call_provider(client, endpoint, case.parsed.url, projection)
        comparison = None
        if case.comparison is not None:
            comparison = _call_provider(
                client, endpoint, case.comparison.url, projection
            )

    other_findings = _public_other_findings(case, include_restricted=include_restricted)
    primary_action = final_action_for(primary.website_finding, case.other_findings)
    archived_action = case.data.get("archived_final_action")
    archived = {
        "website_finding": case.data["archived_website_finding"],
        "final_action": archived_action,
    }

    raw_case_id = str(case.data["case_id"])
    record: dict[str, Any] = {
        "tool": TOOL,
        "record_version": RECORD_VERSION,
        "case_id": public_case_id(raw_case_id),
        "evidence_mode": case.data["evidence_mode"],
        "run_mode": RUN_MODE,
        "run_mode_label": RUN_MODE_LABEL,
        "projection": projection,
        "provider": _provider_record(primary),
        "other_findings": other_findings,
        "final_action": primary_action,
        "archived": archived,
        "changed_from_archived": _changed(primary_action, archived_action),
        "comparison": None,
    }

    if comparison is not None:
        comparison_action = final_action_for(
            comparison.website_finding, case.other_findings
        )
        record["comparison"] = {
            "provider": _provider_record(comparison),
            "other_findings": [dict(finding) for finding in other_findings],
            "final_action": comparison_action,
            "changed_from_archived": _changed(comparison_action, archived_action),
        }

    if include_restricted:
        # Explicit local-debug opt-in.  The default record never carries these.
        record["case_id_restricted"] = raw_case_id
        record["url"] = case.parsed.url
        record["notes"] = case.data["notes"]
        record["provenance"] = case.data["provenance"]
        if case.comparison is not None:
            record["comparison_url"] = case.comparison.url

    return AdapterOutcome(record=record, exit_code=_exit_code(primary, comparison))


def _format_provider(provider: Mapping[str, Any]) -> list[str]:
    lines = [
        f"provider_status: {provider['status']}",
        "http_status: "
        f"{'<none>' if provider['http_status'] is None else provider['http_status']}",
        f"provider_verdict: {provider['verdict'] or '<none>'}",
        f"website_finding: {provider['website_finding'] or '<none>'}",
        "detections: "
        f"{'<none>' if provider['detections'] is None else provider['detections']}",
    ]
    if provider.get("error"):
        lines.append(f"provider_error: {provider['error']}")
    return lines


def _format_action(action: str | None) -> str:
    return action or "<none>"


def _format_changed(changed: bool | None) -> str:
    return "<not recorded>" if changed is None else str(changed).lower()


def print_record(record: Mapping[str, Any]) -> None:
    """Print the sanitized human summary.  No URL or free text is included."""

    print(f"case: {record['case_id']}")
    if record.get("case_id_restricted"):
        print(f"case_id_restricted: {record['case_id_restricted']}")
    print(f"evidence_mode: {record['evidence_mode']}")
    print(f"run_mode: {record['run_mode']} ({RUN_MODE_LABEL})")
    print(f"projection: {record['projection']}")
    if record.get("url"):
        print(f"url: {record['url']}")
    if record.get("comparison_url"):
        print(f"comparison_url: {record['comparison_url']}")
    for line in _format_provider(record["provider"]):
        print(line)
    other_findings = record["other_findings"]
    if other_findings:
        print("other_findings:")
        for finding in other_findings:
            print(f"  {finding['name']}: {finding['status']}")
    else:
        print("other_findings: none")
    print(f"final_action: {_format_action(record['final_action'])}")
    archived = record["archived"]
    print(f"archived_website_finding: {archived['website_finding']}")
    print(
        "archived_final_action: "
        f"{_format_action(archived.get('final_action'))}"
    )
    print(f"changed_from_archived: {_format_changed(record['changed_from_archived'])}")
    if record.get("notes"):
        print(f"notes: {record['notes']}")
    if record.get("provenance"):
        print(f"provenance: {record['provenance']}")
    comparison = record.get("comparison")
    if comparison:
        print("comparison:")
        for line in _format_provider(comparison["provider"]):
            print(f"  {line}")
        print(f"  final_action: {_format_action(comparison['final_action'])}")
        print(
            "  changed_from_archived: "
            f"{_format_changed(comparison['changed_from_archived'])}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Reference buyer adapter: send one workflow case to a running "
            "Provider over HTTP, preserve its other invoice findings and "
            "report the local final action. It never fetches the submitted URL."
        ),
        epilog=(
            "Exit codes: 0 a completed Provider answer produced a record; "
            "2 invalid input, an unbound Provider answer, Provider 422/503, "
            "an unexpected status or an unreachable Provider; 3 a malformed "
            "HTTP 200 success body with no usable field-level answer."
        ),
    )
    parser.add_argument("--case", required=True, help="workflow case JSON file")
    parser.add_argument(
        "--base-url",
        required=True,
        help="running Provider base URL, for example http://127.0.0.1:8000",
    )
    parser.add_argument(
        "--projection",
        choices=PROJECTIONS,
        default=PROJECTION_ENUM,
        help=(
            "wire projection; enum is advised because it carries uncertainty "
            "explicitly (default: enum)"
        ),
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
        help=(
            "write the allowlisted JSON record to this path; it must not alias "
            "the case file (restricted fields only with --include-restricted)"
        ),
    )
    parser.add_argument(
        "--include-restricted",
        action="store_true",
        help=(
            "local debugging only: add the submitted URL, comparison URL and "
            "free-text notes/provenance. Prints a warning; do not share."
        ),
    )
    args = parser.parse_args(argv)

    if args.include_restricted:
        print(
            "warning: --include-restricted adds raw URLs and free-text notes to "
            "this output; do not share, publish or commit it.",
            file=sys.stderr,
        )

    if args.out:
        try:
            validate_output_path(args.out, args.case)
        except AdapterError as exc:
            print(f"adapter_error: {exc}", file=sys.stderr)
            return 2

    try:
        outcome = run_case(
            args.case,
            args.base_url,
            projection=args.projection,
            timeout=args.timeout,
            include_restricted=args.include_restricted,
        )
    except (AdapterError, ReplayError) as exc:
        print(f"adapter_error: {exc}", file=sys.stderr)
        return 2

    record = outcome.record
    if args.out:
        try:
            # Revalidate immediately before publication to narrow any
            # validate-then-write race with the case file.
            validate_output_path(args.out, args.case)
            _publish_record(args.out, record)
        except AdapterError as exc:
            print(f"adapter_error: {exc}", file=sys.stderr)
            return 2
    if args.json:
        print(json.dumps(record, indent=2, sort_keys=True))
    else:
        print_record(record)
    return outcome.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
