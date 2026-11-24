"""Replay one buyer workflow case against one pinned local evidence snapshot.

The command is offline and read-only::

    python -m tools.replay --case fixtures/workflows/swapped.json --state-dir .local/demo

It uses the production :func:`threat_provider.urls.parse_url`,
:meth:`threat_provider.store.GenerationStore.open_snapshot` and
:func:`threat_provider.policy.decide` with the default baseline policy at the
fixture's pinned ``as_of`` instant.  It never fetches the submitted URL, never
calls a live Provider and never writes to the snapshot.

Evidence labels
---------------
``fixtures/workflows`` cases carry ``evidence_mode`` describing where the
archived fields came from (``synthetic`` or ``archived``).  A replay run is
always labelled ``local_counterfactual``: it is not an archived capture and it
is not a new live call.  The archived website finding, the other fixed findings
and the archived final action are reconstructed from the fixture.

Report privacy
--------------
The default human summary, ``--json`` record and ``--out`` file are
allowlist-based: case and evidence labels, snapshot/policy identity, the
decision, matched source ids/scopes/checked times, actions and the changed flag.
They omit the submitted URL (host, path, query and fragment), the optional
comparison URL, free-text notes/provenance/limitations and every submitted
input.  ``--include-restricted`` is a local debugging opt-in that adds those
fields and prints a warning; its output must not be shared or committed.  The
case file remains the restricted local input source.

Buyer rule (attributed to Supplier Mind's published decision code)
------------------------------------------------------------------
Any ``fail`` -> ``HOLD``.  Otherwise any ``review`` or ``unanswered`` ->
``REVIEW``.  Otherwise ``RELEASE``.  A missing or unreadable generation maps
the website finding to ``unanswered``, matching the production HTTP 503 path.
A missing state directory or an explicit snapshot identity mismatch is a hard
replay error: the replay could not run at all.

Exit codes
----------
* 0 = the replay ran and produced a valid allowlisted record, even when the
  local action differs from the archived action (a mismatch is evidence)
* 1 = the case, state directory or snapshot could not be replayed
* 2 = ``--fail-on-diff`` was supplied and the local action differs
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from threat_provider.feeds import isoformat_utc, parse_iso8601_utc
from threat_provider.policy import DEFAULT_POLICY, Policy, decide
from threat_provider.store import GenerationStore, Snapshot, SnapshotError
from threat_provider.urls import ParsedURL, URLInputError, parse_url

CASE_VERSION = 1
EVIDENCE_MODES = frozenset({"synthetic", "archived"})
FINDING_STATUSES = frozenset({"pass", "fail", "review", "unanswered"})
WEBSITE_FINDINGS = frozenset({"safe", "fail", "review", "unanswered"})
ACTIONS = frozenset({"HOLD", "REVIEW", "RELEASE"})
VERDICT_TO_FINDING = {
    "Safe": "pass",
    "Malicious": "fail",
    "Suspicious": "review",
    "Unknown": "review",
}
WEBSITE_TO_FINDING = {
    "safe": "pass",
    "fail": "fail",
    "review": "review",
    "unanswered": "unanswered",
}
RUN_MODE = "local_counterfactual"
RUN_MODE_LABEL = (
    "local counterfactual; not an archived capture and not a new live call"
)
CASE_REQUIRED = (
    "version",
    "case_id",
    "evidence_mode",
    "as_of",
    "url",
    "archived_website_finding",
    "other_findings",
    "provenance",
    "notes",
)
CASE_ALLOWED = frozenset(CASE_REQUIRED) | {
    "snapshot_id",
    "archived_final_action",
    "comparison_url",
}
FINDING_KEYS = frozenset({"name", "status", "provenance"})


class ReplayError(RuntimeError):
    """The case or local snapshot cannot produce a valid replay record."""


@dataclass(frozen=True)
class Case:
    path: Path
    sha256: str
    data: Mapping[str, Any]
    as_of: datetime
    parsed: ParsedURL
    comparison: ParsedURL | None
    other_findings: tuple[Mapping[str, str], ...]
    archived_counterfactual: str


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _is_reserved_test_host(hostname: str) -> bool:
    return hostname == "test" or hostname.endswith(".test")


def _parse_case_url(value: Any, *, field: str, evidence_mode: str) -> ParsedURL:
    if not _is_nonempty_str(value):
        raise ReplayError(f"{field} must be a non-empty string")
    try:
        parsed = parse_url(value)
    except URLInputError as exc:
        # Never echo the submitted URL in an error message.
        raise ReplayError(f"{field} is not an acceptable URL: {exc.reason}") from None
    if evidence_mode == "synthetic" and not _is_reserved_test_host(parsed.hostname):
        raise ReplayError(
            f"{field} must use a reserved .test host for a synthetic case"
        )
    return parsed


def buyer_action(findings: Sequence[Mapping[str, Any]]) -> str:
    """Apply the published buyer rule and validate each finding status."""

    statuses: list[str] = []
    for finding in findings:
        status = finding.get("status")
        if not isinstance(status, str) or status not in FINDING_STATUSES:
            raise ReplayError(f"unknown finding status: {status!r}")
        statuses.append(status)
    if any(status == "fail" for status in statuses):
        return "HOLD"
    if any(status in {"review", "unanswered"} for status in statuses):
        return "REVIEW"
    return "RELEASE"


def _validate_other_findings(value: Any) -> tuple[dict[str, str], ...]:
    if not isinstance(value, list):
        raise ReplayError("other_findings must be a list")
    findings: list[dict[str, str]] = []
    for index, item in enumerate(value):
        path = f"other_findings.{index}"
        if not isinstance(item, Mapping):
            raise ReplayError(f"{path} must be an object")
        extra = set(item) - FINDING_KEYS
        missing = FINDING_KEYS - set(item)
        if extra:
            raise ReplayError(f"{path} has unsupported field(s): {sorted(extra)}")
        if missing:
            raise ReplayError(f"{path} is missing field(s): {sorted(missing)}")
        for key in ("name", "status", "provenance"):
            if not _is_nonempty_str(item.get(key)):
                raise ReplayError(f"{path}.{key} must be a non-empty string")
        if item["status"] not in FINDING_STATUSES:
            raise ReplayError(f"{path}.status is not a known finding status")
        findings.append(
            {
                "name": str(item["name"]),
                "status": str(item["status"]),
                "provenance": str(item["provenance"]),
            }
        )
    return tuple(findings)


def load_case(path: Path) -> Case:
    """Load and strictly validate one workflow fixture."""

    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ReplayError(f"could not read case file: {exc}") from None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ReplayError("case file is not valid UTF-8 JSON") from None
    if not isinstance(data, Mapping):
        raise ReplayError("case file must be a JSON object")
    extra = set(data) - CASE_ALLOWED
    missing = set(CASE_REQUIRED) - set(data)
    if extra:
        raise ReplayError(f"case has unsupported field(s): {sorted(extra)}")
    if missing:
        raise ReplayError(f"case is missing field(s): {sorted(missing)}")
    if type(data.get("version")) is not int or data.get("version") != CASE_VERSION:
        raise ReplayError(f"case version must be the integer {CASE_VERSION}")
    for key in ("case_id", "provenance", "notes"):
        if not _is_nonempty_str(data.get(key)):
            raise ReplayError(f"case field {key!r} must be a non-empty string")
    evidence_mode = data.get("evidence_mode")
    if not isinstance(evidence_mode, str) or evidence_mode not in EVIDENCE_MODES:
        raise ReplayError(f"evidence_mode must be one of {sorted(EVIDENCE_MODES)}")
    try:
        as_of = parse_iso8601_utc(data["as_of"], field_name="as_of")
    except (TypeError, ValueError):
        raise ReplayError("as_of must be an ISO-8601 UTC instant") from None
    archived_website = data.get("archived_website_finding")
    if (
        not isinstance(archived_website, str)
        or archived_website not in WEBSITE_FINDINGS
    ):
        raise ReplayError(
            f"archived_website_finding must be one of {sorted(WEBSITE_FINDINGS)}"
        )
    archived_final = data.get("archived_final_action")
    if archived_final is not None and (
        not isinstance(archived_final, str) or archived_final not in ACTIONS
    ):
        raise ReplayError(f"archived_final_action must be one of {sorted(ACTIONS)}")
    expected_snapshot = data.get("snapshot_id")
    if expected_snapshot is not None and not _is_nonempty_str(expected_snapshot):
        raise ReplayError("snapshot_id must be a non-empty string when present")
    other_findings = _validate_other_findings(data.get("other_findings"))
    parsed = _parse_case_url(
        data.get("url"), field="url", evidence_mode=str(evidence_mode)
    )
    comparison = None
    if "comparison_url" in data:
        comparison = _parse_case_url(
            data.get("comparison_url"),
            field="comparison_url",
            evidence_mode=str(evidence_mode),
        )

    archived_findings = _with_website(
        str(archived_website), other_findings, origin="archived_fixture"
    )
    archived_counterfactual = buyer_action(archived_findings)
    if archived_final is not None and archived_counterfactual != archived_final:
        raise ReplayError(
            "archived fixture is inconsistent: the archived website finding plus "
            f"other_findings produce {archived_counterfactual}, but "
            f"archived_final_action is {archived_final}"
        )

    return Case(
        path=path,
        sha256=hashlib.sha256(raw).hexdigest(),
        data=data,
        as_of=as_of,
        parsed=parsed,
        comparison=comparison,
        other_findings=other_findings,
        archived_counterfactual=archived_counterfactual,
    )


def _with_website(
    website_finding: str,
    other_findings: Sequence[Mapping[str, str]],
    *,
    origin: str,
) -> list[dict[str, str]]:
    findings = [
        {
            "name": "website_url",
            "status": WEBSITE_TO_FINDING[website_finding],
            "website_finding": website_finding,
            "origin": origin,
        }
    ]
    for finding in other_findings:
        findings.append(
            {
                "name": finding["name"],
                "status": finding["status"],
                "origin": "archived_fixture_held_fixed",
                "provenance": finding["provenance"],
            }
        )
    return findings


def _evaluate(
    parsed: ParsedURL,
    snapshot: Snapshot,
    as_of: datetime,
    policy: Policy,
) -> dict[str, Any]:
    decision = decide(
        parsed=parsed,
        snapshot=snapshot,
        policy=policy,
        at=as_of,
    )
    finding = VERDICT_TO_FINDING.get(decision.verdict)
    if finding is None:
        raise ReplayError(f"policy returned an unsupported verdict {decision.verdict!r}")
    return {
        "verdict": decision.verdict,
        "website_finding": finding,
        "matched_sources": [
            {
                "source_id": match.source_id,
                "scope": match.scope,
                "checked_at": isoformat_utc(match.checked_at),
            }
            for match in decision.matched_sources
        ],
        "matched_scope": decision.matched_scope,
        "detections": int(decision.detections),
        "reason_codes": list(decision.reason_codes),
        "model_id": decision.model_id,
    }


def _unanswered_actual(reason: str) -> dict[str, Any]:
    return {
        "verdict": None,
        "website_finding": "unanswered",
        "matched_sources": [],
        "matched_scope": None,
        "detections": 0,
        "reason_codes": [reason],
        "model_id": None,
    }


def _snapshot_record(snapshot: Snapshot, expected: str | None) -> dict[str, Any]:
    return {
        "expected_id": expected,
        "actual_id": snapshot.snapshot_id,
        "synthetic": snapshot.synthetic,
        "fixture_clock": (
            None
            if snapshot.fixture_clock is None
            else isoformat_utc(snapshot.fixture_clock)
        ),
        "checksum": snapshot.checksum,
        "error": None,
    }


LIMITATIONS = (
    "No live Telegraph node or Provider was called.",
    "No submitted URL was fetched, resolved or visited.",
    "The run is a local counterfactual, not an archived capture.",
    "A local replay proves decision reproduction against one pinned snapshot only.",
)

FINDING_REPORT_KEYS = ("name", "status", "origin", "website_finding")
ARCHIVED_FINDING_KEYS = ("name", "status")


def _report_finding(finding: Mapping[str, Any]) -> dict[str, Any]:
    """Keep only allowlisted finding fields; omit free-text provenance."""

    return {
        key: finding[key]
        for key in FINDING_REPORT_KEYS
        if key in finding
    }


def _report_findings(findings: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [_report_finding(finding) for finding in findings]


def _report_archived_findings(
    findings: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    return [
        {key: finding[key] for key in ARCHIVED_FINDING_KEYS if key in finding}
        for finding in findings
    ]


def run_replay(
    case_path: str | Path,
    state_dir: str | Path,
    *,
    include_restricted: bool = False,
) -> dict[str, Any]:
    """Replay one case and return a JSON-ready record.

    The default record is allowlist-based and omits the submitted URL,
    comparison URL and free-text notes/provenance.  ``include_restricted`` is a
    local debugging opt-in; its output must not be published.
    """

    case = load_case(Path(case_path))
    state_path = Path(state_dir)
    if not state_path.is_dir():
        raise ReplayError(f"state directory not found: {state_path}")

    expected_snapshot = case.data.get("snapshot_id")
    store = GenerationStore(state_path, clock=lambda: case.as_of)
    store_error: str | None = None
    try:
        snapshot = store.open_snapshot()
    except SnapshotError as exc:
        snapshot = None
        store_error = str(exc)

    if snapshot is None:
        reason = (
            "unreadable_generation" if store_error is not None else "no_readable_generation"
        )
        actual = _unanswered_actual(reason)
        snapshot_info = {
            "expected_id": expected_snapshot,
            "actual_id": None,
            "synthetic": None,
            "fixture_clock": None,
            "checksum": None,
            "error": store_error,
        }
        comparison_actual = (
            _unanswered_actual(reason) if case.comparison is not None else None
        )
    else:
        try:
            if expected_snapshot is not None and expected_snapshot != snapshot.snapshot_id:
                raise ReplayError(
                    "snapshot id mismatch: expected "
                    f"{expected_snapshot!r}, opened {snapshot.snapshot_id!r}"
                )
            try:
                actual = _evaluate(case.parsed, snapshot, case.as_of, DEFAULT_POLICY)
            except SnapshotError:
                actual = _unanswered_actual("unreadable_generation")
            comparison_actual = None
            if case.comparison is not None:
                try:
                    comparison_actual = _evaluate(
                        case.comparison, snapshot, case.as_of, DEFAULT_POLICY
                    )
                except SnapshotError:
                    comparison_actual = _unanswered_actual("unreadable_generation")
            snapshot_info = _snapshot_record(snapshot, expected_snapshot)
        finally:
            snapshot.close()

    final_findings = _with_website(
        actual["website_finding"],
        case.other_findings,
        origin="actual_provider_replay",
    )
    final_action = buyer_action(final_findings)
    archived_final = case.data.get("archived_final_action")
    changed = None if archived_final is None else final_action != archived_final

    archived = {
        "website_finding": case.data["archived_website_finding"],
        "other_findings": _report_archived_findings(case.other_findings),
        "counterfactual_action": case.archived_counterfactual,
        "final_action": archived_final,
        "action_matches_reconstruction": (
            None
            if archived_final is None
            else archived_final == case.archived_counterfactual
        ),
        "source": (
            "archived fixture fields"
            if case.data["evidence_mode"] == "archived"
            else "synthetic fixture archived fields"
        ),
    }

    comparison_record = None
    comparison_findings = None
    if comparison_actual is not None and case.comparison is not None:
        comparison_findings = _with_website(
            comparison_actual["website_finding"],
            case.other_findings,
            origin="actual_provider_replay",
        )
        comparison_action = buyer_action(comparison_findings)
        comparison_record = {
            "actual": comparison_actual,
            "findings": _report_findings(comparison_findings),
            "final_action": comparison_action,
            "changed_from_archived": (
                None
                if archived_final is None
                else comparison_action != archived_final
            ),
        }

    record: dict[str, Any] = {
        "tool": "tools.replay",
        "record_version": 1,
        "case_id": case.data["case_id"],
        "case_sha256": case.sha256,
        "evidence_mode": case.data["evidence_mode"],
        "run_mode": RUN_MODE,
        "run_mode_label": RUN_MODE_LABEL,
        "as_of": isoformat_utc(case.as_of),
        "snapshot": snapshot_info,
        "policy": {"id": DEFAULT_POLICY.policy_id},
        "actual": actual,
        "findings": _report_findings(final_findings),
        "final_action": final_action,
        "archived": archived,
        "changed_from_archived": changed,
        "comparison": comparison_record,
    }

    if include_restricted:
        # Explicit local-debug opt-in.  The default record never carries these.
        record["url"] = case.parsed.url
        record["provenance"] = case.data["provenance"]
        record["notes"] = case.data["notes"]
        record["limitations"] = list(LIMITATIONS)
        record["findings"] = [dict(finding) for finding in final_findings]
        record["archived"]["other_findings"] = [
            dict(finding) for finding in case.other_findings
        ]
        if comparison_record is not None and comparison_findings is not None:
            record["comparison"]["url"] = case.comparison.url
            record["comparison"]["findings"] = [
                dict(finding) for finding in comparison_findings
            ]

    return record


def _matched_sources_text(actual: Mapping[str, Any]) -> str:
    sources = actual.get("matched_sources") or []
    if not sources:
        return "none"
    return ", ".join(
        f"{source.get('source_id')} ({source.get('scope')})" for source in sources
    )


def print_record(record: Mapping[str, Any]) -> None:
    """Print the human-readable replay summary with no feed entry keys.

    The default record has no URL or free-text fields.  ``--include-restricted``
    adds them for local debugging only.
    """

    print(f"case: {record['case_id']}")
    print(f"evidence_mode: {record['evidence_mode']}")
    print(f"run_mode: {record['run_mode']} ({RUN_MODE_LABEL})")
    if record.get("url"):
        print(f"url: {record['url']}")
    print(f"as_of: {record['as_of']}")
    snapshot = record.get("snapshot") or {}
    print(
        "snapshot_id: "
        f"{snapshot.get('actual_id') or '<none>'} "
        f"(expected {snapshot.get('expected_id') or '<unpinned>'})"
    )
    print(f"policy_id: {record['policy']['id']}")
    actual = record["actual"]
    print(f"actual_verdict: {actual.get('verdict') or '<none>'}")
    print(f"website_finding: {actual['website_finding']}")
    print(f"matched_sources: {_matched_sources_text(actual)}")
    print(f"final_action: {record['final_action']}")
    archived = record["archived"]
    print(f"archived_website_finding: {archived['website_finding']}")
    print(f"archived_final_action: {archived.get('final_action') or '<not recorded>'}")
    changed = record["changed_from_archived"]
    print(
        "changed_from_archived: "
        f"{'<not recorded>' if changed is None else str(changed).lower()}"
    )
    if record.get("provenance"):
        print(f"provenance: {record['provenance']}")
    if record.get("notes"):
        print(f"notes: {record['notes']}")
    comparison = record.get("comparison")
    if comparison:
        comparison_actual = comparison["actual"]
        print("comparison:")
        if comparison.get("url"):
            print(f"  url: {comparison['url']}")
        print(f"  actual_verdict: {comparison_actual.get('verdict') or '<none>'}")
        print(f"  website_finding: {comparison_actual['website_finding']}")
        print(f"  matched_sources: {_matched_sources_text(comparison_actual)}")
        print(f"  final_action: {comparison['final_action']}")
        comparison_changed = comparison["changed_from_archived"]
        print(
            "  changed_from_archived: "
            f"{'<not recorded>' if comparison_changed is None else str(comparison_changed).lower()}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Replay one buyer workflow case against a pinned local evidence "
            "snapshot. The run is a local counterfactual: it never fetches the "
            "submitted URL and never calls a live Provider."
        ),
        epilog=(
            "Exit codes: 0 replay produced a valid record (a difference from the "
            "archived action is evidence); 1 the case or snapshot could not be "
            "replayed; 2 --fail-on-diff was supplied and the actions differ."
        ),
    )
    parser.add_argument("--case", required=True, help="workflow case JSON file")
    parser.add_argument(
        "--state-dir",
        required=True,
        help="local state directory containing current.json and snapshots/",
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
            "write the allowlisted JSON record to this path "
            "(restricted fields only with --include-restricted)"
        ),
    )
    parser.add_argument(
        "--include-restricted",
        action="store_true",
        help=(
            "local debugging only: add the submitted URL, comparison URL and "
            "free-text notes/provenance to the record. Prints a warning; do not "
            "share the output."
        ),
    )
    parser.add_argument(
        "--fail-on-diff",
        action="store_true",
        help="return 2 when the local final action differs from the archived action",
    )
    args = parser.parse_args(argv)

    if args.include_restricted:
        print(
            "warning: --include-restricted adds raw URLs and free-text notes to "
            "this output; do not share, publish or commit it.",
            file=sys.stderr,
        )

    try:
        record = run_replay(
            args.case,
            args.state_dir,
            include_restricted=args.include_restricted,
        )
    except ReplayError as exc:
        print(f"replay_error: {exc}", file=sys.stderr)
        return 1

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(record, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    if args.json:
        print(json.dumps(record, indent=2, sort_keys=True))
    else:
        print_record(record)
    if args.fail_on_diff and record["changed_from_archived"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
