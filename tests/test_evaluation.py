"""W05 evaluation tests: fixture, policy-regression and empirical modes.

Stage-2/3 tests import the production URL parser, snapshot store and policy
because that is exactly the path under test.  They still use reserved ``.test``
fixtures and temporary generations: no socket, refresh or real feed is used.
The toy manifest's ``expected_verdict`` remains a fixture decision;
``demo-policy.jsonl`` uses it only as a frozen regression oracle, and
``empirical.jsonl`` pins one decision instant and snapshot per case.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import math
import socket
import urllib.request
from collections import Counter
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import pytest

from evaluation import MetricError
from evaluation.dataset import (
    CaseValidationError,
    ConflictingLabelError,
    ContextConsistencyError,
    ContextOverrides,
    DuplicateCaseIDError,
    ExactDuplicateError,
    NoAdmissibleCasesError,
    load_empirical_manifest,
    load_manifest,
    parse_case,
)
from evaluation.metrics import (
    Interval,
    UnknownVerdictError,
    classify_verdict,
    compute_metrics,
    evaluate_gates,
    group_cluster_bootstrap,
)
from evaluation.report import (
    EMPIRICAL_RETROSPECTIVE,
    POLICY_EVIDENCE_MODE,
    PROSPECTIVE_SHADOW,
    build_empirical_report,
    build_policy_report,
    build_report,
)
from evaluation.scorer import (
    PolicyScoringError,
    compare_runs,
    run_empirical,
    run_policy,
)
from evaluation.splits import (
    SplitAssignmentError,
    SplitChronologyError,
    SplitLeakageError,
    assign_splits,
    find_chronology_violations,
    find_leakage,
)
from threat_provider.model import (
    ARTIFACT_SCHEMA_VERSION,
    FEATURE_SCHEMA_VERSION,
    LinearModelScorer,
    ModelArtifactError,
    ModelScopeError,
    artifact_checksum,
    extract_features,
    load_model_artifact,
    seal_artifact,
    stable_sigmoid,
    validate_artifact,
)
from threat_provider.policy import DEFAULT_POLICY, Policy, decide
from threat_provider.store import GenerationStore
from threat_provider.urls import parse_url
from tools.evaluate import main as evaluate_main
from tools.sync_feeds import sync_from_fixtures

REPO_ROOT = Path(__file__).resolve().parents[1]
TOY = REPO_ROOT / "fixtures" / "evaluation" / "toy.jsonl"
INVALID = REPO_ROOT / "fixtures" / "evaluation" / "invalid-rows.jsonl"
DEMO_POLICY = REPO_ROOT / "fixtures" / "evaluation" / "demo-policy.jsonl"
MODEL_TOY = REPO_ROOT / "fixtures" / "evaluation" / "model-toy.json"
DEMO_FEEDS = REPO_ROOT / "fixtures" / "feeds" / "demo"
EMPIRICAL = REPO_ROOT / "fixtures" / "evaluation" / "empirical.jsonl"
EMPIRICAL_T2_FEEDS = (
    REPO_ROOT / "fixtures" / "evaluation" / "empirical-feeds" / "t2"
)
PINNED_SNAPSHOT_ID = "snap-20261121T120000Z-01d6f6e9d9"
EMPIRICAL_T2_SNAPSHOT_ID = "snap-20261122T120000Z-dfa182dbca"
POLICY_AS_OF = datetime(2026, 11, 21, 12, 0, 0, tzinfo=timezone.utc)

FIXED_NOW = datetime(2026, 11, 21, 12, 0, 0, tzinfo=timezone.utc)
DEFAULT_TIME = datetime(2026, 11, 1, 9, 0, 0, tzinfo=timezone.utc)

BASE_CONTEXT: dict[str, str] = {
    "snapshot_id": "snap-test-2026-11-20",
    "policy_id": "policy-test-1",
    "as_of": "2026-11-20T23:59:59Z",
}


def record(case_id: str, **overrides: Any) -> dict[str, Any]:
    """A valid synthetic row; overrides replace any field."""

    row: dict[str, Any] = {
        "case_id": case_id,
        "url": f"https://{case_id}.test/pay",
        "label": "benign",
        "observation_time": "2026-09-01T00:00:00Z",
        "label_time": "2026-09-02T00:00:00Z",
        "provenance": "synthetic fixture (test): reserved .test domain",
        "reviewer": "reviewer-test",
        "campaign": f"campaign-{case_id}",
        "group": f"{case_id}.test",
        "split": "train",
        "expected_verdict": "Safe",
    }
    row.update(BASE_CONTEXT)
    row.update(overrides)
    return row


def write_jsonl(path: Path, rows: list[dict[str, Any] | str]) -> Path:
    lines = [
        row if isinstance(row, str) else json.dumps(row, ensure_ascii=False)
        for row in rows
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


@dataclass(frozen=True)
class MiniCase:
    """Only what the plain-Python metrics need; no URL parser involved."""

    case_id: str
    label: str
    expected_verdict: str
    group: str = "group-a.test"
    campaign: str = "campaign-a"
    split: str = "blind"
    url: str = "https://mini.test/path"
    observation_time: datetime = DEFAULT_TIME


def metric_cases(
    *,
    benign: list[str],
    dangerous: list[str],
    ambiguous: list[str] | None = None,
) -> list[MiniCase]:
    cases: list[MiniCase] = []
    for label, verdicts in (
        ("benign", benign),
        ("dangerous", dangerous),
        ("ambiguous", ambiguous or []),
    ):
        for index, verdict in enumerate(verdicts):
            cases.append(
                MiniCase(
                    case_id=f"{label}-{index:03d}",
                    label=label,
                    expected_verdict=verdict,
                    group=f"{label}-group-{index % 5}.test",
                    campaign=f"{label}-campaign",
                )
            )
    return cases


# ---------------------------------------------------------------------------
# Manifest loading and schema
# ---------------------------------------------------------------------------


def test_toy_manifest_loads_valid_and_reconciles() -> None:
    result = load_manifest(TOY, require_reserved_test_domains=True)

    assert result.original_row_count == 55
    assert result.admitted_count == 55
    assert result.excluded_count == 0
    assert result.collapsed_count == 0
    assert result.reconciles is True
    assert result.context.snapshot_id == "snap-toy-2026-11-20"
    assert result.context.policy_id == "policy-toy-fixture-1"
    assert result.context.source == {
        "snapshot_id": "rows",
        "policy_id": "rows",
        "as_of": "rows",
    }
    assert result.manifest_sha256 == hashlib.sha256(TOY.read_bytes()).hexdigest()
    assert result.manifest_bytes == len(TOY.read_bytes())
    assert Counter(case.split for case in result.cases) == {
        "train": 20,
        "validation": 15,
        "blind": 20,
    }
    assert Counter(case.label for case in result.cases) == {
        "benign": 24,
        "dangerous": 19,
        "ambiguous": 12,
    }
    assert find_chronology_violations(result.cases) == ()
    assert find_leakage(result.cases).has_leakage is False
    for case in result.cases:
        hostname = urlsplit(case.url).hostname
        assert hostname is not None
        assert hostname.endswith(".test")


@pytest.mark.parametrize(
    ("field", "value", "expected_field", "reason"),
    [
        ("label", "malware", "label", "unknown_label"),
        ("split", "test", "split", "unknown_split"),
        ("expected_verdict", "safe", "expected_verdict", "unknown_verdict"),
        ("expected_verdict", "Safe ", "expected_verdict", "unknown_verdict"),
        ("url", 42, "url", "wrong_type"),
        ("reviewer", "   ", "reviewer", "blank_field"),
        ("campaign", "", "campaign", "blank_field"),
        ("observation_time", "not-a-time", "observation_time", "malformed_timestamp"),
        (
            "observation_time",
            "2026-09-01T00:00:00",
            "observation_time",
            "non_utc_timestamp",
        ),
        (
            "label_time",
            "2026-08-01T00:00:00Z",
            "label_time",
            "label_before_observation",
        ),
        ("as_of", "nope", "as_of", "malformed_timestamp"),
    ],
)
def test_parse_case_rejects_schema_errors_with_case_and_field(
    field: str, value: Any, expected_field: str, reason: str
) -> None:
    row = record("case-x", **{field: value})

    with pytest.raises(CaseValidationError) as caught:
        parse_case(row)

    error = caught.value
    assert error.case_id == "case-x"
    assert error.field == expected_field
    assert error.reason == reason
    assert error.line_number is None


def test_blank_case_id_is_rejected_without_losing_the_field() -> None:
    row = record("case-x")
    row["case_id"] = "  "
    with pytest.raises(CaseValidationError) as caught:
        parse_case(row)

    assert caught.value.case_id is None
    assert caught.value.field == "case_id"
    assert caught.value.reason == "blank_field"


def test_parse_case_accepts_equal_times_and_plus_zero_offset() -> None:
    case = parse_case(
        record(
            "boundary",
            observation_time="2026-09-01T00:00:00+00:00",
            label_time="2026-09-01T00:00:00Z",
        )
    )

    assert case.observation_time == case.label_time
    assert case.observation_time.tzinfo == timezone.utc


def test_invalid_fixture_accounting_never_drops_rows() -> None:
    result = load_manifest(INVALID, require_reserved_test_domains=True)

    expected_reasons = {
        "blank_field": 1,
        "future_label": 1,
        "future_observation": 1,
        "invalid_json": 1,
        "label_before_observation": 1,
        "malformed_timestamp": 1,
        "unknown_label": 1,
        "unknown_split": 1,
        "unknown_verdict": 1,
        "wrong_type": 1,
    }
    assert result.original_row_count == 11
    assert result.admitted_count == 1
    assert result.excluded_count == 10
    assert result.reconciles is True
    assert result.exclusion_reason_counts == expected_reasons
    assert result.exclusion_category_counts == {"future": 2, "invalid": 8}

    report = build_report(result, bootstrap_resamples=0, generated_at=FIXED_NOW)
    data = report.to_dict()
    accounting = data["row_accounting"]
    assert accounting["original_rows"] == 11
    assert accounting["admitted_rows"] == 1
    assert accounting["excluded_rows"] == 10
    assert accounting["invalid_rows"] == 8
    assert accounting["future_rows"] == 2
    assert accounting["exclusion_reason_counts"] == expected_reasons
    assert accounting["reconciles"] is True
    assert len(data["exclusions"]) == 10
    assert data["manifest_sha256"] == hashlib.sha256(INVALID.read_bytes()).hexdigest()
    assert data["evidence_mode"] == "synthetic_fixture"
    assert data["decision_source"] == "manifest.expected_verdict"
    assert data["fixture_only"] is True
    assert data["gates_fixture_only"] is True
    assert data["real_quality_claim_measured"] is False
    assert "unmeasured for real quality claims" in data["quality_claim_note"]


def test_future_rows_with_no_admissible_case_raise(tmp_path: Path) -> None:
    path = write_jsonl(
        tmp_path / "future.jsonl",
        [
            record(
                "future-only",
                observation_time="2026-12-01T09:00:00Z",
                label_time="2026-12-02T09:00:00Z",
            )
        ],
    )

    with pytest.raises(NoAdmissibleCasesError) as caught:
        load_manifest(path)

    assert caught.value.reasons == {"future_observation": 1}


def test_duplicate_case_id_is_always_a_manifest_error(tmp_path: Path) -> None:
    path = write_jsonl(
        tmp_path / "duplicate-id.jsonl",
        [
            record("dup", url="https://one.test/pay"),
            record("dup", url="https://two.test/pay"),
        ],
    )

    with pytest.raises(DuplicateCaseIDError) as caught:
        load_manifest(path)

    assert caught.value.case_id == "dup"
    assert caught.value.line_numbers == (1, 2)


def test_exact_duplicates_are_collapsed_deterministically(tmp_path: Path) -> None:
    path = write_jsonl(
        tmp_path / "exact.jsonl",
        [
            record("exact-a", url="https://same.test/pay", group="same.test"),
            record("exact-b", url="https://same.test/pay", group="same.test"),
        ],
    )

    collapsed = load_manifest(path)
    assert collapsed.admitted_count == 1
    assert collapsed.collapsed_count == 1
    assert collapsed.reconciles is True
    assert len(collapsed.exact_duplicates) == 1
    group = collapsed.exact_duplicates[0]
    assert group.kept_case_id == "exact-a"
    assert group.case_ids == ("exact-a", "exact-b")
    assert group.line_numbers == (1, 2)

    report = build_report(
        collapsed, bootstrap_resamples=0, generated_at=FIXED_NOW
    ).to_dict()
    assert report["deduplication"]["mode"] == "collapse"
    assert report["deduplication"]["collapsed_rows"] == 1
    assert report["deduplication"]["groups"][0]["kept_case_id"] == "exact-a"
    assert "https://" not in json.dumps(report)

    kept = load_manifest(path, exact_duplicate_policy="keep")
    assert kept.admitted_count == 2
    assert kept.collapsed_count == 0
    assert kept.reconciles is True
    assert len(kept.exact_duplicates) == 1

    with pytest.raises(ExactDuplicateError):
        load_manifest(path, exact_duplicate_policy="error")


# ---------------------------------------------------------------------------
# Splits: chronology, leakage and deterministic assignment
# ---------------------------------------------------------------------------


def test_chronology_is_enforced_strictly(tmp_path: Path) -> None:
    path = write_jsonl(
        tmp_path / "chronology.jsonl",
        [
            record(
                "late-train",
                split="train",
                observation_time="2026-10-05T00:00:00Z",
                label_time="2026-10-06T00:00:00Z",
            ),
            record(
                "early-validation",
                split="validation",
                observation_time="2026-10-01T00:00:00Z",
                label_time="2026-10-02T00:00:00Z",
            ),
        ],
    )

    with pytest.raises(SplitChronologyError) as caught:
        load_manifest(path)

    violation = caught.value.violations[0]
    assert violation.earlier_split == "train"
    assert violation.later_split == "validation"
    assert violation.earlier_case_ids == ("late-train",)
    assert violation.later_case_ids == ("early-validation",)


def test_group_and_campaign_leakage_are_reported_and_rejected(tmp_path: Path) -> None:
    rows = [
        record(
            "leak-group-train",
            url="https://shared.test/leak-a",
            group="shared.test",
            campaign="campaign-leak-a",
            split="train",
            observation_time="2026-09-01T00:00:00Z",
            label_time="2026-09-02T00:00:00Z",
        ),
        record(
            "leak-group-validation",
            url="https://shared.test/leak-b",
            group="shared.test",
            campaign="campaign-leak-b",
            split="validation",
            observation_time="2026-10-01T00:00:00Z",
            label_time="2026-10-02T00:00:00Z",
        ),
        record(
            "leak-campaign-blind",
            url="https://other.test/blind",
            group="other.test",
            campaign="campaign-leak-a",
            split="blind",
            observation_time="2026-11-01T00:00:00Z",
            label_time="2026-11-02T00:00:00Z",
        ),
    ]
    path = write_jsonl(tmp_path / "leakage.jsonl", rows)
    cases = [parse_case(row) for row in rows]

    leakage = find_leakage(cases)
    assert leakage.has_leakage is True
    assert leakage.group_leaks[0].value == "shared.test"
    assert leakage.group_leaks[0].splits == ("train", "validation")
    assert leakage.campaign_leaks[0].value == "campaign-leak-a"
    assert leakage.campaign_leaks[0].splits == ("train", "blind")

    with pytest.raises(SplitLeakageError):
        load_manifest(path)

    allowed = load_manifest(path, allow_leakage=True)
    assert allowed.leakage.has_leakage is True
    report = build_report(
        allowed, bootstrap_resamples=0, generated_at=FIXED_NOW
    ).to_dict()
    assert report["leakage"]["has_leakage"] is True
    assert report["leakage"]["group_leaks"][0]["value"] == "shared.test"
    assert report["leakage"]["campaign_leaks"][0]["value"] == "campaign-leak-a"


@dataclass(frozen=True)
class AssignItem:
    case_id: str
    host: str
    wave: str
    seen: datetime


def test_assign_splits_is_atomic_deterministic_and_injectable() -> None:
    items = [
        AssignItem("a1", "a.test", "wave-a", datetime(2026, 9, 1, tzinfo=timezone.utc)),
        AssignItem("a2", "a.test", "wave-a", datetime(2026, 9, 2, tzinfo=timezone.utc)),
        AssignItem("d1", "d.test", "wave-a", datetime(2026, 9, 3, tzinfo=timezone.utc)),
        AssignItem("b1", "b.test", "wave-b", datetime(2026, 10, 5, tzinfo=timezone.utc)),
        AssignItem("c1", "c.test", "wave-c", datetime(2026, 11, 5, tzinfo=timezone.utc)),
        AssignItem("c2", "c.test", "wave-c", datetime(2026, 11, 6, tzinfo=timezone.utc)),
    ]
    kwargs = dict(
        train_end=datetime(2026, 10, 1, tzinfo=timezone.utc),
        validation_end=datetime(2026, 11, 1, tzinfo=timezone.utc),
        group_key=lambda item: item.host,
        campaign_key=lambda item: item.wave,
        time_key=lambda item: item.seen,
        id_key=lambda item: item.case_id,
    )

    assignment = assign_splits(items, **kwargs)

    assert assignment.assignments == {
        "a1": "train",
        "a2": "train",
        "d1": "train",
        "b1": "validation",
        "c1": "blind",
        "c2": "blind",
    }
    assert len(assignment.clusters) == 3
    # d.test joined a.test only through the shared campaign, which is atomic.
    train_cluster = next(
        cluster for cluster in assignment.clusters if "a.test" in cluster.groups
    )
    assert train_cluster.groups == ("a.test", "d.test")
    assert assign_splits(items, **kwargs) == assignment

    conflict_items = items + [
        AssignItem("a3", "a.test", "wave-a", datetime(2026, 10, 5, tzinfo=timezone.utc))
    ]
    with pytest.raises(SplitAssignmentError) as caught:
        assign_splits(conflict_items, **kwargs)
    assert any("a.test" in conflict.groups for conflict in caught.value.conflicts)


# ---------------------------------------------------------------------------
# Metrics: ambiguous class, hand-computed matrix, intervals
# ---------------------------------------------------------------------------


def test_ambiguous_cases_stay_separate_in_all_denominators() -> None:
    cases = metric_cases(
        benign=["Safe", "Malicious"],
        dangerous=["Malicious", "Safe"],
        ambiguous=["Safe", "Malicious"],
    )

    metrics = compute_metrics(cases)

    assert metrics.total == 6
    assert metrics.label_counts == {"benign": 2, "dangerous": 2, "ambiguous": 2}
    assert metrics.false_holds == 1
    assert metrics.dangerous_passes == 1
    assert metrics.classes["benign"].decision_counts == {
        "PASS": 1,
        "FAIL": 1,
        "REVIEW": 0,
    }
    assert metrics.classes["ambiguous"].decision_counts == {
        "PASS": 1,
        "FAIL": 1,
        "REVIEW": 0,
    }
    assert metrics.classes["ambiguous"].total == 2
    assert metrics.classes["ambiguous"].coverage == 1.0
    # The ambiguous PASS is not an extra benign PASS, and the ambiguous FAIL
    # is not an extra benign false hold.
    assert metrics.classes["benign"].total == 2
    assert metrics.false_hold_rate == 0.5
    assert metrics.dangerous_pass_rate == 0.5


def test_hand_computed_confusion_matrix_metrics() -> None:
    # benign 10: 7 Safe, 1 Malicious (false hold), 1 Suspicious, 1 Unknown
    # dangerous 6: 4 Malicious, 1 Safe (dangerous pass), 1 Suspicious
    # ambiguous 4: 1 Safe, 1 Malicious, 2 Unknown
    cases = metric_cases(
        benign=["Safe"] * 7 + ["Malicious", "Suspicious", "Unknown"],
        dangerous=["Malicious"] * 4 + ["Safe", "Suspicious"],
        ambiguous=["Safe", "Malicious", "Unknown", "Unknown"],
    )

    metrics = compute_metrics(cases, scope="hand")

    assert metrics.total == 20
    assert metrics.label_counts == {"benign": 10, "dangerous": 6, "ambiguous": 4}

    benign = metrics.classes["benign"]
    assert benign.verdict_counts == {
        "Safe": 7,
        "Suspicious": 1,
        "Malicious": 1,
        "Unknown": 1,
    }
    assert benign.decision_counts == {"PASS": 7, "FAIL": 1, "REVIEW": 2}
    assert benign.abstentions == 2
    assert benign.conclusive == 8
    assert benign.coverage == pytest.approx(0.8)
    assert benign.review_rate == pytest.approx(0.2)

    dangerous = metrics.classes["dangerous"]
    assert dangerous.verdict_counts == {
        "Safe": 1,
        "Suspicious": 1,
        "Malicious": 4,
        "Unknown": 0,
    }
    assert dangerous.decision_counts == {"PASS": 1, "FAIL": 4, "REVIEW": 1}
    assert dangerous.conclusive == 5
    assert dangerous.coverage == pytest.approx(5 / 6)
    assert dangerous.review_rate == pytest.approx(1 / 6)

    ambiguous = metrics.classes["ambiguous"]
    assert ambiguous.decision_counts == {"PASS": 1, "FAIL": 1, "REVIEW": 2}
    assert ambiguous.coverage == pytest.approx(0.5)

    assert metrics.false_holds == 1
    assert metrics.false_hold_rate == pytest.approx(0.1)
    assert metrics.false_hold_interval is not None
    assert metrics.false_hold_interval.low == pytest.approx(0.017876213095072896)
    assert metrics.false_hold_interval.high == pytest.approx(0.4041500267952385)

    assert metrics.dangerous_passes == 1
    assert metrics.dangerous_pass_rate == pytest.approx(1 / 6)
    assert metrics.dangerous_pass_interval is not None
    assert metrics.dangerous_pass_interval.low == pytest.approx(0.030053369748306635)
    assert metrics.dangerous_pass_interval.high == pytest.approx(0.5635028221864702)

    assert metrics.review_count == 5
    assert metrics.review_rate == pytest.approx(0.25)
    assert metrics.conclusive_count == 15
    assert metrics.conclusive_coverage == pytest.approx(0.75)

    assert benign.coverage_interval is not None
    assert benign.coverage_interval.low == pytest.approx(0.49016247153664183)
    assert benign.coverage_interval.high == pytest.approx(0.9433178485456247)
    assert dangerous.coverage_interval is not None
    assert dangerous.coverage_interval.low == pytest.approx(0.43649717781352987)
    assert dangerous.coverage_interval.high == pytest.approx(0.9699466302516935)


def test_gates_pass_at_the_exact_2_5_and_80_percent_boundaries() -> None:
    # 1/50 = 2.00% false holds, 1/20 = 5.00% dangerous passes, and both
    # classes have exactly 80% conclusive coverage.
    cases = metric_cases(
        benign=["Safe"] * 39 + ["Malicious"] + ["Unknown"] * 10,
        dangerous=["Malicious"] * 15 + ["Safe"] + ["Unknown"] * 4,
    )
    metrics = compute_metrics(cases)
    gates = {gate.gate: gate for gate in evaluate_gates(metrics)}

    assert all(gate.status == "passed_point_estimate" for gate in gates.values())
    assert gates["benign_false_hold"].point_estimate == pytest.approx(0.02)
    assert gates["dangerous_pass"].point_estimate == pytest.approx(0.05)
    assert gates["benign_conclusive_coverage"].point_estimate == pytest.approx(0.8)
    assert (
        gates["dangerous_conclusive_coverage"].point_estimate == pytest.approx(0.8)
    )
    assert gates["benign_false_hold"].comparison == "max"
    assert gates["benign_conclusive_coverage"].comparison == "min"
    # The point estimates pass, but the Wilson intervals are still wide and
    # are reported.  A real claim must not treat the point estimate alone as
    # sufficient.
    assert gates["benign_false_hold"].interval is not None
    assert gates["benign_false_hold"].interval_meets_target is False
    assert gates["dangerous_pass"].interval_meets_target is False
    assert gates["benign_conclusive_coverage"].interval_meets_target is False
    assert gates["dangerous_conclusive_coverage"].interval_meets_target is False


def test_gates_fail_just_over_the_boundaries() -> None:
    # 2/50 = 4.00% false holds, 2/20 = 10.00% dangerous passes,
    # 38/50 = 76.00% benign coverage, 15/20 = 75.00% dangerous coverage.
    cases = metric_cases(
        benign=["Malicious"] * 2 + ["Safe"] * 36 + ["Unknown"] * 12,
        dangerous=["Safe"] * 2 + ["Malicious"] * 13 + ["Unknown"] * 5,
    )
    metrics = compute_metrics(cases)
    gates = {gate.gate: gate for gate in evaluate_gates(metrics)}

    assert all(gate.status == "failed" for gate in gates.values())
    assert gates["benign_false_hold"].point_estimate == pytest.approx(0.04)
    assert gates["dangerous_pass"].point_estimate == pytest.approx(0.10)
    assert gates["benign_conclusive_coverage"].point_estimate == pytest.approx(0.76)
    assert gates["dangerous_conclusive_coverage"].point_estimate == pytest.approx(0.75)
    assert all(gate.status != "passed" for gate in gates.values())


def test_gates_are_unmeasured_without_class_denominators() -> None:
    metrics = compute_metrics(metric_cases(benign=[], dangerous=[], ambiguous=["Unknown"]))
    gates = {gate.gate: gate for gate in evaluate_gates(metrics)}

    assert all(gate.status == "unmeasured" for gate in gates.values())
    assert all(gate.numerator == 0 for gate in gates.values())
    assert all(gate.denominator == 0 for gate in gates.values())
    assert all(gate.point_estimate is None for gate in gates.values())
    assert all(gate.observed == "0/0 (unmeasured)" for gate in gates.values())


def test_unknown_or_missing_verdict_is_never_treated_as_safe_or_malicious() -> None:
    assert classify_verdict("Safe") == "PASS"
    assert classify_verdict("Malicious") == "FAIL"
    assert classify_verdict("Suspicious") == "REVIEW"
    assert classify_verdict("Unknown") == "REVIEW"

    for bad in ("safe", "Unknown ", "", None, 1):
        with pytest.raises(UnknownVerdictError):
            classify_verdict(bad)

    with pytest.raises(UnknownVerdictError):
        compute_metrics(
            [SimpleNamespace(case_id="x", label="benign", expected_verdict="safe")]
        )
    with pytest.raises(UnknownVerdictError):
        compute_metrics([SimpleNamespace(case_id="x", label="benign")])


# ---------------------------------------------------------------------------
# Seeded group bootstrap
# ---------------------------------------------------------------------------


def test_group_bootstrap_is_deterministic_and_resamples_groups() -> None:
    cases = [
        MiniCase(
            case_id=f"b{index}",
            label="benign",
            expected_verdict="Safe" if index < 3 else "Malicious",
            group="solo.test",
            campaign="solo-campaign",
        )
        for index in range(4)
    ] + [
        MiniCase(
            case_id=f"d{index}",
            label="dangerous",
            expected_verdict="Malicious",
            group="solo.test",
            campaign="solo-campaign",
        )
        for index in range(4)
    ]

    first = group_cluster_bootstrap(cases, resamples=100, seed=7)
    second = group_cluster_bootstrap(cases, resamples=100, seed=7)

    assert first == second
    assert first.unit == "group"
    assert first.group_count == 1
    assert first.resamples == 100
    assert first.intervals["false_hold_rate"] == Interval(
        low=0.25, high=0.25, method="group_cluster_percentile"
    )
    assert first.intervals["dangerous_pass_rate"] == Interval(
        low=0.0, high=0.0, method="group_cluster_percentile"
    )
    assert first.intervals["benign_conclusive_coverage"] == Interval(
        low=1.0, high=1.0, method="group_cluster_percentile"
    )
    assert first.intervals["dangerous_conclusive_coverage"] == Interval(
        low=1.0, high=1.0, method="group_cluster_percentile"
    )

    with pytest.raises(MetricError):
        group_cluster_bootstrap(cases, resamples=0)


# ---------------------------------------------------------------------------
# Pinned run context
# ---------------------------------------------------------------------------


def test_run_context_must_be_consistent_or_overridden(tmp_path: Path) -> None:
    path = write_jsonl(
        tmp_path / "context.jsonl",
        [
            record("ctx-a", snapshot_id="snap-a"),
            record("ctx-b", snapshot_id="snap-b"),
        ],
    )

    with pytest.raises(ContextConsistencyError) as caught:
        load_manifest(path)
    assert caught.value.field == "snapshot_id"
    assert caught.value.reason == "inconsistent"

    result = load_manifest(
        path, overrides=ContextOverrides(snapshot_id="snap-override")
    )
    assert result.context.snapshot_id == "snap-override"
    assert result.context.source["snapshot_id"] == "cli_override"
    assert result.context.source["policy_id"] == "rows"
    assert result.context.source["as_of"] == "rows"

    missing_path = write_jsonl(
        tmp_path / "context-missing.jsonl",
        [record("ctx-missing", snapshot_id=None)],
    )
    with pytest.raises(ContextConsistencyError) as missing:
        load_manifest(missing_path)
    assert missing.value.field == "snapshot_id"
    assert missing.value.reason == "missing"


# ---------------------------------------------------------------------------
# Report safety and CLI
# ---------------------------------------------------------------------------


def test_report_omits_urls_by_default_and_can_include_them_on_request() -> None:
    result = load_manifest(TOY, require_reserved_test_domains=True)

    redacted = build_report(
        result, bootstrap_resamples=0, generated_at=FIXED_NOW
    )
    assert "https://" not in redacted.to_json()
    payload = json.loads(redacted.to_json())
    assert payload["manifest_sha256"] == result.manifest_sha256
    assert payload["evidence_mode"] == "synthetic_fixture"

    shown = build_report(
        result,
        bootstrap_resamples=0,
        generated_at=FIXED_NOW,
        include_example_urls=True,
    )
    assert "https://echo-market.test/promo" in shown.to_json()

    with pytest.raises(MetricError):
        build_report(
            result,
            evidence_mode="offline_blind",
            bootstrap_resamples=0,
            generated_at=FIXED_NOW,
        )


def test_cli_documented_toy_command_writes_report(tmp_path: Path, capsys: Any) -> None:
    state_dir = tmp_path / "does-not-exist"
    report_path = tmp_path / "nested" / "toy-report.json"

    code = evaluate_main(
        [
            "--manifest",
            str(TOY),
            "--state-dir",
            str(state_dir),
            "--report",
            str(report_path),
            "--bootstrap",
            "50",
            "--bootstrap-seed",
            "1234",
        ]
    )
    captured = capsys.readouterr()

    assert code == 0
    assert report_path.is_file()
    assert state_dir.exists() is False
    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert data["evidence_mode"] == "synthetic_fixture"
    assert data["fixture_only"] is True
    assert data["gates_fixture_only"] is True
    assert data["real_quality_claim_measured"] is False
    assert data["manifest_sha256"] == hashlib.sha256(TOY.read_bytes()).hexdigest()
    assert data["manifest_bytes"] == len(TOY.read_bytes())
    assert data["primary_scope"] == "blind"
    assert data["state_dir"]["used"] is False
    assert data["state_dir"]["path"] == str(state_dir)

    accounting = data["row_accounting"]
    assert accounting["original_rows"] == 55
    assert accounting["admitted_rows"] == 55
    assert accounting["excluded_rows"] == 0
    assert accounting["exclusion_reason_counts"] == {}
    assert accounting["reconciles"] is True

    split_counts = {
        split: summary["cases"] for split, summary in data["splits"].items()
    }
    assert split_counts == {"train": 20, "validation": 15, "blind": 20}
    assert data["metrics_by_split"]["all_admitted"]["total"] == 55
    assert data["metrics"]["classes"]["ambiguous"]["total"] == 4

    gates = {gate["gate"]: gate for gate in data["gates"]}
    assert gates["benign_false_hold"]["status"] == "failed"
    assert gates["dangerous_pass"]["status"] == "passed_point_estimate"
    assert gates["benign_conclusive_coverage"]["status"] == "passed_point_estimate"
    assert gates["dangerous_conclusive_coverage"]["status"] == "passed_point_estimate"
    assert gates["benign_false_hold"]["interval"]["method"] == "wilson"

    assert data["bootstrap"] is not None
    assert data["bootstrap"]["resamples"] == 50
    assert data["bootstrap"]["seed"] == 1234
    assert data["bootstrap"]["unit"] == "group"
    assert data["bootstrap"]["group_count"] == 13

    assert data["error_examples"]["false_holds"][0]["case_id"] == "toy-bl-b-008"
    assert data["error_examples"]["dangerous_passes"] == []
    group_keys = {entry["key"] for entry in data["group_metrics"]}
    assert {"foxtrot.tenants.test", "golf.tenants.test"} <= group_keys
    assert all(
        "review_rate" in entry and "conclusive_coverage" in entry
        for entry in data["group_metrics"]
    )
    campaign_keys = {entry["key"] for entry in data["campaign_metrics"]}
    assert campaign_keys == {
        "campaign-2026-11-holdout",
        "campaign-2026-11-shared-host",
    }

    assert "https://" not in report_path.read_text(encoding="utf-8")
    assert "synthetic_fixture" in captured.out
    assert "false holds" in captured.out
    assert "dangerous passes" in captured.out
    assert "benign_false_hold: failed" in captured.out
    assert "dangerous_pass: passed_point_estimate" in captured.out
    assert "recorded only" in captured.out


def test_cli_returns_2_for_a_broken_manifest_and_writes_no_report(
    tmp_path: Path, capsys: Any
) -> None:
    manifest = write_jsonl(
        tmp_path / "broken.jsonl",
        [
            record("dup", url="https://one.test/pay"),
            record("dup", url="https://two.test/pay"),
        ],
    )
    report_path = tmp_path / "should-not-exist.json"

    code = evaluate_main(
        ["--manifest", str(manifest), "--report", str(report_path)]
    )
    captured = capsys.readouterr()

    assert code == 2
    assert report_path.exists() is False
    assert "duplicate case_id" in captured.err


def test_cli_returns_2_for_a_missing_manifest(tmp_path: Path, capsys: Any) -> None:
    report_path = tmp_path / "missing-report.json"

    code = evaluate_main(
        [
            "--manifest",
            str(tmp_path / "missing.jsonl"),
            "--report",
            str(report_path),
        ]
    )
    captured = capsys.readouterr()

    assert code == 2
    assert report_path.exists() is False
    assert "error:" in captured.err


# ---------------------------------------------------------------------------
# Stage 2: policy-backed evaluation against the pinned demo generation
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def demo_state_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Build the deterministic demo generation once, offline, in a temp dir."""

    state_dir = tmp_path_factory.mktemp("demo-state") / "demo"
    summary = sync_from_fixtures(DEMO_FEEDS, state_dir)
    assert summary["snapshot_id"] == PINNED_SNAPSHOT_ID
    return state_dir


@pytest.fixture(scope="module")
def empirical_state_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Two immutable generations: t1 clean for the future-hit URL, t2 hits it."""

    state_dir = tmp_path_factory.mktemp("empirical-state") / "state"
    first = sync_from_fixtures(DEMO_FEEDS, state_dir)
    second = sync_from_fixtures(EMPIRICAL_T2_FEEDS, state_dir)
    assert first["snapshot_id"] == PINNED_SNAPSHOT_ID
    assert second["snapshot_id"] == EMPIRICAL_T2_SNAPSHOT_ID
    return state_dir


def load_demo_policy(**kwargs: Any):
    return load_manifest(
        DEMO_POLICY,
        require_reserved_test_domains=True,
        **kwargs,
    )


def load_empirical(**kwargs: Any):
    return load_empirical_manifest(
        EMPIRICAL,
        require_reserved_test_domains=True,
        **kwargs,
    )


def tiny_artifact(**overrides: Any) -> dict[str, Any]:
    """A hand-written two-feature artifact for loader/score tests."""

    payload: dict[str, Any] = {
        "schema_version": ARTIFACT_SCHEMA_VERSION,
        "artifact_id": "test-logistic-1",
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_order": ["url_bytes", "path_depth"],
        "coefficients": [0.25, 1.5],
        "intercept": -2.0,
        "transforms": {"url_bytes": {"kind": "log1p"}},
        "parameters": {"brand_tokens": [], "shared_host_suffixes": []},
        "scope": {
            "max_url_bytes": 4096,
            "allowed_schemes": ["http", "https"],
        },
    }
    payload.update(overrides)
    return seal_artifact(payload)


@dataclass(frozen=True)
class FixedScoreModel:
    """A protocol-compatible model returning one fixed score."""

    value: float
    accepted: bool = True
    model_id: str = "fixed-score-test-model"

    def accepts(self, parsed: Any) -> bool:
        return self.accepted

    def score(self, parsed: Any) -> float:
        return self.value


def decide_with_fixed_model(
    state_dir: Path,
    url: str,
    *,
    low: float,
    high: float,
    value: float,
    accepted: bool = True,
):
    store = GenerationStore(state_dir)
    snapshot = store.open_snapshot()
    assert snapshot is not None
    try:
        return decide(
            parsed=parse_url(url),
            snapshot=snapshot,
            policy=Policy(
                policy_id="threshold-test",
                low_threshold=low,
                high_threshold=high,
            ),
            at=POLICY_AS_OF,
            model=FixedScoreModel(value=value, accepted=accepted),
        )
    finally:
        snapshot.close()


def test_demo_policy_manifest_pins_demo_context_and_splits() -> None:
    result = load_demo_policy()

    assert result.original_row_count == 19
    assert result.admitted_count == 19
    assert result.excluded_count == 0
    assert result.reconciles is True
    assert result.context.snapshot_id == PINNED_SNAPSHOT_ID
    assert result.context.policy_id == "baseline-feed-only-v1"
    assert result.context.as_of == POLICY_AS_OF
    assert Counter(case.split for case in result.cases) == {
        "train": 8,
        "validation": 5,
        "blind": 6,
    }
    assert Counter(case.label for case in result.cases) == {
        "benign": 8,
        "dangerous": 7,
        "ambiguous": 4,
    }
    assert find_chronology_violations(result.cases) == ()
    assert find_leakage(result.cases).has_leakage is False
    for case in result.cases:
        assert case.snapshot_id == PINNED_SNAPSHOT_ID
        assert case.policy_id == "baseline-feed-only-v1"
        assert case.as_of == POLICY_AS_OF


def test_policy_mode_uses_actual_decide_verdicts_and_detection_counts(
    demo_state_dir: Path,
) -> None:
    result = load_demo_policy()
    run = run_policy(result, state_dir=demo_state_dir, policy=DEFAULT_POLICY)

    assert run.snapshot_id == PINNED_SNAPSHOT_ID
    assert run.policy_id == "baseline-feed-only-v1"
    assert run.model_id is None
    assert run.at == POLICY_AS_OF
    assert run.provider_verdict_counts == {
        "Safe": 0,
        "Suspicious": 0,
        "Malicious": 10,
        "Unknown": 9,
    }
    assert run.regression_case_ids == ()
    assert all(type(case.detections) is int for case in run.cases)
    assert all(case.detections >= 0 for case in run.cases)

    by_id = {case.case_id: case for case in run.cases}
    assert by_id["dp-tr-danger-exact"].provider_verdict == "Malicious"
    assert by_id["dp-tr-danger-exact"].detections == 1
    assert by_id["dp-tr-danger-exact"].matched_scope == "exact_url"
    assert by_id["dp-tr-danger-fragment"].detections == 1
    assert by_id["dp-tr-danger-fragment"].matched_scope == "exact_url"
    assert by_id["dp-bl-danger-two-source"].detections == 2
    assert by_id["dp-bl-danger-two-source"].matched_scope == "mixed"
    assert by_id["dp-tr-benign-processor"].detections == 1
    assert by_id["dp-tr-benign-processor"].matched_scope == "domain"
    assert by_id["dp-tr-benign-fragment-sibling"].detections == 0
    assert by_id["dp-tr-benign-fragment-sibling"].matched_scope is None
    assert by_id["dp-bl-benign-miss"].detections == 0
    assert by_id["dp-bl-benign-miss"].provider_verdict == "Unknown"
    assert "no_fresh_match" in by_id["dp-bl-benign-miss"].reason_codes


def test_baseline_cannot_emit_safe_and_benign_coverage_fails(
    demo_state_dir: Path,
) -> None:
    result = load_demo_policy()
    run = run_policy(result, state_dir=demo_state_dir, policy=DEFAULT_POLICY)

    assert all(case.provider_verdict != "Safe" for case in run.cases)
    benign_misses = [
        case
        for case in run.cases
        if case.label == "benign" and case.provider_verdict == "Unknown"
    ]
    assert len(benign_misses) == 4
    assert {case.provider_verdict for case in benign_misses} == {"Unknown"}
    # The benign rows in this manifest are either feed-covered (Malicious false
    # holds) or clean misses (Unknown).  Neither is a Safe PASS, so the
    # baseline cannot provide benign conclusive coverage.
    benign = [case for case in run.cases if case.label == "benign"]
    assert {case.provider_verdict for case in benign} == {"Malicious", "Unknown"}
    report = build_policy_report(
        result, run, state_dir=str(demo_state_dir), generated_at=FIXED_NOW
    )
    data = report.to_dict()
    gates = {gate["gate"]: gate for gate in data["gates"]}
    assert gates["benign_conclusive_coverage"]["status"] == "failed"
    assert gates["benign_false_hold"]["status"] == "failed"
    assert "cannot emit Safe" in " ".join(data["notes"])


def test_policy_report_separates_label_provider_actual_and_regression_oracle(
    demo_state_dir: Path,
) -> None:
    result = load_demo_policy()
    run = run_policy(result, state_dir=demo_state_dir, policy=DEFAULT_POLICY)
    report = build_policy_report(
        result, run, state_dir=str(demo_state_dir), generated_at=FIXED_NOW
    )
    data = report.to_dict()

    assert data["report_version"] == "w05-evaluation-policy/1"
    assert data["evidence_mode"] == POLICY_EVIDENCE_MODE
    assert data["decision_source"] == "threat_provider.policy.decide"
    assert data["fixture_only"] is True
    assert data["gates_fixture_only"] is True
    assert data["real_quality_claim_measured"] is False
    assert "cannot establish real phishing recall or benign safety" in data[
        "quality_claim_note"
    ]
    assert data["snapshot_id"] == PINNED_SNAPSHOT_ID
    assert data["policy_id"] == "baseline-feed-only-v1"
    assert data["model_id"] is None
    assert data["as_of"] == "2026-11-21T12:00:00Z"
    assert data["run_context"]["snapshot_id"] == PINNED_SNAPSHOT_ID
    assert data["run_context"]["policy_id"] == "baseline-feed-only-v1"
    assert data["run_context"]["as_of"] == "2026-11-21T12:00:00Z"
    assert data["decision_context"]["model_enabled"] is False
    assert data["state_dir"]["used"] is True
    assert data["state_dir"]["refreshed"] is False
    assert data["state_dir"]["snapshot_id"] == PINNED_SNAPSHOT_ID
    assert data["provider_verdict_counts"] == {
        "Safe": 0,
        "Suspicious": 0,
        "Malicious": 10,
        "Unknown": 9,
    }
    assert data["provider_verdict_counts_scope"] == "all_admitted"
    assert data["provider_metrics"]["scope"] == "blind"
    assert data["provider_metrics"]["total"] == 6
    assert data["provider_metrics_by_split"]["all_admitted"]["total"] == 19
    assert data["regression"]["count"] == 0
    assert data["regression"]["case_ids"] == []
    assert "regression oracle" in data["regression"]["role"]
    assert data["verdict_semantics"]["metrics_source"] == "provider_verdict"
    assert "not a label and not a prediction" in data["verdict_semantics"][
        "expected_verdict"
    ]

    decisions = {entry["case_id"]: entry for entry in data["decisions"]}
    assert decisions["dp-tr-danger-exact"]["provider_verdict"] == "Malicious"
    assert decisions["dp-tr-danger-exact"]["expected_verdict"] == "Malicious"
    assert decisions["dp-bl-benign-miss"]["provider_verdict"] == "Unknown"
    assert decisions["dp-bl-benign-miss"]["expected_verdict"] == "Unknown"
    assert decisions["dp-bl-benign-miss"]["detections"] == 0
    assert "https://" not in report.to_json()


def test_policy_run_makes_no_network_request_or_state_write(
    demo_state_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(urllib.request, "urlopen", forbidden)

    before_files = sorted(
        str(path.relative_to(demo_state_dir))
        for path in demo_state_dir.rglob("*")
        if path.is_file()
    )
    before_pointer = (demo_state_dir / "current.json").read_bytes()

    result = load_demo_policy()
    run = run_policy(result, state_dir=demo_state_dir, policy=DEFAULT_POLICY)

    assert run.provider_verdict_counts == {
        "Safe": 0,
        "Suspicious": 0,
        "Malicious": 10,
        "Unknown": 9,
    }
    after_files = sorted(
        str(path.relative_to(demo_state_dir))
        for path in demo_state_dir.rglob("*")
        if path.is_file()
    )
    assert after_files == before_files
    assert (demo_state_dir / "current.json").read_bytes() == before_pointer


def test_policy_run_rejects_a_snapshot_id_mismatch(demo_state_dir: Path) -> None:
    result = load_demo_policy(
        overrides=ContextOverrides(snapshot_id="snap-not-the-opened-generation")
    )

    with pytest.raises(PolicyScoringError) as caught:
        run_policy(result, state_dir=demo_state_dir, policy=DEFAULT_POLICY)

    error = caught.value
    assert error.reason == "snapshot_mismatch"
    assert PINNED_SNAPSHOT_ID in str(error)
    assert "snap-not-the-opened-generation" in str(error)
    assert "refusing to score different evidence" in str(error)


def test_policy_run_fails_clearly_without_a_generation(tmp_path: Path) -> None:
    result = load_demo_policy()

    with pytest.raises(PolicyScoringError) as caught:
        run_policy(
            result,
            state_dir=tmp_path / "absent-state",
            policy=DEFAULT_POLICY,
        )

    assert caught.value.reason == "snapshot_missing"
    assert "tools.sync_feeds" in str(caught.value)


def test_cli_policy_mode_fails_clearly_without_a_generation(
    tmp_path: Path, capsys: Any
) -> None:
    report_path = tmp_path / "missing-state-report.json"

    code = evaluate_main(
        [
            "--manifest",
            str(DEMO_POLICY),
            "--state-dir",
            str(tmp_path / "absent-state"),
            "--scorer",
            "policy",
            "--as-of",
            "2026-11-21T12:00:00Z",
            "--report",
            str(report_path),
        ]
    )
    captured = capsys.readouterr()

    assert code == 2
    assert report_path.exists() is False
    assert "no snapshot generation" in captured.err
    assert "tools.sync_feeds" in captured.err


def test_cli_policy_mode_writes_a_fixture_only_report(
    demo_state_dir: Path, tmp_path: Path, capsys: Any
) -> None:
    report_path = tmp_path / "demo-policy-report.json"

    code = evaluate_main(
        [
            "--manifest",
            str(DEMO_POLICY),
            "--state-dir",
            str(demo_state_dir),
            "--scorer",
            "policy",
            "--as-of",
            "2026-11-21T12:00:00Z",
            "--report",
            str(report_path),
        ]
    )
    captured = capsys.readouterr()
    data = json.loads(report_path.read_text(encoding="utf-8"))

    assert code == 0
    assert data["evidence_mode"] == POLICY_EVIDENCE_MODE
    assert data["decision_source"] == "threat_provider.policy.decide"
    assert data["fixture_only"] is True
    assert data["real_quality_claim_measured"] is False
    assert data["provider_verdict_counts"]["Malicious"] == 10
    assert data["provider_verdict_counts"]["Unknown"] == 9
    assert data["regression"]["count"] == 0
    assert "SYNTHETIC POLICY" in captured.out
    assert "regression vs frozen expected_verdict: 0" in captured.out
    assert "https://" not in report_path.read_text(encoding="utf-8")


def test_cli_policy_mode_rejects_a_snapshot_mismatch(
    demo_state_dir: Path, tmp_path: Path, capsys: Any
) -> None:
    report_path = tmp_path / "mismatched-report.json"

    code = evaluate_main(
        [
            "--manifest",
            str(DEMO_POLICY),
            "--state-dir",
            str(demo_state_dir),
            "--scorer",
            "policy",
            "--snapshot-id",
            "snap-not-the-opened-generation",
            "--as-of",
            "2026-11-21T12:00:00Z",
            "--report",
            str(report_path),
        ]
    )
    captured = capsys.readouterr()

    assert code == 2
    assert report_path.exists() is False
    assert "snapshot_mismatch" in captured.err
    assert PINNED_SNAPSHOT_ID in captured.err


def test_cli_fixture_scorer_flag_keeps_stage_one_evidence_mode(
    tmp_path: Path, capsys: Any
) -> None:
    report_path = tmp_path / "toy-explicit-fixture.json"

    code = evaluate_main(
        [
            "--manifest",
            str(TOY),
            "--scorer",
            "fixture",
            "--report",
            str(report_path),
        ]
    )
    captured = capsys.readouterr()
    data = json.loads(report_path.read_text(encoding="utf-8"))

    assert code == 0
    assert data["evidence_mode"] == "synthetic_fixture"
    assert data["decision_source"] == "manifest.expected_verdict"
    assert data["fixture_only"] is True
    assert "synthetic_fixture" in captured.out


# ---------------------------------------------------------------------------
# Stage 3: empirical frozen decisions, canonical keys and leakage
# ---------------------------------------------------------------------------


def test_snapshot_store_exposes_empirical_interface(empirical_state_dir: Path) -> None:
    parameters = inspect.signature(GenerationStore.open_snapshot).parameters
    assert "snapshot_id" in parameters
    ids = GenerationStore(empirical_state_dir).generation_ids()
    assert PINNED_SNAPSHOT_ID in ids
    assert EMPIRICAL_T2_SNAPSHOT_ID in ids


def test_empirical_manifest_pins_times_and_records_label_delay() -> None:
    result = load_empirical()

    assert result.original_row_count == 10
    assert result.admitted_count == 10
    assert result.excluded_count == 0
    assert result.reconciles is True
    assert result.snapshot_ids == (
        PINNED_SNAPSHOT_ID,
        EMPIRICAL_T2_SNAPSHOT_ID,
    )
    assert result.decision_time_min == datetime(
        2026, 11, 21, 12, 15, tzinfo=timezone.utc
    )
    assert result.decision_time_max == datetime(
        2026, 11, 22, 12, 21, tzinfo=timezone.utc
    )
    assert result.label_after_decision_count == 10
    assert result.label_not_after_decision_count == 0
    assert len(result.conflicting_labels) == 1
    conflict = result.conflicting_labels[0]
    assert conflict.case_ids == (
        "emp-t1-clean-future-hit",
        "emp-t2-danger-future-hit",
    )
    assert conflict.labels == ("benign", "dangerous")
    assert conflict.contradictory is False
    for case in result.cases:
        assert case.decision_at is not None
        assert case.observation_time <= case.decision_at
        assert case.label_time >= case.observation_time
        assert case.group == (parse_url(case.url).tenant_group or parse_url(case.url).hostname)


def test_empirical_future_feed_hit_cannot_change_earlier_prediction(
    empirical_state_dir: Path,
) -> None:
    result = load_empirical()
    run = run_empirical(
        result, state_dir=empirical_state_dir, policy=DEFAULT_POLICY
    )
    by_id = {case.case_id: case for case in run.cases}

    earlier = by_id["emp-t1-clean-future-hit"]
    assert earlier.decided_at == datetime(
        2026, 11, 21, 12, 16, tzinfo=timezone.utc
    )
    assert earlier.snapshot_id == PINNED_SNAPSHOT_ID
    assert earlier.provider_verdict == "Unknown"
    assert earlier.detections == 0

    later = by_id["emp-t2-danger-future-hit"]
    assert later.decided_at == datetime(
        2026, 11, 22, 12, 15, tzinfo=timezone.utc
    )
    assert later.snapshot_id == EMPIRICAL_T2_SNAPSHOT_ID
    assert later.provider_verdict == "Malicious"
    assert later.detections == 1

    # The t2 hit is real in the later generation but the earlier decision used
    # the immutable t1 generation and saw no match.
    assert run.provider_verdict_counts == {
        "Safe": 0,
        "Suspicious": 0,
        "Malicious": 6,
        "Unknown": 4,
    }


def test_empirical_label_after_decision_allowed_but_observation_after_is_not(
    tmp_path: Path,
) -> None:
    path = write_jsonl(
        tmp_path / "empirical-times.jsonl",
        [
            record(
                "emp-label-late",
                split="blind",
                observation_time="2026-11-21T12:05:00Z",
                label_time="2026-11-22T00:00:00Z",
                decision_at="2026-11-21T12:15:00Z",
                snapshot_id=PINNED_SNAPSHOT_ID,
                policy_id="baseline-feed-only-v1",
                decision_policy_id="baseline-feed-only-v1",
            ),
            record(
                "emp-observation-late",
                split="blind",
                observation_time="2026-11-21T12:20:00Z",
                label_time="2026-11-21T12:30:00Z",
                decision_at="2026-11-21T12:15:00Z",
                snapshot_id=PINNED_SNAPSHOT_ID,
                policy_id="baseline-feed-only-v1",
                decision_policy_id="baseline-feed-only-v1",
            ),
        ],
    )

    result = load_empirical_manifest(path)

    assert [case.case_id for case in result.cases] == ["emp-label-late"]
    assert result.label_after_decision_count == 1
    assert result.label_not_after_decision_count == 0
    assert result.exclusion_reason_counts == {"observation_after_decision": 1}
    assert result.exclusions[0].field == "observation_time"
    assert result.reconciles is True


def test_empirical_manifest_requires_decision_at_and_snapshot_id(
    tmp_path: Path,
) -> None:
    missing_decision = write_jsonl(
        tmp_path / "missing-decision.jsonl",
        [record("missing-decision")],
    )
    with pytest.raises(ContextConsistencyError) as caught:
        load_empirical_manifest(missing_decision)
    assert caught.value.field == "decision_at"
    assert caught.value.reason == "missing"

    missing_snapshot = write_jsonl(
        tmp_path / "missing-snapshot.jsonl",
        [
            record(
                "missing-snapshot",
                decision_at="2026-11-21T12:15:00Z",
                snapshot_id=None,
            )
        ],
    )
    with pytest.raises(ContextConsistencyError) as caught:
        load_empirical_manifest(missing_snapshot)
    assert caught.value.field == "snapshot_id"
    assert caught.value.reason == "missing"


def test_canonical_aliases_are_deduplicated_and_expose_split_leakage(
    tmp_path: Path,
) -> None:
    alias_path = write_jsonl(
        tmp_path / "alias-duplicates.jsonl",
        [
            record(
                "alias-a",
                url="https://Alias.Test/%E2%82%AC",
                group="alias.test",
            ),
            record(
                "alias-b",
                url="https://alias.test:443/€",
                group="alias.test",
            ),
        ],
    )
    collapsed = load_manifest(alias_path)
    assert collapsed.admitted_count == 1
    assert collapsed.collapsed_count == 1
    assert collapsed.exact_duplicates[0].url == "https://alias.test/%E2%82%AC"
    assert collapsed.exact_duplicates[0].case_ids == ("alias-a", "alias-b")
    assert collapsed.reconciles is True

    leak_path = write_jsonl(
        tmp_path / "alias-leak.jsonl",
        [
            record(
                "alias-train",
                url="https://Leak-Alias.Test/%E2%82%AC",
                group="leak-alias.test",
                split="train",
                observation_time="2026-09-01T00:00:00Z",
                label_time="2026-09-02T00:00:00Z",
            ),
            record(
                "alias-blind",
                url="https://leak-alias.test:443/€",
                group="leak-alias.test",
                split="blind",
                observation_time="2026-11-01T00:00:00Z",
                label_time="2026-11-02T00:00:00Z",
            ),
        ],
    )
    with pytest.raises(SplitLeakageError):
        load_manifest(leak_path)

    conflict_path = write_jsonl(
        tmp_path / "alias-label-conflict.jsonl",
        [
            record(
                "conflict-benign",
                url="https://Conflict.Test/pay",
                group="conflict.test",
                label="benign",
                observation_time="2026-09-01T00:00:00Z",
                label_time="2026-09-02T00:00:00Z",
            ),
            record(
                "conflict-dangerous",
                url="https://conflict.test:443/pay",
                group="conflict.test",
                label="dangerous",
                observation_time="2026-10-01T00:00:00Z",
                label_time="2026-10-02T00:00:00Z",
            ),
        ],
    )
    with pytest.raises(ConflictingLabelError):
        load_manifest(conflict_path)


def test_group_mismatch_is_excluded_not_trusted(tmp_path: Path) -> None:
    path = write_jsonl(
        tmp_path / "group-mismatch.jsonl",
        [
            record("group-ok", url="https://right.test/pay", group="right.test"),
            record(
                "group-bad", url="https://right.test/other", group="wrong.test"
            ),
        ],
    )

    result = load_manifest(path)

    assert [case.case_id for case in result.cases] == ["group-ok"]
    assert result.exclusion_reason_counts == {"group_mismatch": 1}
    assert result.exclusions[0].field == "group"
    assert result.reconciles is True


def test_empirical_unknown_snapshot_id_fails_without_current_fallback(
    empirical_state_dir: Path,
) -> None:
    result = load_empirical()
    bad_case = replace(
        result.cases[0], snapshot_id="snap-20260101T000000Z-0000000000"
    )
    bad_result = replace(result, cases=(bad_case,))

    with pytest.raises(PolicyScoringError) as caught:
        run_empirical(
            bad_result, state_dir=empirical_state_dir, policy=DEFAULT_POLICY
        )

    assert caught.value.reason == "snapshot_not_found"
    assert "current generation" in str(caught.value)
    assert "snap-20260101T000000Z-0000000000" in str(caught.value)


def test_empirical_decision_policy_id_must_match_the_run(
    empirical_state_dir: Path, tmp_path: Path
) -> None:
    path = write_jsonl(
        tmp_path / "policy-mismatch.jsonl",
        [
            record(
                "policy-pinned",
                url="https://merchant.test/pay",
                group="merchant.test",
                split="blind",
                observation_time="2026-11-21T12:05:00Z",
                label_time="2026-11-21T18:00:00Z",
                decision_at="2026-11-21T12:15:00Z",
                snapshot_id=PINNED_SNAPSHOT_ID,
                policy_id="baseline-feed-only-v1",
                decision_policy_id="other-policy-v1",
            )
        ],
    )
    result = load_empirical_manifest(path)

    with pytest.raises(PolicyScoringError) as caught:
        run_empirical(
            result, state_dir=empirical_state_dir, policy=DEFAULT_POLICY
        )

    assert caught.value.reason == "policy_mismatch"
    assert "other-policy-v1" in str(caught.value)


def test_empirical_rejects_a_snapshot_created_after_the_decision(
    empirical_state_dir: Path,
) -> None:
    result = load_empirical()
    later = next(
        case for case in result.cases if case.case_id == "emp-t2-danger-future-hit"
    )
    early_decision = replace(
        later, decision_at=datetime(2026, 11, 21, 12, 30, tzinfo=timezone.utc)
    )
    bad_result = replace(
        result,
        cases=tuple(
            early_decision if case.case_id == later.case_id else case
            for case in result.cases
        ),
    )

    with pytest.raises(PolicyScoringError) as caught:
        run_empirical(
            bad_result, state_dir=empirical_state_dir, policy=DEFAULT_POLICY
        )

    assert caught.value.reason == "snapshot_after_decision"


def test_all_abstaining_policy_fails_coverage_in_each_labeled_class(
    empirical_state_dir: Path, tmp_path: Path
) -> None:
    path = write_jsonl(
        tmp_path / "all-abstain.jsonl",
        [
            record(
                "abstain-benign",
                url="https://merchant.test/pay",
                group="merchant.test",
                label="benign",
                split="blind",
                observation_time="2026-11-21T12:05:00Z",
                label_time="2026-11-21T18:00:00Z",
                decision_at="2026-11-21T12:15:00Z",
                snapshot_id=PINNED_SNAPSHOT_ID,
                policy_id="baseline-feed-only-v1",
                decision_policy_id="baseline-feed-only-v1",
                expected_verdict="Unknown",
            ),
            record(
                "abstain-dangerous",
                url="https://unseen-danger.test/pay",
                group="unseen-danger.test",
                label="dangerous",
                split="blind",
                observation_time="2026-11-21T12:06:00Z",
                label_time="2026-11-21T18:05:00Z",
                decision_at="2026-11-21T12:16:00Z",
                snapshot_id=PINNED_SNAPSHOT_ID,
                policy_id="baseline-feed-only-v1",
                decision_policy_id="baseline-feed-only-v1",
                expected_verdict="Unknown",
            ),
        ],
    )
    loaded = load_empirical_manifest(path)
    run = run_empirical(
        loaded, state_dir=empirical_state_dir, policy=DEFAULT_POLICY
    )
    assert run.provider_verdict_counts == {
        "Safe": 0,
        "Suspicious": 0,
        "Malicious": 0,
        "Unknown": 2,
    }
    report = build_empirical_report(
        loaded,
        run,
        state_dir=str(empirical_state_dir),
        bootstrap_resamples=0,
        generated_at=FIXED_NOW,
    ).to_dict()
    gates = {gate["gate"]: gate for gate in report["gates"]}
    assert gates["benign_conclusive_coverage"]["status"] == "failed"
    assert gates["dangerous_conclusive_coverage"]["status"] == "failed"
    assert gates["benign_conclusive_coverage"]["numerator"] == 0
    assert gates["dangerous_conclusive_coverage"]["numerator"] == 0
    assert report["buyer_actions"] == {
        "RELEASE": 0,
        "HOLD": 0,
        "REVIEW": 2,
        "UNANSWERED": 0,
    }


def test_empirical_report_has_buyer_actions_strata_and_privacy(
    empirical_state_dir: Path,
) -> None:
    result = load_empirical()
    run = run_empirical(
        result,
        state_dir=empirical_state_dir,
        policy=DEFAULT_POLICY,
        evidence_mode=EMPIRICAL_RETROSPECTIVE,
    )
    report = build_empirical_report(
        result,
        run,
        state_dir=str(empirical_state_dir),
        bootstrap_resamples=50,
        generated_at=FIXED_NOW,
    )
    data = report.to_dict()

    assert data["evidence_mode"] == EMPIRICAL_RETROSPECTIVE
    assert data["data_origin"] == "synthetic"
    assert data["privacy"] == "reviewer_controlled_private_diagnostics"
    assert data["contains_locators"] is True
    assert data["origin_counts"] == {
        "snapshots": {"synthetic": 2, "operational": 0},
        "cases": {"synthetic": 10, "operational": 0, "unknown": 0},
    }
    assert data["label_custody"] == "manifest_supplied_not_independently_verified"
    assert data["fixture_only"] is True
    assert data["gates_provisional"] is True
    assert data["real_quality_claim_measured"] is False
    assert data["state_dir"]["current_pointer_used"] is False
    assert data["run_context"]["label_after_decision_count"] == 10
    assert data["run_context"]["snapshot_ids"] == [
        PINNED_SNAPSHOT_ID,
        EMPIRICAL_T2_SNAPSHOT_ID,
    ]
    assert {entry["snapshot_id"] for entry in data["decisions"]} == {
        PINNED_SNAPSHOT_ID,
        EMPIRICAL_T2_SNAPSHOT_ID,
    }
    assert all("scored_event" in entry for entry in data["decisions"])
    assert all(
        entry["decided_at"].endswith("Z") for entry in data["decisions"]
    )
    assert len(data["snapshot_context"]) == 2
    assert data["conflicting_labels"][0]["contradictory"] is False
    assert data["buyer_actions"] == {
        "RELEASE": 0,
        "HOLD": 6,
        "REVIEW": 4,
        "UNANSWERED": 0,
    }
    assert data["buyer_actions_by_label"]["benign"] == {
        "RELEASE": 0,
        "HOLD": 1,
        "REVIEW": 3,
        "UNANSWERED": 0,
    }
    assert data["class_detail"]["benign"]["matched_fresh_feed_hits"] == 1
    assert data["class_detail"]["benign"]["no_match_or_unseen"] == 3
    assert data["class_detail"]["dangerous"]["matched_fresh_feed_hits"] == 5
    assert data["feed_evidence"]["all_admitted"]["matched_fresh_feed_hits"] == 6
    assert {
        "genuine",
        "swapped",
        "unknown",
        "delegated_processor",
    } <= set(data["merchant_type_strata"])
    assert data["merchant_type_strata"]["delegated_processor"]["buyer_actions"] == {
        "RELEASE": 0,
        "HOLD": 1,
        "REVIEW": 0,
        "UNANSWERED": 0,
    }
    assert data["deduplication"]["key"] == (
        "canonical_url + label + observation_time + decision_at + "
        "snapshot_id + policy_id"
    )
    assert data["regression"]["count"] == 0
    assert all("https://" not in json.dumps(entry) for entry in data["decisions"])
    assert "https://" not in report.to_json()
    assert data["group_metrics"]
    assert data["bootstrap"] is not None

    hashed = build_empirical_report(
        result,
        run,
        state_dir=str(empirical_state_dir),
        group_privacy="hashed",
        bootstrap_resamples=0,
        generated_at=FIXED_NOW,
    )
    assert "checkout.test" not in hashed.to_json()
    assert all(entry["key"].startswith("group-") for entry in hashed.to_dict()["group_metrics"])

    omitted = build_empirical_report(
        result,
        run,
        state_dir=str(empirical_state_dir),
        group_privacy="omitted",
        bootstrap_resamples=0,
        generated_at=FIXED_NOW,
    ).to_dict()
    assert omitted["group_metrics"] == []
    assert omitted["campaign_metrics"] == []
    assert omitted["conflicting_labels"][0]["group"] == "<omitted>"


def test_empirical_prospective_shadow_requires_late_labels(
    empirical_state_dir: Path, tmp_path: Path
) -> None:
    result = load_empirical()
    run = run_empirical(
        result,
        state_dir=empirical_state_dir,
        policy=DEFAULT_POLICY,
        evidence_mode=PROSPECTIVE_SHADOW,
    )
    report = build_empirical_report(
        result,
        run,
        state_dir=str(empirical_state_dir),
        bootstrap_resamples=0,
        generated_at=FIXED_NOW,
    ).to_dict()
    assert report["evidence_mode"] == PROSPECTIVE_SHADOW

    early_path = write_jsonl(
        tmp_path / "early-label.jsonl",
        [
            record(
                "early-label",
                split="blind",
                observation_time="2026-09-01T09:00:00Z",
                label_time="2026-09-02T00:00:00Z",
                decision_at="2026-09-02T00:00:00Z",
                snapshot_id=PINNED_SNAPSHOT_ID,
                policy_id="baseline-feed-only-v1",
                decision_policy_id="baseline-feed-only-v1",
            )
        ],
    )
    early = load_empirical_manifest(early_path)
    with pytest.raises(PolicyScoringError) as caught:
        run_empirical(
            early,
            state_dir=empirical_state_dir,
            policy=DEFAULT_POLICY,
            evidence_mode=PROSPECTIVE_SHADOW,
        )
    assert caught.value.reason == "prospective_labels_not_after_decision"


def test_empirical_cli_writes_frozen_context_report(
    empirical_state_dir: Path, tmp_path: Path, capsys: Any
) -> None:
    report_path = tmp_path / "empirical-report.json"

    code = evaluate_main(
        [
            "--manifest",
            str(EMPIRICAL),
            "--state-dir",
            str(empirical_state_dir),
            "--scorer",
            "empirical",
            "--report",
            str(report_path),
        ]
    )
    captured = capsys.readouterr()
    data = json.loads(report_path.read_text(encoding="utf-8"))

    assert code == 0
    assert data["evidence_mode"] == EMPIRICAL_RETROSPECTIVE
    assert data["data_origin"] == "synthetic"
    assert data["privacy"] == "public_aggregate"
    assert data["contains_locators"] is False
    assert "decisions" not in data
    assert data["origin"]["counts"]["snapshots"] == {
        "synthetic": 2,
        "operational": 0,
    }
    assert data["state_dir"]["current_pointer_used"] is False
    assert data["provider_verdict_counts"] == {
        "Safe": 0,
        "Suspicious": 0,
        "Malicious": 6,
        "Unknown": 4,
    }
    assert "EMPIRICAL RETROSPECTIVE" in captured.out
    assert "not real blind evidence" in captured.out
    assert "https://" not in report_path.read_text(encoding="utf-8")

    with pytest.raises(SystemExit):
        evaluate_main(
            [
                "--manifest",
                str(EMPIRICAL),
                "--state-dir",
                str(empirical_state_dir),
                "--scorer",
                "empirical",
                "--as-of",
                "2026-11-21T12:00:00Z",
                "--report",
                str(tmp_path / "bad.json"),
            ]
        )


def test_policy_regression_mode_is_labelled_synthetic_not_empirical(
    demo_state_dir: Path,
) -> None:
    result = load_demo_policy()
    run = run_policy(result, state_dir=demo_state_dir, policy=DEFAULT_POLICY)
    report = build_policy_report(
        result, run, state_dir=str(demo_state_dir), generated_at=FIXED_NOW
    ).to_dict()

    assert report["evidence_mode"] == POLICY_EVIDENCE_MODE
    assert report["run_kind"] == "synthetic_policy_regression"
    assert report["fixture_only"] is True
    assert report["real_quality_claim_measured"] is False
    assert any("SYNTHETIC REGRESSION" in note for note in report["notes"])


# ---------------------------------------------------------------------------
# Stage 2: model artifact validation, features and scoring
# ---------------------------------------------------------------------------


def test_synthetic_model_artifact_loads_from_file_and_dict() -> None:
    artifact = load_model_artifact(MODEL_TOY)
    raw = json.loads(MODEL_TOY.read_text(encoding="utf-8"))

    assert artifact.artifact_id == "synthetic-demo-logistic-1"
    assert artifact.schema_version == ARTIFACT_SCHEMA_VERSION
    assert artifact.feature_schema_version == FEATURE_SCHEMA_VERSION
    assert artifact.checksum == artifact_checksum(raw)
    assert artifact.canonical_sha256 == artifact.checksum.removeprefix("sha256:")
    assert len(artifact.feature_order) == len(artifact.coefficients) == 10
    assert load_model_artifact(raw) == artifact
    assert LinearModelScorer(artifact).model_id == "synthetic-demo-logistic-1"


def test_model_artifact_rejects_checksum_mismatch() -> None:
    artifact = tiny_artifact()
    artifact["intercept"] = -1.0

    with pytest.raises(ModelArtifactError) as caught:
        load_model_artifact(artifact)

    assert caught.value.reason == "checksum_mismatch"
    assert caught.value.field == "checksum"


@pytest.mark.parametrize(
    ("mutation", "reason", "field"),
    [
        ({"coefficients": [float("nan"), 1.5]}, "non_finite", "coefficients[0]"),
        ({"intercept": float("inf")}, "non_finite", "intercept"),
        (
            {"feature_order": ["url_bytes", "url_bytes"]},
            "duplicate_feature",
            "feature_order",
        ),
        (
            {"feature_order": ["url_bytes", "not_a_feature"]},
            "unknown_feature",
            "feature_order",
        ),
        ({"coefficients": [0.25]}, "coefficient_length_mismatch", "coefficients"),
    ],
)
def test_model_artifact_rejects_invalid_coefficient_shapes(
    mutation: dict[str, Any], reason: str, field: str
) -> None:
    artifact = tiny_artifact()
    if "feature_order" in mutation:
        artifact["feature_order"] = mutation["feature_order"]
        artifact["coefficients"] = [0.25, 1.5]
    artifact.update(mutation)
    # Re-seal everything except the deliberately non-finite cases: sealing
    # cannot represent NaN/inf, and those must fail finite validation anyway.
    if reason != "non_finite":
        artifact = seal_artifact(artifact)

    with pytest.raises(ModelArtifactError) as caught:
        load_model_artifact(artifact)

    assert caught.value.reason == reason
    assert caught.value.field == field


def test_model_artifact_rejects_missing_fields() -> None:
    artifact = tiny_artifact()
    del artifact["intercept"]

    with pytest.raises(ModelArtifactError) as caught:
        load_model_artifact(artifact)

    assert caught.value.reason == "missing_field"
    assert caught.value.field == "intercept"


def test_model_artifact_rejects_unknown_fields_and_bad_schema() -> None:
    with pytest.raises(ModelArtifactError) as unknown:
        load_model_artifact(tiny_artifact(extra_field=True))
    assert unknown.value.reason == "unknown_field"

    with pytest.raises(ModelArtifactError) as schema:
        load_model_artifact(tiny_artifact(schema_version="w05-linear-model/999"))
    assert schema.value.reason == "unsupported_schema_version"


def test_model_artifact_rejects_missing_and_malformed_files(tmp_path: Path) -> None:
    with pytest.raises(ModelArtifactError) as missing:
        load_model_artifact(tmp_path / "absent-model.json")
    assert missing.value.reason == "artifact_missing"

    malformed = tmp_path / "malformed-model.json"
    malformed.write_text("{not json", encoding="utf-8")
    with pytest.raises(ModelArtifactError) as invalid:
        load_model_artifact(malformed)
    assert invalid.value.reason == "artifact_invalid_json"


def test_model_rejects_ip_literals_and_scope_violations() -> None:
    scorer = LinearModelScorer(validate_artifact(tiny_artifact()))
    ip_literal = parse_url("http://127.0.0.1/pay")

    assert scorer.accepts(ip_literal) is False
    with pytest.raises(ModelScopeError) as caught:
        scorer.score(ip_literal)
    assert caught.value.reason == "input_outside_model_scope"

    https_only = LinearModelScorer(
        validate_artifact(
            tiny_artifact(scope={"max_url_bytes": 4096, "allowed_schemes": ["https"]})
        )
    )
    assert https_only.accepts(parse_url("https://merchant.test/pay")) is True
    assert https_only.accepts(parse_url("http://merchant.test/pay")) is False
    with pytest.raises(ModelScopeError):
        https_only.score(parse_url("http://merchant.test/pay"))

    tiny_scope = LinearModelScorer(
        validate_artifact(
            tiny_artifact(
                scope={"max_url_bytes": 10, "allowed_schemes": ["http", "https"]}
            )
        )
    )
    assert tiny_scope.accepts(parse_url("https://merchant.test/pay")) is False


def test_model_score_is_hand_computed_and_features_are_deterministic() -> None:
    artifact = validate_artifact(tiny_artifact())
    scorer = LinearModelScorer(artifact)
    parsed = parse_url("https://merchant.test/invoice/9001")
    url_bytes = len(parsed.url.encode("utf-8"))
    expected = stable_sigmoid(
        -2.0 + 0.25 * math.log1p(url_bytes) + 1.5 * 2
    )

    features = extract_features(parsed, artifact.parameters)
    assert features == extract_features(parsed, artifact.parameters)
    assert features["url_bytes"] == float(url_bytes)
    assert features["path_depth"] == 2.0
    assert scorer.score(parsed) == pytest.approx(expected, abs=1e-12)
    assert scorer.score(parsed) == pytest.approx(expected, abs=1e-12)


def test_sigmoid_is_stable_and_bounded() -> None:
    assert stable_sigmoid(0) == 0.5
    assert stable_sigmoid(-1000) == 0.0
    assert stable_sigmoid(1000) == 1.0
    for value in (-1_000.0, -20.0, -1.0, 0.0, 1.0, 20.0, 1_000.0):
        score = stable_sigmoid(value)
        assert 0.0 <= score <= 1.0
        assert math.isfinite(score)

    scorer = LinearModelScorer(validate_artifact(tiny_artifact()))
    score = scorer.score(parse_url("https://merchant.test/pay"))
    assert 0.0 < score < 1.0


def test_model_loading_and_scoring_make_no_network_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(urllib.request, "urlopen", forbidden)

    scorer = LinearModelScorer(load_model_artifact(MODEL_TOY))
    parsed = parse_url("https://merchant.test/pay")
    assert scorer.accepts(parsed) is True
    assert 0.0 <= scorer.score(parsed) <= 1.0


# ---------------------------------------------------------------------------
# Stage 2: thresholds, fresh hits and paired baseline/model comparison
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("score", "verdict"),
    [
        (0.399, "Safe"),
        (0.4, "Unknown"),  # the low boundary abstains
        (0.599, "Unknown"),
        (0.6, "Suspicious"),  # the high boundary is high
    ],
)
def test_model_threshold_boundaries(
    demo_state_dir: Path, score: float, verdict: str
) -> None:
    decision = decide_with_fixed_model(
        demo_state_dir,
        "https://merchant.test/pay",
        low=0.4,
        high=0.6,
        value=score,
    )

    assert decision.verdict == verdict
    assert decision.detections == 0
    assert decision.model_id == "fixed-score-test-model"


@pytest.mark.parametrize(
    ("low", "high"),
    [
        (0.6, 0.4),
        (0.4, 0.4),
        (-0.1, 0.6),
        (0.4, 1.1),
        (float("nan"), 0.6),
    ],
)
def test_invalid_policy_thresholds_are_rejected(low: float, high: float) -> None:
    with pytest.raises(ValueError):
        Policy(policy_id="invalid-thresholds", low_threshold=low, high_threshold=high)


def test_model_cannot_override_a_fresh_malicious_hit(demo_state_dir: Path) -> None:
    decision = decide_with_fixed_model(
        demo_state_dir,
        "https://checkout.test/a",
        low=0.1,
        high=0.2,
        value=0.0,
    )

    assert decision.verdict == "Malicious"
    assert decision.detections == 1
    assert decision.matched_scope == "exact_url"
    assert "fresh_abuse_match" in decision.reason_codes
    assert "model_below_low_threshold" not in decision.reason_codes


def test_ip_literal_is_outside_model_scope_even_with_a_high_score(
    demo_state_dir: Path,
) -> None:
    decision = decide_with_fixed_model(
        demo_state_dir,
        "http://127.0.0.1/pay",
        low=0.4,
        high=0.6,
        value=0.99,
    )

    assert decision.verdict == "Unknown"
    assert decision.detections == 0
    assert "ip_literal_outside_model_scope" in decision.reason_codes


def test_paired_baseline_model_comparison_counts(demo_state_dir: Path) -> None:
    result = load_demo_policy()
    baseline = run_policy(result, state_dir=demo_state_dir, policy=DEFAULT_POLICY)
    model = LinearModelScorer(load_model_artifact(MODEL_TOY))
    model_policy = Policy(
        policy_id="baseline-feed-only-v1+model",
        low_threshold=0.35,
        high_threshold=0.65,
    )
    model_run = run_policy(
        result,
        state_dir=demo_state_dir,
        policy=model_policy,
        model=model,
    )
    paired = compare_runs(baseline, model_run)

    assert paired.total_cases == 19
    assert paired.baseline_verdict_counts == {
        "Safe": 0,
        "Suspicious": 0,
        "Malicious": 10,
        "Unknown": 9,
    }
    assert paired.model_verdict_counts == {
        "Safe": 2,
        "Suspicious": 1,
        "Malicious": 10,
        "Unknown": 6,
    }
    assert paired.changed_verdicts == 3
    assert paired.unchanged_verdicts == 16
    assert paired.changed_case_ids == (
        "dp-bl-benign-miss",
        "dp-bl-danger-miss",
        "dp-va-benign-sibling",
    )
    assert [
        (transition.from_verdict, transition.to_verdict, transition.count)
        for transition in paired.transitions
    ] == [("Unknown", "Safe", 2), ("Unknown", "Suspicious", 1)]
    assert paired.entered_safe == 2
    assert paired.entered_suspicious == 1
    assert paired.left_unknown == 3
    assert paired.became_unknown == 0
    assert paired.baseline_abstentions == 9
    assert paired.model_abstentions == 6
    assert paired.fresh_malicious_preserved == 10
    assert paired.fresh_malicious_overridden == 0
    assert paired.model_scope_rejections == 0
    assert paired.model_between_thresholds == 6
    assert "synthetic frozen cases only" in paired.caveat


def test_model_enabled_report_uses_actual_verdicts_not_expected(
    demo_state_dir: Path,
) -> None:
    result = load_demo_policy()
    baseline = run_policy(result, state_dir=demo_state_dir, policy=DEFAULT_POLICY)
    model = LinearModelScorer(load_model_artifact(MODEL_TOY))
    model_run = run_policy(
        result,
        state_dir=demo_state_dir,
        policy=Policy(
            policy_id="baseline-feed-only-v1+model",
            low_threshold=0.35,
            high_threshold=0.65,
        ),
        model=model,
    )
    paired = compare_runs(baseline, model_run)
    report = build_policy_report(
        result,
        model_run,
        baseline_run=baseline,
        paired=paired,
        state_dir=str(demo_state_dir),
        generated_at=FIXED_NOW,
    )
    data = report.to_dict()

    assert data["decision_context"]["model_enabled"] is True
    assert data["decision_context"]["decision_policy_id"].endswith("+model")
    assert data["model_id"] == "synthetic-demo-logistic-1"
    assert data["model"]["model_id"] == "synthetic-demo-logistic-1"
    assert data["model"]["low_threshold"] == 0.35
    assert data["model"]["high_threshold"] == 0.65
    assert data["provider_verdict_counts"] == {
        "Safe": 2,
        "Suspicious": 1,
        "Malicious": 10,
        "Unknown": 6,
    }
    assert data["baseline"]["provider_verdict_counts"] == {
        "Safe": 0,
        "Suspicious": 0,
        "Malicious": 10,
        "Unknown": 9,
    }
    assert data["baseline"]["regression"]["count"] == 0
    assert data["paired_comparison"]["changed_verdicts"] == 3
    assert data["paired_comparison"]["entered_safe"] == 2
    assert data["paired_comparison"]["entered_suspicious"] == 1
    assert data["paired_comparison"]["baseline_abstentions"] == 9
    assert data["paired_comparison"]["model_abstentions"] == 6

    decisions = {entry["case_id"]: entry for entry in data["decisions"]}
    changed = decisions["dp-bl-benign-miss"]
    assert changed["provider_verdict"] == "Safe"
    assert changed["expected_verdict"] == "Unknown"
    assert changed["regressed"] is True
    # The metrics consumed the actual Safe verdict, not the frozen Unknown
    # oracle, so the count cannot come from expected_verdict.
    assert data["provider_metrics_by_split"]["all_admitted"]["classes"]["benign"][
        "verdict_counts"
    ]["Safe"] == 2
    assert "https://" not in report.to_json()


def test_cli_model_run_writes_paired_comparison(
    demo_state_dir: Path, tmp_path: Path, capsys: Any
) -> None:
    report_path = tmp_path / "demo-policy-model-report.json"

    code = evaluate_main(
        [
            "--manifest",
            str(DEMO_POLICY),
            "--state-dir",
            str(demo_state_dir),
            "--scorer",
            "policy",
            "--model-artifact",
            str(MODEL_TOY),
            "--low-threshold",
            "0.35",
            "--high-threshold",
            "0.65",
            "--as-of",
            "2026-11-21T12:00:00Z",
            "--report",
            str(report_path),
        ]
    )
    captured = capsys.readouterr()
    data = json.loads(report_path.read_text(encoding="utf-8"))

    assert code == 0
    assert data["model"]["model_id"] == "synthetic-demo-logistic-1"
    assert data["paired_comparison"]["changed_verdicts"] == 3
    assert data["paired_comparison"]["fresh_malicious_overridden"] == 0
    assert data["provider_verdict_counts"]["Safe"] == 2
    assert data["provider_verdict_counts"]["Suspicious"] == 1
    assert "paired baseline/model" in captured.out
    assert "changed=3" in captured.out
    assert "https://" not in report_path.read_text(encoding="utf-8")


def test_cli_rejects_a_checksum_mismatched_model_artifact(
    demo_state_dir: Path, tmp_path: Path, capsys: Any
) -> None:
    artifact = tiny_artifact()
    artifact["intercept"] = -1.0
    artifact_path = tmp_path / "tampered-model.json"
    artifact_path.write_text(json.dumps(artifact), encoding="utf-8")
    report_path = tmp_path / "tampered-report.json"

    code = evaluate_main(
        [
            "--manifest",
            str(DEMO_POLICY),
            "--state-dir",
            str(demo_state_dir),
            "--scorer",
            "policy",
            "--model-artifact",
            str(artifact_path),
            "--low-threshold",
            "0.35",
            "--high-threshold",
            "0.65",
            "--report",
            str(report_path),
        ]
    )
    captured = capsys.readouterr()

    assert code == 2
    assert report_path.exists() is False
    assert "checksum_mismatch" in captured.err
