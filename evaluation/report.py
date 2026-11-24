"""Typed report assembly and deterministic JSON serialization.

Three reports share this module:

* :func:`build_report` scores the manifest's ``expected_verdict`` values for
  the stage-1 fixture harness (``evidence_mode=synthetic_fixture``).
* :func:`build_policy_report` consumes actual ``policy.decide()`` verdicts for
  a synthetic regression run at one run-wide ``as_of`` and keeps
  ``expected_verdict`` as a separate regression oracle
  (``evidence_mode=synthetic_policy_against_demo_snapshot``).
* :func:`build_empirical_report` consumes per-case frozen decision verdicts
  (``empirical_retrospective`` or ``prospective_shadow``).  Labels may arrive
  after the decision but never enter it.  Snapshot origin is classified from
  the actual opened generations as ``synthetic``, ``operational`` or
  ``mixed``; a mixed run is never labelled operational.  The detailed report
  is reviewer-controlled because it contains case IDs, row identifiers and
  free-text provenance.  :func:`build_public_empirical_report` projects an
  allowlisted aggregate that can be shared without those locators.  When a
  baseline/comparator run is supplied, both policies use the same selected
  primary case IDs; all-admitted statistics are labelled separately and never
  feed a primary gate when the primary scope is blind.  An optional aggregate
  sampling frame contributes target, labelled, unlabeled, shortfall and
  stratum counts only; it adds no candidate locator and no quality claim.

All are intentionally loud about what they do *not* prove.  Gates are
provisional, ``real_quality_claim_measured`` is false, and real policy/model
quality plus independent blind labels remain unmeasured.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass, fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Mapping

from . import EVALUATION_VERSION, MetricError
from .dataset import (
    LABELS,
    SPLITS,
    Case,
    EmpiricalLoadResult,
    LoadResult,
)
from .metrics import (
    BUYER_ACTION_ORDER,
    VERDICT_ORDER,
    BootstrapIntervals,
    ClassMetrics,
    ClusterMetrics,
    GateResult,
    Interval,
    Metrics,
    buyer_action,
    buyer_action_counts,
    buyer_action_counts_by_label,
    classify_verdict,
    compute_cluster_metrics,
    compute_metrics,
    evaluate_gates,
    group_cluster_bootstrap,
)
from .sampling import (
    SamplingFrame,
    sampling_frame_note,
    summarize_sampling_frame,
)
from .splits import SCORED_EVENT_KEY_DESCRIPTION
from .scorer import (
    EmpiricalPolicyRun,
    PairedComparison,
    PolicyCaseResult,
    PolicyRun,
)

REPORT_VERSION = "w05-evaluation/1"
POLICY_REPORT_VERSION = "w05-evaluation-policy/1"
EMPIRICAL_REPORT_VERSION = "w05-evaluation-empirical/1"
EMPIRICAL_PUBLIC_REPORT_VERSION = "w05-evaluation-empirical-public/1"
FIXTURE_EVIDENCE_MODE = "synthetic_fixture"
POLICY_EVIDENCE_MODE = "synthetic_policy_against_demo_snapshot"
POLICY_DECISION_SOURCE = "threat_provider.policy.decide"
EMPIRICAL_DECISION_SOURCE = "threat_provider.policy.decide at per-case decision_at"
EMPIRICAL_RETROSPECTIVE = "empirical_retrospective"
PROSPECTIVE_SHADOW = "prospective_shadow"
PUBLIC_AGGREGATE = "public_aggregate"
PRIVATE_DIAGNOSTICS = "reviewer_controlled_private_diagnostics"
LABEL_CUSTODY = "manifest_supplied_not_independently_verified"
LABEL_CUSTODY_NOTE = (
    "Label custody is independent of snapshot origin: the manifest supplies "
    "the labels, and reviewer-held blind custody is not demonstrated by this "
    "report."
)

QUALITY_CLAIM_NOTE = (
    "Fixture-only: expected_verdict is supplied by the manifest, not produced "
    "by the provider policy or a model. The gate statuses below are unmeasured "
    "for real quality claims; a frozen policy, an independently labeled blind "
    "set and policy-backed scoring are required."
)

POLICY_QUALITY_CLAIM_NOTE = (
    "Policy-backed synthetic regression only. These are feed-covered synthetic "
    ".test cases scored against the current demo snapshot with "
    "threat_provider.policy.decide(). A feed-only baseline cannot emit Safe, "
    "so every clean miss is Unknown (REVIEW) and benign conclusive coverage "
    "fails by construction. Feed-covered synthetic cases and a feed-only "
    "baseline cannot establish real phishing recall or benign safety, nor "
    "model calibration or blind performance. Real policy/model quality gates "
    "remain unmeasured."
)

EMPIRICAL_QUALITY_CLAIM_NOTE = (
    "Empirical mechanics only. Each case is scored against its own pinned "
    "snapshot at its own frozen decision instant; labels are never passed to "
    "the decision. This fixture does not establish independent labels, a "
    "reviewer-held blind set, calibration or real phishing recall. The 2% / "
    "5% / 80% gates remain provisional and are not a real quality claim."
)


def _iso_z(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise MetricError("report timestamps must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _jsonable(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: _jsonable(getattr(value, field.name))
            for field in fields(value)
        }
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, datetime):
        return _iso_z(value)
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, Enum):
        return value.value
    return value


@dataclass(frozen=True)
class EvaluationReport:
    report_version: str
    generated_at: str
    manifest_path: str
    manifest_sha256: str
    manifest_bytes: int
    evidence_mode: str
    decision_source: str
    fixture_only: bool
    gates_fixture_only: bool
    real_quality_claim_measured: bool
    quality_claim_note: str
    run_context: dict[str, Any]
    state_dir: dict[str, Any]
    row_accounting: dict[str, Any]
    exclusions: tuple[dict[str, Any], ...]
    deduplication: dict[str, Any]
    leakage: dict[str, Any]
    splits: dict[str, Any]
    primary_scope: str
    metrics: Metrics
    metrics_by_split: dict[str, Metrics]
    gates: tuple[GateResult, ...]
    group_metrics: tuple[ClusterMetrics, ...]
    campaign_metrics: tuple[ClusterMetrics, ...]
    error_examples: dict[str, tuple[dict[str, Any], ...]]
    bootstrap: BootstrapIntervals | None
    notes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return _jsonable(self)

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(
            self.to_dict(),
            indent=indent,
            ensure_ascii=False,
            sort_keys=True,
        )


def _environment_note(state_dir: str | None) -> tuple[dict[str, Any], str]:
    if state_dir is None:
        return (
            {
                "path": None,
                "used": False,
                "note": "No --state-dir was provided.",
            },
            "No --state-dir was provided; this fixture scorer needs no snapshot store.",
        )
    return (
        {
            "path": state_dir,
            "used": False,
            "note": (
                "--state-dir is recorded for the later policy-backed scorer; "
                "this fixture run neither reads nor creates it."
            ),
        },
        (
            f"--state-dir {state_dir} was recorded only for the later "
            "policy-backed scorer; this fixture run did not read or create it."
        ),
    )


def _split_summary(cases: list[Case]) -> dict[str, Any]:
    label_counts = {label: 0 for label in LABELS}
    for case in cases:
        label_counts[case.label] += 1
    times = [case.observation_time for case in cases]
    return {
        "cases": len(cases),
        "label_counts": label_counts,
        "min_observation_time": _iso_z(min(times)) if times else None,
        "max_observation_time": _iso_z(max(times)) if times else None,
        "groups": len({case.group for case in cases}),
        "campaigns": len({case.campaign for case in cases}),
    }


def _example_entries(
    cases: list[Case],
    *,
    label: str,
    decision: str,
    include_urls: bool,
    limit: int,
) -> tuple[dict[str, Any], ...]:
    entries: list[dict[str, Any]] = []
    for case in sorted(cases, key=lambda item: item.case_id):
        if case.label != label:
            continue
        if classify_verdict(case.expected_verdict) != decision:
            continue
        if include_urls:
            entry: dict[str, Any] = {
                "case_id": case.case_id,
                "url": case.url,
                "group": case.group,
                "campaign": case.campaign,
                "split": case.split,
                "expected_verdict": case.expected_verdict,
                "decision": decision,
            }
        else:
            # Restricted data: the case ID is the only safe locator.  The
            # category already says whether this is a false hold or a
            # dangerous pass; do not restate the label or URL here.
            entry = {"case_id": case.case_id}
        entries.append(entry)
        if len(entries) >= limit:
            break
    return tuple(entries)


def build_report(
    result: LoadResult,
    *,
    manifest_path: str | None = None,
    evidence_mode: str = FIXTURE_EVIDENCE_MODE,
    include_example_urls: bool = False,
    bootstrap_resamples: int = 1_000,
    bootstrap_seed: int = 20_261_121,
    max_examples: int = 50,
    state_dir: str | None = None,
    generated_at: datetime | None = None,
) -> EvaluationReport:
    """Assemble the typed report for a validated manifest.

    ``evidence_mode`` is restricted to ``synthetic_fixture`` in this stage.
    A later agent should extend this builder together with a real scorer; do
    not relabel fixture output as independent evidence.

    Policy-backed wiring (later stage): add one optional
    ``scorer: Callable[[Case], str]`` argument.  For each admitted case, call
    the frozen pure policy with the pinned evidence and clock, then pass a
    case view whose verdict field is the scorer output into
    :func:`evaluation.metrics.compute_metrics`.  Keep
    ``manifest.expected_verdict`` as the fixture oracle; do not overwrite it.
    Flip ``decision_source``, ``fixture_only``, ``gates_fixture_only`` and
    ``real_quality_claim_measured`` only when the scorer is policy-backed, and
    extend ``evidence_mode`` at the same time.
    """

    if evidence_mode != FIXTURE_EVIDENCE_MODE:
        raise MetricError(
            "this stage only scores manifest expected_verdict values; "
            f"evidence_mode must be {FIXTURE_EVIDENCE_MODE!r}"
        )
    if bootstrap_resamples < 0:
        raise MetricError("bootstrap_resamples must be >= 0")
    if max_examples < 0:
        raise MetricError("max_examples must be >= 0")

    all_cases = list(result.cases)
    split_cases = {
        split: [case for case in all_cases if case.split == split]
        for split in SPLITS
    }
    primary_scope = "blind" if split_cases["blind"] else "all_admitted"
    primary_cases = split_cases["blind"] if primary_scope == "blind" else all_cases

    metrics_by_split: dict[str, Metrics] = {
        "all_admitted": compute_metrics(all_cases, scope="all_admitted")
    }
    for split in SPLITS:
        metrics_by_split[split] = compute_metrics(
            split_cases[split], scope=split
        )
    primary_metrics = metrics_by_split[primary_scope]
    gates = evaluate_gates(primary_metrics)

    exclusion_counts = result.exclusion_reason_counts
    category_counts = result.exclusion_category_counts
    row_accounting = {
        "original_rows": result.original_row_count,
        "admitted_rows": result.admitted_count,
        "excluded_rows": result.excluded_count,
        "invalid_rows": category_counts.get("invalid", 0),
        "future_rows": category_counts.get("future", 0),
        "blank_rows": category_counts.get("blank", 0),
        "exact_duplicates_collapsed": result.collapsed_count,
        "reconciles": result.reconciles,
        "exclusion_reason_counts": exclusion_counts,
        "exclusion_category_counts": category_counts,
    }

    exclusions = tuple(
        {
            "line_number": exclusion.line_number,
            "case_id": exclusion.case_id,
            "field": exclusion.field,
            "reason": exclusion.reason,
            "category": exclusion.category,
            "message": exclusion.message,
        }
        for exclusion in result.exclusions
    )

    dedupe_groups: list[dict[str, Any]] = []
    for group in result.exact_duplicates:
        entry: dict[str, Any] = {
            "kept_case_id": group.kept_case_id,
            "case_ids": group.case_ids,
            "line_numbers": group.line_numbers,
        }
        if include_example_urls:
            entry.update(
                {
                    "url": group.url,
                    "label": group.label,
                    "observation_time": group.observation_time,
                }
            )
        dedupe_groups.append(entry)
    deduplication = {
        "mode": result.exact_duplicate_policy,
        "exact_duplicate_groups": len(result.exact_duplicates),
        "collapsed_rows": result.collapsed_count,
        "groups": tuple(dedupe_groups),
    }

    leakage = {
        "has_leakage": result.leakage.has_leakage,
        "group_leaks": tuple(
            {
                "kind": leak.kind,
                "value": leak.value,
                "splits": leak.splits,
                "case_ids": leak.case_ids,
            }
            for leak in result.leakage.group_leaks
        ),
        "campaign_leaks": tuple(
            {
                "kind": leak.kind,
                "value": leak.value,
                "splits": leak.splits,
                "case_ids": leak.case_ids,
            }
            for leak in result.leakage.campaign_leaks
        ),
    }

    state_dir_payload, state_dir_note = _environment_note(state_dir)
    generated = generated_at if generated_at is not None else _utc_now()

    group_metrics = compute_cluster_metrics(
        primary_cases, cluster_type="group"
    )
    campaign_metrics = compute_cluster_metrics(
        primary_cases, cluster_type="campaign"
    )

    error_examples = {
        "false_holds": _example_entries(
            primary_cases,
            label="benign",
            decision="FAIL",
            include_urls=include_example_urls,
            limit=max_examples,
        ),
        "dangerous_passes": _example_entries(
            primary_cases,
            label="dangerous",
            decision="PASS",
            include_urls=include_example_urls,
            limit=max_examples,
        ),
    }

    bootstrap = (
        group_cluster_bootstrap(
            primary_cases,
            resamples=bootstrap_resamples,
            seed=bootstrap_seed,
        )
        if bootstrap_resamples > 0 and primary_cases
        else None
    )

    notes = [
        (
            "Evidence mode synthetic_fixture: expected_verdict is a fixture "
            "decision supplied by the manifest, never a policy or model output."
        ),
        (
            "Gates are fixture-only and unmeasured for real claims; independent "
            "labels, a frozen policy and policy-backed blind scoring are required."
        ),
        (
            f"Primary metrics and gates use {primary_scope} "
            f"({len(primary_cases)} case(s)); metrics_by_split is included for "
            "transparency."
        ),
        state_dir_note,
        "This harness performs no network access.",
        (
            "Error examples contain case IDs only by default. URLs are omitted "
            "from a Git-safe report unless --include-example-urls is requested."
        ),
    ]

    return EvaluationReport(
        report_version=REPORT_VERSION,
        generated_at=_iso_z(generated),
        manifest_path=manifest_path if manifest_path is not None else result.manifest_path,
        manifest_sha256=result.manifest_sha256,
        manifest_bytes=result.manifest_bytes,
        evidence_mode=FIXTURE_EVIDENCE_MODE,
        decision_source="manifest.expected_verdict",
        fixture_only=True,
        gates_fixture_only=True,
        real_quality_claim_measured=False,
        quality_claim_note=QUALITY_CLAIM_NOTE,
        run_context={
            "snapshot_id": result.context.snapshot_id,
            "policy_id": result.context.policy_id,
            "as_of": _iso_z(result.context.as_of),
            "source": dict(result.context.source),
        },
        state_dir=state_dir_payload,
        row_accounting=row_accounting,
        exclusions=exclusions,
        deduplication=deduplication,
        leakage=leakage,
        splits={
            split: _split_summary(split_cases[split]) for split in SPLITS
        },
        primary_scope=primary_scope,
        metrics=primary_metrics,
        metrics_by_split=metrics_by_split,
        gates=gates,
        group_metrics=group_metrics,
        campaign_metrics=campaign_metrics,
        error_examples=error_examples,
        bootstrap=bootstrap,
        notes=tuple(notes),
    )


# ---------------------------------------------------------------------------
# Policy-backed report
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PolicyEvaluationReport:
    """Report for a run whose verdicts came from ``policy.decide()``."""

    report_version: str
    generated_at: str
    manifest_path: str
    manifest_sha256: str
    manifest_bytes: int
    evidence_mode: str
    decision_source: str
    run_kind: str
    fixture_only: bool
    gates_fixture_only: bool
    real_quality_claim_measured: bool
    quality_claim_note: str
    snapshot_id: str
    policy_id: str
    model_id: str | None
    as_of: str
    run_context: dict[str, Any]
    decision_context: dict[str, Any]
    state_dir: dict[str, Any]
    row_accounting: dict[str, Any]
    exclusions: tuple[dict[str, Any], ...]
    deduplication: dict[str, Any]
    leakage: dict[str, Any]
    splits: dict[str, Any]
    primary_scope: str
    verdict_semantics: dict[str, Any]
    provider_verdict_counts: dict[str, int]
    provider_verdict_counts_scope: str
    provider_detections: dict[str, Any]
    provider_metrics: Metrics
    provider_metrics_by_split: dict[str, Metrics]
    gates: tuple[GateResult, ...]
    regression: dict[str, Any]
    decisions: tuple[dict[str, Any], ...]
    model: dict[str, Any] | None
    baseline: dict[str, Any] | None
    paired_comparison: PairedComparison | None
    notes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return _jsonable(self)

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(
            self.to_dict(),
            indent=indent,
            ensure_ascii=False,
            sort_keys=True,
        )


def _policy_metrics(run: PolicyRun, *, scope: str) -> Metrics:
    return compute_metrics(
        run.cases,
        scope=scope,
        verdict_attr="provider_verdict",
    )


def _policy_regression(run: PolicyRun) -> dict[str, Any]:
    case_ids = run.regression_case_ids
    return {
        "count": len(case_ids),
        "case_ids": list(case_ids),
        "comparison": "provider_verdict != expected_verdict",
        "role": (
            "expected_verdict is a frozen fixture regression oracle, not a "
            "ground-truth label and not a prediction; a non-zero count means "
            "the provider decision changed versus the frozen value"
        ),
    }


def _policy_decision_entry(case: PolicyCaseResult) -> dict[str, Any]:
    return {
        "case_id": case.case_id,
        "label": case.label,
        "split": case.split,
        "provider_verdict": case.provider_verdict,
        "expected_verdict": case.expected_verdict,
        "regressed": case.regressed,
        "detections": int(case.detections),
        "matched_scope": case.matched_scope,
        "reason_codes": list(case.reason_codes),
        "snapshot_id": case.snapshot_id,
        "policy_id": case.policy_id,
        "model_id": case.model_id,
        "decided_at": _iso_z(case.decided_at),
    }


def _policy_split_cases(run: PolicyRun) -> dict[str, list[PolicyCaseResult]]:
    return {
        split: [case for case in run.cases if case.split == split]
        for split in SPLITS
    }


def _policy_scope_run(run: PolicyRun, cases: list[PolicyCaseResult]) -> PolicyRun:
    return PolicyRun(
        cases=tuple(cases),
        snapshot_id=run.snapshot_id,
        snapshot_created_at=run.snapshot_created_at,
        snapshot_checksum=run.snapshot_checksum,
        snapshot_synthetic=run.snapshot_synthetic,
        snapshot_fixture_clock=run.snapshot_fixture_clock,
        policy_id=run.policy_id,
        model_id=run.model_id,
        model_metadata=run.model_metadata,
        low_threshold=run.low_threshold,
        high_threshold=run.high_threshold,
        at=run.at,
    )


def _policy_run_summary(
    run: PolicyRun,
    *,
    primary_scope: str,
    primary_case_ids: set[str],
) -> dict[str, Any]:
    by_id = {case.case_id: case for case in run.cases}
    missing = primary_case_ids - by_id.keys()
    if missing:
        raise MetricError(
            "the baseline run is missing a primary-scope case; both policies "
            "must score the same selected cases"
        )
    primary_cases = [
        case for case in run.cases if case.case_id in primary_case_ids
    ]
    metrics = _policy_metrics(
        _policy_scope_run(run, primary_cases), scope=primary_scope
    )
    return {
        "decision_policy_id": run.policy_id,
        "model_id": run.model_id,
        "snapshot_id": run.snapshot_id,
        "as_of": _iso_z(run.at),
        "primary_scope": primary_scope,
        "case_count": len(primary_cases),
        "provider_verdict_counts": run.provider_verdict_counts,
        "provider_verdict_counts_scope": "all_admitted",
        "provider_detections": {
            "total": int(run.total_detections),
            "matched_cases": sum(1 for case in run.cases if case.detections > 0),
        },
        "provider_metrics": metrics,
        "gates": evaluate_gates(metrics),
        "regression": _policy_regression(run),
    }


def _policy_state_dir_payload(run: PolicyRun, state_dir: str) -> dict[str, Any]:
    return {
        "path": state_dir,
        "used": True,
        "snapshot_id": run.snapshot_id,
        "snapshot_created_at": _iso_z(run.snapshot_created_at),
        "snapshot_synthetic": run.snapshot_synthetic,
        "snapshot_fixture_clock": (
            None if run.snapshot_fixture_clock is None else _iso_z(run.snapshot_fixture_clock)
        ),
        "snapshot_checksum": run.snapshot_checksum,
        "refreshed": False,
        "network_access": False,
        "note": (
            "one read-only generation was opened for the whole run and closed; "
            "no feed refresh or outbound request occurred"
        ),
    }


def build_policy_report(
    result: LoadResult,
    run: PolicyRun,
    *,
    baseline_run: PolicyRun | None = None,
    paired: PairedComparison | None = None,
    manifest_path: str | None = None,
    state_dir: str,
    generated_at: datetime | None = None,
) -> PolicyEvaluationReport:
    """Assemble the policy-backed report without recycling the fixture path.

    Metrics are computed from ``provider_verdict``.  The manifest's
    ``expected_verdict`` is reported separately as a regression oracle.
    """

    if run.snapshot_id != result.context.snapshot_id:
        raise MetricError(
            "the policy run snapshot does not match the manifest's pinned context"
        )
    if run.at != result.context.as_of:
        raise MetricError(
            "the policy run decision instant does not match the manifest as_of"
        )
    expected_ids = {case.case_id for case in result.cases}
    actual_ids = {case.case_id for case in run.cases}
    if expected_ids != actual_ids:
        raise MetricError(
            "the policy run did not score exactly the admitted manifest cases"
        )
    if baseline_run is not None:
        baseline_ids = {case.case_id for case in baseline_run.cases}
        if baseline_ids != expected_ids:
            raise MetricError(
                "the baseline run did not score exactly the admitted manifest cases"
            )
        if baseline_run.snapshot_id != run.snapshot_id:
            raise MetricError("baseline and model runs used different snapshots")
        if baseline_run.at != run.at:
            raise MetricError("baseline and model runs used different decision instants")
    if (baseline_run is None) != (paired is None):
        raise MetricError("baseline_run and paired must be supplied together")

    all_cases = list(run.cases)
    split_cases = _policy_split_cases(run)
    primary_scope = "blind" if split_cases["blind"] else "all_admitted"
    primary_cases = (
        split_cases["blind"] if primary_scope == "blind" else all_cases
    )
    primary_case_ids = {case.case_id for case in primary_cases}
    if baseline_run is not None:
        candidate_labels = {case.case_id: case.label for case in primary_cases}
        baseline_labels = {
            case.case_id: case.label
            for case in baseline_run.cases
            if case.case_id in primary_case_ids
        }
        if candidate_labels != baseline_labels:
            raise MetricError(
                "the baseline and model runs disagree on primary-case labels; "
                "class denominators would not be comparable"
            )
    primary_metrics = _policy_metrics(
        _policy_scope_run(run, primary_cases), scope=primary_scope
    )
    gates = evaluate_gates(primary_metrics)
    metrics_by_split = {
        "all_admitted": _policy_metrics(run, scope="all_admitted")
    }
    for split in SPLITS:
        metrics_by_split[split] = _policy_metrics(
            _policy_scope_run(run, split_cases[split]), scope=split
        )

    exclusion_counts = result.exclusion_reason_counts
    category_counts = result.exclusion_category_counts
    row_accounting = {
        "original_rows": result.original_row_count,
        "admitted_rows": result.admitted_count,
        "excluded_rows": result.excluded_count,
        "invalid_rows": category_counts.get("invalid", 0),
        "future_rows": category_counts.get("future", 0),
        "blank_rows": category_counts.get("blank", 0),
        "exact_duplicates_collapsed": result.collapsed_count,
        "reconciles": result.reconciles,
        "exclusion_reason_counts": exclusion_counts,
        "exclusion_category_counts": category_counts,
    }
    exclusions = tuple(
        {
            "line_number": exclusion.line_number,
            "case_id": exclusion.case_id,
            "field": exclusion.field,
            "reason": exclusion.reason,
            "category": exclusion.category,
            "message": exclusion.message,
        }
        for exclusion in result.exclusions
    )
    deduplication = {
        "mode": result.exact_duplicate_policy,
        "exact_duplicate_groups": len(result.exact_duplicates),
        "collapsed_rows": result.collapsed_count,
        "groups": tuple(
            {
                "kept_case_id": group.kept_case_id,
                "case_ids": group.case_ids,
                "line_numbers": group.line_numbers,
            }
            for group in result.exact_duplicates
        ),
    }
    leakage = {
        "has_leakage": result.leakage.has_leakage,
        "group_leaks": tuple(
            {
                "kind": leak.kind,
                "value": leak.value,
                "splits": leak.splits,
                "case_ids": leak.case_ids,
            }
            for leak in result.leakage.group_leaks
        ),
        "campaign_leaks": tuple(
            {
                "kind": leak.kind,
                "value": leak.value,
                "splits": leak.splits,
                "case_ids": leak.case_ids,
            }
            for leak in result.leakage.campaign_leaks
        ),
    }

    generated = generated_at if generated_at is not None else _utc_now()
    model_payload: dict[str, Any] | None = None
    if run.model_metadata is not None:
        model_payload = dict(run.model_metadata)
        model_payload.update(
            {
                "low_threshold": run.low_threshold,
                "high_threshold": run.high_threshold,
                "threshold_source": (
                    "separately frozen caller configuration; thresholds are "
                    "not part of the artifact and are not fitted here"
                ),
            }
        )

    notes = [
        (
            "This is a SYNTHETIC REGRESSION run, not empirical or blind "
            "evidence: every row uses the same run-wide as_of and the current "
            "pointer snapshot."
        ),
        (
            "Evidence mode synthetic_policy_against_demo_snapshot: every "
            "provider_verdict comes from threat_provider.policy.decide() against "
            "the pinned synthetic demo snapshot; no submitted URL was fetched."
        ),
        (
            "expected_verdict is a frozen fixture regression oracle. It is not a "
            "ground-truth label and it is not the model/provider prediction; "
            "provider_verdict is the actual decision."
        ),
        (
            "Feed-covered synthetic cases and a feed-only baseline cannot "
            "establish real phishing recall or benign safety. Gates are "
            "fixture-only and real_quality_claim_measured is false."
        ),
        (
            "The baseline cannot emit Safe. Clean benign misses are therefore "
            "Unknown (REVIEW), so benign conclusive coverage fails by "
            "construction rather than because of a bug."
        ),
        (
            "The run used one read-only snapshot for the whole manifest and "
            "closed it; it performed no feed refresh and no network access."
        ),
        (
            "Per-case decisions and regression listings contain case IDs only. "
            "Full URLs are not written to the report."
        ),
    ]
    if model_payload is not None:
        notes.append(
            "The model artifact is a synthetic hand-written document. Its "
            "coefficients were not fitted on this manifest, so Safe/Suspicious "
            "results and paired differences are not model-quality evidence."
        )
        notes.append(
            "The primary run is model-enabled, so its regression count against "
            "the frozen baseline oracle can be non-zero by design; the nested "
            "baseline section reports the baseline regression count separately."
        )
    if baseline_run is not None:
        notes.append(
            "Comparator metrics and gates use the same primary-scope case IDs "
            f"as the candidate ({primary_scope})."
        )

    return PolicyEvaluationReport(
        report_version=POLICY_REPORT_VERSION,
        generated_at=_iso_z(generated),
        manifest_path=manifest_path if manifest_path is not None else result.manifest_path,
        manifest_sha256=result.manifest_sha256,
        manifest_bytes=result.manifest_bytes,
        evidence_mode=POLICY_EVIDENCE_MODE,
        decision_source=POLICY_DECISION_SOURCE,
        run_kind="synthetic_policy_regression",
        fixture_only=True,
        gates_fixture_only=True,
        real_quality_claim_measured=False,
        quality_claim_note=POLICY_QUALITY_CLAIM_NOTE,
        snapshot_id=result.context.snapshot_id,
        policy_id=result.context.policy_id,
        model_id=run.model_id,
        as_of=_iso_z(result.context.as_of),
        run_context={
            "snapshot_id": result.context.snapshot_id,
            "policy_id": result.context.policy_id,
            "as_of": _iso_z(result.context.as_of),
            "source": dict(result.context.source),
        },
        decision_context={
            "decision_policy_id": run.policy_id,
            "model_enabled": run.model_metadata is not None,
            "model_id": run.model_id,
            "low_threshold": run.low_threshold,
            "high_threshold": run.high_threshold,
        },
        state_dir=_policy_state_dir_payload(run, state_dir),
        row_accounting=row_accounting,
        exclusions=exclusions,
        deduplication=deduplication,
        leakage=leakage,
        splits={
            split: _split_summary(split_cases[split]) for split in SPLITS
        },
        primary_scope=primary_scope,
        verdict_semantics={
            "label": (
                "ground-truth class recorded in the synthetic manifest "
                "(dangerous/benign/ambiguous)"
            ),
            "provider_verdict": (
                "actual output of threat_provider.policy.decide()"
            ),
            "expected_verdict": (
                "frozen recorded baseline output used only as a regression "
                "oracle; not a label and not a prediction"
            ),
            "metrics_source": "provider_verdict",
        },
        provider_verdict_counts=run.provider_verdict_counts,
        provider_verdict_counts_scope="all_admitted",
        provider_detections={
            "total": int(run.total_detections),
            "matched_cases": sum(1 for case in all_cases if case.detections > 0),
            "note": (
                "detections counts distinct fresh matching source IDs per case; "
                "0 is a valid value for a miss"
            ),
        },
        provider_metrics=primary_metrics,
        provider_metrics_by_split=metrics_by_split,
        gates=gates,
        regression=_policy_regression(run),
        decisions=tuple(
            _policy_decision_entry(case)
            for case in sorted(all_cases, key=lambda item: item.case_id)
        ),
        model=model_payload,
        baseline=(
            None
            if baseline_run is None
            else _policy_run_summary(
                baseline_run,
                primary_scope=primary_scope,
                primary_case_ids=primary_case_ids,
            )
        ),
        paired_comparison=paired,
        notes=tuple(notes),
    )


# ---------------------------------------------------------------------------
# Empirical report
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EmpiricalEvaluationReport:
    report_version: str
    generated_at: str
    privacy: str
    privacy_notice: str
    contains_locators: bool
    manifest_path: str
    manifest_sha256: str
    manifest_bytes: int
    evidence_mode: str
    data_origin: str
    origin_counts: dict[str, dict[str, int]]
    label_custody: str
    low_threshold: float | None
    high_threshold: float | None
    decision_source: str
    run_kind: str
    fixture_only: bool
    gates_provisional: bool
    real_quality_claim_measured: bool
    quality_claim_note: str
    run_context: dict[str, Any]
    decision_context: dict[str, Any]
    snapshot_context: tuple[dict[str, Any], ...]
    state_dir: dict[str, Any]
    row_accounting: dict[str, Any]
    exclusions: tuple[dict[str, Any], ...]
    deduplication: dict[str, Any]
    conflicting_labels: tuple[dict[str, Any], ...]
    leakage: dict[str, Any]
    splits: dict[str, Any]
    primary_scope: str
    group_privacy: str
    provider_verdict_counts: dict[str, int]
    provider_verdict_counts_scope: str
    provider_detections: dict[str, Any]
    provider_metrics: Metrics
    provider_metrics_by_split: dict[str, Metrics]
    gates: tuple[GateResult, ...]
    class_detail: dict[str, Any]
    buyer_actions: dict[str, int]
    buyer_actions_by_label: dict[str, dict[str, int]]
    merchant_type_strata: dict[str, Any]
    feed_evidence: dict[str, Any]
    group_metrics: tuple[ClusterMetrics, ...]
    campaign_metrics: tuple[ClusterMetrics, ...]
    bootstrap: BootstrapIntervals | None
    regression: dict[str, Any]
    decisions: tuple[dict[str, Any], ...]
    model: dict[str, Any] | None
    baseline: dict[str, Any] | None
    sampling_frame: dict[str, Any] | None
    notes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return _jsonable(self)

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(
            self.to_dict(),
            indent=indent,
            ensure_ascii=False,
            sort_keys=True,
        )


def _privacy_key(value: str, mode: str) -> str:
    if mode == "plain":
        return value
    if mode == "omitted":
        return "<omitted>"
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
    return f"group-{digest}"


def _scored_event_metadata(case: Case) -> dict[str, Any]:
    """Project I's scored-event key without writing its canonical URL.

    The key is the admission identity.  Its digest keeps duplicate/event
    reconciliation possible in reviewer diagnostics while the URL component
    stays out of every report, matching the existing no-URL invariant.
    """

    event = case.scored_event_key
    payload = _jsonable(event)
    digest = hashlib.sha256(
        json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    return {
        "scored_event_sha256": digest,
        "label": event.label,
        "observation_time": event.observation_time,
        "decision_at": event.decision_at,
        "snapshot_id": event.snapshot_id,
        "policy_id": event.policy_id,
    }


def _empirical_metrics(cases: list[PolicyCaseResult], scope: str) -> Metrics:
    return compute_metrics(cases, scope=scope, verdict_attr="provider_verdict")


def _empirical_class_detail(
    cases: list[PolicyCaseResult], metrics: Metrics
) -> dict[str, Any]:
    detail: dict[str, Any] = {}
    actions_by_label = buyer_action_counts_by_label(cases, verdict_attr="provider_verdict")
    for label in LABELS:
        subset = [case for case in cases if case.label == label]
        class_metrics = metrics.classes[label]
        detail[label] = {
            "total": class_metrics.total,
            "verdict_counts": class_metrics.verdict_counts,
            "decision_counts": class_metrics.decision_counts,
            "abstentions": class_metrics.abstentions,
            "conclusive": class_metrics.conclusive,
            "coverage": class_metrics.coverage,
            "coverage_interval": class_metrics.coverage_interval,
            "review_rate": class_metrics.review_rate,
            "review_interval": class_metrics.review_interval,
            "false_holds": sum(
                1
                for case in subset
                if case.provider_verdict == "Malicious"
            )
            if label == "benign"
            else 0,
            "dangerous_passes": sum(
                1
                for case in subset
                if case.provider_verdict == "Safe"
            )
            if label == "dangerous"
            else 0,
            "matched_fresh_feed_hits": sum(
                1 for case in subset if case.detections > 0
            ),
            "no_match_or_unseen": sum(
                1 for case in subset if case.detections == 0
            ),
            "no_fresh_match_reason": sum(
                1
                for case in subset
                if case.detections == 0
                and "no_fresh_match" in case.reason_codes
            ),
            "required_evidence_stale_or_missing": sum(
                1
                for case in subset
                if "required_evidence_stale_or_missing" in case.reason_codes
            ),
            "buyer_actions": actions_by_label[label],
        }
    return detail


def _feed_evidence(cases: list[PolicyCaseResult]) -> dict[str, Any]:
    def counts(subset: list[PolicyCaseResult]) -> dict[str, int]:
        return {
            "matched_fresh_feed_hits": sum(
                1 for case in subset if case.detections > 0
            ),
            "no_match_or_unseen": sum(
                1 for case in subset if case.detections == 0
            ),
            "no_fresh_match_reason": sum(
                1
                for case in subset
                if case.detections == 0 and "no_fresh_match" in case.reason_codes
            ),
            "required_evidence_stale_or_missing": sum(
                1
                for case in subset
                if "required_evidence_stale_or_missing" in case.reason_codes
            ),
        }

    return {
        "all_admitted": counts(cases),
        "by_label": {
            label: counts([case for case in cases if case.label == label])
            for label in LABELS
        },
    }


def _merchant_type_strata(cases: list[PolicyCaseResult]) -> dict[str, Any]:
    grouped: dict[str, list[PolicyCaseResult]] = {}
    for case in cases:
        grouped.setdefault(case.merchant_type or "<unspecified>", []).append(case)
    strata: dict[str, Any] = {}
    for key in sorted(grouped):
        subset = grouped[key]
        strata[key] = {
            "total": len(subset),
            "label_counts": {
                label: sum(1 for case in subset if case.label == label)
                for label in LABELS
            },
            "verdict_counts": {
                verdict: sum(
                    1 for case in subset if case.provider_verdict == verdict
                )
                for verdict in VERDICT_ORDER
            },
            "buyer_actions": buyer_action_counts(subset, verdict_attr="provider_verdict"),
        }
    return strata


def _privacy_cluster_metrics(
    cases: list[PolicyCaseResult],
    *,
    cluster_type: str,
    privacy: str,
) -> tuple[ClusterMetrics, ...]:
    if privacy == "omitted":
        return ()
    return compute_cluster_metrics(
        cases,
        cluster_type=cluster_type,  # type: ignore[arg-type]
        key=lambda case: _privacy_key(getattr(case, cluster_type), privacy),
        verdict_attr="provider_verdict",
    )


def _empirical_regression(run: EmpiricalPolicyRun) -> dict[str, Any]:
    case_ids = run.regression_case_ids
    return {
        "count": len(case_ids),
        "case_ids": list(case_ids),
        "comparison": "provider_verdict != expected_verdict",
        "role": (
            "expected_verdict is a frozen fixture regression oracle, not a "
            "ground-truth label and not a prediction"
        ),
    }


def _snapshot_context(run: EmpiricalPolicyRun) -> tuple[dict[str, Any], ...]:
    return tuple(
        {
            "snapshot_id": snapshot.snapshot_id,
            "created_at": _iso_z(snapshot.created_at),
            "synthetic": snapshot.synthetic,
            "fixture_clock": (
                None
                if snapshot.fixture_clock is None
                else _iso_z(snapshot.fixture_clock)
            ),
            "checksum": snapshot.checksum,
        }
        for snapshot in run.snapshots
    )


def _origin_summary(origin: str, counts: dict[str, dict[str, int]]) -> str:
    snapshots = counts["snapshots"]
    cases = counts["cases"]
    return (
        f"snapshot origin {origin!r}: "
        f"{snapshots['synthetic']} synthetic + "
        f"{snapshots['operational']} operational snapshot(s); "
        f"{cases['synthetic']} synthetic + {cases['operational']} operational "
        f"+ {cases['unknown']} unknown case(s)"
    )


def _empirical_quality_note(
    origin: str, counts: dict[str, dict[str, int]]
) -> str:
    summary = _origin_summary(origin, counts)
    if origin == "synthetic":
        prefix = (
            "Synthetic empirical mechanics only. Every opened snapshot is a "
            "synthetic fixture, so this is not real blind evidence and not a "
            "quality measurement. "
        )
    elif origin == "operational":
        prefix = (
            "Empirical run on operational snapshots only. Operational snapshot "
            "origin does not establish independent labels, reviewer custody or "
            "blind handling. "
        )
    elif origin == "mixed":
        prefix = (
            f"MIXED snapshot origin. {summary}. This is neither an "
            "all-synthetic run nor an operational run and must not be reported "
            "as operational evidence. "
        )
    else:
        prefix = (
            "Snapshot origin could not be established from the opened "
            "generations; treat this as unusable evidence. "
        )
    return prefix + EMPIRICAL_QUALITY_CLAIM_NOTE


def build_empirical_report(
    result: EmpiricalLoadResult,
    run: EmpiricalPolicyRun,
    *,
    baseline_run: EmpiricalPolicyRun | None = None,
    manifest_path: str | None = None,
    state_dir: str,
    group_privacy: str = "plain",
    bootstrap_resamples: int = 1_000,
    bootstrap_seed: int = 20_261_121,
    sampling_frame: SamplingFrame | None = None,
    generated_at: datetime | None = None,
) -> EmpiricalEvaluationReport:
    """Assemble a report whose verdicts come from per-case frozen decisions.

    No full URL is ever written.  Canonical group IDs are included only in the
    selected privacy mode; ``hashed`` and ``omitted`` are available for
    restricted manifests.  An optional aggregate :class:`SamplingFrame` adds
    counts, shortfall and strata to the report without adding any candidate
    locator or turning the run into a quality claim.
    """

    if group_privacy not in ("plain", "hashed", "omitted"):
        raise MetricError(
            "group_privacy must be 'plain', 'hashed' or 'omitted'"
        )
    if run.evidence_mode not in (EMPIRICAL_RETROSPECTIVE, PROSPECTIVE_SHADOW):
        raise MetricError(f"unsupported empirical evidence mode {run.evidence_mode!r}")
    if bootstrap_resamples < 0:
        raise MetricError("bootstrap_resamples must be >= 0")

    expected_ids = {case.case_id for case in result.cases}
    actual_ids = {case.case_id for case in run.cases}
    if expected_ids != actual_ids:
        raise MetricError(
            "the empirical run did not score exactly the admitted manifest cases"
        )
    for case in run.cases:
        if case.snapshot_id not in result.snapshot_ids:
            raise MetricError(
                f"case {case.case_id!r} used a snapshot outside the manifest context"
            )
    if baseline_run is not None:
        if {case.case_id for case in baseline_run.cases} != expected_ids:
            raise MetricError(
                "the empirical baseline did not score exactly the admitted cases"
            )
        if baseline_run.snapshot_ids != run.snapshot_ids:
            raise MetricError("baseline and model runs used different snapshots")

    all_cases = list(run.cases)
    split_cases = {
        split: [case for case in all_cases if case.split == split]
        for split in SPLITS
    }
    primary_scope = "blind" if split_cases["blind"] else "all_admitted"
    primary_cases = (
        split_cases["blind"] if primary_scope == "blind" else all_cases
    )
    primary_metrics = _empirical_metrics(primary_cases, primary_scope)
    metrics_by_split = {"all_admitted": _empirical_metrics(all_cases, "all_admitted")}
    for split in SPLITS:
        metrics_by_split[split] = _empirical_metrics(split_cases[split], split)
    gates = evaluate_gates(primary_metrics)
    actions = buyer_action_counts(all_cases, verdict_attr="provider_verdict")
    actions_by_label = buyer_action_counts_by_label(
        all_cases, verdict_attr="provider_verdict"
    )

    if group_privacy == "plain":
        non_reserved = tuple(
            sorted(
                {
                    case.case_id
                    for case in result.cases
                    if case.hostname != "test"
                    and not case.hostname.endswith(".test")
                }
            )
        )
        if non_reserved:
            raise MetricError(
                "plain group IDs are only allowed for reserved .test fixtures; "
                "choose --group-privacy hashed or omitted for restricted data "
                "(affected case IDs are listed in the error context)"
            )

    exclusion_counts = result.exclusion_reason_counts
    category_counts = result.exclusion_category_counts
    row_accounting = {
        "original_rows": result.original_row_count,
        "admitted_rows": result.admitted_count,
        "excluded_rows": result.excluded_count,
        "invalid_rows": category_counts.get("invalid", 0),
        "future_rows": category_counts.get("future", 0),
        "blank_rows": category_counts.get("blank", 0),
        "exact_duplicates_collapsed": result.collapsed_count,
        "reconciles": result.reconciles,
        "exclusion_reason_counts": exclusion_counts,
        "exclusion_category_counts": category_counts,
    }
    exclusions = tuple(
        {
            "line_number": exclusion.line_number,
            "case_id": exclusion.case_id,
            "field": exclusion.field,
            "reason": exclusion.reason,
            "category": exclusion.category,
            "message": exclusion.message,
        }
        for exclusion in result.exclusions
    )
    deduplication = {
        "mode": result.exact_duplicate_policy,
        "key": SCORED_EVENT_KEY_DESCRIPTION,
        "exact_duplicate_groups": len(result.exact_duplicates),
        "collapsed_rows": result.collapsed_count,
        "groups_by_split": {
            split: sum(
                1
                for group in result.exact_duplicates
                if group.split == split
            )
            for split in SPLITS
        },
        "groups": tuple(
            {
                "kept_case_id": group.kept_case_id,
                "case_ids": group.case_ids,
                "line_numbers": group.line_numbers,
                "group": _privacy_key(group.group, group_privacy),
                "split": group.split,
                "campaigns": tuple(
                    _privacy_key(campaign, group_privacy)
                    for campaign in group.campaigns
                ),
                "label": group.label,
                "observation_time": group.observation_time,
                "decision_at": group.decision_at,
                "snapshot_id": group.snapshot_id,
                "policy_id": group.policy_id,
            }
            for group in result.exact_duplicates
        ),
    }
    conflicting_labels = tuple(
        {
            "group": _privacy_key(group.group, group_privacy),
            "labels": group.labels,
            "case_ids": group.case_ids,
            "observation_times": group.observation_times,
            "contradictory": group.contradictory,
        }
        for group in result.conflicting_labels
    )
    leakage = {
        "has_leakage": result.leakage.has_leakage,
        "group_leaks": tuple(
            {
                "kind": leak.kind,
                "value": _privacy_key(leak.value, group_privacy),
                "splits": leak.splits,
                "case_ids": leak.case_ids,
            }
            for leak in result.leakage.group_leaks
        ),
        "campaign_leaks": tuple(
            {
                "kind": leak.kind,
                "value": _privacy_key(leak.value, group_privacy),
                "splits": leak.splits,
                "case_ids": leak.case_ids,
            }
            for leak in result.leakage.campaign_leaks
        ),
    }

    generated = generated_at if generated_at is not None else _utc_now()
    data_origin = run.data_origin
    origin_counts = run.origin_counts
    quality_note = _empirical_quality_note(data_origin, origin_counts)
    manifest_cases = {case.case_id: case for case in result.cases}

    decision_entries = tuple(
        {
            "case_id": case.case_id,
            "group": _privacy_key(case.group, group_privacy),
            "campaign": _privacy_key(case.campaign, group_privacy),
            "merchant_type": case.merchant_type,
            "provenance": case.provenance,
            "reviewer": case.reviewer,
            "notes": case.notes,
            "language": case.language,
            "scored_event": _scored_event_metadata(
                manifest_cases[case.case_id]
            ),
            "observation_time": _iso_z(case.observation_time),
            "label_time": _iso_z(case.label_time),
            "label_after_decision": case.label_after_decision,
            "decided_at": _iso_z(case.decided_at),
            "snapshot_id": case.snapshot_id,
            "snapshot_synthetic": case.snapshot_synthetic,
            "policy_id": case.decision_policy_id or case.policy_id,
            "provider_verdict": case.provider_verdict,
            "detections": int(case.detections),
            "matched_scope": case.matched_scope,
            "reason_codes": list(case.reason_codes),
            "buyer_action": buyer_action(case.provider_verdict),
        }
        for case in sorted(all_cases, key=lambda item: item.case_id)
    )

    model_payload: dict[str, Any] | None = None
    if run.model_metadata is not None:
        model_payload = dict(run.model_metadata)
        model_payload.update(
            {
                "low_threshold": run.low_threshold,
                "high_threshold": run.high_threshold,
                "threshold_source": (
                    "frozen caller configuration; not fitted here"
                ),
            }
        )
    baseline_payload: dict[str, Any] | None = None
    if baseline_run is not None:
        baseline_by_id = {case.case_id: case for case in baseline_run.cases}
        primary_ids = {case.case_id for case in primary_cases}
        missing_primary = primary_ids - baseline_by_id.keys()
        if missing_primary:
            raise MetricError(
                "the empirical baseline is missing a primary-scope case; "
                "both policies must score the same selected cases"
            )
        baseline_primary_cases = [
            case for case in baseline_run.cases if case.case_id in primary_ids
        ]
        candidate_labels = {case.case_id: case.label for case in primary_cases}
        baseline_labels = {
            case.case_id: case.label for case in baseline_primary_cases
        }
        if candidate_labels != baseline_labels:
            raise MetricError(
                "the empirical baseline and model runs disagree on primary-case "
                "labels; class denominators would not be comparable"
            )
        baseline_primary_metrics = _empirical_metrics(
            baseline_primary_cases, primary_scope
        )
        baseline_all_metrics = _empirical_metrics(
            list(baseline_run.cases), "all_admitted"
        )
        baseline_payload = {
            "decision_policy_id": baseline_run.decision_policy_id,
            "model_id": baseline_run.model_id,
            "primary_scope": primary_scope,
            "case_count": len(baseline_primary_cases),
            "provider_verdict_counts": baseline_run.provider_verdict_counts,
            "provider_verdict_counts_scope": "all_admitted",
            "provider_metrics": baseline_primary_metrics,
            "gates": evaluate_gates(baseline_primary_metrics),
            "all_admitted_provider_metrics": baseline_all_metrics,
            "regression": _empirical_regression(baseline_run),
        }

    sampling_frame_summary = (
        summarize_sampling_frame(sampling_frame)
        if sampling_frame is not None
        else None
    )

    notes = [
        (
            f"Evidence mode {run.evidence_mode}: each case uses its own frozen "
            "decision_at and pinned snapshot_id. This run is never labelled "
            "real blind evidence."
        ),
        (
            "Data origin: " + _origin_summary(data_origin, origin_counts) + ". "
            + (
                "Every opened snapshot is a synthetic fixture."
                if data_origin == "synthetic"
                else (
                    "Every opened snapshot is an operational-format generation."
                    if data_origin == "operational"
                    else (
                        "The run mixes synthetic and operational snapshots and is "
                        "not an operational run."
                        if data_origin == "mixed"
                        else "Snapshot origin is unknown."
                    )
                )
            )
        ),
        LABEL_CUSTODY_NOTE,
        (
            "Labels are carried for reporting only; observation_time <= "
            "decision_at is enforced and label_time may arrive later. No label "
            "or future source check enters policy.decide()."
        ),
        (
            "This is empirical mechanics, not proven generalization. The "
            "2% / 5% / 80% gates are provisional until independent labels, a "
            "reviewer-held blind set and calibration evidence exist."
        ),
        (
            "Buyer actions are the published Provider website-signal "
            "projection (Safe -> RELEASE, Malicious -> HOLD, Suspicious/"
            "Unknown -> REVIEW). Final invoice release/hold remains the buyer "
            "workflow and is not replayed here."
        ),
        (
            "This detailed report is reviewer-controlled: it contains case IDs, "
            "row identifiers and free-text manifest fields and must not be "
            "shared as a public aggregate. No full URL appears here. Canonical "
            f"group/campaign IDs in privacy mode {group_privacy!r} are the only "
            "additional locators."
        ),
        (
            "The snapshot was opened by id, cached per id for the run and "
            "closed; the current pointer was not used and no feed refresh or "
            "network request occurred."
        ),
    ]
    if model_payload is not None:
        notes.append(
            "The model artifact is hand-written synthetic mechanics; it was not "
            "fitted on these cases and Safe/Suspicious output is not model "
            "quality or calibration evidence."
        )
    if baseline_run is not None:
        notes.append(
            "Comparator metrics and gates use the same primary-scope case IDs "
            f"as the candidate ({primary_scope}). All-admitted comparator "
            "statistics are reported separately and never feed the primary "
            "gates."
        )
    if sampling_frame_summary is not None:
        notes.append(sampling_frame_note(sampling_frame_summary))

    return EmpiricalEvaluationReport(
        report_version=EMPIRICAL_REPORT_VERSION,
        generated_at=_iso_z(generated),
        privacy=PRIVATE_DIAGNOSTICS,
        privacy_notice=(
            "Reviewer-controlled diagnostics. Contains case IDs, row and line "
            "identifiers, filenames and free-text manifest fields. Use "
            "build_public_empirical_report for a shareable aggregate."
        ),
        contains_locators=True,
        manifest_path=manifest_path if manifest_path is not None else result.manifest_path,
        manifest_sha256=result.manifest_sha256,
        manifest_bytes=result.manifest_bytes,
        evidence_mode=run.evidence_mode,
        data_origin=data_origin,
        origin_counts=origin_counts,
        label_custody=LABEL_CUSTODY,
        low_threshold=run.low_threshold,
        high_threshold=run.high_threshold,
        decision_source=EMPIRICAL_DECISION_SOURCE,
        run_kind="empirical_frozen_decisions",
        fixture_only=data_origin == "synthetic",
        gates_provisional=True,
        real_quality_claim_measured=False,
        quality_claim_note=quality_note,
        run_context={
            "snapshot_ids": list(result.snapshot_ids),
            "decision_policy_ids": list(result.decision_policy_ids),
            "policy_ids": list(run.policy_ids),
            "data_origin": data_origin,
            "origin_counts": origin_counts,
            "label_custody": LABEL_CUSTODY,
            "decision_time_min": (
                None
                if result.decision_time_min is None
                else _iso_z(result.decision_time_min)
            ),
            "decision_time_max": (
                None
                if result.decision_time_max is None
                else _iso_z(result.decision_time_max)
            ),
            "label_after_decision_count": result.label_after_decision_count,
            "label_not_after_decision_count": (
                result.label_not_after_decision_count
            ),
            "source": "per_case_manifest_rows",
        },
        decision_context={
            "decision_policy_id": run.decision_policy_id,
            "policy_ids": list(run.policy_ids),
            "snapshot_ids": list(run.snapshot_ids),
            "model_enabled": run.model_metadata is not None,
            "model_id": run.model_id,
            "evidence_mode": run.evidence_mode,
            "decisions": decision_entries,
        },
        snapshot_context=_snapshot_context(run),
        state_dir={
            "path": state_dir,
            "used": True,
            "snapshot_ids": list(run.snapshot_ids),
            "snapshots_cached_by_id": True,
            "refreshed": False,
            "network_access": False,
            "current_pointer_used": False,
            "note": (
                "pinned generations were opened by id, cached and closed; "
                "the current pointer was never consulted"
            ),
        },
        row_accounting=row_accounting,
        exclusions=exclusions,
        deduplication=deduplication,
        conflicting_labels=conflicting_labels,
        leakage=leakage,
        splits={
            split: _split_summary(split_cases[split]) for split in SPLITS
        },
        primary_scope=primary_scope,
        group_privacy=group_privacy,
        provider_verdict_counts=run.provider_verdict_counts,
        provider_verdict_counts_scope="all_admitted",
        provider_detections={
            "total": int(run.total_detections),
            "matched_cases": sum(1 for case in all_cases if case.detections > 0),
            "note": (
                "detections counts distinct fresh matching source IDs per case; "
                "0 is a valid value for a miss"
            ),
        },
        provider_metrics=primary_metrics,
        provider_metrics_by_split=metrics_by_split,
        gates=gates,
        class_detail=_empirical_class_detail(all_cases, metrics_by_split["all_admitted"]),
        buyer_actions=actions,
        buyer_actions_by_label=actions_by_label,
        merchant_type_strata=_merchant_type_strata(all_cases),
        feed_evidence=_feed_evidence(all_cases),
        group_metrics=_privacy_cluster_metrics(
            primary_cases, cluster_type="group", privacy=group_privacy
        ),
        campaign_metrics=_privacy_cluster_metrics(
            primary_cases, cluster_type="campaign", privacy=group_privacy
        ),
        bootstrap=(
            group_cluster_bootstrap(
                primary_cases,
                resamples=bootstrap_resamples,
                seed=bootstrap_seed,
                verdict_attr="provider_verdict",
            )
            if bootstrap_resamples > 0 and primary_cases
            else None
        ),
        regression=_empirical_regression(run),
        decisions=decision_entries,
        model=model_payload,
        baseline=baseline_payload,
        sampling_frame=sampling_frame_summary,
        notes=tuple(notes),
    )


def _format_rate(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.2%}"


def _format_interval(interval: Any) -> str:
    if interval is None:
        return "n/a"
    return f"[{interval.low:.2%}, {interval.high:.2%}]"


def _format_class(label: str, metrics: ClassMetrics) -> str:
    decisions = metrics.decision_counts
    return (
        f"{label}: {metrics.total} case(s), PASS {decisions['PASS']}, "
        f"FAIL {decisions['FAIL']}, REVIEW {decisions['REVIEW']}; "
        f"coverage {_format_rate(metrics.coverage)}, "
        f"review {_format_rate(metrics.review_rate)}"
    )


def format_summary(report: EvaluationReport) -> str:
    """Concise CLI summary: counts, exclusions, buyer metrics, gates, evidence."""

    accounting = report.row_accounting
    metrics = report.metrics
    lines = [
        "W05 evaluation - SYNTHETIC FIXTURE (gates unmeasured for real claims)",
        f"manifest: {report.manifest_path}",
        f"sha256: {report.manifest_sha256}",
        f"evidence mode: {report.evidence_mode}",
        f"decision source: {report.decision_source} (fixture, not policy/model)",
        (
            "rows: "
            f"{accounting['original_rows']} original, "
            f"{accounting['admitted_rows']} admitted, "
            f"{accounting['excluded_rows']} excluded, "
            f"{accounting['exact_duplicates_collapsed']} exact duplicate(s) collapsed"
        ),
    ]
    reason_counts = accounting["exclusion_reason_counts"]
    if reason_counts:
        lines.append(
            "exclusions by reason: "
            + ", ".join(f"{reason}={count}" for reason, count in reason_counts.items())
        )
    else:
        lines.append("exclusions by reason: none")
    lines.append(
        f"primary scope: {report.primary_scope} ({metrics.total} case(s); "
        f"benign={metrics.label_counts['benign']}, "
        f"dangerous={metrics.label_counts['dangerous']}, "
        f"ambiguous={metrics.label_counts['ambiguous']})"
    )
    for label in LABELS:
        lines.append("  " + _format_class(label, metrics.classes[label]))
    lines.append(
        f"false holds: {metrics.false_holds}/{metrics.classes['benign'].total} = "
        f"{_format_rate(metrics.false_hold_rate)} "
        f"(Wilson 95% {_format_interval(metrics.false_hold_interval)})"
    )
    lines.append(
        f"dangerous passes: {metrics.dangerous_passes}/"
        f"{metrics.classes['dangerous'].total} = "
        f"{_format_rate(metrics.dangerous_pass_rate)} "
        f"(Wilson 95% {_format_interval(metrics.dangerous_pass_interval)})"
    )
    lines.append("gates (point estimates; intervals still matter):")
    for gate in report.gates:
        comparison = "<=" if gate.comparison == "max" else ">="
        lines.append(
            f"  {gate.gate}: {gate.status} "
            f"({gate.observed}; target {comparison} {gate.threshold:.2%})"
        )
    state = report.state_dir
    if state.get("used"):
        lines.append(f"state-dir: {state.get('path')} (used)")
    else:
        lines.append(
            f"state-dir: {state.get('path')} (recorded only; not read or modified)"
            if state.get("path") is not None
            else "state-dir: none (not needed for fixture scoring)"
        )
    return "\n".join(lines)


def format_policy_summary(report: PolicyEvaluationReport) -> str:
    """Concise CLI summary for a policy-backed run."""

    accounting = report.row_accounting
    metrics = report.provider_metrics
    context = report.run_context
    lines = [
        "W05 evaluation - SYNTHETIC POLICY REGRESSION AGAINST DEMO SNAPSHOT "
        "(current pointer + one run-wide as_of; not empirical; no real quality claim)",
        f"manifest: {report.manifest_path}",
        f"sha256: {report.manifest_sha256}",
        f"evidence mode: {report.evidence_mode}",
        f"decision source: {report.decision_source}",
        f"snapshot: {context['snapshot_id']} (pinned, read-only)",
        f"policy: {context['policy_id']} -> decision policy "
        f"{report.decision_context['decision_policy_id']}",
        f"model: {report.model['model_id'] if report.model else 'none (baseline)'}",
        f"as-of: {context['as_of']}",
        (
            "rows: "
            f"{accounting['original_rows']} original, "
            f"{accounting['admitted_rows']} admitted, "
            f"{accounting['excluded_rows']} excluded, "
            f"{accounting['exact_duplicates_collapsed']} exact duplicate(s) collapsed"
        ),
    ]
    reason_counts = accounting["exclusion_reason_counts"]
    if reason_counts:
        lines.append(
            "exclusions by reason: "
            + ", ".join(f"{reason}={count}" for reason, count in reason_counts.items())
        )
    else:
        lines.append("exclusions by reason: none")
    lines.append(
        "provider verdicts (all admitted): "
        + ", ".join(
            f"{verdict}={report.provider_verdict_counts[verdict]}"
            for verdict in VERDICT_ORDER
        )
    )
    lines.append(
        f"primary scope: {report.primary_scope} ({metrics.total} case(s); "
        f"benign={metrics.label_counts['benign']}, "
        f"dangerous={metrics.label_counts['dangerous']}, "
        f"ambiguous={metrics.label_counts['ambiguous']})"
    )
    for label in LABELS:
        lines.append("  " + _format_class(label, metrics.classes[label]))
    lines.append(
        "gates (fixture-only point estimates; intervals still matter):"
    )
    for gate in report.gates:
        comparison = "<=" if gate.comparison == "max" else ">="
        lines.append(
            f"  {gate.gate}: {gate.status} "
            f"({gate.observed}; target {comparison} {gate.threshold:.2%})"
        )
    regression = report.regression
    lines.append(
        f"regression vs frozen expected_verdict: {regression['count']} case(s)"
        + (
            " (" + ", ".join(regression["case_ids"]) + ")"
            if regression["case_ids"]
            else ""
        )
    )
    if report.paired_comparison is not None:
        paired = report.paired_comparison
        lines.append(
            "paired baseline/model: "
            f"changed={paired.changed_verdicts}, "
            f"unchanged={paired.unchanged_verdicts}, "
            f"entered Safe={paired.entered_safe}, "
            f"entered Suspicious={paired.entered_suspicious}, "
            f"abstentions {paired.baseline_abstentions} -> "
            f"{paired.model_abstentions}, "
            f"fresh Malicious preserved={paired.fresh_malicious_preserved}, "
            f"overridden={paired.fresh_malicious_overridden}"
        )
    lines.append(
        "baseline limitation: a feed-only baseline cannot emit Safe; clean "
        "misses are Unknown, so baseline benign coverage fails"
    )
    lines.append("no network access; no feed refresh; URLs are not printed")
    return "\n".join(lines)


def format_empirical_summary(report: EmpiricalEvaluationReport) -> str:
    """Concise CLI summary for a per-case empirical run (no URLs)."""

    accounting = report.row_accounting
    metrics = report.provider_metrics
    context = report.run_context
    mode_label = (
        "PROSPECTIVE SHADOW"
        if report.evidence_mode == PROSPECTIVE_SHADOW
        else "EMPIRICAL RETROSPECTIVE"
    )
    origin = {
        "synthetic": "SYNTHETIC SNAPSHOTS",
        "operational": "OPERATIONAL SNAPSHOTS",
        "mixed": "MIXED SNAPSHOT ORIGIN (not operational)",
    }.get(report.data_origin, "UNKNOWN SNAPSHOT ORIGIN")
    lines = [
        f"W05 evaluation - {mode_label} ({origin}; not real blind evidence)",
        f"manifest: {report.manifest_path}",
        f"sha256: {report.manifest_sha256}",
        f"evidence mode: {report.evidence_mode}",
        f"decision source: {report.decision_source}",
        "origin: " + _origin_summary(report.data_origin, report.origin_counts),
        f"label custody: {report.label_custody}",
        f"snapshots: {', '.join(context['snapshot_ids'])}",
        f"policy ids: {', '.join(context['policy_ids']) or 'none'}",
        (
            "decision times: "
            f"{context['decision_time_min']} .. {context['decision_time_max']}"
        ),
        f"labels after decision: {context['label_after_decision_count']} "
        f"(allowed; never entered the decision)",
        (
            "rows: "
            f"{accounting['original_rows']} original, "
            f"{accounting['admitted_rows']} admitted, "
            f"{accounting['excluded_rows']} excluded, "
            f"{accounting['exact_duplicates_collapsed']} exact duplicate(s) collapsed"
        ),
    ]
    reason_counts = accounting["exclusion_reason_counts"]
    if reason_counts:
        lines.append(
            "exclusions by reason: "
            + ", ".join(f"{reason}={count}" for reason, count in reason_counts.items())
        )
    else:
        lines.append("exclusions by reason: none")
    lines.append(
        "provider verdicts (all admitted): "
        + ", ".join(
            f"{verdict}={report.provider_verdict_counts[verdict]}"
            for verdict in VERDICT_ORDER
        )
    )
    lines.append(
        f"primary scope: {report.primary_scope} ({metrics.total} case(s); "
        f"benign={metrics.label_counts['benign']}, "
        f"dangerous={metrics.label_counts['dangerous']}, "
        f"ambiguous={metrics.label_counts['ambiguous']})"
    )
    for label in LABELS:
        lines.append("  " + _format_class(label, metrics.classes[label]))
    lines.append(
        "buyer actions: "
        + ", ".join(
            f"{action}={report.buyer_actions[action]}"
            for action in BUYER_ACTION_ORDER
        )
    )
    lines.append(
        "fresh feed evidence: "
        f"matched={report.feed_evidence['all_admitted']['matched_fresh_feed_hits']}, "
        f"no-match/unseen={report.feed_evidence['all_admitted']['no_match_or_unseen']}, "
        "stale-or-missing="
        f"{report.feed_evidence['all_admitted']['required_evidence_stale_or_missing']}"
    )
    lines.append("gates (provisional; not real until admissible labels exist):")
    for gate in report.gates:
        comparison = "<=" if gate.comparison == "max" else ">="
        lines.append(
            f"  {gate.gate}: {gate.status} "
            f"({gate.observed}; target {comparison} {gate.threshold:.2%})"
        )
    if report.sampling_frame is not None:
        frame = report.sampling_frame
        lines.append(
            "sampling frame: labeled="
            f"{frame['labeled']['total']}/{frame['target']['total']} target; "
            f"unlabeled candidates={frame['unlabeled_candidates']}; "
            f"shortfall benign={frame['shortfall']['benign']} "
            f"dangerous={frame['shortfall']['dangerous']} "
            f"ambiguous={frame['shortfall']['ambiguous']}; "
            f"all_targets_met={frame['all_targets_met']}; no quality claim"
        )
    if report.conflicting_labels:
        lines.append(
            "conflicting labels reported: "
            + ", ".join(
                f"{', '.join(entry['case_ids'])}"
                for entry in report.conflicting_labels
            )
        )
    lines.append(
        f"group privacy: {report.group_privacy}; full URLs are never printed"
    )
    lines.append("no network access; no feed refresh; current pointer not used")
    return "\n".join(lines)


@dataclass(frozen=True)
class PublicEmpiricalReport:
    """Allowlisted aggregate view that can be shared outside the reviewer team.

    The payload is built explicitly by :func:`build_public_empirical_report`;
    it never contains case IDs, row IDs, filenames, free-text provenance or a
    case-to-label mapping.
    """

    payload: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return _jsonable(self.payload)

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(
            self.to_dict(),
            indent=indent,
            ensure_ascii=False,
            sort_keys=True,
        )


def build_public_empirical_report(
    report: EmpiricalEvaluationReport,
    *,
    sampling_frame: SamplingFrame | None = None,
) -> PublicEmpiricalReport:
    """Project the detailed empirical report onto an allowlisted aggregate.

    Counts and denominators are copied from the same report object that the
    private diagnostics export uses, so they reconcile by construction.  No
    path, case ID, line number, free-text field or group key crosses this
    boundary.  A validated aggregate sampling frame may be attached either to
    the detailed report or through the keyword argument; only its fixed
    counts/shortfall/strata projection is published.
    """

    accounting = report.row_accounting
    case_counts = Counter(
        entry["snapshot_id"] for entry in report.decisions
    )
    snapshots = []
    for snapshot in report.snapshot_context:
        snapshots.append(
            {
                "snapshot_id": snapshot["snapshot_id"],
                "created_at": snapshot["created_at"],
                "synthetic": snapshot["synthetic"],
                "fixture_clock": snapshot["fixture_clock"],
                "checksum": snapshot["checksum"],
                "case_count": case_counts.get(snapshot["snapshot_id"], 0),
            }
        )

    model_payload: dict[str, Any] | None = None
    if report.model is not None:
        allowed_model_fields = (
            "model_id",
            "artifact_id",
            "schema_version",
            "feature_schema_version",
            "checksum",
            "canonical_sha256",
            "feature_order",
            "low_threshold",
            "high_threshold",
        )
        model_payload = {
            key: report.model[key]
            for key in allowed_model_fields
            if key in report.model
        }

    baseline_payload: dict[str, Any] | None = None
    if report.baseline is not None:
        baseline_payload = {
            "decision_policy_id": report.baseline["decision_policy_id"],
            "model_id": report.baseline["model_id"],
            "primary_scope": report.baseline["primary_scope"],
            "case_count": report.baseline["case_count"],
            "provider_verdict_counts": report.baseline["provider_verdict_counts"],
            "provider_verdict_counts_scope": report.baseline[
                "provider_verdict_counts_scope"
            ],
            "provider_metrics": report.baseline["provider_metrics"],
            "gates": report.baseline["gates"],
            "all_admitted_provider_metrics": report.baseline[
                "all_admitted_provider_metrics"
            ],
            "regression": {"count": report.baseline["regression"]["count"]},
        }

    sampling_frame_summary = (
        summarize_sampling_frame(sampling_frame)
        if sampling_frame is not None
        else report.sampling_frame
    )
    public_notes = [
        (
            "Public aggregate projection: allowlisted counts, denominators, "
            "uncertainty and version/origin identities only."
        ),
        (
            "Case IDs, row and line identifiers, filenames, free-text "
            "notes/provenance, group keys and URL fragments/paths are excluded."
        ),
        _origin_summary(report.data_origin, report.origin_counts),
        LABEL_CUSTODY_NOTE,
        (
            "Detailed row diagnostics are reviewer-controlled and are not "
            "part of this public report."
        ),
        (
            "No case-to-label mapping is exported here. Aggregate counts "
            "reconcile with the private diagnostics for the same run."
        ),
        (
            "Comparator metrics use the same primary-scope case IDs as the "
            "candidate. All-admitted comparator statistics are separate and "
            "do not feed the primary gates."
        ),
        (
            "Buyer actions are the website-signal projection, not a replayed "
            "invoice decision. No network access or feed refresh occurred."
        ),
    ]
    if sampling_frame_summary is not None:
        public_notes.append(sampling_frame_note(sampling_frame_summary))

    payload: dict[str, Any] = {
        "report_version": EMPIRICAL_PUBLIC_REPORT_VERSION,
        "evaluation_version": EVALUATION_VERSION,
        "generated_at": report.generated_at,
        "privacy": PUBLIC_AGGREGATE,
        "contains_locators": False,
        "evidence_mode": report.evidence_mode,
        "decision_source": report.decision_source,
        "run_kind": report.run_kind,
        "fixture_only": report.fixture_only,
        "gates_provisional": report.gates_provisional,
        "real_quality_claim_measured": report.real_quality_claim_measured,
        "quality_claim_note": report.quality_claim_note,
        "data_origin": report.data_origin,
        "origin": {
            "counts": report.origin_counts,
            "label_custody": report.label_custody,
        },
        "dataset": {
            "manifest_sha256": report.manifest_sha256,
            "manifest_bytes": report.manifest_bytes,
        },
        "policy": {
            "run_policy_id": report.decision_context["decision_policy_id"],
            "decision_policy_ids": list(report.decision_context["policy_ids"]),
            "model_id": report.decision_context["model_id"],
            "model_enabled": report.decision_context["model_enabled"],
            "low_threshold": report.low_threshold,
            "high_threshold": report.high_threshold,
        },
        "snapshots": snapshots,
        "state_dir": {
            "used": True,
            "snapshots_cached_by_id": True,
            "refreshed": False,
            "network_access": False,
            "current_pointer_used": False,
        },
        "row_accounting": dict(accounting),
        "deduplication": {
            "mode": report.deduplication["mode"],
            "key": report.deduplication["key"],
            "exact_duplicate_groups": report.deduplication["exact_duplicate_groups"],
            "collapsed_rows": report.deduplication["collapsed_rows"],
            "groups_by_split": report.deduplication["groups_by_split"],
        },
        "conflicting_labels": {
            "count": len(report.conflicting_labels),
            "contradictory_count": sum(
                1
                for entry in report.conflicting_labels
                if entry["contradictory"]
            ),
        },
        "leakage": {
            "has_leakage": report.leakage["has_leakage"],
            "group_leak_count": len(report.leakage["group_leaks"]),
            "campaign_leak_count": len(report.leakage["campaign_leaks"]),
        },
        "splits": {
            split: {
                "cases": summary["cases"],
                "label_counts": summary["label_counts"],
            }
            for split, summary in report.splits.items()
        },
        "label_timing": {
            "labels_after_decision": report.run_context[
                "label_after_decision_count"
            ],
            "labels_at_or_before_decision": report.run_context[
                "label_not_after_decision_count"
            ],
        },
        "primary_scope": report.primary_scope,
        "provider_verdict_counts": report.provider_verdict_counts,
        "provider_verdict_counts_scope": report.provider_verdict_counts_scope,
        "provider_detections": {
            "total": report.provider_detections["total"],
            "matched_cases": report.provider_detections["matched_cases"],
            "note": report.provider_detections["note"],
        },
        "provider_metrics": report.provider_metrics,
        "provider_metrics_by_split": report.provider_metrics_by_split,
        "gates": report.gates,
        "class_detail": report.class_detail,
        "buyer_actions": report.buyer_actions,
        "buyer_actions_by_label": report.buyer_actions_by_label,
        "feed_evidence": report.feed_evidence,
        "bootstrap": report.bootstrap,
        "regression": {
            "count": report.regression["count"],
            "comparison": report.regression["comparison"],
        },
        "model": model_payload,
        "baseline": baseline_payload,
        "notes": tuple(public_notes),
    }
    if sampling_frame_summary is not None:
        payload["sampling_frame"] = sampling_frame_summary
    return PublicEmpiricalReport(payload=payload)


def format_public_empirical_summary(report: PublicEmpiricalReport) -> str:
    """Terminal summary of the shareable aggregate (no paths or case IDs)."""

    data = report.to_dict()
    metrics = data["provider_metrics"]
    accounting = data["row_accounting"]
    origin = {
        "synthetic": "SYNTHETIC SNAPSHOTS",
        "operational": "OPERATIONAL SNAPSHOTS",
        "mixed": "MIXED SNAPSHOT ORIGIN (not operational)",
    }.get(data["data_origin"], "UNKNOWN SNAPSHOT ORIGIN")
    mode_label = (
        "PROSPECTIVE SHADOW"
        if data["evidence_mode"] == PROSPECTIVE_SHADOW
        else "EMPIRICAL RETROSPECTIVE"
    )
    lines = [
        f"W05 evaluation - {mode_label} ({origin}; not real blind evidence)",
        f"evidence mode: {data['evidence_mode']}",
        f"decision source: {data['decision_source']}",
        f"dataset sha256: {data['dataset']['manifest_sha256']}",
        f"dataset bytes: {data['dataset']['manifest_bytes']}",
        "origin: "
        + _origin_summary(data["data_origin"], data["origin"]["counts"]),
        f"label custody: {data['origin']['label_custody']}",
        "snapshot ids: "
        + ", ".join(snapshot["snapshot_id"] for snapshot in data["snapshots"]),
        "policy ids: " + (", ".join(data["policy"]["decision_policy_ids"]) or "none"),
        f"model: {data['policy']['model_id'] or 'none (baseline)'}",
        (
            "rows: "
            f"{accounting['original_rows']} original, "
            f"{accounting['admitted_rows']} admitted, "
            f"{accounting['excluded_rows']} excluded, "
            f"{accounting['exact_duplicates_collapsed']} exact duplicate(s) collapsed"
        ),
    ]
    reason_counts = accounting["exclusion_reason_counts"]
    if reason_counts:
        lines.append(
            "exclusions by reason: "
            + ", ".join(f"{reason}={count}" for reason, count in reason_counts.items())
        )
    else:
        lines.append("exclusions by reason: none")
    lines.append(
        "provider verdicts (all admitted): "
        + ", ".join(
            f"{verdict}={data['provider_verdict_counts'][verdict]}"
            for verdict in VERDICT_ORDER
        )
    )
    lines.append(
        f"primary scope: {data['primary_scope']} ({metrics['total']} case(s); "
        f"benign={metrics['label_counts']['benign']}, "
        f"dangerous={metrics['label_counts']['dangerous']}, "
        f"ambiguous={metrics['label_counts']['ambiguous']})"
    )
    for label in LABELS:
        lines.append(
            "  "
            + _format_class(label, _metrics_class_from_dict(metrics, label))
        )
    lines.append(
        "buyer actions: "
        + ", ".join(
            f"{action}={data['buyer_actions'][action]}"
            for action in BUYER_ACTION_ORDER
        )
    )
    lines.append(
        "fresh feed evidence: "
        f"matched={data['feed_evidence']['all_admitted']['matched_fresh_feed_hits']}, "
        f"no-match/unseen={data['feed_evidence']['all_admitted']['no_match_or_unseen']}, "
        "stale-or-missing="
        f"{data['feed_evidence']['all_admitted']['required_evidence_stale_or_missing']}"
    )
    lines.append("gates (provisional; not real until admissible labels exist):")
    for gate in data["gates"]:
        comparison = "<=" if gate["comparison"] == "max" else ">="
        lines.append(
            f"  {gate['gate']}: {gate['status']} "
            f"({gate['observed']}; target {comparison} {gate['threshold']:.2%})"
        )
    frame = data.get("sampling_frame")
    if frame is not None:
        lines.append(
            "sampling frame: labeled="
            f"{frame['labeled']['total']}/{frame['target']['total']} target; "
            f"unlabeled candidates={frame['unlabeled_candidates']}; "
            f"shortfall benign={frame['shortfall']['benign']} "
            f"dangerous={frame['shortfall']['dangerous']} "
            f"ambiguous={frame['shortfall']['ambiguous']}; "
            f"all_targets_met={frame['all_targets_met']}; no quality claim"
        )
    lines.append(
        "regression vs frozen expected_verdict: "
        f"{data['regression']['count']} case(s)"
    )
    lines.append(
        "public aggregate: no case IDs, row IDs, filenames, free-text "
        "provenance, group keys or URL fragments"
    )
    lines.append("no network access; no feed refresh; current pointer not used")
    return "\n".join(lines)


def _metrics_class_from_dict(metrics: dict[str, Any], label: str) -> ClassMetrics:
    """Rehydrate the tiny class view used by the summary formatter."""

    data = metrics["classes"][label]
    return ClassMetrics(
        label=label,
        total=data["total"],
        verdict_counts=data["verdict_counts"],
        decision_counts=data["decision_counts"],
        abstentions=data["abstentions"],
        conclusive=data["conclusive"],
        coverage=data["coverage"],
        coverage_interval=_interval_from_dict(data["coverage_interval"]),
        review_rate=data["review_rate"],
        review_interval=_interval_from_dict(data["review_interval"]),
    )


def _interval_from_dict(value: dict[str, Any] | None) -> Any:
    if value is None:
        return None
    return Interval(
        low=value["low"],
        high=value["high"],
        method=value["method"],
        level=value["level"],
    )


def write_report(
    report: (
        EvaluationReport
        | PolicyEvaluationReport
        | EmpiricalEvaluationReport
        | PublicEmpiricalReport
    ),
    path: str | Path,
) -> Path:
    """Write the JSON report, creating parent directories only for the report."""

    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(report.to_json() + "\n", encoding="utf-8", newline="\n")
    return destination
