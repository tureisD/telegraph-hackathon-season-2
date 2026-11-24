"""Policy-backed scoring at the W05 evaluation seam.

This module wires the *same* production functions used by serving and replay:

* :func:`threat_provider.urls.parse_url` for the URL key,
* :meth:`threat_provider.store.GenerationStore.open_snapshot` for one pinned
  read-only generation, and
* :func:`threat_provider.policy.decide` for every verdict.

It performs no network access, never refreshes a feed and never writes to the
state directory.  The fixture-regression path opens one current generation for
the whole run.  The empirical path opens each case's pinned ``snapshot_id`` by
id, caches validated generations per id, and closes them in a ``finally``
block.  A missing, unknown or mismatched snapshot aborts the run; there is no
current-generation fallback.

Snapshot origin is read from ``Snapshot.synthetic`` on the generations that
were actually opened.  ``EmpiricalPolicyRun.data_origin`` distinguishes
all-synthetic, all-operational and mixed runs; a mixed run is never reported
as operational.  That origin is independent of label custody, which remains a
manifest-supplied value unless a reviewer supplies independent labels.

``expected_verdict`` is deliberately retained as a frozen regression oracle.
It is never treated as a ground-truth label or as the actual prediction.
Labels are carried in results for reporting only and never passed to
``policy.decide``.
"""

from __future__ import annotations

import inspect
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping

from threat_provider.policy import Decision, ModelScorer, Policy, decide
from threat_provider.store import GenerationStore, Snapshot, SnapshotError
from threat_provider.urls import URLInputError, parse_url

from . import EvaluationError
from .dataset import Case, EmpiricalLoadResult, LoadResult

VERDICT_ORDER: tuple[str, ...] = ("Safe", "Suspicious", "Malicious", "Unknown")


class PolicyScoringError(EvaluationError):
    """The pinned state, snapshot identity or parsed input cannot be scored."""

    def __init__(self, reason: str, message: str) -> None:
        self.reason = reason
        self.detail = message
        super().__init__(f"{reason}: {message}")


@dataclass(frozen=True)
class PolicyCaseResult:
    """One admitted case scored by the production policy."""

    case_id: str
    label: str
    split: str
    group: str
    campaign: str
    observation_time: datetime
    expected_verdict: str
    provider_verdict: str
    detections: int
    matched_scope: str | None
    reason_codes: tuple[str, ...]
    snapshot_id: str
    policy_id: str
    model_id: str | None
    decided_at: datetime
    source_check_times: tuple[tuple[str, str | None], ...] = field(repr=False)
    label_time: datetime | None = None
    label_after_decision: bool = False
    declared_group: str | None = None
    decision_policy_id: str | None = None
    merchant_type: str | None = None
    #: Origin of the actual opened snapshot that produced this decision.
    snapshot_synthetic: bool = False
    #: Manifest free-text fields.  They are locators and must stay in the
    #: reviewer-controlled diagnostics export, never in a public aggregate.
    provenance: str = ""
    reviewer: str = ""
    notes: str | None = None
    language: str | None = None

    @property
    def regressed(self) -> bool:
        """True when the actual policy verdict differs from the frozen oracle."""

        return self.provider_verdict != self.expected_verdict


@dataclass(frozen=True)
class PolicyRun:
    """One complete decision pass over a validated manifest."""

    cases: tuple[PolicyCaseResult, ...]
    snapshot_id: str
    snapshot_created_at: datetime
    snapshot_checksum: str
    snapshot_synthetic: bool
    snapshot_fixture_clock: datetime | None
    policy_id: str
    model_id: str | None
    model_metadata: Mapping[str, Any] | None
    low_threshold: float | None
    high_threshold: float | None
    at: datetime

    @property
    def provider_verdict_counts(self) -> dict[str, int]:
        return verdict_counts(self.cases)

    @property
    def regression_case_ids(self) -> tuple[str, ...]:
        return tuple(sorted(case.case_id for case in self.cases if case.regressed))

    @property
    def total_detections(self) -> int:
        return sum(case.detections for case in self.cases)


def verdict_counts(cases: tuple[PolicyCaseResult, ...]) -> dict[str, int]:
    """Actual provider verdict counts with every contract key present."""

    counts = {verdict: 0 for verdict in VERDICT_ORDER}
    for case in cases:
        counts[case.provider_verdict] += 1
    return counts


def _model_metadata(model: ModelScorer | None) -> Mapping[str, Any] | None:
    if model is None:
        return None
    describe = getattr(model, "describe", None)
    if callable(describe):
        value = describe()
        if isinstance(value, Mapping):
            return dict(value)
    model_id = getattr(model, "model_id", None)
    return {"enabled": True, "model_id": model_id}


def _open_snapshot(state_dir: str | Path, expected_snapshot_id: str) -> Snapshot:
    store = GenerationStore(state_dir)
    try:
        snapshot = store.open_snapshot()
    except SnapshotError as exc:
        raise PolicyScoringError(
            "snapshot_unavailable",
            f"could not open a snapshot in {Path(state_dir)} ({exc}); "
            "run tools.sync_feeds for the demo fixture or fix the state directory",
        ) from None
    if snapshot is None:
        raise PolicyScoringError(
            "snapshot_missing",
            f"no snapshot generation found in {Path(state_dir)}; "
            "run tools.sync_feeds for the demo fixture first",
        )
    if snapshot.snapshot_id != expected_snapshot_id:
        actual = snapshot.snapshot_id
        snapshot.close()
        raise PolicyScoringError(
            "snapshot_mismatch",
            f"opened snapshot {actual!r} but the manifest pins "
            f"{expected_snapshot_id!r}; refusing to score different evidence",
        )
    return snapshot


def _score_case(
    case: Case,
    *,
    snapshot: Snapshot,
    policy: Policy,
    at: datetime,
    model: ModelScorer | None,
    parsed: Any | None = None,
) -> PolicyCaseResult:
    if parsed is None:
        try:
            parsed = parse_url(case.url)
        except URLInputError as exc:
            raise PolicyScoringError(
                "url_unparseable",
                f"case {case.case_id!r} was rejected by the production URL parser "
                f"({exc.reason}); the evaluation does not guess a key",
            ) from None
    decision: Decision = decide(
        parsed=parsed,
        snapshot=snapshot,
        policy=policy,
        at=at,
        model=model,
    )
    if decision.snapshot_id != snapshot.snapshot_id:
        raise PolicyScoringError(
            "decision_snapshot_mismatch",
            f"case {case.case_id!r} was decided against "
            f"{decision.snapshot_id!r} instead of {snapshot.snapshot_id!r}",
        )
    return PolicyCaseResult(
        case_id=case.case_id,
        label=case.label,
        split=case.split,
        group=case.group,
        campaign=case.campaign,
        observation_time=case.observation_time,
        expected_verdict=case.expected_verdict,
        provider_verdict=decision.verdict,
        detections=decision.detections,
        matched_scope=decision.matched_scope,
        reason_codes=decision.reason_codes,
        snapshot_id=decision.snapshot_id,
        policy_id=decision.policy_id,
        model_id=decision.model_id,
        decided_at=decision.decided_at,
        source_check_times=decision.source_check_times,
        label_time=case.label_time,
        label_after_decision=(
            case.decision_at is not None and case.label_time > case.decision_at
        ),
        declared_group=case.declared_group,
        decision_policy_id=case.decision_policy_id or decision.policy_id,
        merchant_type=case.merchant_type,
        snapshot_synthetic=snapshot.synthetic,
        provenance=case.provenance,
        reviewer=case.reviewer,
        notes=case.notes,
        language=case.language,
    )


def run_policy(
    result: LoadResult,
    *,
    state_dir: str | Path,
    policy: Policy,
    model: ModelScorer | None = None,
) -> PolicyRun:
    """Score every admitted case against one pinned generation.

    The snapshot id must match the manifest's pinned value.  The run uses the
    manifest's single ``as_of`` (after any CLI override) as the decision
    instant; each case's future observations were already excluded by the
    loader.
    """

    if not isinstance(policy, Policy):
        raise TypeError("policy must be a Policy")
    expected_snapshot_id = result.context.snapshot_id
    at = result.context.as_of
    snapshot = _open_snapshot(state_dir, expected_snapshot_id)
    try:
        cases = tuple(
            _score_case(
                case,
                snapshot=snapshot,
                policy=policy,
                at=at,
                model=model,
            )
            for case in result.cases
        )
        snapshot_id = snapshot.snapshot_id
        snapshot_created_at = snapshot.created_at
        snapshot_checksum = snapshot.checksum
        snapshot_synthetic = snapshot.synthetic
        snapshot_fixture_clock = snapshot.fixture_clock
    finally:
        snapshot.close()

    model_ids = {case.model_id for case in cases}
    if len(model_ids) > 1:
        raise PolicyScoringError(
            "inconsistent_model_id",
            "decisions reported more than one model_id in a single run",
        )
    model_id = next(iter(model_ids), None)
    return PolicyRun(
        cases=cases,
        snapshot_id=snapshot_id,
        snapshot_created_at=snapshot_created_at,
        snapshot_checksum=snapshot_checksum,
        snapshot_synthetic=snapshot_synthetic,
        snapshot_fixture_clock=snapshot_fixture_clock,
        policy_id=policy.policy_id,
        model_id=model_id,
        model_metadata=_model_metadata(model),
        low_threshold=policy.low_threshold,
        high_threshold=policy.high_threshold,
        at=at,
    )


# ---------------------------------------------------------------------------
# Empirical scoring: one frozen decision instant and snapshot per case
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SnapshotIdentity:
    """Read-only identity of one pinned generation used by an empirical run."""

    snapshot_id: str
    created_at: datetime
    synthetic: bool
    fixture_clock: datetime | None
    checksum: str


@dataclass(frozen=True)
class EmpiricalPolicyRun:
    """A policy pass over per-case frozen decision instants."""

    cases: tuple[PolicyCaseResult, ...]
    snapshots: tuple[SnapshotIdentity, ...]
    decision_policy_id: str
    policy_ids: tuple[str, ...]
    model_id: str | None
    model_metadata: Mapping[str, Any] | None
    low_threshold: float | None
    high_threshold: float | None
    evidence_mode: str
    label_after_decision_count: int
    label_not_after_decision_count: int

    @property
    def provider_verdict_counts(self) -> dict[str, int]:
        return verdict_counts(self.cases)

    @property
    def total_detections(self) -> int:
        return sum(case.detections for case in self.cases)

    @property
    def decision_times(self) -> tuple[datetime, ...]:
        return tuple(sorted({case.decided_at for case in self.cases}))

    @property
    def snapshot_ids(self) -> tuple[str, ...]:
        return tuple(snapshot.snapshot_id for snapshot in self.snapshots)

    @property
    def snapshot_synthetic(self) -> bool:
        """True only when *every* opened snapshot is synthetic.

        This is deliberately not the origin classifier: a mixed run is neither
        all-synthetic nor operational.  Use :attr:`data_origin` for reports.
        """

        return all(snapshot.synthetic for snapshot in self.snapshots)

    @property
    def data_origin(self) -> str:
        """Origin of the opened snapshots: synthetic, operational or mixed.

        The classification uses ``Snapshot.synthetic`` from the generations that
        were actually opened, never a filename or manifest field.  A run that
        mixes the two is reported as ``mixed``; it is never called operational.
        """

        synthetic = sum(1 for snapshot in self.snapshots if snapshot.synthetic)
        operational = len(self.snapshots) - synthetic
        if synthetic and operational:
            return "mixed"
        if synthetic:
            return "synthetic"
        if operational:
            return "operational"
        return "unknown"

    @property
    def origin_counts(self) -> dict[str, dict[str, int]]:
        """Count opened snapshots and admitted cases by actual origin."""

        snapshot_counts = {"synthetic": 0, "operational": 0}
        for snapshot in self.snapshots:
            snapshot_counts["synthetic" if snapshot.synthetic else "operational"] += 1
        origin_by_id = {
            snapshot.snapshot_id: snapshot.synthetic for snapshot in self.snapshots
        }
        case_counts = {"synthetic": 0, "operational": 0, "unknown": 0}
        for case in self.cases:
            flag = origin_by_id.get(case.snapshot_id)
            if flag is None:
                case_counts["unknown"] += 1
            else:
                case_counts["synthetic" if flag else "operational"] += 1
        return {"snapshots": snapshot_counts, "cases": case_counts}

    @property
    def regression_case_ids(self) -> tuple[str, ...]:
        return tuple(sorted(case.case_id for case in self.cases if case.regressed))


def _open_snapshot_by_id(
    store: GenerationStore, snapshot_id: str
) -> Snapshot:
    """Open one pinned generation by id; never fall back to the current one.

    The snapshot owner is adding ``open_snapshot(snapshot_id=None)``.  When the
    installed store does not yet expose it, this raises a named dependency
    error instead of reading ``current.json`` or a private alternate path.
    """

    opener = store.open_snapshot
    try:
        parameters = inspect.signature(opener).parameters
    except (TypeError, ValueError):
        parameters = {}
    if "snapshot_id" not in parameters:
        raise PolicyScoringError(
            "snapshot_by_id_unavailable",
            "empirical mode requires GenerationStore.open_snapshot(snapshot_id=...); "
            "the installed snapshot store does not accept a snapshot id. "
            "No current-generation fallback is used.",
        )

    try:
        snapshot = opener(snapshot_id=snapshot_id)
    except SnapshotError as exc:
        text = str(exc)
        reason = "snapshot_not_found" if "snapshot_not_found" in text else "snapshot_unavailable"
        raise PolicyScoringError(
            reason,
            f"could not open pinned snapshot {snapshot_id!r} ({text}); "
            "empirical mode never falls back to the current generation",
        ) from None
    if snapshot is None:
        raise PolicyScoringError(
            "snapshot_missing",
            f"pinned snapshot {snapshot_id!r} was not found; "
            "empirical mode does not fall back to the current generation",
        )
    if snapshot.snapshot_id != snapshot_id:
        actual = snapshot.snapshot_id
        snapshot.close()
        raise PolicyScoringError(
            "snapshot_mismatch",
            f"opened snapshot {actual!r} for requested id {snapshot_id!r}; "
            "refusing to score different evidence",
        )
    return snapshot


def _check_future_evidence(
    *,
    case: Case,
    snapshot: Snapshot,
) -> None:
    """Reject a snapshot or source check that did not exist at decision time."""

    if case.decision_at is None:
        raise PolicyScoringError(
            "missing_decision_at", f"case {case.case_id!r} has no decision_at"
        )
    if snapshot.created_at > case.decision_at:
        raise PolicyScoringError(
            "snapshot_after_decision",
            f"case {case.case_id!r} decides at {case.decision_at.isoformat()} "
            f"but snapshot {snapshot.snapshot_id!r} was created at "
            f"{snapshot.created_at.isoformat()}; a later generation may contain "
            "future evidence",
        )
    for record in snapshot.source_details():
        if record.checked_at is not None and record.checked_at > case.decision_at:
            raise PolicyScoringError(
                "future_source_evidence",
                f"case {case.case_id!r} decides at {case.decision_at.isoformat()} "
                f"but source {record.source_id!r} was checked at "
                f"{record.checked_at.isoformat()}; the decision must not see "
                "future evidence",
            )


def run_empirical(
    result: EmpiricalLoadResult,
    *,
    state_dir: str | Path,
    policy: Policy,
    model: ModelScorer | None = None,
    evidence_mode: str = "empirical_retrospective",
) -> EmpiricalPolicyRun:
    """Score every empirical case at its own frozen decision instant.

    Snapshots are opened by id once, cached for the run and closed in a
    ``finally`` block.  The current pointer is never consulted.  Labels are
    carried only for reporting; ``policy.decide`` receives no label field.
    """

    if not isinstance(policy, Policy):
        raise TypeError("policy must be a Policy")
    if evidence_mode not in ("empirical_retrospective", "prospective_shadow"):
        raise PolicyScoringError(
            "invalid_evidence_mode",
            "evidence_mode must be 'empirical_retrospective' or 'prospective_shadow'",
        )
    if evidence_mode == "prospective_shadow":
        early = tuple(
            case.case_id
            for case in result.cases
            if case.decision_at is not None and case.label_time <= case.decision_at
        )
        if early:
            raise PolicyScoringError(
                "prospective_labels_not_after_decision",
                "prospective shadow mode requires every label_time to be after "
                "its decision_at; early labels for " + ", ".join(sorted(early)),
            )

    store = GenerationStore(state_dir)
    cache: dict[str, Snapshot] = {}

    def snapshot_for(snapshot_id: str) -> Snapshot:
        snapshot = cache.get(snapshot_id)
        if snapshot is None:
            snapshot = _open_snapshot_by_id(store, snapshot_id)
            cache[snapshot_id] = snapshot
        return snapshot

    try:
        scored: list[PolicyCaseResult] = []
        for case in result.cases:
            if case.snapshot_id is None or case.decision_at is None:
                raise PolicyScoringError(
                    "missing_empirical_context",
                    f"case {case.case_id!r} has no pinned snapshot_id or decision_at",
                )
            pinned_policy = case.decision_policy_id
            if pinned_policy is None and case.policy_id:
                # The row's run-context policy may name the baseline; a model
                # run appends the frozen model suffix.
                pinned_policy = case.policy_id
                accepted_policies = {
                    pinned_policy,
                    f"{pinned_policy}+model",
                }
            elif pinned_policy is not None:
                accepted_policies = {pinned_policy}
            else:
                accepted_policies = set()
            if accepted_policies and policy.policy_id not in accepted_policies:
                raise PolicyScoringError(
                    "policy_mismatch",
                    f"case {case.case_id!r} pins policy "
                    f"{sorted(accepted_policies)!r} but the run invokes "
                    f"{policy.policy_id!r}",
                )
            snapshot = snapshot_for(case.snapshot_id)
            _check_future_evidence(case=case, snapshot=snapshot)
            try:
                parsed = parse_url(case.canonical_url or case.url)
            except URLInputError as exc:
                raise PolicyScoringError(
                    "url_unparseable",
                    f"case {case.case_id!r} was rejected by the production URL "
                    f"parser ({exc.reason})",
                ) from None
            if case.canonical_url and parsed.url != case.canonical_url:
                raise PolicyScoringError(
                    "canonical_url_mismatch",
                    f"case {case.case_id!r} canonicalizes differently at scoring time",
                )
            scored.append(
                _score_case(
                    case,
                    snapshot=snapshot,
                    policy=policy,
                    at=case.decision_at,
                    model=model,
                    parsed=parsed,
                )
            )
        identities = tuple(
            SnapshotIdentity(
                snapshot_id=snapshot.snapshot_id,
                created_at=snapshot.created_at,
                synthetic=snapshot.synthetic,
                fixture_clock=snapshot.fixture_clock,
                checksum=snapshot.checksum,
            )
            for _, snapshot in sorted(cache.items())
        )
    finally:
        for snapshot in cache.values():
            snapshot.close()

    model_ids = {case.model_id for case in scored}
    if len(model_ids) > 1:
        raise PolicyScoringError(
            "inconsistent_model_id",
            "decisions reported more than one model_id in a single run",
        )
    model_id = next(iter(model_ids), None)
    policy_ids = tuple(
        sorted({case.decision_policy_id or policy.policy_id for case in scored})
    )
    label_after = sum(1 for case in scored if case.label_after_decision)
    return EmpiricalPolicyRun(
        cases=tuple(scored),
        snapshots=identities,
        decision_policy_id=policy.policy_id,
        policy_ids=policy_ids,
        model_id=model_id,
        model_metadata=_model_metadata(model),
        low_threshold=policy.low_threshold,
        high_threshold=policy.high_threshold,
        evidence_mode=evidence_mode,
        label_after_decision_count=label_after,
        label_not_after_decision_count=len(scored) - label_after,
    )


# ---------------------------------------------------------------------------
# Paired baseline/model comparison
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VerdictTransition:
    """Count and case IDs for one ``baseline -> model`` verdict transition."""

    from_verdict: str
    to_verdict: str
    count: int
    case_ids: tuple[str, ...]


@dataclass(frozen=True)
class PairedComparison:
    """Baseline and model-enabled decisions on exactly the same frozen cases."""

    total_cases: int
    changed_verdicts: int
    unchanged_verdicts: int
    changed_case_ids: tuple[str, ...]
    transitions: tuple[VerdictTransition, ...]
    baseline_verdict_counts: dict[str, int]
    model_verdict_counts: dict[str, int]
    entered_safe: int
    entered_suspicious: int
    left_unknown: int
    became_unknown: int
    baseline_abstentions: int
    model_abstentions: int
    fresh_malicious_preserved: int
    fresh_malicious_overridden: int
    model_scope_rejections: int
    model_between_thresholds: int
    model_reason_code_counts: dict[str, int]
    caveat: str


def compare_runs(baseline: PolicyRun, model_enabled: PolicyRun) -> PairedComparison:
    """Pair two runs by case ID and report changed decisions.

    The model must not override a fresh Malicious hit.  That property is
    counted explicitly rather than assumed.
    """

    baseline_by_id = {case.case_id: case for case in baseline.cases}
    model_by_id = {case.case_id: case for case in model_enabled.cases}
    if set(baseline_by_id) != set(model_by_id):
        raise PolicyScoringError(
            "paired_case_mismatch",
            "baseline and model runs contain different case IDs",
        )
    if baseline.snapshot_id != model_enabled.snapshot_id:
        raise PolicyScoringError(
            "paired_snapshot_mismatch",
            "baseline and model runs used different snapshots",
        )
    if baseline.at != model_enabled.at:
        raise PolicyScoringError(
            "paired_clock_mismatch",
            "baseline and model runs used different decision instants",
        )

    changed_ids: list[str] = []
    transition_ids: dict[tuple[str, str], list[str]] = {}
    for case_id in sorted(baseline_by_id):
        before = baseline_by_id[case_id].provider_verdict
        after = model_by_id[case_id].provider_verdict
        if before != after:
            changed_ids.append(case_id)
            transition_ids.setdefault((before, after), []).append(case_id)

    transitions = tuple(
        VerdictTransition(
            from_verdict=before,
            to_verdict=after,
            count=len(ids),
            case_ids=tuple(ids),
        )
        for (before, after), ids in sorted(
            transition_ids.items(),
            key=lambda item: (
                VERDICT_ORDER.index(item[0][0]),
                VERDICT_ORDER.index(item[0][1]),
            ),
        )
    )

    baseline_counts = verdict_counts(baseline.cases)
    model_counts = verdict_counts(model_enabled.cases)
    entered_safe = sum(
        1
        for case_id, before in baseline_by_id.items()
        if before.provider_verdict != "Safe"
        and model_by_id[case_id].provider_verdict == "Safe"
    )
    entered_suspicious = sum(
        1
        for case_id, before in baseline_by_id.items()
        if before.provider_verdict != "Suspicious"
        and model_by_id[case_id].provider_verdict == "Suspicious"
    )
    left_unknown = sum(
        1
        for case_id, before in baseline_by_id.items()
        if before.provider_verdict == "Unknown"
        and model_by_id[case_id].provider_verdict != "Unknown"
    )
    became_unknown = sum(
        1
        for case_id, before in baseline_by_id.items()
        if before.provider_verdict != "Unknown"
        and model_by_id[case_id].provider_verdict == "Unknown"
    )
    fresh_malicious_preserved = sum(
        1
        for case_id, before in baseline_by_id.items()
        if before.provider_verdict == "Malicious"
        and model_by_id[case_id].provider_verdict == "Malicious"
    )
    fresh_malicious_overridden = sum(
        1
        for case_id, before in baseline_by_id.items()
        if before.provider_verdict == "Malicious"
        and model_by_id[case_id].provider_verdict != "Malicious"
    )
    reason_counts = Counter(
        reason for case in model_enabled.cases for reason in case.reason_codes
    )
    scope_rejections = sum(
        1
        for case in model_enabled.cases
        if "input_outside_model_scope" in case.reason_codes
        or "ip_literal_outside_model_scope" in case.reason_codes
    )
    between_thresholds = sum(
        1
        for case in model_enabled.cases
        if "model_between_thresholds" in case.reason_codes
    )

    return PairedComparison(
        total_cases=len(baseline_by_id),
        changed_verdicts=len(changed_ids),
        unchanged_verdicts=len(baseline_by_id) - len(changed_ids),
        changed_case_ids=tuple(changed_ids),
        transitions=transitions,
        baseline_verdict_counts=baseline_counts,
        model_verdict_counts=model_counts,
        entered_safe=entered_safe,
        entered_suspicious=entered_suspicious,
        left_unknown=left_unknown,
        became_unknown=became_unknown,
        baseline_abstentions=baseline_counts["Unknown"],
        model_abstentions=model_counts["Unknown"],
        fresh_malicious_preserved=fresh_malicious_preserved,
        fresh_malicious_overridden=fresh_malicious_overridden,
        model_scope_rejections=scope_rejections,
        model_between_thresholds=between_thresholds,
        model_reason_code_counts=dict(sorted(reason_counts.items())),
        caveat=(
            "Paired comparison on synthetic frozen cases only. It shows how the "
            "same cases move between baseline and a synthetic artifact; it is "
            "not real model quality, calibration or blind-label evidence."
        ),
    )
