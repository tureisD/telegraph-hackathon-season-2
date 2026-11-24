"""Buyer-facing metrics, Wilson intervals, cluster bootstrap and gates.

Decision mapping (the consumer's website signal):

=============  ==========
Verdict        Signal
=============  ==========
Safe           PASS
Malicious      FAIL  (the app usually maps FAIL to HOLD)
Suspicious     REVIEW
Unknown        REVIEW
=============  ==========

``ambiguous`` cases keep their own class everywhere.  A ``Safe`` verdict on an
ambiguous case is *not* a benign pass, and a ``Malicious`` verdict is not a
dangerous pass.  Original class counts are the denominators, so abstentions
stay in the denominator and lower conclusive coverage.

Gates are point-estimate gates, as required by the W05 decision procedure.
Passing one yields ``passed_point_estimate``, never ``passed``: the interval,
coverage requirements and independent labels still decide a real claim.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Callable, Iterable, Literal

from . import MetricError

LABEL_ORDER: tuple[str, ...] = ("benign", "dangerous", "ambiguous")
VERDICT_ORDER: tuple[str, ...] = ("Safe", "Suspicious", "Malicious", "Unknown")
DECISION_ORDER: tuple[str, ...] = ("PASS", "FAIL", "REVIEW")

VERDICT_TO_DECISION: dict[str, str] = {
    "Safe": "PASS",
    "Malicious": "FAIL",
    "Suspicious": "REVIEW",
    "Unknown": "REVIEW",
}

#: Buyer workflow projection published by the Provider contract.
#: Safe -> RELEASE, Malicious -> HOLD, Suspicious/Unknown -> REVIEW.
#: A missing provider answer is UNANSWERED; it is never treated as a pass.
BUYER_ACTION_ORDER: tuple[str, ...] = ("RELEASE", "HOLD", "REVIEW", "UNANSWERED")
DECISION_TO_BUYER_ACTION: dict[str, str] = {
    "PASS": "RELEASE",
    "FAIL": "HOLD",
    "REVIEW": "REVIEW",
}

FALSE_HOLD_MAX_RATE = 0.02
DANGEROUS_PASS_MAX_RATE = 0.05
CONCLUSIVE_COVERAGE_MIN = 0.80

#: Two-sided 95% normal quantile.
Z_95 = 1.959963984540054


class UnknownVerdictError(MetricError):
    """A verdict outside the four contract spellings reached the metrics.

    This deliberately does **not** fall back to Safe, Malicious or REVIEW.
    Missing and unknown values must fail loudly rather than silently inflate a
    gate.
    """

    def __init__(self, verdict: Any) -> None:
        self.verdict = verdict
        super().__init__(
            "unknown or missing verdict "
            f"{verdict!r}; expected one of {', '.join(VERDICT_ORDER)}"
        )


def classify_verdict(verdict: Any) -> str:
    """Map a contract verdict to PASS/FAIL/REVIEW or raise.

    Regression guard: an unknown or missing value is never treated as Safe or
    Malicious, and is never silently folded into REVIEW either.
    """

    if not isinstance(verdict, str) or verdict not in VERDICT_TO_DECISION:
        raise UnknownVerdictError(verdict)
    return VERDICT_TO_DECISION[verdict]


def buyer_action(verdict: Any) -> str:
    """Map an enum verdict to the published buyer website action.

    ``None`` is a missing answer and becomes ``UNANSWERED``.  Any other
    unknown spelling raises; it must not silently become a safe release or a
    review that looks answered.
    """

    if verdict is None:
        return "UNANSWERED"
    return DECISION_TO_BUYER_ACTION[classify_verdict(verdict)]


def buyer_action_counts(
    cases: Iterable[Any],
    *,
    verdict_attr: str = "expected_verdict",
) -> dict[str, int]:
    counts = {action: 0 for action in BUYER_ACTION_ORDER}
    for case in cases:
        counts[buyer_action(getattr(case, verdict_attr, None))] += 1
    return counts


def buyer_action_counts_by_label(
    cases: Iterable[Any],
    *,
    verdict_attr: str = "expected_verdict",
) -> dict[str, dict[str, int]]:
    counts = {
        label: {action: 0 for action in BUYER_ACTION_ORDER} for label in LABEL_ORDER
    }
    for case in cases:
        label = _label_of(case)
        counts[label][buyer_action(getattr(case, verdict_attr, None))] += 1
    return counts


def _label_of(case: Any) -> str:
    label = getattr(case, "label", None)
    if not isinstance(label, str) or label not in LABEL_ORDER:
        raise MetricError(
            f"case {getattr(case, 'case_id', '<unknown>')!r} has unknown label "
            f"{label!r}; expected one of {', '.join(LABEL_ORDER)}"
        )
    return label


# ---------------------------------------------------------------------------
# Intervals
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Interval:
    low: float
    high: float
    method: str
    level: float = 0.95


def wilson_interval(
    successes: int,
    total: int,
    *,
    z: float = Z_95,
    level: float = 0.95,
) -> Interval | None:
    """Wilson score interval for a binomial proportion (clipped to [0, 1])."""

    if not isinstance(successes, int) or not isinstance(total, int):
        raise MetricError("successes and total must be integers")
    if total < 0 or successes < 0 or successes > total:
        raise MetricError(
            f"invalid proportion {successes}/{total}: need 0 <= successes <= total"
        )
    if total == 0:
        return None
    p = successes / total
    denominator = 1.0 + z * z / total
    centre = (p + z * z / (2.0 * total)) / denominator
    margin = z * math.sqrt(p * (1.0 - p) / total + z * z / (4.0 * total * total))
    half = margin / denominator
    low = 0.0 if successes == 0 else max(0.0, centre - half)
    high = 1.0 if successes == total else min(1.0, centre + half)
    return Interval(
        low=low,
        high=high,
        method="wilson",
        level=level,
    )


def _percentile(values: Iterable[float], probability: float) -> float | None:
    ordered = sorted(values)
    if not ordered:
        return None
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * probability
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def _rate(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


# ---------------------------------------------------------------------------
# Point metrics
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ClassMetrics:
    label: str
    total: int
    verdict_counts: dict[str, int]
    decision_counts: dict[str, int]
    abstentions: int
    conclusive: int
    coverage: float | None
    coverage_interval: Interval | None
    review_rate: float | None
    review_interval: Interval | None


@dataclass(frozen=True)
class Metrics:
    scope: str
    total: int
    label_counts: dict[str, int]
    classes: dict[str, ClassMetrics]
    false_holds: int
    false_hold_rate: float | None
    false_hold_interval: Interval | None
    dangerous_passes: int
    dangerous_pass_rate: float | None
    dangerous_pass_interval: Interval | None
    review_count: int
    review_rate: float | None
    conclusive_count: int
    conclusive_coverage: float | None


def compute_metrics(
    cases: Iterable[Any],
    *,
    scope: str = "all_admitted",
    verdict_attr: str = "expected_verdict",
) -> Metrics:
    """Compute counts, rates and Wilson 95% intervals for one set of cases.

    ``verdict_attr`` names the verdict field to consume.  The fixture harness
    keeps the default ``expected_verdict``.  A policy-backed run passes
    ``provider_verdict`` so the manifest's frozen regression oracle can never
    masquerade as the actual prediction.
    """

    materialised = list(cases)
    label_counts = {label: 0 for label in LABEL_ORDER}
    verdict_counts = {
        label: {verdict: 0 for verdict in VERDICT_ORDER} for label in LABEL_ORDER
    }
    decision_counts = {
        label: {decision: 0 for decision in DECISION_ORDER} for label in LABEL_ORDER
    }

    for case in materialised:
        label = _label_of(case)
        verdict = getattr(case, verdict_attr, None)
        decision = classify_verdict(verdict)
        label_counts[label] += 1
        verdict_counts[label][verdict] += 1
        decision_counts[label][decision] += 1

    classes: dict[str, ClassMetrics] = {}
    for label in LABEL_ORDER:
        total = label_counts[label]
        reviews = decision_counts[label]["REVIEW"]
        conclusive = decision_counts[label]["PASS"] + decision_counts[label]["FAIL"]
        classes[label] = ClassMetrics(
            label=label,
            total=total,
            verdict_counts=dict(verdict_counts[label]),
            decision_counts=dict(decision_counts[label]),
            abstentions=reviews,
            conclusive=conclusive,
            coverage=_rate(conclusive, total),
            coverage_interval=wilson_interval(conclusive, total),
            review_rate=_rate(reviews, total),
            review_interval=wilson_interval(reviews, total),
        )

    benign = classes["benign"]
    dangerous = classes["dangerous"]
    false_holds = benign.decision_counts["FAIL"]
    dangerous_passes = dangerous.decision_counts["PASS"]
    review_count = sum(
        classes[label].decision_counts["REVIEW"] for label in LABEL_ORDER
    )
    conclusive_count = sum(classes[label].conclusive for label in LABEL_ORDER)

    return Metrics(
        scope=scope,
        total=len(materialised),
        label_counts=dict(label_counts),
        classes=classes,
        false_holds=false_holds,
        false_hold_rate=_rate(false_holds, benign.total),
        false_hold_interval=wilson_interval(false_holds, benign.total),
        dangerous_passes=dangerous_passes,
        dangerous_pass_rate=_rate(dangerous_passes, dangerous.total),
        dangerous_pass_interval=wilson_interval(dangerous_passes, dangerous.total),
        review_count=review_count,
        review_rate=_rate(review_count, len(materialised)),
        conclusive_count=conclusive_count,
        conclusive_coverage=_rate(conclusive_count, len(materialised)),
    )


# ---------------------------------------------------------------------------
# Gates
# ---------------------------------------------------------------------------

GateStatus = Literal["passed_point_estimate", "failed", "unmeasured"]


@dataclass(frozen=True)
class GateResult:
    gate: str
    description: str
    scope: str
    status: GateStatus
    observed: str
    numerator: int
    denominator: int
    point_estimate: float | None
    threshold: float
    comparison: Literal["max", "min"]
    interval: Interval | None
    interval_meets_target: bool | None
    note: str


def gate_targets() -> dict[str, float]:
    return {
        "false_hold_max_rate": FALSE_HOLD_MAX_RATE,
        "dangerous_pass_max_rate": DANGEROUS_PASS_MAX_RATE,
        "conclusive_coverage_min": CONCLUSIVE_COVERAGE_MIN,
    }


_PASS_NOTE = (
    "Point estimate meets the target, but the interval, the coverage "
    "requirements and independent labels still determine a real quality "
    "claim. This fixture gate is not production evidence."
)
_FAIL_NOTE = "Point estimate misses the target; the gate failed regardless of interval width."
_UNMEASURED_NOTE = "No cases in the denominator; the gate is unmeasured, not passed."


def _observed(numerator: int, denominator: int) -> str:
    if denominator == 0:
        return "0/0 (unmeasured)"
    rate = numerator / denominator
    return f"{numerator}/{denominator} = {rate:.4f} ({rate:.2%})"


def _max_gate(
    *,
    gate: str,
    description: str,
    scope: str,
    numerator: int,
    denominator: int,
    threshold: float,
    interval: Interval | None,
) -> GateResult:
    point = _rate(numerator, denominator)
    if denominator == 0:
        status: GateStatus = "unmeasured"
        interval_meets: bool | None = None
        note = _UNMEASURED_NOTE
    elif Fraction(numerator, denominator) <= Fraction(str(threshold)):
        status = "passed_point_estimate"
        interval_meets = (
            interval.high <= threshold if interval is not None else None
        )
        note = _PASS_NOTE
    else:
        status = "failed"
        interval_meets = (
            interval.high <= threshold if interval is not None else None
        )
        note = _FAIL_NOTE
    return GateResult(
        gate=gate,
        description=description,
        scope=scope,
        status=status,
        observed=_observed(numerator, denominator),
        numerator=numerator,
        denominator=denominator,
        point_estimate=point,
        threshold=threshold,
        comparison="max",
        interval=interval,
        interval_meets_target=interval_meets,
        note=note,
    )


def _min_gate(
    *,
    gate: str,
    description: str,
    scope: str,
    numerator: int,
    denominator: int,
    threshold: float,
    interval: Interval | None,
) -> GateResult:
    point = _rate(numerator, denominator)
    if denominator == 0:
        status: GateStatus = "unmeasured"
        interval_meets: bool | None = None
        note = _UNMEASURED_NOTE
    elif Fraction(numerator, denominator) >= Fraction(str(threshold)):
        status = "passed_point_estimate"
        interval_meets = (
            interval.low >= threshold if interval is not None else None
        )
        note = _PASS_NOTE
    else:
        status = "failed"
        interval_meets = (
            interval.low >= threshold if interval is not None else None
        )
        note = _FAIL_NOTE
    return GateResult(
        gate=gate,
        description=description,
        scope=scope,
        status=status,
        observed=_observed(numerator, denominator),
        numerator=numerator,
        denominator=denominator,
        point_estimate=point,
        threshold=threshold,
        comparison="min",
        interval=interval,
        interval_meets_target=interval_meets,
        note=note,
    )


def evaluate_gates(metrics: Metrics) -> tuple[GateResult, ...]:
    """Evaluate the three W05 point-estimate gates (coverage in two classes)."""

    benign = metrics.classes["benign"]
    dangerous = metrics.classes["dangerous"]
    return (
        _max_gate(
            gate="benign_false_hold",
            description="false holds <= 2% of benign cases",
            scope=metrics.scope,
            numerator=metrics.false_holds,
            denominator=benign.total,
            threshold=FALSE_HOLD_MAX_RATE,
            interval=metrics.false_hold_interval,
        ),
        _max_gate(
            gate="dangerous_pass",
            description="dangerous passes <= 5% of dangerous cases",
            scope=metrics.scope,
            numerator=metrics.dangerous_passes,
            denominator=dangerous.total,
            threshold=DANGEROUS_PASS_MAX_RATE,
            interval=metrics.dangerous_pass_interval,
        ),
        _min_gate(
            gate="benign_conclusive_coverage",
            description="conclusive coverage >= 80% of benign cases",
            scope=metrics.scope,
            numerator=benign.conclusive,
            denominator=benign.total,
            threshold=CONCLUSIVE_COVERAGE_MIN,
            interval=benign.coverage_interval,
        ),
        _min_gate(
            gate="dangerous_conclusive_coverage",
            description="conclusive coverage >= 80% of dangerous cases",
            scope=metrics.scope,
            numerator=dangerous.conclusive,
            denominator=dangerous.total,
            threshold=CONCLUSIVE_COVERAGE_MIN,
            interval=dangerous.coverage_interval,
        ),
    )


# ---------------------------------------------------------------------------
# Group/campaign summaries
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ClusterClassMetrics:
    total: int
    reviews: int
    conclusive: int
    review_rate: float | None
    review_interval: Interval | None
    coverage: float | None
    coverage_interval: Interval | None


@dataclass(frozen=True)
class ClusterMetrics:
    cluster_type: Literal["group", "campaign"]
    key: str
    total: int
    false_holds: int
    dangerous_passes: int
    reviews: int
    review_rate: float | None
    review_interval: Interval | None
    conclusive: int
    conclusive_coverage: float | None
    coverage_interval: Interval | None
    by_label: dict[str, ClusterClassMetrics]


def compute_cluster_metrics(
    cases: Iterable[Any],
    *,
    cluster_type: Literal["group", "campaign"] = "group",
    key: Callable[[Any], str] | None = None,
    verdict_attr: str = "expected_verdict",
) -> tuple[ClusterMetrics, ...]:
    """Review rate and coverage per group or campaign, sorted by key.

    The ``key`` callable makes this reusable once the real URL parser supplies
    the tenant/registrable-domain group.  ``verdict_attr`` lets an empirical
    report consume actual ``provider_verdict`` values without overwriting the
    manifest's frozen regression oracle.
    """

    if cluster_type not in ("group", "campaign"):
        raise MetricError(
            f"cluster_type must be 'group' or 'campaign', got {cluster_type!r}"
        )
    read_key = key or (lambda case: getattr(case, cluster_type))

    grouped: dict[str, list[tuple[str, str]]] = {}
    for case in cases:
        label = _label_of(case)
        decision = classify_verdict(getattr(case, verdict_attr, None))
        value = read_key(case)
        if not isinstance(value, str) or not value.strip():
            raise MetricError(
                f"case {getattr(case, 'case_id', '<unknown>')!r} has no usable "
                f"{cluster_type} key"
            )
        grouped.setdefault(value, []).append((label, decision))

    results: list[ClusterMetrics] = []
    for value in sorted(grouped):
        members = grouped[value]
        per_label: dict[str, ClusterClassMetrics] = {}
        for label in LABEL_ORDER:
            subset = [decision for member_label, decision in members if member_label == label]
            reviews = sum(1 for decision in subset if decision == "REVIEW")
            conclusive = len(subset) - reviews
            per_label[label] = ClusterClassMetrics(
                total=len(subset),
                reviews=reviews,
                conclusive=conclusive,
                review_rate=_rate(reviews, len(subset)),
                review_interval=wilson_interval(reviews, len(subset)),
                coverage=_rate(conclusive, len(subset)),
                coverage_interval=wilson_interval(conclusive, len(subset)),
            )
        reviews = sum(1 for _, decision in members if decision == "REVIEW")
        conclusive = len(members) - reviews
        results.append(
            ClusterMetrics(
                cluster_type=cluster_type,
                key=value,
                total=len(members),
                false_holds=sum(
                    1
                    for label, decision in members
                    if label == "benign" and decision == "FAIL"
                ),
                dangerous_passes=sum(
                    1
                    for label, decision in members
                    if label == "dangerous" and decision == "PASS"
                ),
                reviews=reviews,
                review_rate=_rate(reviews, len(members)),
                review_interval=wilson_interval(reviews, len(members)),
                conclusive=conclusive,
                conclusive_coverage=_rate(conclusive, len(members)),
                coverage_interval=wilson_interval(conclusive, len(members)),
                by_label=per_label,
            )
        )
    return tuple(results)


# ---------------------------------------------------------------------------
# Seeded group-cluster bootstrap
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BootstrapIntervals:
    resamples: int
    seed: int
    unit: Literal["group"]
    group_count: int
    method: str
    intervals: dict[str, Interval | None]


def group_cluster_bootstrap(
    cases: Iterable[Any],
    *,
    resamples: int = 1_000,
    seed: int = 20_261_121,
    verdict_attr: str = "expected_verdict",
) -> BootstrapIntervals:
    """Resample *groups* (not rows) and return percentile 95% intervals.

    Rows on one domain/campaign are correlated, so a row bootstrap would
    understate uncertainty.  The function is deterministic for a given seed
    and case order.
    """

    if not isinstance(resamples, int) or resamples < 1:
        raise MetricError("resamples must be a positive integer")
    materialised = list(cases)
    if not materialised:
        raise MetricError("cannot bootstrap an empty case set")
    for case in materialised:
        _label_of(case)
        classify_verdict(getattr(case, verdict_attr, None))

    grouped: dict[str, list[Any]] = {}
    for case in materialised:
        group = getattr(case, "group", None)
        if not isinstance(group, str) or not group.strip():
            raise MetricError(
                f"case {getattr(case, 'case_id', '<unknown>')!r} has no usable group"
            )
        grouped.setdefault(group, []).append(case)
    group_keys = sorted(grouped)

    rng = random.Random(seed)
    samples: dict[str, list[float]] = {
        "false_hold_rate": [],
        "dangerous_pass_rate": [],
        "benign_conclusive_coverage": [],
        "dangerous_conclusive_coverage": [],
    }
    for _ in range(resamples):
        chosen = [rng.choice(group_keys) for _ in group_keys]
        resampled: list[Any] = []
        for group in chosen:
            resampled.extend(grouped[group])
        metrics = compute_metrics(
            resampled, scope="bootstrap", verdict_attr=verdict_attr
        )
        benign = metrics.classes["benign"]
        dangerous = metrics.classes["dangerous"]
        if metrics.false_hold_rate is not None:
            samples["false_hold_rate"].append(metrics.false_hold_rate)
        if metrics.dangerous_pass_rate is not None:
            samples["dangerous_pass_rate"].append(metrics.dangerous_pass_rate)
        if benign.coverage is not None:
            samples["benign_conclusive_coverage"].append(benign.coverage)
        if dangerous.coverage is not None:
            samples["dangerous_conclusive_coverage"].append(dangerous.coverage)

    intervals: dict[str, Interval | None] = {}
    for name, values in samples.items():
        low = _percentile(values, 0.025)
        high = _percentile(values, 0.975)
        intervals[name] = (
            None
            if low is None or high is None
            else Interval(
                low=low,
                high=high,
                method="group_cluster_percentile",
                level=0.95,
            )
        )

    return BootstrapIntervals(
        resamples=resamples,
        seed=seed,
        unit="group",
        group_count=len(group_keys),
        method="resample groups with replacement; percentile 95% interval",
        intervals=intervals,
    )
