"""Offline evaluation harness for the W05 release decision.

The fixture path is offline: it performs no network access, and the manifest's
``expected_verdict`` is the decision source.  It still uses the same local URL
parser as serving so canonical keys and tenant groups are consistent.  Every
report it produces is a **synthetic fixture test**, not a policy or model
quality measurement.

The stage-2 policy path in :mod:`evaluation.scorer` calls the production
``threat_provider.urls.parse_url``, ``GenerationStore.open_snapshot`` and
``threat_provider.policy.decide`` against the pinned demo generation.  Metrics
consume the actual ``provider_verdict`` field; ``expected_verdict`` remains a
frozen regression oracle.  Those reports are still labeled synthetic and
fixture-only, because the cases are feed-covered synthetic rows rather than
independent blind labels.

The stage-3 empirical path in :func:`evaluation.dataset.load_empirical_manifest`
and :func:`evaluation.scorer.run_empirical` uses one frozen ``decision_at`` and
one pinned ``snapshot_id`` per case.  Labels may arrive later; they are recorded
for reporting and never enter ``policy.decide``.  Synthetic empirical fixtures
remain synthetic evidence, and the proposed gates remain provisional until
independent labels and a reviewer-held blind set exist.
"""

from __future__ import annotations

__all__ = [
    "DatasetError",
    "EvaluationError",
    "MetricError",
    "SplitError",
]

#: Version of the evaluation package layout.  Bump when a report consumer
#: would need to change its parser.
EVALUATION_VERSION = "0.1.0"


class EvaluationError(ValueError):
    """Base class for invalid evaluation input or an invalid evaluation state.

    The CLI treats any ``EvaluationError`` as broken input and exits with code
    ``2``.  Quality-gate failures are *not* exceptions; they are reported with
    exit code ``0``.
    """


class DatasetError(EvaluationError):
    """The manifest itself is broken (not merely a row exclusion)."""


class SplitError(EvaluationError):
    """Chronology, leakage or split-assignment failure."""


class MetricError(EvaluationError):
    """A metric was requested for an unknown label or decision value."""
