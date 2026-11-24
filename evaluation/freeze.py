"""Frozen operational predictions and same-case baseline comparison.

This module freezes the production decision path for an evaluation roster
*without* reading labels.  It uses exactly the same functions as serving and
replay:

* :func:`threat_provider.urls.parse_url` for the canonical URL key,
* :meth:`threat_provider.store.GenerationStore.open_snapshot` with an explicit
  ``snapshot_id`` for every case, and
* :func:`threat_provider.policy.decide` for every verdict.

There is no current-generation fallback.  A manifest row names the generation
that existed at its own ``decision_at``; a missing or unknown id aborts the
freeze instead of silently substituting the pointer in ``current.json``.

Artifact contents
-----------------
The artifact is versioned JSON.  Each case carries the opaque case ID, the
SHA-256 of the parser's canonical URL (never the URL), the decision instant,
the pinned snapshot id/checksum/origin and the policy/model identity, the
verdict, detections, matched scope and stable reason codes.  Labels,
``expected_verdict``, ``label_time``, reviewer/provenance text and free-text
notes are never copied into the artifact.  A canonical SHA-256 content
checksum seals the document; :func:`load_frozen_artifact` rejects a missing,
corrupt, non-canonical or tampered file before any comparison.

Evidence mode
-------------
``operational`` requires every opened snapshot to have ``synthetic=false`` and
no fixture clock.  A synthetic generation in this mode is rejected rather than
labelled operational.  Because this checkout has no real operational snapshot,
tests and local tool validation use the explicit ``fixture`` mode
(``tools.freeze_predictions freeze --allow-synthetic-fixture``), whose artifact
is permanently marked ``synthetic_fixture`` / ``fixture_only``.

``decision_mode`` is separate metadata: ``prospective`` (default) records a
decision made when the artifact was produced, while ``historical_replay``
records a reconstructed decision instant backed by a pinned generation that
existed at that time.  Historical replay does not relax any snapshot, source
freshness or future-evidence check.

Comparison
----------
:func:`compare_frozen_artifacts` pairs a candidate artifact with a feed-only
baseline artifact over exactly the same case IDs.  It preserves the primary
scope rule already used by :mod:`evaluation.report` and the evaluation protocol:
the ``blind`` split when any blind case exists, otherwise ``all_admitted``.
Both policies must contain the same full roster and the same split assignment;
a candidate ``blind`` scope is never compared against a baseline
``all_admitted`` denominator.  Case identity, canonical URL hash, decision
instant, snapshot id and snapshot checksum must agree.  The baseline must be the
model-disabled ``baseline-feed-only-v1`` policy.  The comparison reports counts, verdict and
buyer-action transitions, abstentions and matched IDs only.  It has no labels
to score and therefore makes no quality claim.

The artifact and comparison contain no raw URL and perform no network access.
"""

from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from threat_provider.model import (
    LinearModelScorer,
    ModelArtifactError,
    load_model_artifact,
)
from threat_provider.policy import ModelScorer, Policy, decide
from threat_provider.store import GenerationStore, Snapshot, SnapshotError
from threat_provider.urls import ParsedURL, URLInputError, parse_url

from . import EvaluationError
from .dataset import CaseValidationError, parse_utc_timestamp

__all__ = [
    "BASELINE_POLICY_ID",
    "DECISION_MODES",
    "DECISION_MODE_HISTORICAL_REPLAY",
    "DECISION_MODE_PROSPECTIVE",
    "EVIDENCE_OPERATIONAL",
    "EVIDENCE_SYNTHETIC_FIXTURE",
    "FREEZE_ARTIFACT_KIND",
    "FREEZE_COMPARISON_SCHEMA_VERSION",
    "FREEZE_SCHEMA_VERSION",
    "FreezeComparison",
    "FreezeError",
    "FreezeManifest",
    "FrozenArtifact",
    "FrozenCase",
    "FrozenCaseComparison",
    "FrozenSnapshot",
    "compare_frozen_artifacts",
    "freeze_artifact_checksum",
    "freeze_predictions",
    "load_frozen_artifact",
    "load_frozen_artifact_bytes",
    "load_freeze_manifest",
    "seal_freeze_artifact",
]

FREEZE_SCHEMA_VERSION = "evaluation-freeze/1"
FREEZE_COMPARISON_SCHEMA_VERSION = "evaluation-freeze-comparison/1"
FREEZE_ARTIFACT_KIND = "frozen_predictions"
BASELINE_POLICY_ID = "baseline-feed-only-v1"

EVIDENCE_OPERATIONAL = "operational"
EVIDENCE_SYNTHETIC_FIXTURE = "synthetic_fixture"
FREEZE_MODES: tuple[str, ...] = ("operational", "fixture")

DECISION_MODE_PROSPECTIVE = "prospective"
DECISION_MODE_HISTORICAL_REPLAY = "historical_replay"
DECISION_MODES: tuple[str, ...] = (
    DECISION_MODE_PROSPECTIVE,
    DECISION_MODE_HISTORICAL_REPLAY,
)

VERDICT_ORDER: tuple[str, ...] = ("Safe", "Suspicious", "Malicious", "Unknown")
SPLITS: tuple[str, ...] = ("train", "validation", "blind")
BUYER_ACTIONS: tuple[str, ...] = ("RELEASE", "HOLD", "REVIEW")
VERDICT_ACTION = {
    "Safe": "RELEASE",
    "Malicious": "HOLD",
    "Suspicious": "REVIEW",
    "Unknown": "REVIEW",
}

_CHECKSUM_PREFIX = "sha256:"
_CHECKSUM_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_HEX256_RE = re.compile(r"^[0-9a-f]{64}$")
_REASON_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SNAPSHOT_ID_RE = re.compile(r"^snap-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}$")
_MATCHED_SCOPES = (None, "exact_url", "domain", "mixed")
#: Policy and model identities are printed in sanitized terminal summaries.
#: Excluding whitespace and path separators keeps a URL-shaped value out.
_SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+:@~-]{0,127}$")
_MAX_ARTIFACT_BYTES = 32 * 1024 * 1024

_TOP_LEVEL_FIELDS = frozenset(
    {
        "schema_version",
        "artifact_kind",
        "evidence_mode",
        "fixture_only",
        "labels_included",
        "label_claim",
        "decision_mode",
        "generated_at",
        "manifest_sha256",
        "manifest_bytes",
        "pinned_policy_id",
        "policy",
        "snapshots",
        "case_count",
        "verdict_counts",
        "cases",
        "artifact_checksum",
    }
)
_POLICY_FIELDS = frozenset(
    {
        "policy_id",
        "model_id",
        "low_threshold",
        "high_threshold",
        "model_artifact_sha256",
    }
)
_SNAPSHOT_FIELDS = frozenset(
    {
        "snapshot_id",
        "checksum",
        "synthetic",
        "created_at",
        "fixture_clock",
    }
)
_CASE_FIELDS = frozenset(
    {
        "case_id",
        "canonical_url_sha256",
        "decision_at",
        "split",
        "snapshot_id",
        "snapshot_checksum",
        "snapshot_synthetic",
        "policy_id",
        "model_id",
        "verdict",
        "detections",
        "matched_scope",
        "reason_codes",
    }
)


class FreezeError(EvaluationError):
    """The manifest, pinned evidence or frozen artifact is unusable.

    ``reason`` is a small stable category safe for sanitized CLI output.  The
    exception text may name a field or line but never a raw URL, and the CLI
    prints only the category.
    """

    def __init__(self, reason: str, detail: str) -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason}: {detail}")


# ---------------------------------------------------------------------------
# Values
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FreezeManifestCase:
    """One manifest row reduced to the fields a freeze is allowed to use."""

    case_id: str
    parsed: ParsedURL = field(repr=False)
    decision_at: datetime
    snapshot_id: str
    policy_id: str
    decision_policy_id: str | None
    split: str | None
    line_number: int
    canonical_url_sha256: str

    @property
    def hostname(self) -> str:
        return self.parsed.hostname


@dataclass(frozen=True)
class FreezeManifest:
    cases: tuple[FreezeManifestCase, ...]
    policy_id: str
    manifest_sha256: str
    manifest_bytes: int


@dataclass(frozen=True)
class FrozenCase:
    case_id: str
    canonical_url_sha256: str
    decision_at: datetime
    split: str | None
    snapshot_id: str
    snapshot_checksum: str
    snapshot_synthetic: bool
    policy_id: str
    model_id: str | None
    verdict: str
    detections: int
    matched_scope: str | None
    reason_codes: tuple[str, ...]


@dataclass(frozen=True)
class FrozenSnapshot:
    snapshot_id: str
    checksum: str
    synthetic: bool
    created_at: datetime
    fixture_clock: datetime | None


@dataclass(frozen=True)
class FrozenArtifact:
    schema_version: str
    evidence_mode: str
    fixture_only: bool
    decision_mode: str
    generated_at: datetime
    manifest_sha256: str
    manifest_bytes: int
    pinned_policy_id: str
    policy_id: str
    model_id: str | None
    low_threshold: float | None
    high_threshold: float | None
    model_artifact_sha256: str | None
    cases: tuple[FrozenCase, ...]
    snapshots: tuple[FrozenSnapshot, ...]
    artifact_checksum: str
    payload: Mapping[str, Any] = field(repr=False, compare=False)

    @property
    def case_ids(self) -> tuple[str, ...]:
        return tuple(case.case_id for case in self.cases)

    @property
    def verdict_counts(self) -> dict[str, int]:
        return _verdict_counts(self.cases)

    def to_json(self) -> str:
        return (
            json.dumps(
                self.payload,
                sort_keys=True,
                indent=2,
                ensure_ascii=False,
                allow_nan=False,
            )
            + "\n"
        )


@dataclass(frozen=True)
class FrozenCaseComparison:
    case_id: str
    split: str | None
    decision_at: datetime
    snapshot_id: str
    candidate_verdict: str
    baseline_verdict: str
    candidate_action: str
    baseline_action: str
    candidate_detections: int
    baseline_detections: int
    candidate_reason_codes: tuple[str, ...]
    baseline_reason_codes: tuple[str, ...]

    @property
    def verdict_changed(self) -> bool:
        return self.candidate_verdict != self.baseline_verdict

    @property
    def action_changed(self) -> bool:
        return self.candidate_action != self.baseline_action


@dataclass(frozen=True)
class FreezeComparison:
    """One candidate/baseline comparison over exactly the same frozen cases."""

    evidence_mode: str
    fixture_only: bool
    decision_mode: str
    primary_scope: str
    case_count: int
    matched_case_ids: tuple[str, ...]
    candidate_artifact_checksum: str
    baseline_artifact_checksum: str
    candidate_policy_id: str
    baseline_policy_id: str
    candidate_model_id: str | None
    baseline_model_id: str | None
    candidate_snapshot_ids: tuple[str, ...]
    baseline_snapshot_ids: tuple[str, ...]
    decision_time_min: datetime
    decision_time_max: datetime
    primary: Mapping[str, Any]
    all_admitted: Mapping[str, Any]
    cases: tuple[FrozenCaseComparison, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": FREEZE_COMPARISON_SCHEMA_VERSION,
            "evidence_mode": self.evidence_mode,
            "fixture_only": self.fixture_only,
            "decision_mode": self.decision_mode,
            "labels_included": False,
            "label_claim": "none",
            "quality_claim": "none",
            "primary_scope": self.primary_scope,
            "case_count": self.case_count,
            "matched_case_ids": list(self.matched_case_ids),
            "candidate": {
                "artifact_checksum": self.candidate_artifact_checksum,
                "policy_id": self.candidate_policy_id,
                "model_id": self.candidate_model_id,
                "snapshot_ids": list(self.candidate_snapshot_ids),
            },
            "baseline": {
                "artifact_checksum": self.baseline_artifact_checksum,
                "policy_id": self.baseline_policy_id,
                "model_id": self.baseline_model_id,
                "snapshot_ids": list(self.baseline_snapshot_ids),
                "feed_only": True,
            },
            "decision_time_min": _iso_utc(self.decision_time_min),
            "decision_time_max": _iso_utc(self.decision_time_max),
            "primary": dict(self.primary),
            "all_admitted": dict(self.all_admitted),
            "cases": [
                {
                    "case_id": case.case_id,
                    "split": case.split,
                    "decision_at": _iso_utc(case.decision_at),
                    "snapshot_id": case.snapshot_id,
                    "candidate_verdict": case.candidate_verdict,
                    "baseline_verdict": case.baseline_verdict,
                    "candidate_action": case.candidate_action,
                    "baseline_action": case.baseline_action,
                    "candidate_detections": case.candidate_detections,
                    "baseline_detections": case.baseline_detections,
                    "candidate_reason_codes": list(case.candidate_reason_codes),
                    "baseline_reason_codes": list(case.baseline_reason_codes),
                }
                for case in self.cases
            ],
        }

    def to_json(self) -> str:
        return (
            json.dumps(
                self.to_dict(),
                sort_keys=True,
                indent=2,
                ensure_ascii=False,
                allow_nan=False,
            )
            + "\n"
        )


# ---------------------------------------------------------------------------
# Primitive helpers
# ---------------------------------------------------------------------------


def _iso_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_utc(value: Any, *, field_name: str, reason: str) -> datetime:
    try:
        return parse_utc_timestamp(value, field=field_name, case_id=None)
    except CaseValidationError as exc:
        raise FreezeError(
            reason, f"{field_name} is not a UTC ISO-8601 timestamp ({exc.reason})"
        ) from None


def _nonblank_string(value: Any, *, field_name: str, reason: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FreezeError(reason, f"{field_name} must be a non-blank string")
    return value


def _safe_identifier(value: Any, *, field_name: str, reason: str) -> str:
    text = _nonblank_string(value, field_name=field_name, reason=reason)
    if _SAFE_IDENTIFIER_RE.fullmatch(text) is None:
        raise FreezeError(
            reason,
            f"{field_name} must be a safe identifier (letters, digits, . _ + : @ ~ -)",
        )
    return text


def _case_identifier(value: Any, *, field_name: str, reason: str) -> str:
    text = _nonblank_string(value, field_name=field_name, reason=reason)
    if _CONTROL_RE.search(text) or "://" in text or text.startswith("//"):
        raise FreezeError(
            reason,
            f"{field_name} must be an opaque case identity, not a URL-shaped locator",
        )
    return text


def _snapshot_identifier(value: Any, *, field_name: str, reason: str) -> str:
    text = _nonblank_string(value, field_name=field_name, reason=reason)
    if _SNAPSHOT_ID_RE.fullmatch(text) is None:
        raise FreezeError(
            reason,
            f"{field_name} must use the published snapshot-id convention",
        )
    return text


def _optional_string(value: Any, *, field_name: str, reason: str) -> str | None:
    if value is None:
        return None
    return _nonblank_string(value, field_name=field_name, reason=reason)


def _int_value(value: Any, *, field_name: str, reason: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise FreezeError(reason, f"{field_name} must be an integer >= {minimum}")
    return value


def _bool_value(value: Any, *, field_name: str, reason: str) -> bool:
    if not isinstance(value, bool):
        raise FreezeError(reason, f"{field_name} must be a boolean")
    return value


def _finite_or_none(value: Any, *, field_name: str, reason: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FreezeError(reason, f"{field_name} must be a finite number or null")
    number = float(value)
    if not math.isfinite(number):
        raise FreezeError(reason, f"{field_name} must be finite")
    return number


def _hex256(value: Any, *, field_name: str, reason: str) -> str:
    text = _nonblank_string(value, field_name=field_name, reason=reason)
    if _HEX256_RE.fullmatch(text) is None:
        raise FreezeError(reason, f"{field_name} must be 64 lowercase hex characters")
    return text


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------


def _manifest_case(
    record: Mapping[str, Any], *, line_number: int
) -> FreezeManifestCase:
    case_id = _case_identifier(
        record.get("case_id"),
        field_name="case_id",
        reason="manifest_missing_case_id",
    )
    url = _nonblank_string(
        record.get("url"),
        field_name="url",
        reason="manifest_missing_url",
    )
    try:
        parsed = parse_url(url)
    except URLInputError as exc:
        raise FreezeError(
            "manifest_invalid_url",
            f"line {line_number} URL was rejected by the serving parser ({exc.reason})",
        ) from None

    decision_at = _parse_utc(
        record.get("decision_at"),
        field_name="decision_at",
        reason="manifest_invalid_decision_at",
    )
    snapshot_id = _nonblank_string(
        record.get("snapshot_id"),
        field_name="snapshot_id",
        reason="manifest_missing_snapshot_id",
    )
    policy_id = _safe_identifier(
        record.get("policy_id"),
        field_name="policy_id",
        reason="manifest_invalid_policy_id",
    )
    decision_policy_id = None
    if record.get("decision_policy_id") is not None:
        decision_policy_id = _safe_identifier(
            record.get("decision_policy_id"),
            field_name="decision_policy_id",
            reason="manifest_invalid_decision_policy_id",
        )
    split = _optional_string(
        record.get("split"),
        field_name="split",
        reason="manifest_invalid_split",
    )
    if split is not None and split not in SPLITS:
        raise FreezeError(
            "manifest_invalid_split",
            f"line {line_number} split must be one of {', '.join(SPLITS)}",
        )

    return FreezeManifestCase(
        case_id=case_id,
        parsed=parsed,
        decision_at=decision_at,
        snapshot_id=snapshot_id,
        policy_id=policy_id,
        decision_policy_id=decision_policy_id,
        split=split,
        line_number=line_number,
        canonical_url_sha256=hashlib.sha256(
            parsed.url.encode("utf-8")
        ).hexdigest(),
    )


def load_freeze_manifest(path: str | Path) -> FreezeManifest:
    """Read the label-free freeze manifest.

    Required row fields are ``case_id``, ``url``, ``decision_at``,
    ``snapshot_id`` and ``policy_id``.  ``decision_policy_id`` and ``split`` are
    optional.  Other fields, including labels and reviewer data, are ignored
    and never copied to the artifact; they are not needed to freeze a decision.
    Duplicate case IDs and empty manifests are rejected.
    """

    manifest_path = Path(path)
    try:
        raw = manifest_path.read_bytes()
    except OSError:
        raise FreezeError("manifest_unreadable", "the freeze manifest could not be read") from None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise FreezeError("manifest_invalid_utf8", "the freeze manifest is not UTF-8") from None

    lines = text.splitlines()
    while lines and not lines[-1].strip():
        lines.pop()
    if not lines:
        raise FreezeError("manifest_empty", "the freeze manifest contains no rows")

    cases: list[FreezeManifestCase] = []
    seen_ids: dict[str, int] = {}
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            raise FreezeError(
                "manifest_blank_line",
                f"line {line_number} is blank; blank rows are not admissible",
            )
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            raise FreezeError(
                "manifest_invalid_json", f"line {line_number} is not valid JSON"
            ) from None
        if not isinstance(record, dict):
            raise FreezeError(
                "manifest_invalid_row", f"line {line_number} must be a JSON object"
            )
        case = _manifest_case(record, line_number=line_number)
        if case.case_id in seen_ids:
            raise FreezeError(
                "duplicate_case_id",
                f"case_id on line {line_number} repeats line {seen_ids[case.case_id]}",
            )
        seen_ids[case.case_id] = line_number
        cases.append(case)

    policy_ids = {case.policy_id for case in cases}
    if len(policy_ids) != 1:
        raise FreezeError(
            "manifest_policy_id_mismatch",
            "every row must pin the same decision policy_id",
        )

    return FreezeManifest(
        cases=tuple(cases),
        policy_id=next(iter(policy_ids)),
        manifest_sha256=hashlib.sha256(raw).hexdigest(),
        manifest_bytes=len(raw),
    )


# ---------------------------------------------------------------------------
# Snapshot and policy execution
# ---------------------------------------------------------------------------


def _open_pinned_snapshot(store: GenerationStore, snapshot_id: str) -> Snapshot:
    """Open one generation by id; never use ``current.json`` as a fallback."""

    opener = store.open_snapshot
    try:
        parameters = inspect.signature(opener).parameters
    except (TypeError, ValueError):
        parameters = {}
    if "snapshot_id" not in parameters:
        raise FreezeError(
            "snapshot_by_id_unavailable",
            "the installed store cannot open a generation by id; "
            "no current-generation fallback is used",
        )

    try:
        snapshot = opener(snapshot_id=snapshot_id)
    except SnapshotError as exc:
        text = str(exc)
        if "snapshot_not_found" in text:
            reason = "snapshot_not_found"
        elif "snapshot_id_invalid" in text:
            reason = "snapshot_id_invalid"
        else:
            reason = "snapshot_unavailable"
        raise FreezeError(
            reason,
            "the pinned generation could not be opened; the current pointer was not used",
        ) from None
    if snapshot is None:
        raise FreezeError(
            "snapshot_not_found",
            "the pinned generation was not found; the current pointer was not used",
        )
    if snapshot.snapshot_id != snapshot_id:
        snapshot.close()
        raise FreezeError(
            "snapshot_mismatch",
            "the store returned a different generation than the manifest pinned",
        )
    return snapshot


def _validate_policy_pin(case: FreezeManifestCase, policy_id: str) -> None:
    if case.decision_policy_id is not None:
        if case.decision_policy_id != policy_id:
            raise FreezeError(
                "policy_mismatch",
                "a row pins a frozen decision policy_id different from this run",
            )
        return
    accepted = {case.policy_id, f"{case.policy_id}+model"}
    if policy_id not in accepted:
        raise FreezeError(
            "policy_mismatch",
            "a row's policy_id does not cover the policy invoked by this freeze",
        )


def _check_future_evidence(case: FreezeManifestCase, snapshot: Snapshot) -> None:
    if snapshot.created_at > case.decision_at:
        raise FreezeError(
            "snapshot_after_decision",
            "the pinned generation was created after the case decision instant",
        )
    for record in snapshot.source_details():
        if record.checked_at is not None and record.checked_at > case.decision_at:
            raise FreezeError(
                "future_source_evidence",
                "a source in the pinned generation was checked after the decision instant",
            )


def _prepare_policy(
    manifest: FreezeManifest,
    *,
    model_artifact: str | Path | None,
    low_threshold: Any,
    high_threshold: Any,
) -> tuple[Policy, ModelScorer | None, str | None, str | None]:
    if (low_threshold is None) != (high_threshold is None):
        raise FreezeError(
            "threshold_pair_required",
            "low and high thresholds must be supplied together",
        )

    base_policy_id = manifest.policy_id
    if model_artifact is None:
        if low_threshold is not None:
            raise FreezeError(
                "thresholds_without_model",
                "thresholds require a local model artifact",
            )
        if base_policy_id.endswith("+model"):
            raise FreezeError(
                "model_policy_without_model",
                "the manifest pins a model policy but no model artifact was supplied",
            )
        try:
            policy = Policy(policy_id=base_policy_id)
        except ValueError:
            raise FreezeError("invalid_policy", "the pinned policy identity is invalid") from None
        return policy, None, None, None

    artifact_path = Path(model_artifact)
    try:
        raw_artifact = artifact_path.read_bytes()
    except OSError:
        raise FreezeError(
            "model_artifact_unreadable", "the local model artifact could not be read"
        ) from None
    try:
        artifact = load_model_artifact(artifact_path)
        model = LinearModelScorer(artifact)
    except ModelArtifactError:
        raise FreezeError(
            "model_artifact_invalid", "the local model artifact is not usable"
        ) from None
    model_id = getattr(model, "model_id", None)
    if not isinstance(model_id, str) or _SAFE_IDENTIFIER_RE.fullmatch(model_id) is None:
        raise FreezeError(
            "model_artifact_invalid",
            "the local model artifact has no safe model_id",
        )
    policy_id = (
        base_policy_id
        if base_policy_id.endswith("+model")
        else f"{base_policy_id}+model"
    )
    try:
        policy = Policy(
            policy_id=policy_id,
            low_threshold=low_threshold,
            high_threshold=high_threshold,
        )
    except ValueError:
        raise FreezeError(
            "invalid_policy", "the model thresholds or policy identity are invalid"
        ) from None
    return (
        policy,
        model,
        model_id,
        hashlib.sha256(raw_artifact).hexdigest(),
    )


def _decision_case_payload(
    case: FreezeManifestCase,
    *,
    snapshot: Snapshot,
    policy: Policy,
    model: ModelScorer | None,
) -> dict[str, Any]:
    _validate_policy_pin(case, policy.policy_id)
    _check_future_evidence(case, snapshot)
    try:
        decision = decide(
            parsed=case.parsed,
            snapshot=snapshot,
            policy=policy,
            at=case.decision_at,
            model=model,
        )
    except (TypeError, ValueError) as exc:
        raise FreezeError(
            "policy_execution_failed", "the production decision path rejected the case"
        ) from None

    if decision.snapshot_id != snapshot.snapshot_id:
        raise FreezeError(
            "decision_snapshot_mismatch", "the decision used a different generation"
        )
    if decision.policy_id != policy.policy_id:
        raise FreezeError(
            "decision_policy_mismatch", "the decision reported a different policy"
        )
    if decision.decided_at != case.decision_at:
        raise FreezeError(
            "decision_clock_mismatch", "the decision reported a different decision instant"
        )
    if decision.verdict not in VERDICT_ORDER:
        raise FreezeError(
            "policy_contract_violation", "the policy returned an unknown verdict"
        )
    detections = _int_value(
        decision.detections,
        field_name="detections",
        reason="policy_contract_violation",
    )
    if not isinstance(decision.reason_codes, tuple) or any(
        not isinstance(code, str) or _REASON_RE.fullmatch(code) is None
        for code in decision.reason_codes
    ):
        raise FreezeError(
            "policy_contract_violation", "the policy returned unusable reason codes"
        )
    if decision.matched_scope is not None and not isinstance(
        decision.matched_scope, str
    ):
        raise FreezeError(
            "policy_contract_violation", "the policy returned an unusable match scope"
        )

    return {
        "case_id": case.case_id,
        "canonical_url_sha256": case.canonical_url_sha256,
        "decision_at": _iso_utc(case.decision_at),
        "split": case.split,
        "snapshot_id": snapshot.snapshot_id,
        "snapshot_checksum": snapshot.checksum,
        "snapshot_synthetic": snapshot.synthetic,
        "policy_id": decision.policy_id,
        "model_id": decision.model_id,
        "verdict": decision.verdict,
        "detections": detections,
        "matched_scope": decision.matched_scope,
        "reason_codes": list(decision.reason_codes),
    }


def _verdict_counts(cases: Sequence[FrozenCase]) -> dict[str, int]:
    counts = {verdict: 0 for verdict in VERDICT_ORDER}
    for case in cases:
        counts[case.verdict] += 1
    return counts


def freeze_predictions(
    manifest_path: str | Path,
    *,
    state_dir: str | Path,
    mode: str = "operational",
    model_artifact: str | Path | None = None,
    low_threshold: float | None = None,
    high_threshold: float | None = None,
    generated_at: str | datetime | None = None,
    decision_mode: str = DECISION_MODE_PROSPECTIVE,
) -> FrozenArtifact:
    """Freeze one decision per manifest row against its pinned generation.

    ``mode='operational'`` requires every opened snapshot to have
    ``synthetic=false`` and no fixture clock.  ``mode='fixture'`` is the explicit
    local/test path and always labels the artifact ``synthetic_fixture`` and
    ``fixture_only``.  ``decision_mode='historical_replay'`` records that the
    decision instant is reconstructed from a pinned generation that existed at
    that time; it does not change the snapshot verification.  The manifest and
    state directory are only read.
    """

    if mode not in FREEZE_MODES:
        raise FreezeError(
            "invalid_mode", "mode must be 'operational' or 'fixture'"
        )
    if decision_mode not in DECISION_MODES:
        raise FreezeError(
            "invalid_decision_mode",
            "decision_mode must be 'prospective' or 'historical_replay'",
        )
    manifest = load_freeze_manifest(manifest_path)
    policy, model, model_id, model_artifact_sha256 = _prepare_policy(
        manifest,
        model_artifact=model_artifact,
        low_threshold=low_threshold,
        high_threshold=high_threshold,
    )

    if generated_at is None:
        freeze_time = datetime.now(timezone.utc)
    elif isinstance(generated_at, datetime):
        if generated_at.tzinfo is None or generated_at.utcoffset() is None:
            raise FreezeError(
                "invalid_generated_at", "generated_at must be timezone-aware UTC"
            )
        if generated_at.utcoffset() != timedelta(0):
            raise FreezeError("invalid_generated_at", "generated_at must be UTC")
        freeze_time = generated_at.astimezone(timezone.utc)
    else:
        freeze_time = _parse_utc(
            generated_at,
            field_name="generated_at",
            reason="invalid_generated_at",
        )

    if mode == "fixture":
        for case in manifest.cases:
            if case.hostname != "test" and not case.hostname.endswith(".test"):
                raise FreezeError(
                    "fixture_requires_reserved_test_domains",
                    "fixture mode accepts reserved .test URLs only",
                )

    store = GenerationStore(state_dir)
    cache: dict[str, Snapshot] = {}
    try:
        case_payloads: list[dict[str, Any]] = []
        for case in sorted(manifest.cases, key=lambda item: item.case_id):
            snapshot = cache.get(case.snapshot_id)
            if snapshot is None:
                snapshot = _open_pinned_snapshot(store, case.snapshot_id)
                if mode == "operational" and snapshot.synthetic:
                    snapshot.close()
                    raise FreezeError(
                        "synthetic_snapshot_in_operational_mode",
                        "an operational freeze refuses a synthetic generation",
                    )
                if mode == "operational" and snapshot.fixture_clock is not None:
                    snapshot.close()
                    raise FreezeError(
                        "fixture_snapshot_in_operational_mode",
                        "an operational freeze refuses a fixture-clock generation",
                    )
                cache[case.snapshot_id] = snapshot
            case_payloads.append(
                _decision_case_payload(
                    case,
                    snapshot=snapshot,
                    policy=policy,
                    model=model,
                )
            )

        snapshots_payload = [
            {
                "snapshot_id": snapshot.snapshot_id,
                "checksum": snapshot.checksum,
                "synthetic": snapshot.synthetic,
                "created_at": _iso_utc(snapshot.created_at),
                "fixture_clock": (
                    None
                    if snapshot.fixture_clock is None
                    else _iso_utc(snapshot.fixture_clock)
                ),
            }
            for _, snapshot in sorted(cache.items())
        ]
    finally:
        for snapshot in cache.values():
            snapshot.close()

    cases = tuple(
        FrozenCase(
            case_id=payload["case_id"],
            canonical_url_sha256=payload["canonical_url_sha256"],
            decision_at=_parse_utc(
                payload["decision_at"],
                field_name="decision_at",
                reason="artifact_invalid_timestamp",
            ),
            split=payload["split"],
            snapshot_id=payload["snapshot_id"],
            snapshot_checksum=payload["snapshot_checksum"],
            snapshot_synthetic=payload["snapshot_synthetic"],
            policy_id=payload["policy_id"],
            model_id=payload["model_id"],
            verdict=payload["verdict"],
            detections=payload["detections"],
            matched_scope=payload["matched_scope"],
            reason_codes=tuple(payload["reason_codes"]),
        )
        for payload in case_payloads
    )
    counts = _verdict_counts(cases)
    payload: dict[str, Any] = {
        "schema_version": FREEZE_SCHEMA_VERSION,
        "artifact_kind": FREEZE_ARTIFACT_KIND,
        "evidence_mode": (
            EVIDENCE_OPERATIONAL
            if mode == "operational"
            else EVIDENCE_SYNTHETIC_FIXTURE
        ),
        "fixture_only": mode == "fixture",
        "labels_included": False,
        "label_claim": "none",
        "decision_mode": decision_mode,
        "generated_at": _iso_utc(freeze_time),
        "manifest_sha256": manifest.manifest_sha256,
        "manifest_bytes": manifest.manifest_bytes,
        "pinned_policy_id": manifest.policy_id,
        "policy": {
            "policy_id": policy.policy_id,
            "model_id": model_id,
            "low_threshold": policy.low_threshold,
            "high_threshold": policy.high_threshold,
            "model_artifact_sha256": model_artifact_sha256,
        },
        "snapshots": snapshots_payload,
        "case_count": len(case_payloads),
        "verdict_counts": counts,
        "cases": case_payloads,
    }
    payload["artifact_checksum"] = freeze_artifact_checksum(payload)
    return _parse_artifact(payload)


# ---------------------------------------------------------------------------
# Canonical bytes and checksum
# ---------------------------------------------------------------------------


def _canonical_artifact_bytes(payload: Mapping[str, Any]) -> bytes:
    body = {
        key: value
        for key, value in payload.items()
        if key != "artifact_checksum"
    }
    return json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def freeze_artifact_checksum(payload: Mapping[str, Any]) -> str:
    """Return the canonical ``sha256:<hex>`` content checksum."""

    try:
        encoded = _canonical_artifact_bytes(payload)
    except (TypeError, ValueError):
        raise FreezeError(
            "artifact_not_canonical",
            "the artifact cannot be represented as canonical finite JSON",
        ) from None
    return _CHECKSUM_PREFIX + hashlib.sha256(encoded).hexdigest()


def seal_freeze_artifact(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copy of ``payload`` with a fresh content checksum.

    This convenience does not validate the schema; :func:`load_frozen_artifact`
    always does.  It exists so callers can construct intentional test tampering
    and so artifact authors use one canonical checksum rule.
    """

    body = dict(payload)
    body.pop("artifact_checksum", None)
    body["artifact_checksum"] = freeze_artifact_checksum(body)
    return body


# ---------------------------------------------------------------------------
# Artifact verification
# ---------------------------------------------------------------------------


def _mapping_value(value: Any, *, where: str, fields: frozenset[str]) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise FreezeError("artifact_invalid_schema", f"{where} must be a JSON object")
    keys = set(value)
    missing = fields - keys
    if missing:
        raise FreezeError(
            "artifact_missing_field",
            f"{where} is missing required field {sorted(missing)[0]}",
        )
    unknown = keys - fields
    if unknown:
        raise FreezeError(
            "artifact_unknown_field",
            f"{where} contains an unknown field {sorted(unknown)[0]}",
        )
    return value


def _reject_json_constant(value: str) -> Any:
    raise ValueError(f"non-finite JSON constant {value!r} is not admissible")


def _artifact_timestamp(value: Any, *, field_name: str) -> datetime:
    return _parse_utc(
        value,
        field_name=field_name,
        reason="artifact_invalid_timestamp",
    )


def _parse_artifact(payload: Mapping[str, Any]) -> FrozenArtifact:
    raw_payload = dict(payload)
    view = dict(raw_payload)
    # Older sealed files have no timing field. Verify their original bytes.
    view.setdefault("decision_mode", "unrecorded")
    _mapping_value(view, where="artifact", fields=_TOP_LEVEL_FIELDS)

    checksum = _nonblank_string(
        view["artifact_checksum"],
        field_name="artifact_checksum",
        reason="artifact_invalid_checksum",
    )
    if _CHECKSUM_RE.fullmatch(checksum) is None:
        raise FreezeError(
            "artifact_invalid_checksum",
            "artifact_checksum must be sha256:<64 lowercase hex>",
        )
    expected = freeze_artifact_checksum(raw_payload)
    if not hmac.compare_digest(expected, checksum):
        raise FreezeError(
            "artifact_checksum_mismatch",
            "artifact content does not match its checksum; the file was modified or corrupted",
        )

    payload = view
    if payload["schema_version"] != FREEZE_SCHEMA_VERSION:
        raise FreezeError(
            "artifact_unsupported_schema", "the artifact schema version is not supported"
        )
    if payload["artifact_kind"] != FREEZE_ARTIFACT_KIND:
        raise FreezeError(
            "artifact_invalid_kind", "the artifact kind is not frozen_predictions"
        )
    decision_mode = payload["decision_mode"]
    if "decision_mode" in raw_payload and decision_mode not in DECISION_MODES:
        raise FreezeError(
            "artifact_invalid_decision_mode",
            "decision_mode must be prospective or historical_replay",
        )
    evidence_mode = payload["evidence_mode"]
    if evidence_mode not in (EVIDENCE_OPERATIONAL, EVIDENCE_SYNTHETIC_FIXTURE):
        raise FreezeError(
            "artifact_invalid_evidence_mode", "the evidence mode is not recognised"
        )
    fixture_only = _bool_value(
        payload["fixture_only"],
        field_name="fixture_only",
        reason="artifact_invalid_schema",
    )
    if evidence_mode == EVIDENCE_SYNTHETIC_FIXTURE and fixture_only is not True:
        raise FreezeError(
            "artifact_invalid_evidence_mode",
            "a synthetic_fixture artifact must be fixture_only",
        )
    if evidence_mode == EVIDENCE_OPERATIONAL and fixture_only is not False:
        raise FreezeError(
            "artifact_invalid_evidence_mode",
            "an operational artifact cannot be fixture_only",
        )
    if payload["labels_included"] is not False:
        raise FreezeError(
            "artifact_label_data_present", "frozen predictions must not contain labels"
        )
    if payload["label_claim"] != "none":
        raise FreezeError(
            "artifact_label_data_present", "frozen predictions make no label claim"
        )

    generated_at = _artifact_timestamp(
        payload["generated_at"], field_name="generated_at"
    )
    manifest_sha256 = _hex256(
        payload["manifest_sha256"],
        field_name="manifest_sha256",
        reason="artifact_invalid_schema",
    )
    manifest_bytes = _int_value(
        payload["manifest_bytes"],
        field_name="manifest_bytes",
        reason="artifact_invalid_schema",
    )
    pinned_policy_id = _safe_identifier(
        payload["pinned_policy_id"],
        field_name="pinned_policy_id",
        reason="artifact_invalid_schema",
    )

    policy_payload = _mapping_value(
        payload["policy"], where="policy", fields=_POLICY_FIELDS
    )
    policy_id = _safe_identifier(
        policy_payload["policy_id"],
        field_name="policy.policy_id",
        reason="artifact_invalid_schema",
    )
    model_id = None
    if policy_payload["model_id"] is not None:
        model_id = _safe_identifier(
            policy_payload["model_id"],
            field_name="policy.model_id",
            reason="artifact_invalid_schema",
        )
    low_threshold = _finite_or_none(
        policy_payload["low_threshold"],
        field_name="policy.low_threshold",
        reason="artifact_non_finite_field",
    )
    high_threshold = _finite_or_none(
        policy_payload["high_threshold"],
        field_name="policy.high_threshold",
        reason="artifact_non_finite_field",
    )
    model_artifact_sha256 = None
    if policy_payload["model_artifact_sha256"] is not None:
        model_artifact_sha256 = _hex256(
            policy_payload["model_artifact_sha256"],
            field_name="policy.model_artifact_sha256",
            reason="artifact_invalid_schema",
        )
    if model_id is None:
        if (
            low_threshold is not None
            or high_threshold is not None
            or model_artifact_sha256 is not None
        ):
            raise FreezeError(
                "artifact_inconsistent_policy",
                "a model-disabled policy cannot carry thresholds or a model identity",
            )
    else:
        if low_threshold is None or high_threshold is None:
            raise FreezeError(
                "artifact_inconsistent_policy",
                "a model policy must carry both frozen thresholds",
            )
        if model_artifact_sha256 is None:
            raise FreezeError(
                "artifact_inconsistent_policy",
                "a model policy must carry its artifact checksum",
            )
        if not 0.0 <= low_threshold < high_threshold <= 1.0:
            raise FreezeError(
                "artifact_invalid_thresholds",
                "model thresholds must satisfy 0 <= low < high <= 1",
            )

    snapshots_value = payload["snapshots"]
    if not isinstance(snapshots_value, list) or not snapshots_value:
        raise FreezeError(
            "artifact_invalid_schema", "snapshots must be a non-empty array"
        )
    snapshots: list[FrozenSnapshot] = []
    snapshots_by_id: dict[str, FrozenSnapshot] = {}
    for index, value in enumerate(snapshots_value):
        record = _mapping_value(
            value, where=f"snapshots[{index}]", fields=_SNAPSHOT_FIELDS
        )
        snapshot = FrozenSnapshot(
            snapshot_id=_snapshot_identifier(
                record["snapshot_id"],
                field_name="snapshots.snapshot_id",
                reason="artifact_invalid_schema",
            ),
            checksum=_hex256(
                record["checksum"],
                field_name="snapshots.checksum",
                reason="artifact_invalid_schema",
            ),
            synthetic=_bool_value(
                record["synthetic"],
                field_name="snapshots.synthetic",
                reason="artifact_invalid_schema",
            ),
            created_at=_artifact_timestamp(
                record["created_at"], field_name="snapshots.created_at"
            ),
            fixture_clock=(
                None
                if record["fixture_clock"] is None
                else _artifact_timestamp(
                    record["fixture_clock"], field_name="snapshots.fixture_clock"
                )
            ),
        )
        if snapshot.snapshot_id in snapshots_by_id:
            raise FreezeError(
                "artifact_duplicate_snapshot", "a snapshot id appears more than once"
            )
        snapshots_by_id[snapshot.snapshot_id] = snapshot
        snapshots.append(snapshot)

    cases_value = payload["cases"]
    if not isinstance(cases_value, list) or not cases_value:
        raise FreezeError(
            "artifact_invalid_schema", "cases must be a non-empty array"
        )
    cases: list[FrozenCase] = []
    case_ids: set[str] = set()
    for index, value in enumerate(cases_value):
        record = _mapping_value(
            value, where=f"cases[{index}]", fields=_CASE_FIELDS
        )
        case_id = _case_identifier(
            record["case_id"],
            field_name="cases.case_id",
            reason="artifact_invalid_schema",
        )
        if case_id in case_ids:
            raise FreezeError(
                "artifact_duplicate_case_id", "a case_id appears more than once"
            )
        case_ids.add(case_id)
        snapshot_id = _snapshot_identifier(
            record["snapshot_id"],
            field_name="cases.snapshot_id",
            reason="artifact_invalid_schema",
        )
        snapshot = snapshots_by_id.get(snapshot_id)
        if snapshot is None:
            raise FreezeError(
                "artifact_snapshot_missing",
                "a case names a snapshot absent from the artifact",
            )
        snapshot_checksum = _hex256(
            record["snapshot_checksum"],
            field_name="cases.snapshot_checksum",
            reason="artifact_invalid_schema",
        )
        if snapshot_checksum != snapshot.checksum:
            raise FreezeError(
                "artifact_snapshot_mismatch",
                "a case snapshot checksum disagrees with the snapshot record",
            )
        snapshot_synthetic = _bool_value(
            record["snapshot_synthetic"],
            field_name="cases.snapshot_synthetic",
            reason="artifact_invalid_schema",
        )
        if snapshot_synthetic is not snapshot.synthetic:
            raise FreezeError(
                "artifact_snapshot_mismatch",
                "a case snapshot origin disagrees with the snapshot record",
            )
        decision_at = _artifact_timestamp(
            record["decision_at"], field_name="cases.decision_at"
        )
        if snapshot.created_at > decision_at:
            raise FreezeError(
                "artifact_future_snapshot",
                "a case decides before its pinned generation was created",
            )
        case_policy_id = _safe_identifier(
            record["policy_id"],
            field_name="cases.policy_id",
            reason="artifact_invalid_schema",
        )
        if case_policy_id != policy_id:
            raise FreezeError(
                "artifact_policy_mismatch",
                "a case decision policy disagrees with the artifact policy",
            )
        case_model_id = None
        if record["model_id"] is not None:
            case_model_id = _safe_identifier(
                record["model_id"],
                field_name="cases.model_id",
                reason="artifact_invalid_schema",
            )
        if case_model_id != model_id:
            raise FreezeError(
                "artifact_model_mismatch",
                "a case model identity disagrees with the artifact policy",
            )
        verdict = record["verdict"]
        if verdict not in VERDICT_ORDER:
            raise FreezeError(
                "artifact_invalid_verdict", "a case carries an unknown verdict"
            )
        detections = _int_value(
            record["detections"],
            field_name="cases.detections",
            reason="artifact_non_finite_field",
        )
        matched_scope = record["matched_scope"]
        if matched_scope not in _MATCHED_SCOPES:
            raise FreezeError(
                "artifact_invalid_schema",
                "cases.matched_scope must be null, exact_url, domain or mixed",
            )
        reason_codes_value = record["reason_codes"]
        if not isinstance(reason_codes_value, list):
            raise FreezeError(
                "artifact_invalid_schema", "cases.reason_codes must be an array"
            )
        reason_codes: list[str] = []
        for code in reason_codes_value:
            if not isinstance(code, str) or _REASON_RE.fullmatch(code) is None:
                raise FreezeError(
                    "artifact_invalid_reason_code",
                    "a case carries an unusable reason code",
                )
            reason_codes.append(code)
        if len(set(reason_codes)) != len(reason_codes):
            raise FreezeError(
                "artifact_invalid_reason_code", "a case repeats a reason code"
            )
        split = record["split"]
        if split is not None and split not in SPLITS:
            raise FreezeError(
                "artifact_invalid_split", "a case carries an unknown split"
            )
        cases.append(
            FrozenCase(
                case_id=case_id,
                canonical_url_sha256=_hex256(
                    record["canonical_url_sha256"],
                    field_name="cases.canonical_url_sha256",
                    reason="artifact_invalid_schema",
                ),
                decision_at=decision_at,
                split=split,
                snapshot_id=snapshot_id,
                snapshot_checksum=snapshot_checksum,
                snapshot_synthetic=snapshot_synthetic,
                policy_id=case_policy_id,
                model_id=case_model_id,
                verdict=verdict,
                detections=detections,
                matched_scope=matched_scope,
                reason_codes=tuple(reason_codes),
            )
        )

    case_count = _int_value(
        payload["case_count"],
        field_name="case_count",
        reason="artifact_invalid_schema",
    )
    if case_count != len(cases):
        raise FreezeError(
            "artifact_case_count_mismatch",
            "case_count does not match the number of case records",
        )
    counts_value = payload["verdict_counts"]
    if not isinstance(counts_value, Mapping) or set(counts_value) != set(VERDICT_ORDER):
        raise FreezeError(
            "artifact_invalid_schema",
            "verdict_counts must contain every contract verdict",
        )
    counts = {
        verdict: _int_value(
            counts_value[verdict],
            field_name=f"verdict_counts.{verdict}",
            reason="artifact_invalid_schema",
        )
        for verdict in VERDICT_ORDER
    }
    if counts != _verdict_counts(cases):
        raise FreezeError(
            "artifact_verdict_counts_mismatch",
            "verdict_counts does not match the case records",
        )

    if evidence_mode == EVIDENCE_OPERATIONAL:
        if any(snapshot.synthetic for snapshot in snapshots) or any(
            case.snapshot_synthetic for case in cases
        ):
            raise FreezeError(
                "synthetic_operational_claim",
                "an operational artifact names a synthetic generation",
            )
        if any(snapshot.fixture_clock is not None for snapshot in snapshots):
            raise FreezeError(
                "fixture_snapshot_operational_claim",
                "an operational artifact names a fixture-clock generation",
            )

    return FrozenArtifact(
        schema_version=FREEZE_SCHEMA_VERSION,
        evidence_mode=evidence_mode,
        fixture_only=fixture_only,
        decision_mode=decision_mode,
        generated_at=generated_at,
        manifest_sha256=manifest_sha256,
        manifest_bytes=manifest_bytes,
        pinned_policy_id=pinned_policy_id,
        policy_id=policy_id,
        model_id=model_id,
        low_threshold=low_threshold,
        high_threshold=high_threshold,
        model_artifact_sha256=model_artifact_sha256,
        cases=tuple(cases),
        snapshots=tuple(snapshots),
        artifact_checksum=checksum,
        payload=raw_payload,
    )


def load_frozen_artifact_bytes(raw: bytes) -> FrozenArtifact:
    """Verify one frozen prediction artifact from its exact file bytes.

    Intake and any other caller that must bind a digest to the parsed content
    should read the bytes once and use this function, so the digest and the
    verified artifact describe the same input.
    """

    if len(raw) > _MAX_ARTIFACT_BYTES:
        raise FreezeError(
            "artifact_too_large", "the frozen prediction artifact exceeds the size limit"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise FreezeError(
            "artifact_invalid_encoding", "the frozen prediction artifact is not UTF-8"
        ) from None
    try:
        payload = json.loads(text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError):
        raise FreezeError(
            "artifact_invalid_json",
            "the frozen prediction artifact is not valid finite JSON",
        ) from None
    if not isinstance(payload, Mapping):
        raise FreezeError(
            "artifact_invalid_schema", "the frozen prediction artifact must be an object"
        )
    return _parse_artifact(payload)


def load_frozen_artifact(path: str | Path) -> FrozenArtifact:
    """Read and verify one frozen prediction artifact.

    A missing file, invalid JSON, non-finite number, unsupported schema, bad
    checksum or forbidden field raises :class:`FreezeError`.  Callers must stop
    before comparing anything when this fails.
    """

    artifact_path = Path(path)
    try:
        raw = artifact_path.read_bytes()
    except OSError:
        raise FreezeError(
            "artifact_unreadable", "the frozen prediction artifact could not be read"
        ) from None
    return load_frozen_artifact_bytes(raw)


# ---------------------------------------------------------------------------
# Same-case comparison
# ---------------------------------------------------------------------------


def _primary_scope(cases: Sequence[FrozenCase]) -> str:
    return "blind" if any(case.split == "blind" for case in cases) else "all_admitted"


def _action_for(verdict: str) -> str:
    return VERDICT_ACTION[verdict]


def _transition_payload(
    pairs: Sequence[tuple[str, str, str]],
    *,
    order: tuple[str, ...],
    from_key: str,
    to_key: str,
) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str], list[str]] = {}
    for case_id, before, after in pairs:
        if before != after:
            grouped.setdefault((before, after), []).append(case_id)
    return [
        {
            from_key: before,
            to_key: after,
            "count": len(case_ids),
            "case_ids": case_ids,
        }
        for (before, after), case_ids in sorted(
            grouped.items(),
            key=lambda item: (order.index(item[0][0]), order.index(item[0][1])),
        )
    ]


def _comparison_section(
    cases: Sequence[FrozenCaseComparison],
    *,
    scope: str,
) -> dict[str, Any]:
    candidate_counts = {verdict: 0 for verdict in VERDICT_ORDER}
    baseline_counts = {verdict: 0 for verdict in VERDICT_ORDER}
    candidate_actions = {action: 0 for action in BUYER_ACTIONS}
    baseline_actions = {action: 0 for action in BUYER_ACTIONS}
    for case in cases:
        candidate_counts[case.candidate_verdict] += 1
        baseline_counts[case.baseline_verdict] += 1
        candidate_actions[case.candidate_action] += 1
        baseline_actions[case.baseline_action] += 1
    verdict_pairs = [
        (case.case_id, case.baseline_verdict, case.candidate_verdict)
        for case in cases
    ]
    action_pairs = [
        (case.case_id, case.baseline_action, case.candidate_action)
        for case in cases
    ]
    changed_ids = [
        case.case_id
        for case in cases
        if case.candidate_verdict != case.baseline_verdict
    ]
    return {
        "scope": scope,
        "case_count": len(cases),
        "case_ids": [case.case_id for case in cases],
        "verdict_counts": {
            "candidate": candidate_counts,
            "baseline": baseline_counts,
        },
        "abstentions": {
            "candidate": candidate_counts["Unknown"],
            "baseline": baseline_counts["Unknown"],
        },
        "review_actions": {
            "candidate": candidate_counts["Suspicious"] + candidate_counts["Unknown"],
            "baseline": baseline_counts["Suspicious"] + baseline_counts["Unknown"],
        },
        "buyer_action_counts": {
            "candidate": candidate_actions,
            "baseline": baseline_actions,
        },
        "verdict_transitions": _transition_payload(
            verdict_pairs, order=VERDICT_ORDER, from_key="from_verdict", to_key="to_verdict"
        ),
        "buyer_action_transitions": _transition_payload(
            action_pairs, order=BUYER_ACTIONS, from_key="from_action", to_key="to_action"
        ),
        "changed_verdict_count": len(changed_ids),
        "unchanged_verdict_count": len(cases) - len(changed_ids),
        "changed_case_ids": changed_ids,
        "total_detections": {
            "candidate": sum(case.candidate_detections for case in cases),
            "baseline": sum(case.baseline_detections for case in cases),
        },
    }


def compare_frozen_artifacts(
    candidate: FrozenArtifact,
    baseline: FrozenArtifact,
) -> FreezeComparison:
    """Compare a candidate freeze with a feed-only baseline on the same cases.

    Both artifacts must already have passed :func:`load_frozen_artifact`.
    Missing, extra or duplicate case IDs are rejected rather than changing a
    denominator.  The baseline must be ``baseline-feed-only-v1`` with no model
    or thresholds.  Per-case canonical URL hash, decision instant, snapshot
    id/checksum/origin and split assignment must match.  The comparison keeps
    the primary-scope rule used by :mod:`evaluation.report`: ``blind`` when any
    blind case exists, otherwise ``all_admitted``; the two artifacts cannot use
    different scopes.  No label is available or inferred, so no quality claim is
    produced.
    """

    if not isinstance(candidate, FrozenArtifact) or not isinstance(
        baseline, FrozenArtifact
    ):
        raise TypeError("candidate and baseline must be FrozenArtifact values")

    candidate_by_id = {case.case_id: case for case in candidate.cases}
    baseline_by_id = {case.case_id: case for case in baseline.cases}
    if len(candidate_by_id) != len(candidate.cases):
        raise FreezeError(
            "duplicate_case_id", "the candidate artifact contains duplicate case IDs"
        )
    if len(baseline_by_id) != len(baseline.cases):
        raise FreezeError(
            "duplicate_case_id", "the baseline artifact contains duplicate case IDs"
        )
    if set(candidate_by_id) != set(baseline_by_id):
        only_candidate = set(candidate_by_id) - set(baseline_by_id)
        only_baseline = set(baseline_by_id) - set(candidate_by_id)
        raise FreezeError(
            "case_set_mismatch",
            "candidate and baseline must contain exactly the same case IDs "
            f"({len(only_candidate)} only in candidate, "
            f"{len(only_baseline)} only in baseline)",
        )

    if candidate.evidence_mode != baseline.evidence_mode:
        raise FreezeError(
            "evidence_mode_mismatch",
            "candidate and baseline artifacts use different snapshot origins",
        )
    if candidate.decision_mode != baseline.decision_mode:
        raise FreezeError(
            "decision_mode_mismatch",
            "candidate and baseline artifacts use different decision modes",
        )
    if candidate.fixture_only != baseline.fixture_only:
        raise FreezeError(
            "evidence_mode_mismatch",
            "candidate and baseline fixture flags disagree",
        )

    if (
        baseline.model_id is not None
        or baseline.low_threshold is not None
        or baseline.high_threshold is not None
    ):
        raise FreezeError(
            "baseline_not_feed_only",
            "the baseline artifact has a model or thresholds enabled",
        )
    if baseline.policy_id != BASELINE_POLICY_ID:
        raise FreezeError(
            "baseline_policy_mismatch",
            "the baseline artifact does not use the feed-only policy identity",
        )

    candidate_scope = _primary_scope(candidate.cases)
    baseline_scope = _primary_scope(baseline.cases)
    if candidate_scope != baseline_scope:
        raise FreezeError(
            "scope_mismatch",
            "candidate and baseline use different primary scopes; "
            "all-admitted counts are never compared with a smaller blind set",
        )

    for case_id in sorted(candidate_by_id):
        candidate_case = candidate_by_id[case_id]
        baseline_case = baseline_by_id[case_id]
        if candidate_case.decision_at != baseline_case.decision_at:
            raise FreezeError(
                "paired_context_mismatch",
                "candidate and baseline disagree on a case decision instant",
            )
        if (
            candidate_case.snapshot_id != baseline_case.snapshot_id
            or candidate_case.snapshot_checksum != baseline_case.snapshot_checksum
            or candidate_case.snapshot_synthetic != baseline_case.snapshot_synthetic
        ):
            raise FreezeError(
                "paired_context_mismatch",
                "candidate and baseline disagree on a case snapshot identity",
            )
        if (
            candidate_case.canonical_url_sha256
            != baseline_case.canonical_url_sha256
        ):
            raise FreezeError(
                "paired_url_mismatch",
                "candidate and baseline disagree on a case canonical URL identity",
            )
        if candidate_case.split != baseline_case.split:
            raise FreezeError(
                "paired_split_mismatch",
                "candidate and baseline disagree on a case split assignment",
            )

    cases = tuple(
        FrozenCaseComparison(
            case_id=case_id,
            split=candidate_by_id[case_id].split,
            decision_at=candidate_by_id[case_id].decision_at,
            snapshot_id=candidate_by_id[case_id].snapshot_id,
            candidate_verdict=candidate_by_id[case_id].verdict,
            baseline_verdict=baseline_by_id[case_id].verdict,
            candidate_action=_action_for(candidate_by_id[case_id].verdict),
            baseline_action=_action_for(baseline_by_id[case_id].verdict),
            candidate_detections=candidate_by_id[case_id].detections,
            baseline_detections=baseline_by_id[case_id].detections,
            candidate_reason_codes=candidate_by_id[case_id].reason_codes,
            baseline_reason_codes=baseline_by_id[case_id].reason_codes,
        )
        for case_id in sorted(candidate_by_id)
    )
    if candidate_scope == "blind":
        primary_cases = tuple(case for case in cases if case.split == "blind")
    else:
        primary_cases = cases
    if not primary_cases:
        raise FreezeError(
            "scope_mismatch", "the selected primary scope contains no cases"
        )

    decision_times = [case.decision_at for case in cases]
    return FreezeComparison(
        evidence_mode=candidate.evidence_mode,
        fixture_only=candidate.fixture_only,
        decision_mode=candidate.decision_mode,
        primary_scope=candidate_scope,
        case_count=len(cases),
        matched_case_ids=tuple(case.case_id for case in cases),
        candidate_artifact_checksum=candidate.artifact_checksum,
        baseline_artifact_checksum=baseline.artifact_checksum,
        candidate_policy_id=candidate.policy_id,
        baseline_policy_id=baseline.policy_id,
        candidate_model_id=candidate.model_id,
        baseline_model_id=baseline.model_id,
        candidate_snapshot_ids=tuple(
            sorted({case.snapshot_id for case in candidate.cases})
        ),
        baseline_snapshot_ids=tuple(
            sorted({case.snapshot_id for case in baseline.cases})
        ),
        decision_time_min=min(decision_times),
        decision_time_max=max(decision_times),
        primary=_comparison_section(primary_cases, scope=candidate_scope),
        all_admitted=_comparison_section(cases, scope="all_admitted"),
        cases=cases,
    )
