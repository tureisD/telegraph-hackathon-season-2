"""Pure decision policy for URL reputation.

The policy consumes one parsed URL, one pinned read-only snapshot, one frozen
policy and one timezone-aware decision instant.  It performs no network access,
starts no refresh, writes nothing and never mutates the snapshot.  Callers open
the snapshot and close it; this module only reads it.

Verdicts
--------
``Malicious``
    A fresh, scope-correct verified abuse entry matched.  Exact-URL entries
    apply only to the serialized URL.  Domain entries cover the domain itself
    and descendants on a label boundary.

``Safe``
    Only a released model with frozen thresholds can produce this verdict, and
    only when every required source is fresh and its score is strictly below
    the low threshold.  The feed-only baseline never emits ``Safe``.

``Suspicious``
    A released model score is at or above the high threshold.  This is not a
    confirmed abuse finding and never carries detections.

``Unknown``
    The default baseline outcome for a fresh miss, and the mandatory outcome
    when required evidence is stale or missing, the model abstains, the input
    is outside the model scope, or the score falls between the thresholds.

Reason codes
------------
The stable, low-cardinality codes are:

``fresh_abuse_match``
    At least one fresh source matched.
``exact_url_match`` / ``domain_match``
    Which match scopes fired.  A multi-source or multi-scope hit may carry
    both.
``no_fresh_match``
    No fresh source matched.
``required_evidence_stale_or_missing``
    At least one required source was stale or absent, so a favorable decision
    is impossible.
``model_below_low_threshold``
    The score was strictly below the low threshold (``Safe``).
``model_between_thresholds``
    The score was at or above the low threshold and below the high threshold
    (``Unknown``); this includes the low threshold itself.
``model_above_high_threshold``
    The score was at or above the high threshold (``Suspicious``).
``model_unavailable``
    No model was supplied, thresholds are not frozen, or the model could not
    return a usable probability in ``[0, 1]``.
``input_outside_model_scope``
    The model declined the input.
``ip_literal_outside_model_scope``
    The input host is an IP literal, which is outside model scope on a miss.

Codes are sorted and deduplicated.  They never contain a URL, hostname or feed
entry key.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from .feeds import ensure_aware_utc, isoformat_utc
from .store import EvidenceMatch, Snapshot
from .urls import ParsedURL

VERDICT_SAFE = "Safe"
VERDICT_SUSPICIOUS = "Suspicious"
VERDICT_MALICIOUS = "Malicious"
VERDICT_UNKNOWN = "Unknown"
VERDICTS = (VERDICT_SAFE, VERDICT_SUSPICIOUS, VERDICT_MALICIOUS, VERDICT_UNKNOWN)

SCOPE_EXACT_URL = "exact_url"
SCOPE_DOMAIN = "domain"
MATCHED_SCOPES = (SCOPE_EXACT_URL, SCOPE_DOMAIN)

REASON_FRESH_ABUSE_MATCH = "fresh_abuse_match"
REASON_EXACT_URL_MATCH = "exact_url_match"
REASON_DOMAIN_MATCH = "domain_match"
REASON_NO_FRESH_MATCH = "no_fresh_match"
REASON_REQUIRED_EVIDENCE_STALE_OR_MISSING = "required_evidence_stale_or_missing"
REASON_MODEL_BELOW_LOW_THRESHOLD = "model_below_low_threshold"
REASON_MODEL_BETWEEN_THRESHOLDS = "model_between_thresholds"
REASON_MODEL_ABOVE_HIGH_THRESHOLD = "model_above_high_threshold"
REASON_MODEL_UNAVAILABLE = "model_unavailable"
REASON_INPUT_OUTSIDE_MODEL_SCOPE = "input_outside_model_scope"
REASON_IP_LITERAL_OUTSIDE_MODEL_SCOPE = "ip_literal_outside_model_scope"

REASON_CODES = frozenset(
    {
        REASON_FRESH_ABUSE_MATCH,
        REASON_EXACT_URL_MATCH,
        REASON_DOMAIN_MATCH,
        REASON_NO_FRESH_MATCH,
        REASON_REQUIRED_EVIDENCE_STALE_OR_MISSING,
        REASON_MODEL_BELOW_LOW_THRESHOLD,
        REASON_MODEL_BETWEEN_THRESHOLDS,
        REASON_MODEL_ABOVE_HIGH_THRESHOLD,
        REASON_MODEL_UNAVAILABLE,
        REASON_INPUT_OUTSIDE_MODEL_SCOPE,
        REASON_IP_LITERAL_OUTSIDE_MODEL_SCOPE,
    }
)


@dataclass(frozen=True)
class Policy:
    """A frozen policy identity and optional model thresholds.

    The baseline defaults to no model thresholds and therefore can never emit
    ``Safe`` or ``Suspicious``.  Thresholds are either both absent or both
    present, with ``0 <= low < high <= 1``.
    """

    policy_id: str = "baseline-feed-only-v1"
    low_threshold: float | None = None
    high_threshold: float | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.policy_id, str) or self.policy_id.strip() == "":
            raise ValueError("policy_id must be a non-empty string")
        low = self.low_threshold
        high = self.high_threshold
        if (low is None) != (high is None):
            raise ValueError("low_threshold and high_threshold must both be present or both absent")
        if low is None or high is None:
            return
        for label, value in (("low_threshold", low), ("high_threshold", high)):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{label} must be a number")
            if not math.isfinite(value):
                raise ValueError(f"{label} must be finite")
        if not 0.0 <= float(low) < float(high) <= 1.0:
            raise ValueError("thresholds must satisfy 0 <= low < high <= 1")


DEFAULT_POLICY = Policy(policy_id="baseline-feed-only-v1")


class ModelScorer(Protocol):
    """A released model adapter with a frozen identity and input-scope gate."""

    model_id: str

    def score(self, parsed: ParsedURL) -> float | None: ...

    def accepts(self, parsed: ParsedURL) -> bool: ...


@dataclass(frozen=True)
class SourceMatch:
    """One distinct fresh source selected as a match.

    The feed entry key stays inside :func:`decide` and is deliberately absent
    from this value object so it cannot reach a request or readiness log.
    """

    source_id: str
    scope: str
    checked_at: datetime


@dataclass(frozen=True)
class Decision:
    """The internal decision record.

    ``detections`` counts distinct fresh matching source ids.  ``0`` is a valid
    value.  The public enum wire value is capped at 1,000 by the adapter.
    """

    verdict: str
    reason_codes: tuple[str, ...]
    matched_sources: tuple[SourceMatch, ...]
    matched_scope: str | None
    detections: int
    snapshot_id: str
    policy_id: str
    model_id: str | None
    decided_at: datetime
    source_check_times: tuple[tuple[str, str | None], ...]

    def to_record(self) -> dict[str, object]:
        """Return a JSON-safe internal record with no URL or entry key."""

        return {
            "verdict": self.verdict,
            "reason_codes": list(self.reason_codes),
            "matched_sources": [
                {
                    "source_id": match.source_id,
                    "scope": match.scope,
                    "checked_at": isoformat_utc(match.checked_at),
                }
                for match in self.matched_sources
            ],
            "matched_scope": self.matched_scope,
            "detections": int(self.detections),
            "snapshot_id": self.snapshot_id,
            "policy_id": self.policy_id,
            "model_id": self.model_id,
            "decided_at": isoformat_utc(self.decided_at),
            "source_check_times": [
                [source_id, checked_at]
                for source_id, checked_at in self.source_check_times
            ],
        }


def _scope_rank(match: EvidenceMatch) -> tuple[int, int]:
    """Rank exact matches above domains and deeper domains above shallower ones."""

    if match.scope == SCOPE_EXACT_URL:
        return (2, 0)
    key = getattr(match, "key", "")
    labels = key.rstrip(".").count(".") + 1 if isinstance(key, str) and key else 0
    return (1, labels)


def _select_matches(matches: tuple[EvidenceMatch, ...]) -> tuple[SourceMatch, ...]:
    """Deduplicate fresh matches by source, keeping the most specific one."""

    selected: dict[str, EvidenceMatch] = {}
    for match in matches:
        if match.scope not in MATCHED_SCOPES:
            continue
        current = selected.get(match.source_id)
        if current is None or _scope_rank(match) > _scope_rank(current):
            selected[match.source_id] = match
    return tuple(
        SourceMatch(
            source_id=source_id,
            scope=selected[source_id].scope,
            checked_at=selected[source_id].checked_at,
        )
        for source_id in sorted(selected)
    )


def _matched_scope(matches: tuple[SourceMatch, ...]) -> str | None:
    scopes = {match.scope for match in matches}
    if not scopes:
        return None
    if scopes == {SCOPE_EXACT_URL}:
        return SCOPE_EXACT_URL
    if scopes == {SCOPE_DOMAIN}:
        return SCOPE_DOMAIN
    return "mixed"


def _required_evidence_missing(records: object, at: datetime) -> bool:
    """True when no required source is usable, or any required source is stale."""

    required = [record for record in records if record.required]  # type: ignore[attr-defined]
    if not required:
        return True
    return any(record.status_at(at) != "fresh" for record in required)


def _source_check_times(records: object) -> tuple[tuple[str, str | None], ...]:
    by_id = {record.source_id: record for record in records}  # type: ignore[attr-defined]
    result: list[tuple[str, str | None]] = []
    for source_id in sorted(by_id):
        checked_at = by_id[source_id].checked_at
        result.append(
            (source_id, None if checked_at is None else isoformat_utc(checked_at))
        )
    return tuple(result)


def _model_id(model: ModelScorer | None) -> str | None:
    if model is None:
        return None
    value = getattr(model, "model_id", None)
    return value if isinstance(value, str) and value else None


def _model_verdict(
    *,
    parsed: ParsedURL,
    policy: Policy,
    model: ModelScorer,
) -> tuple[str, tuple[str, ...]]:
    """Score a miss.  Any abstention keeps the verdict ``Unknown``."""

    if parsed.is_ip_literal:
        return VERDICT_UNKNOWN, (REASON_IP_LITERAL_OUTSIDE_MODEL_SCOPE,)

    try:
        accepted = model.accepts(parsed)
    except Exception:
        return VERDICT_UNKNOWN, (REASON_MODEL_UNAVAILABLE,)
    if accepted is not True:
        return VERDICT_UNKNOWN, (REASON_INPUT_OUTSIDE_MODEL_SCOPE,)

    if policy.low_threshold is None or policy.high_threshold is None:
        return VERDICT_UNKNOWN, (REASON_MODEL_UNAVAILABLE,)

    try:
        raw_score = model.score(parsed)
    except Exception:
        return VERDICT_UNKNOWN, (REASON_MODEL_UNAVAILABLE,)
    if (
        isinstance(raw_score, bool)
        or not isinstance(raw_score, (int, float))
        or not math.isfinite(float(raw_score))
    ):
        return VERDICT_UNKNOWN, (REASON_MODEL_UNAVAILABLE,)

    score = float(raw_score)
    # A scorer adapter must return a probability-like value.  An out-of-range
    # score is a contract violation, not a near miss: abstain rather than map
    # -0.1 to ``Safe`` or 1.1 to ``Suspicious``.
    if not 0.0 <= score <= 1.0:
        return VERDICT_UNKNOWN, (REASON_MODEL_UNAVAILABLE,)

    low = float(policy.low_threshold)
    high = float(policy.high_threshold)
    if score < low:
        return VERDICT_SAFE, (REASON_MODEL_BELOW_LOW_THRESHOLD,)
    if score < high:
        # Includes the low threshold itself: at the boundary the policy
        # abstains rather than issuing a favorable decision.
        return VERDICT_UNKNOWN, (REASON_MODEL_BETWEEN_THRESHOLDS,)
    return VERDICT_SUSPICIOUS, (REASON_MODEL_ABOVE_HIGH_THRESHOLD,)


def decide(
    *,
    parsed: ParsedURL,
    snapshot: Snapshot,
    policy: Policy,
    at: datetime,
    model: ModelScorer | None = None,
) -> Decision:
    """Classify one parsed URL against one pinned snapshot.

    The function is pure with respect to its arguments: it reads the snapshot,
    never refreshes it and writes nothing.  ``at`` must be timezone-aware; it is
    normalized to UTC for the decision instant.
    """

    if not isinstance(parsed, ParsedURL):
        raise TypeError("parsed must be a ParsedURL")
    if not isinstance(policy, Policy):
        raise TypeError("policy must be a Policy")
    if model is not None and not hasattr(model, "score"):
        raise TypeError("model must provide score()")
    instant = ensure_aware_utc(at, field_name="at")

    records = snapshot.source_details()
    raw_matches = snapshot.lookup(parsed, instant)
    matched_sources = _select_matches(raw_matches)
    detections = len(matched_sources)
    matched_scope = _matched_scope(matched_sources)
    required_missing = _required_evidence_missing(records, instant)
    source_check_times = _source_check_times(records)

    if matched_sources:
        reasons = {REASON_FRESH_ABUSE_MATCH}
        scopes = {match.scope for match in matched_sources}
        if SCOPE_EXACT_URL in scopes:
            reasons.add(REASON_EXACT_URL_MATCH)
        if SCOPE_DOMAIN in scopes:
            reasons.add(REASON_DOMAIN_MATCH)
        verdict = VERDICT_MALICIOUS
    elif required_missing:
        # A fresh adverse hit above still wins; only a miss is forced to
        # abstain when a required source is stale or absent.
        verdict = VERDICT_UNKNOWN
        reasons = {
            REASON_NO_FRESH_MATCH,
            REASON_REQUIRED_EVIDENCE_STALE_OR_MISSING,
        }
    elif model is None:
        verdict = VERDICT_UNKNOWN
        reasons = {REASON_NO_FRESH_MATCH}
    else:
        verdict, model_reasons = _model_verdict(
            parsed=parsed,
            policy=policy,
            model=model,
        )
        reasons = {REASON_NO_FRESH_MATCH, *model_reasons}

    return Decision(
        verdict=verdict,
        reason_codes=tuple(sorted(reasons)),
        matched_sources=matched_sources,
        matched_scope=matched_scope,
        detections=detections,
        snapshot_id=snapshot.snapshot_id,
        policy_id=policy.policy_id,
        model_id=_model_id(model),
        decided_at=instant,
        source_check_times=source_check_times,
    )
