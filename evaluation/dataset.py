"""JSONL evaluation manifest: schema, loading, exclusions and pinned context.

The manifest is deliberately plain text so a restricted blind set can live
outside Git.  Every row is one JSON object; the optional run context
(``snapshot_id``, ``policy_id``, ``as_of``) is repeated on each row because
JSONL has no top-level object.  The loader requires either consistent row
values or explicit CLI overrides.

Invalid rows are never dropped silently.  A row that cannot be admitted is
recorded as an :class:`Exclusion` with a stable reason code, and duplicate
case IDs are a manifest-level error because there is no honest way to choose a
winner.

A duplicate is judged on the full *scored event*: canonical URL, label,
observation time, decision instant, pinned snapshot and decision-policy
identity.  Split, campaign and group assignments are validated on every
eligible row before any representative is selected.  Two otherwise identical
aliases may collapse only after they agree on the split; a cross-split
duplicate is a named error.  Distinct dated decisions remain separate cases.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Literal, Mapping
from urllib.parse import urlsplit

from threat_provider.urls import URLInputError, parse_url

from . import DatasetError
from .splits import (
    SCORED_EVENT_KEY_DESCRIPTION,
    SCORED_EVENT_KEY_FIELDS,
    SPLIT_ORDER,
    ChronologyViolation,
    CrossSplitDuplicate,
    CrossSplitDuplicateError,
    LeakageReport,
    ScoredEventKey,
    SplitChronologyError,
    SplitLeakageError,
    find_chronology_violations,
    find_cross_split_duplicates,
    find_leakage,
    scored_event_key,
)

LABELS: tuple[str, ...] = ("dangerous", "benign", "ambiguous")
SPLITS: tuple[str, ...] = ("train", "validation", "blind")
VERDICTS: tuple[str, ...] = ("Safe", "Suspicious", "Malicious", "Unknown")

REQUIRED_FIELDS: tuple[str, ...] = (
    "case_id",
    "url",
    "label",
    "observation_time",
    "label_time",
    "provenance",
    "reviewer",
    "campaign",
    "group",
    "split",
    "expected_verdict",
)

CONTEXT_FIELDS: tuple[str, ...] = ("snapshot_id", "policy_id", "as_of")

ExactDuplicatePolicy = Literal["collapse", "keep", "error"]
EXACT_DUPLICATE_POLICIES: tuple[str, ...] = ("collapse", "keep", "error")

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_WHITESPACE_RE = re.compile(r"\s")


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class CaseValidationError(DatasetError):
    """One row failed schema validation.  Always names the case and field."""

    def __init__(
        self,
        *,
        case_id: str | None,
        field: str | None,
        reason: str,
        message: str,
        line_number: int | None = None,
    ) -> None:
        self.case_id = case_id
        self.field = field
        self.reason = reason
        self.detail = message
        self.line_number = line_number
        location = f"case {case_id!r}" if case_id is not None else "case <unknown>"
        field_text = f" field {field!r}" if field is not None else ""
        line_text = f" (line {line_number})" if line_number is not None else ""
        super().__init__(f"{location}{field_text}: {message}{line_text}")


class DuplicateCaseIDError(DatasetError):
    """The same ``case_id`` occurs more than once; this is never collapseable."""

    def __init__(self, case_id: str, line_numbers: tuple[int, ...]) -> None:
        self.case_id = case_id
        self.line_numbers = line_numbers
        super().__init__(
            f"duplicate case_id {case_id!r} on lines "
            + ", ".join(str(number) for number in line_numbers)
        )


class ExactDuplicateError(DatasetError):
    """The manifest contains exact duplicates while policy is ``error``."""

    def __init__(self, groups: tuple["ExactDuplicateGroup", ...]) -> None:
        self.groups = groups
        super().__init__(
            "exact duplicate scored events detected: "
            + "; ".join(
                f"{', '.join(group.case_ids)} share "
                + SCORED_EVENT_KEY_DESCRIPTION
                for group in groups
            )
        )


class ConflictingLabelError(DatasetError):
    """The same canonical URL carries more than one label.

    A fixture-oracle manifest must not hide an aliased or contradictory label
    behind different supplied URL text.  Empirical scoring can report a
    temporal label change explicitly, but two labels for one URL at the same
    observation instant are never admissible.
    """

    def __init__(self, groups: tuple["ConflictingLabelGroup", ...]) -> None:
        self.groups = groups
        super().__init__(
            "conflicting labels for the same canonical URL: "
            + "; ".join(
                f"{', '.join(group.case_ids)} have labels "
                f"{', '.join(group.labels)}"
                for group in groups
            )
        )


class ContextConsistencyError(DatasetError):
    """Pinned run context is missing, malformed or inconsistent."""

    def __init__(
        self,
        *,
        field: str,
        reason: str,
        message: str,
        case_ids: tuple[str, ...] = (),
        values: tuple[str, ...] = (),
    ) -> None:
        self.field = field
        self.reason = reason
        self.detail = message
        self.case_ids = case_ids
        self.values = values
        super().__init__(f"run context field {field!r}: {message}")


class NoAdmissibleCasesError(DatasetError):
    """No row survived validation; there is nothing to score."""

    def __init__(self, original_rows: int, reasons: Mapping[str, int]) -> None:
        self.original_rows = original_rows
        self.reasons = dict(reasons)
        detail = ", ".join(f"{key}={value}" for key, value in sorted(self.reasons.items()))
        super().__init__(
            f"no admissible cases after validating {original_rows} row(s); "
            f"exclusions: {detail or 'none'}"
        )


# ---------------------------------------------------------------------------
# Values
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Case:
    """One admitted or candidate evaluation case."""

    case_id: str
    url: str
    label: str
    observation_time: datetime
    label_time: datetime
    provenance: str
    reviewer: str
    campaign: str
    group: str
    split: str
    expected_verdict: str
    snapshot_id: str | None = None
    policy_id: str | None = None
    as_of: datetime | None = None
    notes: str | None = None
    language: str | None = None
    merchant_type: str | None = None
    line_number: int = 0
    #: WHATWG-serialized exact-match key from ``threat_provider.urls.parse_url``.
    canonical_url: str = ""
    #: Lowercase ASCII hostname from the serving parser.
    hostname: str = ""
    #: The group string the manifest supplied, retained for mismatch auditing.
    declared_group: str | None = None
    #: Empirical-only per-case frozen decision instant.
    decision_at: datetime | None = None
    #: Empirical-only optional frozen decision-policy identity.
    decision_policy_id: str | None = None

    @property
    def group_matches_declared(self) -> bool:
        return self.declared_group is None or self.declared_group == self.group

    @property
    def label_after_decision(self) -> bool:
        return self.decision_at is not None and self.label_time > self.decision_at

    @property
    def scored_event_key(self) -> ScoredEventKey:
        """Stable identity of the decision this row records.

        Consumers that need deduplication metadata should use this key instead
        of reconstructing a subset of the fields.  It includes the frozen
        decision context, so two dated decisions never collapse into one.
        """

        return scored_event_key(self)


@dataclass(frozen=True)
class Exclusion:
    """A row that was not admitted, with a stable reason code."""

    line_number: int
    case_id: str | None
    field: str | None
    reason: str
    category: Literal["invalid", "future", "blank"]
    message: str


@dataclass(frozen=True)
class ExactDuplicateGroup:
    """Rows sharing one scored event and one split.

    ``case_ids`` and ``line_numbers`` are sorted so the accounting does not
    depend on row order.  ``kept_case_id`` is the lexicographically smallest
    case id among the aliases, which makes collapse deterministic too.
    ``campaigns`` retains every assignment the group carried even though one
    representative is admitted.
    """

    url: str
    label: str
    observation_time: str
    case_ids: tuple[str, ...]
    line_numbers: tuple[int, ...]
    kept_case_id: str
    group: str = ""
    split: str | None = None
    campaigns: tuple[str, ...] = ()
    decision_at: str | None = None
    snapshot_id: str | None = None
    policy_id: str | None = None


@dataclass(frozen=True)
class ConflictingLabelGroup:
    """One canonical URL observed with more than one label."""

    canonical_url: str
    group: str
    labels: tuple[str, ...]
    case_ids: tuple[str, ...]
    observation_times: tuple[str, ...]
    contradictory: bool


@dataclass(frozen=True)
class RunContext:
    snapshot_id: str
    policy_id: str
    as_of: datetime
    #: Per-field provenance: ``rows`` or ``cli_override``.
    source: Mapping[str, str]


@dataclass(frozen=True)
class ContextOverrides:
    """CLI-provided pinned context.  ``None`` means "read it from the rows"."""

    snapshot_id: str | None = None
    policy_id: str | None = None
    as_of: str | datetime | None = None


@dataclass(frozen=True)
class LoadResult:
    cases: tuple[Case, ...]
    exclusions: tuple[Exclusion, ...]
    exact_duplicates: tuple[ExactDuplicateGroup, ...]
    conflicting_labels: tuple[ConflictingLabelGroup, ...]
    original_row_count: int
    exact_duplicate_policy: str
    context: RunContext
    leakage: LeakageReport
    chronology_violations: tuple[ChronologyViolation, ...]
    manifest_sha256: str
    manifest_bytes: int
    manifest_path: str

    @property
    def admitted_count(self) -> int:
        return len(self.cases)

    @property
    def collapsed_count(self) -> int:
        if self.exact_duplicate_policy != "collapse":
            return 0
        return sum(len(group.case_ids) - 1 for group in self.exact_duplicates)

    @property
    def excluded_count(self) -> int:
        return len(self.exclusions)

    @property
    def exclusion_reason_counts(self) -> dict[str, int]:
        counts = Counter(exclusion.reason for exclusion in self.exclusions)
        return dict(sorted(counts.items()))

    @property
    def exclusion_category_counts(self) -> dict[str, int]:
        counts = Counter(exclusion.category for exclusion in self.exclusions)
        return dict(sorted(counts.items()))

    @property
    def reconciles(self) -> bool:
        return (
            self.admitted_count + self.excluded_count + self.collapsed_count
            == self.original_row_count
        )


@dataclass(frozen=True)
class EmpiricalLoadResult:
    """An empirical manifest with a frozen decision instant per case.

    There is no run-wide ``as_of``: labels may arrive after the decision, and
    the decision evidence is pinned by each row's ``snapshot_id``.
    """

    cases: tuple[Case, ...]
    exclusions: tuple[Exclusion, ...]
    exact_duplicates: tuple[ExactDuplicateGroup, ...]
    conflicting_labels: tuple[ConflictingLabelGroup, ...]
    original_row_count: int
    exact_duplicate_policy: str
    snapshot_ids: tuple[str, ...]
    decision_policy_ids: tuple[str, ...]
    decision_times: tuple[datetime, ...]
    label_after_decision_count: int
    label_not_after_decision_count: int
    leakage: LeakageReport
    chronology_violations: tuple[ChronologyViolation, ...]
    manifest_sha256: str
    manifest_bytes: int
    manifest_path: str

    @property
    def admitted_count(self) -> int:
        return len(self.cases)

    @property
    def collapsed_count(self) -> int:
        if self.exact_duplicate_policy != "collapse":
            return 0
        return sum(len(group.case_ids) - 1 for group in self.exact_duplicates)

    @property
    def excluded_count(self) -> int:
        return len(self.exclusions)

    @property
    def exclusion_reason_counts(self) -> dict[str, int]:
        counts = Counter(exclusion.reason for exclusion in self.exclusions)
        return dict(sorted(counts.items()))

    @property
    def exclusion_category_counts(self) -> dict[str, int]:
        counts = Counter(exclusion.category for exclusion in self.exclusions)
        return dict(sorted(counts.items()))

    @property
    def reconciles(self) -> bool:
        return (
            self.admitted_count + self.excluded_count + self.collapsed_count
            == self.original_row_count
        )

    @property
    def decision_time_min(self) -> datetime | None:
        return min(self.decision_times) if self.decision_times else None

    @property
    def decision_time_max(self) -> datetime | None:
        return max(self.decision_times) if self.decision_times else None


# ---------------------------------------------------------------------------
# Primitive validation
# ---------------------------------------------------------------------------


def parse_utc_timestamp(
    value: Any,
    *,
    field: str,
    case_id: str | None,
    line_number: int | None = None,
) -> datetime:
    """Parse an ISO-8601 UTC timestamp (``Z`` or ``+00:00`` only)."""

    if not isinstance(value, str):
        raise CaseValidationError(
            case_id=case_id,
            field=field,
            reason="wrong_type",
            message=f"expected an ISO-8601 string, got {type(value).__name__}",
            line_number=line_number,
        )
    if not value.strip():
        raise CaseValidationError(
            case_id=case_id,
            field=field,
            reason="blank_field",
            message="timestamp is blank",
            line_number=line_number,
        )
    text = value.strip()
    parse_text = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(parse_text)
    except ValueError:
        raise CaseValidationError(
            case_id=case_id,
            field=field,
            reason="malformed_timestamp",
            message="timestamp is not valid ISO-8601",
            line_number=line_number,
        ) from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise CaseValidationError(
            case_id=case_id,
            field=field,
            reason="non_utc_timestamp",
            message="timestamp must carry Z or +00:00, not a naive local time",
            line_number=line_number,
        )
    if parsed.utcoffset() != timedelta(0):
        raise CaseValidationError(
            case_id=case_id,
            field=field,
            reason="non_utc_timestamp",
            message=f"timestamp must be UTC, got offset {parsed.utcoffset()}",
            line_number=line_number,
        )
    return parsed.astimezone(timezone.utc)


def parse_utc_for_context(value: Any, *, field: str = "as_of") -> datetime:
    """Parse context timestamps, reporting them as pinned-context errors."""

    try:
        return parse_utc_timestamp(value, field=field, case_id="<run-context>")
    except CaseValidationError as exc:
        raise ContextConsistencyError(
            field=field,
            reason=exc.reason,
            message=exc.detail,
        ) from None


def _required_string(
    record: Mapping[str, Any],
    field: str,
    *,
    case_id: str | None,
    line_number: int | None,
) -> str:
    if field not in record:
        raise CaseValidationError(
            case_id=case_id,
            field=field,
            reason="missing_field",
            message="required field is missing",
            line_number=line_number,
        )
    value = record[field]
    if not isinstance(value, str):
        raise CaseValidationError(
            case_id=case_id,
            field=field,
            reason="wrong_type",
            message=f"expected str, got {type(value).__name__}",
            line_number=line_number,
        )
    if not value.strip():
        raise CaseValidationError(
            case_id=case_id,
            field=field,
            reason="blank_field",
            message="required string is blank",
            line_number=line_number,
        )
    return value


def _optional_string(
    record: Mapping[str, Any],
    field: str,
    *,
    case_id: str,
    line_number: int | None,
) -> str | None:
    if field not in record or record[field] is None:
        return None
    value = record[field]
    if not isinstance(value, str):
        raise CaseValidationError(
            case_id=case_id,
            field=field,
            reason="wrong_type",
            message=f"expected str or null, got {type(value).__name__}",
            line_number=line_number,
        )
    return value


def validate_case_url(url: str, *, require_reserved_test_domains: bool = False) -> None:
    """Apply a local sanity check plus an optional reserved ``.test`` guard.

    Manifest admission uses the serving parser directly
    (``threat_provider.urls.parse_url``) so canonical keys and tenant groups
    match serving.  This helper remains for callers that only need a cheap
    shape check before parsing.
    """

    if _CONTROL_RE.search(url) or _WHITESPACE_RE.search(url):
        raise ValueError("URL contains whitespace or control characters")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise ValueError(f"URL is not parseable: {exc}") from None
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("URL must be absolute HTTP(S)")
    if not parts.netloc or parts.hostname is None:
        raise ValueError("URL must include a hostname")
    if parts.username is not None or parts.password is not None:
        raise ValueError("URL must not embed credentials")
    hostname = parts.hostname.rstrip(".").lower()
    if require_reserved_test_domains:
        if hostname != "test" and not hostname.endswith(".test"):
            raise ValueError("toy fixtures must use reserved .test domains only")


def parse_case(
    record: Mapping[str, Any],
    *,
    line_number: int | None = None,
    require_reserved_test_domains: bool = False,
) -> Case:
    """Validate one JSON object and return a typed :class:`Case`.

    The first failure raises :class:`CaseValidationError` naming the case and
    field.  The loader converts that into an exclusion; callers that want a
    strict one-row check can call this directly.
    """

    if not isinstance(record, Mapping):
        raise CaseValidationError(
            case_id=None,
            field=None,
            reason="not_object",
            message=f"expected a JSON object, got {type(record).__name__}",
            line_number=line_number,
        )

    raw_id = record.get("case_id")
    case_id: str | None = raw_id if isinstance(raw_id, str) and raw_id.strip() else None
    case_id = _required_string(
        record, "case_id", case_id=case_id, line_number=line_number
    )

    url = _required_string(record, "url", case_id=case_id, line_number=line_number)
    label = _required_string(record, "label", case_id=case_id, line_number=line_number)
    if label not in LABELS:
        raise CaseValidationError(
            case_id=case_id,
            field="label",
            reason="unknown_label",
            message=f"expected one of {', '.join(LABELS)}; got {label!r}",
            line_number=line_number,
        )

    split = _required_string(record, "split", case_id=case_id, line_number=line_number)
    if split not in SPLITS:
        raise CaseValidationError(
            case_id=case_id,
            field="split",
            reason="unknown_split",
            message=f"expected one of {', '.join(SPLITS)}; got {split!r}",
            line_number=line_number,
        )

    verdict = _required_string(
        record, "expected_verdict", case_id=case_id, line_number=line_number
    )
    if verdict not in VERDICTS:
        raise CaseValidationError(
            case_id=case_id,
            field="expected_verdict",
            reason="unknown_verdict",
            message=f"expected one of {', '.join(VERDICTS)}; got {verdict!r}",
            line_number=line_number,
        )

    observation_time = parse_utc_timestamp(
        record.get("observation_time"),
        field="observation_time",
        case_id=case_id,
        line_number=line_number,
    )
    label_time = parse_utc_timestamp(
        record.get("label_time"),
        field="label_time",
        case_id=case_id,
        line_number=line_number,
    )
    if label_time < observation_time:
        raise CaseValidationError(
            case_id=case_id,
            field="label_time",
            reason="label_before_observation",
            message="label_time must not be earlier than observation_time",
            line_number=line_number,
        )

    provenance = _required_string(
        record, "provenance", case_id=case_id, line_number=line_number
    )
    reviewer = _required_string(
        record, "reviewer", case_id=case_id, line_number=line_number
    )
    campaign = _required_string(
        record, "campaign", case_id=case_id, line_number=line_number
    )
    group = _required_string(record, "group", case_id=case_id, line_number=line_number)

    try:
        parsed = parse_url(url)
    except URLInputError as exc:
        raise CaseValidationError(
            case_id=case_id,
            field="url",
            reason="invalid_url",
            message=f"serving parser rejected the URL ({exc.reason})",
            line_number=line_number,
        ) from None
    if require_reserved_test_domains:
        if parsed.hostname != "test" and not parsed.hostname.endswith(".test"):
            raise CaseValidationError(
                case_id=case_id,
                field="url",
                reason="invalid_url",
                message="toy fixtures must use reserved .test domains only",
                line_number=line_number,
            )

    # The manifest's ``group`` is only a declaration.  Canonical grouping is
    # derived from the same parser that serving uses; a mismatch is reported
    # as an exclusion by the loaders rather than trusted.
    # The parser's documented conservative fallback for a host that is itself
    # a public suffix or a reserved/no-PSL host: never merge unrelated hosts.
    # IP literals use the literal hostname as well.
    canonical_group = parsed.tenant_group or parsed.hostname

    snapshot_id = _optional_string(
        record, "snapshot_id", case_id=case_id, line_number=line_number
    )
    policy_id = _optional_string(
        record, "policy_id", case_id=case_id, line_number=line_number
    )
    decision_policy_id = _optional_string(
        record, "decision_policy_id", case_id=case_id, line_number=line_number
    )
    if snapshot_id is not None and not snapshot_id.strip():
        raise CaseValidationError(
            case_id=case_id,
            field="snapshot_id",
            reason="blank_field",
            message="snapshot_id is blank",
            line_number=line_number,
        )
    if policy_id is not None and not policy_id.strip():
        raise CaseValidationError(
            case_id=case_id,
            field="policy_id",
            reason="blank_field",
            message="policy_id is blank",
            line_number=line_number,
        )
    if decision_policy_id is not None and not decision_policy_id.strip():
        raise CaseValidationError(
            case_id=case_id,
            field="decision_policy_id",
            reason="blank_field",
            message="decision_policy_id is blank",
            line_number=line_number,
        )
    as_of = None
    if record.get("as_of") is not None:
        as_of = parse_utc_timestamp(
            record["as_of"],
            field="as_of",
            case_id=case_id,
            line_number=line_number,
        )
    decision_at = None
    if record.get("decision_at") is not None:
        decision_at = parse_utc_timestamp(
            record["decision_at"],
            field="decision_at",
            case_id=case_id,
            line_number=line_number,
        )

    return Case(
        case_id=case_id,
        url=url,
        label=label,
        observation_time=observation_time,
        label_time=label_time,
        provenance=provenance,
        reviewer=reviewer,
        campaign=campaign,
        group=canonical_group,
        split=split,
        expected_verdict=verdict,
        snapshot_id=snapshot_id,
        policy_id=policy_id,
        as_of=as_of,
        notes=_optional_string(
            record, "notes", case_id=case_id, line_number=line_number
        ),
        language=_optional_string(
            record, "language", case_id=case_id, line_number=line_number
        ),
        merchant_type=_optional_string(
            record, "merchant_type", case_id=case_id, line_number=line_number
        ),
        line_number=line_number or 0,
        canonical_url=parsed.url,
        hostname=parsed.hostname,
        declared_group=group,
        decision_at=decision_at,
        decision_policy_id=decision_policy_id,
    )


# ---------------------------------------------------------------------------
# Context and duplicate handling
# ---------------------------------------------------------------------------


def _context_value(
    cases: Iterable[Case], field: str
) -> Any:
    values: list[Any] = []
    missing: list[str] = []
    for case in cases:
        value = getattr(case, field)
        if value is None:
            missing.append(case.case_id)
        else:
            values.append(value)
    if missing:
        raise ContextConsistencyError(
            field=field,
            reason="missing",
            message=(
                "every row must carry this value unless the CLI overrides it; "
                f"missing for {', '.join(sorted(missing))}"
            ),
            case_ids=tuple(sorted(missing)),
        )
    distinct: list[Any] = []
    for value in values:
        if value not in distinct:
            distinct.append(value)
    if len(distinct) != 1:
        rendered = tuple(
            value.isoformat() if isinstance(value, datetime) else str(value)
            for value in distinct
        )
        raise ContextConsistencyError(
            field=field,
            reason="inconsistent",
            message=(
                "rows disagree: "
                + ", ".join(repr(value) for value in rendered)
                + "; pass a CLI override to pin the run context"
            ),
            case_ids=tuple(sorted(case.case_id for case in cases)),
            values=rendered,
        )
    return distinct[0]


def _resolve_context(
    cases: list[Case], overrides: ContextOverrides | None
) -> RunContext:
    overrides = overrides or ContextOverrides()
    source: dict[str, str] = {}

    def resolve(field: str) -> Any:
        override = getattr(overrides, field)
        if override is not None:
            source[field] = "cli_override"
            return override
        source[field] = "rows"
        return _context_value(cases, field)

    snapshot_id = resolve("snapshot_id")
    policy_id = resolve("policy_id")
    as_of = resolve("as_of")

    if not isinstance(snapshot_id, str) or not snapshot_id.strip():
        raise ContextConsistencyError(
            field="snapshot_id",
            reason="blank_field",
            message="snapshot_id must be a non-blank string",
        )
    if not isinstance(policy_id, str) or not policy_id.strip():
        raise ContextConsistencyError(
            field="policy_id",
            reason="blank_field",
            message="policy_id must be a non-blank string",
        )
    if not isinstance(as_of, datetime):
        as_of = parse_utc_for_context(as_of)

    return RunContext(
        snapshot_id=snapshot_id,
        policy_id=policy_id,
        as_of=as_of,
        source=source,
    )


def _exact_duplicate_groups(
    cases: list[Case],
) -> tuple[ExactDuplicateGroup, ...]:
    """Group eligible rows by their complete scored event.

    The key includes the canonical URL produced by the serving parser and the
    frozen decision context (``decision_at``, ``snapshot_id`` and policy
    identity).  Aliases that merely spell the URL differently still collapse;
    two dated decisions on the same URL do not.
    """

    by_key: dict[ScoredEventKey, list[Case]] = {}
    for case in cases:
        by_key.setdefault(case.scored_event_key, []).append(case)

    groups: list[ExactDuplicateGroup] = []
    for key, members in by_key.items():
        if len(members) < 2:
            continue
        splits = {member.split for member in members}
        if len(splits) > 1:
            # Callers validate cross-split duplicates before grouping.  Keep a
            # defensive error so a future caller cannot reintroduce the silent
            # first-row choice.
            raise CrossSplitDuplicateError(
                (
                    CrossSplitDuplicate(
                        event=key,
                        splits=tuple(
                            name
                            for name in SPLIT_ORDER
                            if name in splits
                        ),
                        case_ids=tuple(
                            sorted(member.case_id for member in members)
                        ),
                    ),
                )
            )
        kept = min(members, key=lambda member: (member.case_id, member.line_number))
        groups.append(
            ExactDuplicateGroup(
                url=key.canonical_url,
                label=key.label,
                observation_time=key.observation_time,
                case_ids=tuple(sorted(member.case_id for member in members)),
                line_numbers=tuple(sorted(member.line_number for member in members)),
                kept_case_id=kept.case_id,
                group=kept.group,
                split=kept.split,
                campaigns=tuple(sorted({member.campaign for member in members})),
                decision_at=key.decision_at,
                snapshot_id=key.snapshot_id,
                policy_id=key.policy_id,
            )
        )
    return tuple(
        sorted(
            groups,
            key=lambda group: (
                group.observation_time,
                group.url,
                group.label,
                group.line_numbers,
            ),
        )
    )


def _conflicting_label_groups(
    cases: list[Case],
) -> tuple[ConflictingLabelGroup, ...]:
    """Find canonical URLs whose labels disagree.

    ``contradictory`` is true when the conflicting labels share the exact same
    observation instant.  Different observation instants can describe a real
    temporal change; the empirical loader reports those explicitly.
    """

    by_url: dict[str, list[Case]] = {}
    for case in cases:
        by_url.setdefault(case.canonical_url, []).append(case)

    groups: list[ConflictingLabelGroup] = []
    for canonical_url in sorted(by_url):
        members = by_url[canonical_url]
        labels = tuple(sorted({member.label for member in members}))
        if len(labels) < 2:
            continue
        observations = tuple(
            sorted({member.observation_time.isoformat() for member in members})
        )
        groups.append(
            ConflictingLabelGroup(
                canonical_url=canonical_url,
                group=members[0].group,
                labels=labels,
                case_ids=tuple(sorted(member.case_id for member in members)),
                observation_times=observations,
                contradictory=len(observations) == 1,
            )
        )
    return tuple(groups)


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def _validate_duplicate_policy(exact_duplicate_policy: str) -> None:
    if exact_duplicate_policy not in EXACT_DUPLICATE_POLICIES:
        raise DatasetError(
            f"unknown exact-duplicate policy {exact_duplicate_policy!r}; "
            f"expected one of {', '.join(EXACT_DUPLICATE_POLICIES)}"
        )


def _read_manifest(
    path: str | Path,
) -> tuple[Path, bytes, str, int, list[str]]:
    manifest_path = Path(path)
    raw = manifest_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DatasetError(f"manifest is not valid UTF-8: {exc}") from None

    lines = text.splitlines()
    # A conventional final newline is not a row.  Interior blank lines still
    # count and are reported as exclusions rather than silently skipped.
    while lines and not lines[-1].strip():
        lines.pop()
    return manifest_path, raw, digest, len(lines), lines


def _parse_rows(
    lines: list[str],
    *,
    require_reserved_test_domains: bool,
) -> tuple[list[Case], list[Exclusion]]:
    exclusions: list[Exclusion] = []
    parsed_cases: list[Case] = []

    for index, line in enumerate(lines, start=1):
        if not line.strip():
            exclusions.append(
                Exclusion(
                    line_number=index,
                    case_id=None,
                    field=None,
                    reason="blank_line",
                    category="blank",
                    message="blank line is not a manifest row",
                )
            )
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            exclusions.append(
                Exclusion(
                    line_number=index,
                    case_id=None,
                    field=None,
                    reason="invalid_json",
                    category="invalid",
                    message=f"invalid JSON: {exc.msg} at column {exc.colno}",
                )
            )
            continue
        if not isinstance(record, dict):
            exclusions.append(
                Exclusion(
                    line_number=index,
                    case_id=None,
                    field=None,
                    reason="not_object",
                    category="invalid",
                    message=f"expected a JSON object, got {type(record).__name__}",
                )
            )
            continue
        try:
            parsed_cases.append(
                parse_case(
                    record,
                    line_number=index,
                    require_reserved_test_domains=require_reserved_test_domains,
                )
            )
        except CaseValidationError as exc:
            exclusions.append(
                Exclusion(
                    line_number=index,
                    case_id=exc.case_id,
                    field=exc.field,
                    reason=exc.reason,
                    category="invalid",
                    message=exc.detail,
                )
            )
    return parsed_cases, exclusions


def _check_duplicate_case_ids(cases: list[Case]) -> None:
    by_case_id: dict[str, list[int]] = {}
    for case in cases:
        by_case_id.setdefault(case.case_id, []).append(case.line_number)
    duplicates = {
        case_id: tuple(numbers)
        for case_id, numbers in by_case_id.items()
        if len(numbers) > 1
    }
    if duplicates:
        first_id = sorted(duplicates)[0]
        raise DuplicateCaseIDError(first_id, duplicates[first_id])


def _collapse_duplicates(
    cases: list[Case],
    duplicate_groups: tuple[ExactDuplicateGroup, ...],
    exact_duplicate_policy: ExactDuplicatePolicy,
) -> list[Case]:
    if duplicate_groups and exact_duplicate_policy == "error":
        raise ExactDuplicateError(duplicate_groups)
    kept_cases = list(cases)
    if duplicate_groups and exact_duplicate_policy == "collapse":
        group_membership = {
            case_id: group
            for group in duplicate_groups
            for case_id in group.case_ids
        }
        kept_ids = {group.kept_case_id for group in duplicate_groups}
        kept_cases = [
            case
            for case in kept_cases
            if case.case_id not in group_membership
            or case.case_id in kept_ids
        ]
    return kept_cases


def _validate_eligible_splits(
    eligible: list[Case], *, allow_leakage: bool
) -> tuple[LeakageReport, tuple[ChronologyViolation, ...]]:
    """Validate every eligible assignment before representatives are chosen.

    Cross-split duplicates come first because collapsing either alias would
    silently hide one split.  Chronology and group/campaign leakage then see
    the full eligible set, not only the rows that happened to survive collapse.
    """

    cross_split = find_cross_split_duplicates(eligible)
    if cross_split:
        raise CrossSplitDuplicateError(cross_split)
    chronology = find_chronology_violations(eligible)
    if chronology:
        raise SplitChronologyError(chronology)
    leakage = find_leakage(eligible)
    if leakage.has_leakage and not allow_leakage:
        raise SplitLeakageError(leakage)
    return leakage, tuple(chronology)


def _admit_manifest_rows(
    cases: list[Case], *, context: RunContext
) -> tuple[list[Case], list[Exclusion]]:
    """Apply per-row run-context admission without consulting duplicates."""

    admitted: list[Case] = []
    exclusions: list[Exclusion] = []
    for case in cases:
        if not case.group_matches_declared:
            exclusions.append(
                Exclusion(
                    line_number=case.line_number,
                    case_id=case.case_id,
                    field="group",
                    reason="group_mismatch",
                    category="invalid",
                    message=(
                        "declared group does not match the canonical tenant "
                        "group derived by the serving URL parser"
                    ),
                )
            )
            continue
        if case.observation_time > context.as_of:
            exclusions.append(
                Exclusion(
                    line_number=case.line_number,
                    case_id=case.case_id,
                    field="observation_time",
                    reason="future_observation",
                    category="future",
                    message=(
                        "observation_time is after the run as_of; the decision "
                        "must not see the future"
                    ),
                )
            )
            continue
        if case.label_time > context.as_of:
            exclusions.append(
                Exclusion(
                    line_number=case.line_number,
                    case_id=case.case_id,
                    field="label_time",
                    reason="future_label",
                    category="future",
                    message=(
                        "label_time is after the run as_of; the label was not "
                        "available at the decision instant"
                    ),
                )
            )
            continue
        admitted.append(case)
    return admitted, exclusions


def _admit_empirical_rows(
    cases: list[Case],
) -> tuple[list[Case], list[Exclusion]]:
    """Apply per-row empirical admission without consulting duplicates."""

    admitted: list[Case] = []
    exclusions: list[Exclusion] = []
    for case in cases:
        if case.decision_at is None:
            exclusions.append(
                Exclusion(
                    line_number=case.line_number,
                    case_id=case.case_id,
                    field="decision_at",
                    reason="missing_decision_at",
                    category="invalid",
                    message=(
                        "empirical mode requires an explicit frozen decision "
                        "instant on every row"
                    ),
                )
            )
            continue
        if case.snapshot_id is None:
            exclusions.append(
                Exclusion(
                    line_number=case.line_number,
                    case_id=case.case_id,
                    field="snapshot_id",
                    reason="missing_snapshot_id",
                    category="invalid",
                    message=(
                        "empirical mode requires a pinned snapshot_id on "
                        "every row"
                    ),
                )
            )
            continue
        if not case.group_matches_declared:
            exclusions.append(
                Exclusion(
                    line_number=case.line_number,
                    case_id=case.case_id,
                    field="group",
                    reason="group_mismatch",
                    category="invalid",
                    message=(
                        "declared group does not match the canonical tenant "
                        "group derived by the serving URL parser"
                    ),
                )
            )
            continue
        if case.observation_time > case.decision_at:
            exclusions.append(
                Exclusion(
                    line_number=case.line_number,
                    case_id=case.case_id,
                    field="observation_time",
                    reason="observation_after_decision",
                    category="future",
                    message=(
                        "observation_time is after decision_at; the frozen "
                        "decision must not see the future"
                    ),
                )
            )
            continue
        admitted.append(case)
    return admitted, exclusions


def load_manifest(
    path: str | Path,
    *,
    overrides: ContextOverrides | None = None,
    exact_duplicate_policy: ExactDuplicatePolicy = "collapse",
    allow_leakage: bool = False,
    allow_conflicting_labels: bool = False,
    require_reserved_test_domains: bool = False,
) -> LoadResult:
    """Read and validate a JSONL manifest.

    ``exact_duplicate_policy``:

    * ``collapse`` (default) keeps one representative per identical scored
      event and reports the rest as exact duplicates.  The representative is
      the lexicographically smallest case id, so file order cannot change the
      admitted set.  Collapsed rows are neither admitted nor "invalid", so the
      accounting sums admitted + excluded + collapsed.
    * ``keep`` keeps them all and only reports the groups.
    * ``error`` raises :class:`ExactDuplicateError`.

    Duplicate ``case_id`` values always raise, before split work.  Conflicting
    labels for one canonical URL also raise by default; an empirical temporal
    label change is handled by :func:`load_empirical_manifest`.

    Every row is parsed and admitted independently.  An invalid row therefore
    cannot displace a valid alias through duplicate collapse.  Cross-split
    duplicates, chronology and group/campaign leakage are validated on all
    eligible rows before any representative is selected.

    ``group`` is validated against the serving parser's canonical tenant
    group.  A mismatch is recorded as a ``group_mismatch`` exclusion rather
    than trusted for split evidence.
    """

    _validate_duplicate_policy(exact_duplicate_policy)

    manifest_path, raw, digest, original_row_count, lines = _read_manifest(path)
    parsed_cases, exclusions = _parse_rows(
        lines, require_reserved_test_domains=require_reserved_test_domains
    )

    if not parsed_cases:
        counts = Counter(exclusion.reason for exclusion in exclusions)
        raise NoAdmissibleCasesError(original_row_count, counts)

    _check_duplicate_case_ids(parsed_cases)

    conflicts = _conflicting_label_groups(parsed_cases)
    if conflicts and not allow_conflicting_labels:
        raise ConflictingLabelError(conflicts)

    # Resolve the run context over every parsed row.  A collapsed alias must
    # not be able to hide an inconsistent pinned context.
    context = _resolve_context(parsed_cases, overrides)

    eligible, row_exclusions = _admit_manifest_rows(parsed_cases, context=context)
    exclusions.extend(row_exclusions)
    if not eligible:
        counts = Counter(exclusion.reason for exclusion in exclusions)
        raise NoAdmissibleCasesError(original_row_count, counts)

    leakage, chronology = _validate_eligible_splits(
        eligible, allow_leakage=allow_leakage
    )

    duplicate_groups = _exact_duplicate_groups(eligible)
    admitted = _collapse_duplicates(
        eligible, duplicate_groups, exact_duplicate_policy
    )

    ordered_exclusions = tuple(sorted(exclusions, key=lambda item: item.line_number))
    result = LoadResult(
        cases=tuple(admitted),
        exclusions=ordered_exclusions,
        exact_duplicates=duplicate_groups,
        conflicting_labels=conflicts,
        original_row_count=original_row_count,
        exact_duplicate_policy=exact_duplicate_policy,
        context=context,
        leakage=leakage,
        chronology_violations=chronology,
        manifest_sha256=digest,
        manifest_bytes=len(raw),
        manifest_path=str(manifest_path),
    )
    if not result.reconciles:
        raise DatasetError(
            "internal row accounting does not reconcile: "
            f"{result.admitted_count} admitted + {result.excluded_count} excluded + "
            f"{result.collapsed_count} collapsed != {result.original_row_count} rows"
        )
    return result


# ---------------------------------------------------------------------------
# Empirical loading: one frozen decision instant and snapshot per case
# ---------------------------------------------------------------------------


def load_empirical_manifest(
    path: str | Path,
    *,
    exact_duplicate_policy: ExactDuplicatePolicy = "collapse",
    allow_leakage: bool = False,
    require_reserved_test_domains: bool = False,
) -> EmpiricalLoadResult:
    """Read an empirical JSONL manifest with per-case decision context.

    Every admitted row must carry ``decision_at`` and ``snapshot_id``.  A row
    missing either is excluded with a counted reason; if no row retains the
    context, the manifest-level requirement is reported.  There is no
    run-wide clock override and no current-generation fallback.  A row whose
    observation happens after its own decision is excluded; a label that
    arrives after the decision is allowed and counted because it cannot enter
    the decision.  A temporal label change for one canonical URL is reported
    in ``conflicting_labels``; two labels at the same observation instant are
    rejected.

    Rows are parsed and admitted independently.  The duplicate key is the
    complete scored event, so two dated decisions on the same URL remain two
    cases while identical same-context aliases may collapse.  If those aliases
    disagree about the split, :class:`CrossSplitDuplicateError` is raised
    before any representative is chosen, regardless of row order.
    """

    _validate_duplicate_policy(exact_duplicate_policy)

    manifest_path, raw, digest, original_row_count, lines = _read_manifest(path)
    parsed_cases, exclusions = _parse_rows(
        lines, require_reserved_test_domains=require_reserved_test_domains
    )

    if not parsed_cases:
        counts = Counter(exclusion.reason for exclusion in exclusions)
        raise NoAdmissibleCasesError(original_row_count, counts)

    _check_duplicate_case_ids(parsed_cases)

    conflicts = _conflicting_label_groups(parsed_cases)
    contradictory = tuple(group for group in conflicts if group.contradictory)
    if contradictory:
        raise ConflictingLabelError(contradictory)

    eligible, row_exclusions = _admit_empirical_rows(parsed_cases)
    exclusions.extend(row_exclusions)
    if not eligible:
        missing_decision = tuple(
            sorted(
                exclusion.case_id
                for exclusion in row_exclusions
                if exclusion.case_id is not None
                and exclusion.reason == "missing_decision_at"
            )
        )
        missing_snapshot = tuple(
            sorted(
                exclusion.case_id
                for exclusion in row_exclusions
                if exclusion.case_id is not None
                and exclusion.reason == "missing_snapshot_id"
            )
        )
        if missing_decision:
            # With no admissible row there is no empirical decision context at
            # all, so report the manifest-level requirement as before.
            raise ContextConsistencyError(
                field="decision_at",
                reason="missing",
                message=(
                    "empirical mode requires an explicit frozen decision "
                    "instant on every row; missing for "
                    + ", ".join(missing_decision)
                ),
                case_ids=missing_decision,
            )
        if missing_snapshot:
            raise ContextConsistencyError(
                field="snapshot_id",
                reason="missing",
                message=(
                    "empirical mode requires a pinned snapshot_id on every "
                    "row; missing for " + ", ".join(missing_snapshot)
                ),
                case_ids=missing_snapshot,
            )
        counts = Counter(exclusion.reason for exclusion in exclusions)
        raise NoAdmissibleCasesError(original_row_count, counts)

    leakage, chronology = _validate_eligible_splits(
        eligible, allow_leakage=allow_leakage
    )

    duplicate_groups = _exact_duplicate_groups(eligible)
    admitted = _collapse_duplicates(
        eligible, duplicate_groups, exact_duplicate_policy
    )

    ordered_exclusions = tuple(sorted(exclusions, key=lambda item: item.line_number))
    label_after = sum(1 for case in admitted if case.label_after_decision)
    snapshot_ids = tuple(
        sorted({case.snapshot_id for case in admitted if case.snapshot_id})
    )
    policy_ids = tuple(
        sorted(
            {
                policy_id
                for case in admitted
                for policy_id in (case.decision_policy_id or case.policy_id,)
                if policy_id
            }
        )
    )
    decision_times = tuple(
        sorted({case.decision_at for case in admitted if case.decision_at})
    )
    result = EmpiricalLoadResult(
        cases=tuple(admitted),
        exclusions=ordered_exclusions,
        exact_duplicates=duplicate_groups,
        conflicting_labels=conflicts,
        original_row_count=original_row_count,
        exact_duplicate_policy=exact_duplicate_policy,
        snapshot_ids=snapshot_ids,
        decision_policy_ids=policy_ids,
        decision_times=decision_times,
        label_after_decision_count=label_after,
        label_not_after_decision_count=len(admitted) - label_after,
        leakage=leakage,
        chronology_violations=chronology,
        manifest_sha256=digest,
        manifest_bytes=len(raw),
        manifest_path=str(manifest_path),
    )
    if not result.reconciles:
        raise DatasetError(
            "internal empirical row accounting does not reconcile: "
            f"{result.admitted_count} admitted + {result.excluded_count} excluded + "
            f"{result.collapsed_count} collapsed != {result.original_row_count} rows"
        )
    return result
