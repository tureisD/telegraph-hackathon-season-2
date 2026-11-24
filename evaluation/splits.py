"""Split assignment, chronology validation and group-leakage detection.

Everything here is pure and generic.  The functions read only the attributes
(or mapping keys) ``case_id``, ``group``, ``campaign``, ``split`` and
``observation_time``.  A later agent can therefore pass objects produced by
the real URL parser (for example an object whose group is the registrable
domain or private-suffix tenant) without this module importing
``threat_provider.urls``.

Split semantics
---------------
``train`` must be strictly earlier than ``validation``, and ``validation``
strictly earlier than ``blind`` by observation time.  Chronology is checked
between every pair of *consecutive populated splits*: an empty middle split
does not suppress the boundary, so a manifest with only ``train`` and
``blind`` rows still has to satisfy ``train`` < ``blind``.  Boundaries are
strict; two observation times equal to the boundary timestamp in adjacent
splits are a violation, not a tie.  A group or campaign may appear in at most
one split.  ``assign_splits`` makes those guarantees explicit: items are
joined into connected components by shared group or shared campaign, and a
component that straddles two base periods is reported as a conflict instead
of being silently placed somewhere.

Admission semantics
-------------------
A duplicate case is judged on the full scored event (canonical URL, label,
observation time, decision instant, pinned snapshot and policy identity).  The
same scored event must not appear in two splits; :func:`find_cross_split_duplicates`
reports that as a named :class:`CrossSplitDuplicateError` before any duplicate
can be collapsed.  Callers validate this on all eligible rows.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Literal, Mapping

from . import SplitError

SPLIT_ORDER: tuple[str, ...] = ("train", "validation", "blind")
SPLIT_ORDER_INDEX = {name: index for index, name in enumerate(SPLIT_ORDER)}

SplitName = Literal["train", "validation", "blind"]


def _attr(name: str) -> Callable[[Any], Any]:
    def read(item: Any) -> Any:
        if isinstance(item, Mapping):
            return item[name]
        return getattr(item, name)

    return read


def _read(item: Any, name: str) -> Any:
    return _attr(name)(item)


def _case_id(item: Any, index: int) -> str:
    try:
        value = _read(item, "case_id")
    except (AttributeError, KeyError):
        return f"item-{index}"
    return str(value)


def _utc(value: datetime, what: str) -> datetime:
    if not isinstance(value, datetime):
        raise SplitError(f"{what} must be a datetime, got {type(value).__name__}")
    if value.tzinfo is None or value.utcoffset() is None:
        raise SplitError(f"{what} must be timezone-aware UTC")
    if value.utcoffset() != timedelta(0):
        raise SplitError(f"{what} must be UTC, got offset {value.utcoffset()}")
    return value.astimezone(timezone.utc)


# ---------------------------------------------------------------------------
# Chronology
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChronologyViolation:
    """A boundary where the earlier split is not strictly earlier."""

    earlier_split: str
    later_split: str
    earlier_max: datetime
    later_min: datetime
    earlier_case_ids: tuple[str, ...]
    later_case_ids: tuple[str, ...]


@dataclass(frozen=True)
class ChronologyReport:
    violations: tuple[ChronologyViolation, ...]

    @property
    def ok(self) -> bool:
        return not self.violations


class SplitChronologyError(SplitError):
    """``train < validation < blind`` is violated by observation time."""

    def __init__(self, violations: tuple[ChronologyViolation, ...]) -> None:
        self.violations = violations
        details = "; ".join(
            (
                f"{v.earlier_split} max {v.earlier_max.isoformat()} >= "
                f"{v.later_split} min {v.later_min.isoformat()}"
            )
            for v in violations
        )
        super().__init__(f"chronological split ordering is violated: {details}")


def _items_by_split(items: Iterable[Any]) -> dict[str, list[Any]]:
    grouped: dict[str, list[Any]] = {name: [] for name in SPLIT_ORDER}
    for index, item in enumerate(items):
        split = str(_read(item, "split"))
        if split not in SPLIT_ORDER_INDEX:
            raise SplitError(
                f"case {_case_id(item, index)!r} has unknown split {split!r}"
            )
        grouped[split].append(item)
    return grouped


def find_chronology_violations(items: Iterable[Any]) -> tuple[ChronologyViolation, ...]:
    """Return every ordering violation, deterministically.

    Empty splits are skipped, but the remaining populated splits are still
    compared in ``train`` -> ``validation`` -> ``blind`` order.  Thus
    ``train`` and ``blind`` are checked directly when no ``validation`` rows
    exist.  The comparison is strict: equal observation times at a boundary
    are a violation.
    """

    grouped = _items_by_split(items)
    populated = [name for name in SPLIT_ORDER if grouped[name]]
    violations: list[ChronologyViolation] = []
    for earlier_name, later_name in zip(populated, populated[1:]):
        earlier = grouped[earlier_name]
        later = grouped[later_name]
        if not earlier or not later:
            continue
        earlier_sorted = sorted(
            earlier, key=lambda item: _utc(_read(item, "observation_time"), "observation_time")
        )
        later_sorted = sorted(
            later, key=lambda item: _utc(_read(item, "observation_time"), "observation_time")
        )
        earlier_max = _utc(_read(earlier_sorted[-1], "observation_time"), "observation_time")
        later_min = _utc(_read(later_sorted[0], "observation_time"), "observation_time")
        if earlier_max >= later_min:
            earlier_ids = tuple(
                sorted(
                    _case_id(item, index)
                    for index, item in enumerate(earlier)
                    if _utc(_read(item, "observation_time"), "observation_time") == earlier_max
                )
            )
            later_ids = tuple(
                sorted(
                    _case_id(item, index)
                    for index, item in enumerate(later)
                    if _utc(_read(item, "observation_time"), "observation_time") == later_min
                )
            )
            violations.append(
                ChronologyViolation(
                    earlier_split=earlier_name,
                    later_split=later_name,
                    earlier_max=earlier_max,
                    later_min=later_min,
                    earlier_case_ids=earlier_ids,
                    later_case_ids=later_ids,
                )
            )
    return tuple(violations)


def validate_chronology(items: Iterable[Any]) -> ChronologyReport:
    """Raise unless every consecutive populated split is strictly ordered."""

    violations = find_chronology_violations(items)
    if violations:
        raise SplitChronologyError(violations)
    return ChronologyReport(violations=())


# ---------------------------------------------------------------------------
# Group and campaign leakage
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SplitLeak:
    kind: Literal["group", "campaign"]
    value: str
    splits: tuple[str, ...]
    case_ids: tuple[str, ...]


@dataclass(frozen=True)
class LeakageReport:
    group_leaks: tuple[SplitLeak, ...]
    campaign_leaks: tuple[SplitLeak, ...]

    @property
    def has_leakage(self) -> bool:
        return bool(self.group_leaks or self.campaign_leaks)

    @property
    def leaks(self) -> tuple[SplitLeak, ...]:
        return self.group_leaks + self.campaign_leaks


class SplitLeakageError(SplitError):
    """A group or campaign appears in more than one split."""

    def __init__(self, leakage: LeakageReport) -> None:
        self.leakage = leakage
        details = "; ".join(
            f"{leak.kind} {leak.value!r} in {', '.join(leak.splits)}"
            for leak in leakage.leaks
        )
        super().__init__(f"split leakage detected: {details}")


def _find_leaks(
    items: Iterable[Any], *, kind: Literal["group", "campaign"]
) -> tuple[SplitLeak, ...]:
    seen: dict[str, dict[str, set[str]]] = {}
    for index, item in enumerate(items):
        split = str(_read(item, "split"))
        if split not in SPLIT_ORDER_INDEX:
            raise SplitError(
                f"case {_case_id(item, index)!r} has unknown split {split!r}"
            )
        value = _read(item, kind)
        if not isinstance(value, str) or not value.strip():
            raise SplitError(
                f"case {_case_id(item, index)!r} has no usable {kind} identifier"
            )
        seen.setdefault(value, {}).setdefault(split, set()).add(_case_id(item, index))

    leaks: list[SplitLeak] = []
    for value in sorted(seen):
        splits = seen[value]
        if len(splits) > 1:
            ordered_splits = tuple(
                name for name in SPLIT_ORDER if name in splits
            )
            case_ids = tuple(sorted({cid for ids in splits.values() for cid in ids}))
            leaks.append(
                SplitLeak(
                    kind=kind,
                    value=value,
                    splits=ordered_splits,
                    case_ids=case_ids,
                )
            )
    return tuple(leaks)


def find_leakage(items: Iterable[Any]) -> LeakageReport:
    """Return offending groups and campaigns sorted by value."""

    materialised = list(items)
    return LeakageReport(
        group_leaks=_find_leaks(materialised, kind="group"),
        campaign_leaks=_find_leaks(materialised, kind="campaign"),
    )


def validate_no_leakage(items: Iterable[Any]) -> LeakageReport:
    """Raise :class:`SplitLeakageError` when any group or campaign leaks."""

    leakage = find_leakage(items)
    if leakage.has_leakage:
        raise SplitLeakageError(leakage)
    return leakage


# ---------------------------------------------------------------------------
# Scored events and cross-split duplicates
# ---------------------------------------------------------------------------

#: Stable ordered fields that identify one scored event.  Public reports and
#: other consumers should import this tuple instead of spelling the key out.
SCORED_EVENT_KEY_FIELDS: tuple[str, ...] = (
    "canonical_url",
    "label",
    "observation_time",
    "decision_at",
    "snapshot_id",
    "policy_id",
)
SCORED_EVENT_KEY_DESCRIPTION = " + ".join(SCORED_EVENT_KEY_FIELDS)


def _read_optional(item: Any, name: str) -> Any:
    if isinstance(item, Mapping):
        return item.get(name)
    return getattr(item, name, None)


def _event_identity(value: Any, what: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise SplitError(f"scored event {what} must be a non-blank string")
    return value


@dataclass(frozen=True)
class ScoredEventKey:
    """One decision instance, independent of file-order case aliases.

    Two rows with the same key describe the same decision and may collapse
    after the split assignment agrees; all campaign values are still retained
    in the duplicate metadata.  A different decision instant, pinned generation
    or policy identity is a genuinely different event and must survive
    admission separately.
    """

    canonical_url: str
    label: str
    observation_time: str
    decision_at: str | None
    snapshot_id: str | None
    policy_id: str | None

    @property
    def sort_key(self) -> tuple[str, ...]:
        return (
            self.canonical_url,
            self.label,
            self.observation_time,
            self.decision_at or "",
            self.snapshot_id or "",
            self.policy_id or "",
        )


def scored_event_key(item: Any) -> ScoredEventKey:
    """Derive the scored-event key from an admitted candidate row.

    The canonical URL must come from the serving parser (``Case.canonical_url``
    or an equivalent mapping field); this module never reparses a URL.  Policy
    identity prefers an explicit frozen ``decision_policy_id`` and falls back to
    the row's ``policy_id``.  A row without an empirical decision keeps
    ``decision_at`` empty.
    """

    canonical_url = _read_optional(item, "canonical_url")
    if canonical_url is None:
        canonical_url = _read(item, "url")
    if not isinstance(canonical_url, str) or not canonical_url.strip():
        raise SplitError("a scored event needs a non-blank canonical URL")
    label = _read(item, "label")
    if not isinstance(label, str) or not label.strip():
        raise SplitError("a scored event needs a non-blank label")
    observation_time = _utc(
        _read(item, "observation_time"), "observation_time"
    ).isoformat()
    decision_at = _read_optional(item, "decision_at")
    if decision_at is not None:
        decision_at = _utc(decision_at, "decision_at").isoformat()
    snapshot_id = _event_identity(
        _read_optional(item, "snapshot_id"), "snapshot_id"
    )
    decision_policy_id = _event_identity(
        _read_optional(item, "decision_policy_id"), "decision_policy_id"
    )
    policy_id = decision_policy_id or _event_identity(
        _read_optional(item, "policy_id"), "policy_id"
    )
    return ScoredEventKey(
        canonical_url=canonical_url,
        label=label,
        observation_time=observation_time,
        decision_at=decision_at,
        snapshot_id=snapshot_id,
        policy_id=policy_id,
    )


@dataclass(frozen=True)
class CrossSplitDuplicate:
    """One scored event whose aliases disagree about the split."""

    event: ScoredEventKey
    splits: tuple[str, ...]
    case_ids: tuple[str, ...]


class CrossSplitDuplicateError(SplitLeakageError):
    """The same scored event appears in more than one split.

    This is a manifest-level error, not a duplicate to collapse: choosing a
    representative would silently pick one split assignment and hide the other.
    """

    reason = "duplicate_event_across_splits"

    def __init__(self, duplicates: tuple[CrossSplitDuplicate, ...]) -> None:
        self.duplicates = duplicates
        self.groups = duplicates
        details = "; ".join(
            (
                "cases "
                + ", ".join(duplicate.case_ids)
                + " share one scored event across "
                + ", ".join(duplicate.splits)
            )
            for duplicate in duplicates
        )
        # Deliberately no canonical URL or free-text locator in the message.
        SplitError.__init__(
            self, f"duplicate scored event across splits: {details}"
        )


def find_cross_split_duplicates(
    items: Iterable[Any],
) -> tuple[CrossSplitDuplicate, ...]:
    """Return scored events whose aliases are assigned to different splits.

    Run this on eligible rows *before* duplicate collapse.  Collapsing first
    would hide one split assignment and can make a leaking manifest look clean.
    """

    seen: dict[ScoredEventKey, dict[str, set[str]]] = {}
    for index, item in enumerate(items):
        split = str(_read(item, "split"))
        if split not in SPLIT_ORDER_INDEX:
            raise SplitError(
                f"case {_case_id(item, index)!r} has unknown split {split!r}"
            )
        key = scored_event_key(item)
        seen.setdefault(key, {}).setdefault(split, set()).add(
            _case_id(item, index)
        )

    duplicates: list[CrossSplitDuplicate] = []
    for key in sorted(seen, key=lambda value: value.sort_key):
        splits = seen[key]
        if len(splits) < 2:
            continue
        duplicates.append(
            CrossSplitDuplicate(
                event=key,
                splits=tuple(name for name in SPLIT_ORDER if name in splits),
                case_ids=tuple(
                    sorted({case_id for ids in splits.values() for case_id in ids})
                ),
            )
        )
    return tuple(duplicates)


# ---------------------------------------------------------------------------
# Deterministic assignment helper
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ClusterConflict:
    """A group/campaign component whose items fall in different periods."""

    groups: tuple[str, ...]
    campaigns: tuple[str, ...]
    case_ids: tuple[str, ...]
    base_splits: tuple[str, ...]


class SplitAssignmentError(SplitError):
    """A component cannot be placed in one period without breaking a boundary."""

    def __init__(self, conflicts: tuple[ClusterConflict, ...]) -> None:
        self.conflicts = conflicts
        details = "; ".join(
            (
                "cases "
                + ", ".join(conflict.case_ids)
                + " share groups/campaigns but span "
                + " -> ".join(conflict.base_splits)
            )
            for conflict in conflicts
        )
        super().__init__(f"group/campaign atomicity conflicts with chronology: {details}")


@dataclass(frozen=True)
class ClusterAssignment:
    split: str
    groups: tuple[str, ...]
    campaigns: tuple[str, ...]
    case_ids: tuple[str, ...]


@dataclass(frozen=True)
class SplitAssignment:
    """The case-id to split mapping plus the atomic components that produced it."""

    assignments: Mapping[str, str]
    clusters: tuple[ClusterAssignment, ...]
    train_end: datetime
    validation_end: datetime


class _UnionFind:
    def __init__(self) -> None:
        self._parent: dict[str, str] = {}

    def add(self, key: str) -> None:
        self._parent.setdefault(key, key)

    def find(self, key: str) -> str:
        parent = self._parent[key]
        while parent != self._parent[parent]:
            parent = self._parent[parent]
        while key != parent:
            next_key = self._parent[key]
            self._parent[key] = parent
            key = next_key
        return parent

    def union(self, left: str, right: str) -> None:
        left_root = self.find(left)
        right_root = self.find(right)
        if left_root != right_root:
            # Lexicographic choice keeps the result deterministic.
            if left_root < right_root:
                self._parent[right_root] = left_root
            else:
                self._parent[left_root] = right_root


def _period_for(moment: datetime, train_end: datetime, validation_end: datetime) -> str:
    if moment <= train_end:
        return "train"
    if moment <= validation_end:
        return "validation"
    return "blind"


def assign_splits(
    items: Iterable[Any],
    *,
    train_end: datetime,
    validation_end: datetime,
    group_key: Callable[[Any], str] | None = None,
    campaign_key: Callable[[Any], str] | None = None,
    time_key: Callable[[Any], datetime] | None = None,
    id_key: Callable[[Any], str] | None = None,
) -> SplitAssignment:
    """Assign every item to a chronological split, keeping clusters atomic.

    ``train_end`` and ``validation_end`` are inclusive UTC boundaries.  Items
    connected through a shared group **or** campaign form one component.  If a
    component contains dates on both sides of a boundary the assignment is
    refused with :class:`SplitAssignmentError`; moving it to either side would
    either place later data in an earlier split or break atomicity.  The
    caller can then drop that component (and report the exclusion) or move the
    boundary.

    The key functions make the helper usable with the real URL parser, for
    example ``group_key=lambda record: record.parsed.tenant_group``.  The
    defaults read the dataset attributes directly.
    """

    train_end = _utc(train_end, "train_end")
    validation_end = _utc(validation_end, "validation_end")
    if train_end >= validation_end:
        raise SplitError("train_end must be strictly earlier than validation_end")

    read_group = group_key or _attr("group")
    read_campaign = campaign_key or _attr("campaign")
    read_time = time_key or _attr("observation_time")
    read_id = id_key or _attr("case_id")

    materialised = list(items)
    if not materialised:
        return SplitAssignment(
            assignments={},
            clusters=(),
            train_end=train_end,
            validation_end=validation_end,
        )

    union = _UnionFind()
    details: list[tuple[str, str, str, datetime]] = []
    ids: dict[str, int] = {}
    for index, item in enumerate(materialised):
        case_id = read_id(item)
        if not isinstance(case_id, str) or not case_id.strip():
            raise SplitError(f"item {index} has no usable case_id")
        if case_id in ids:
            raise SplitError(f"duplicate case_id {case_id!r} in split assignment")
        ids[case_id] = index
        group = read_group(item)
        campaign = read_campaign(item)
        if not isinstance(group, str) or not group.strip():
            raise SplitError(f"case {case_id!r} has no usable group")
        if not isinstance(campaign, str) or not campaign.strip():
            raise SplitError(f"case {case_id!r} has no usable campaign")
        moment = _utc(read_time(item), f"observation_time for {case_id!r}")
        group_node = "g:" + group
        campaign_node = "c:" + campaign
        union.add(group_node)
        union.add(campaign_node)
        union.union(group_node, campaign_node)
        details.append((case_id, group, campaign, moment))

    components: dict[str, list[tuple[str, str, str, datetime]]] = {}
    for detail in details:
        group_node = "g:" + detail[1]
        components.setdefault(union.find(group_node), []).append(detail)

    conflicts: list[ClusterConflict] = []
    cluster_results: list[ClusterAssignment] = []
    assignments: dict[str, str] = {}
    for root in sorted(components):
        members = components[root]
        base_splits = {
            _period_for(moment, train_end, validation_end)
            for _, _, _, moment in members
        }
        if len(base_splits) > 1:
            conflicts.append(
                ClusterConflict(
                    groups=tuple(sorted({group for _, group, _, _ in members})),
                    campaigns=tuple(
                        sorted({campaign for _, _, campaign, _ in members})
                    ),
                    case_ids=tuple(sorted({case_id for case_id, _, _, _ in members})),
                    base_splits=tuple(
                        name for name in SPLIT_ORDER if name in base_splits
                    ),
                )
            )
            continue
        split = next(iter(base_splits))
        for case_id, _, _, _ in members:
            assignments[case_id] = split
        cluster_results.append(
            ClusterAssignment(
                split=split,
                groups=tuple(sorted({group for _, group, _, _ in members})),
                campaigns=tuple(
                    sorted({campaign for _, _, campaign, _ in members})
                ),
                case_ids=tuple(sorted({case_id for case_id, _, _, _ in members})),
            )
        )

    if conflicts:
        raise SplitAssignmentError(tuple(conflicts))

    # A successful assignment must itself satisfy the strict chronology rule.
    assigned_view = [
        {
            "case_id": case_id,
            "group": group,
            "campaign": campaign,
            "observation_time": moment,
            "split": assignments[case_id],
        }
        for case_id, group, campaign, moment in details
    ]
    violations = find_chronology_violations(assigned_view)
    if violations:
        raise SplitAssignmentError(
            tuple(
                ClusterConflict(
                    groups=(),
                    campaigns=(),
                    case_ids=violation.earlier_case_ids + violation.later_case_ids,
                    base_splits=(violation.earlier_split, violation.later_split),
                )
                for violation in violations
            )
        )

    return SplitAssignment(
        assignments=dict(sorted(assignments.items())),
        clusters=tuple(
            sorted(cluster_results, key=lambda cluster: cluster.case_ids)
        ),
        train_end=train_end,
        validation_end=validation_end,
    )
