"""Shared health value objects used by the API and the snapshot store.

These types intentionally carry no feed URL, entry key or submitted URL.  They
are the only readiness shape the HTTP surface serializes, so adding evidence
detail here would risk leaking threat-feed data through ``/readyz``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

# ``future`` means the source check time is later than the decision instant.
# It is never usable: consumers must treat it like any other non-fresh status.
SourceStatus = Literal["fresh", "stale", "future", "missing", "error"]


@dataclass(frozen=True)
class SourceHealth:
    """Per-source status.  Never carries a submitted or feed URL."""

    source_id: str
    status: SourceStatus
    required: bool = True
    age_seconds: int | None = None


@dataclass(frozen=True)
class ReadinessReport:
    """What a store can prove about its current pinned generation."""

    snapshot_id: str | None = None
    policy_id: str | None = None
    sources: tuple[SourceHealth, ...] = ()
    reasons: tuple[str, ...] = ()
