"""Aggregate evaluation sampling frame: counts only, no candidate locators.

The independent blind target is predeclared as **200 benign, 200 dangerous and
50 ambiguous** cases (450 total).  A sampling frame records how much of that
target is actually labelled and how many unlabeled candidates have been
discovered, grouped by the protocol strata.  It is deliberately an aggregate:
one frame must never contain a candidate URL, hostname, tenant group, campaign,
case ID, reviewer identity or free-text note.

Schema ``evaluation-sampling-frame/1``
-------------------------------------

A frame is one UTF-8 JSON object with exactly these fields::

    {
      "schema_version": "evaluation-sampling-frame/1",
      "frame_origin": "synthetic_aggregate",
      "status_date": "2026-11-22",
      "target": {
        "benign": 200, "dangerous": 200, "ambiguous": 50, "total": 450
      },
      "labeled": {
        "benign": 0, "dangerous": 0, "ambiguous": 0, "total": 0
      },
      "unlabeled": {"total": 30},
      "batches": {
        "total": 1,
        "live_discovery": 1,
        "unlabeled_candidates": 30,
        "labeled": 0,
        "network_used": 1,
        "candidate_urls_visited": 0
      },
      "strata": {
        "unfamiliar_threat": {"labeled": 0, "unlabeled_candidates": 30},
        "common_processor": {"labeled": 0, "unlabeled_candidates": 0},
        "same_host_sibling": {"labeled": 0, "unlabeled_candidates": 0},
        "domain_sharing_merchant": {"labeled": 0, "unlabeled_candidates": 0},
        "historical_removal": {"labeled": 0, "unlabeled_candidates": 0},
        "multilingual_merchant": {"labeled": 0, "unlabeled_candidates": 0},
        "delegated_processor": {"labeled": 0, "unlabeled_candidates": 0},
        "hard_benign": {"labeled": 0, "unlabeled_candidates": 0}
      },
      "duplicates_collapsed": 0,
      "exclusions": 0
    }

Field rules:

``schema_version``
    Exactly ``evaluation-sampling-frame/1``.
``frame_origin``
    ``synthetic_aggregate`` for a Git-safe fixture, or ``aggregate_counts``
    for an operator/reviewer-produced aggregate.  It never asserts that labels
    or custody exist.
``status_date``
    UTC calendar date (``YYYY-MM-DD``) at which the counts were assembled.
``target``
    The predeclared class targets plus their sum.  The four values must equal
    200 / 200 / 50 / 450; this field cannot silently change the protocol.
``labeled``
    Actual admitted label counts per class plus their sum.  An unlabeled
    candidate is not assigned to a class.
``unlabeled.total``
    All unlabeled candidates across batches.  It must equal both the batch
    total and the sum of the per-stratum candidate counts.
``batches``
    Aggregate discovery counts only: batches, live-discovery batches, network
    use, unlabeled candidates, labelled cases and candidate URL visits.  No
    batch ID, campaign, group or source URL is part of this schema.
``strata``
    Exactly the eight protocol strata.  Each records labelled cases and
    unlabeled candidates.  Candidate counts are discovery evidence, never
    labels.
``duplicates_collapsed`` / ``exclusions``
    Non-negative aggregate reconciliation counts.

The loader rejects extra or missing fields, non-integer and negative counts,
changed targets, inconsistent sums, unknown strata and any candidate URL visit.
It never fetches anything and never visits a submitted candidate.

Shortfall is computed as ``max(0, target - labeled)`` per class.  Unlabeled
candidates do **not** reduce the shortfall: they are not labels.  A frame is a
sampling-status statement, not a quality claim, and it never changes the
empirical report's ``real_quality_claim_measured`` flag.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, Mapping

from . import EvaluationError

FRAME_SCHEMA_VERSION = "evaluation-sampling-frame/1"

LABELS: tuple[str, ...] = ("benign", "dangerous", "ambiguous")
SAMPLE_TARGETS: dict[str, int] = {
    "benign": 200,
    "dangerous": 200,
    "ambiguous": 50,
}
SAMPLE_TARGET_TOTAL = 450

STRATA: tuple[str, ...] = (
    "unfamiliar_threat",
    "common_processor",
    "same_host_sibling",
    "domain_sharing_merchant",
    "historical_removal",
    "multilingual_merchant",
    "delegated_processor",
    "hard_benign",
)

FRAME_ORIGINS: tuple[str, ...] = ("synthetic_aggregate", "aggregate_counts")

_TOP_LEVEL_FIELDS: tuple[str, ...] = (
    "schema_version",
    "frame_origin",
    "status_date",
    "target",
    "labeled",
    "unlabeled",
    "batches",
    "strata",
    "duplicates_collapsed",
    "exclusions",
)
_BATCH_FIELDS: tuple[str, ...] = (
    "total",
    "live_discovery",
    "unlabeled_candidates",
    "labeled",
    "network_used",
    "candidate_urls_visited",
)
_STRATUM_FIELDS: tuple[str, ...] = ("labeled", "unlabeled_candidates")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class SamplingFrameError(EvaluationError):
    """The aggregate sampling frame is malformed or inconsistent.

    ``reason`` is the bounded public category used by the empirical CLI.
    Messages identify a schema area but never echo a supplied field name or
    value, so a private marker cannot reach stdout or stderr through an error.
    """

    reason = "sampling_frame_invalid"

    def __init__(self, detail: str) -> None:
        self.detail = detail
        super().__init__(f"invalid sampling frame: {detail}")


@dataclass(frozen=True)
class SamplingFrame:
    """Validated aggregate counts from one ``evaluation-sampling-frame/1``."""

    schema_version: str
    frame_origin: str
    status_date: str
    target: dict[str, int]
    labeled: dict[str, int]
    unlabeled_total: int
    batches: dict[str, int]
    strata: dict[str, dict[str, int]]
    duplicates_collapsed: int
    exclusions: int
    sha256: str

    @property
    def shortfall(self) -> dict[str, int]:
        return {
            label: max(0, self.target[label] - self.labeled[label])
            for label in LABELS
        }

    @property
    def targets_met(self) -> dict[str, bool]:
        return {
            label: self.labeled[label] >= self.target[label]
            for label in LABELS
        }

    @property
    def all_targets_met(self) -> bool:
        return all(self.targets_met.values())

    def to_public_summary(self) -> dict[str, Any]:
        """Return the shareable counts-only projection used by the report."""

        shortfall = self.shortfall
        return {
            "schema_version": self.schema_version,
            "frame_origin": self.frame_origin,
            "status_date": self.status_date,
            "frame_sha256": self.sha256,
            "target": {
                **{label: self.target[label] for label in LABELS},
                "total": self.target["total"],
            },
            "labeled": {
                **{label: self.labeled[label] for label in LABELS},
                "total": self.labeled["total"],
            },
            "unlabeled_candidates": self.unlabeled_total,
            "shortfall": {
                **{label: shortfall[label] for label in LABELS},
                "total": sum(shortfall.values()),
            },
            "targets_met": self.targets_met,
            "all_targets_met": self.all_targets_met,
            "strata": {
                name: {
                    "labeled": self.strata[name]["labeled"],
                    "unlabeled_candidates": self.strata[name][
                        "unlabeled_candidates"
                    ],
                }
                for name in STRATA
            },
            "batches": dict(self.batches),
            "duplicates_collapsed": self.duplicates_collapsed,
            "exclusions": self.exclusions,
            "quality_claim": False,
            "note": (
                "Aggregate sampling frame only. Unlabeled candidates are not "
                "labels and do not reduce the target shortfall. This frame "
                "makes no quality claim."
            ),
        }


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise SamplingFrameError(f"{where} must be a JSON object")
    return value


def _exact_fields(
    value: Mapping[str, Any], expected: tuple[str, ...], where: str
) -> None:
    if set(value) != set(expected):
        raise SamplingFrameError(
            f"{where} must contain exactly the documented fields"
        )


def _count(value: Any, where: str) -> int:
    if type(value) is not int or value < 0:
        raise SamplingFrameError(f"{where} must be a non-negative integer")
    return value


def _label_counts(
    value: Any,
    *,
    where: str,
) -> dict[str, int]:
    mapping = _mapping(value, where)
    _exact_fields(mapping, (*LABELS, "total"), where)
    counts = {label: _count(mapping[label], f"{where} count") for label in LABELS}
    total = _count(mapping["total"], f"{where} total")
    if total != sum(counts.values()):
        raise SamplingFrameError(f"{where} total does not reconcile")
    return {**counts, "total": total}


def _parse_status_date(value: Any) -> str:
    if not isinstance(value, str) or not _DATE_RE.fullmatch(value):
        raise SamplingFrameError("status_date must be a UTC calendar date")
    try:
        date.fromisoformat(value)
    except ValueError:
        raise SamplingFrameError("status_date must be a UTC calendar date") from None
    return value


def load_sampling_frame(path: str | Path) -> SamplingFrame:
    """Read and validate one aggregate sampling frame.

    The function is read-only and performs no network access.  ``OSError`` is
    left to the caller so the CLI can classify an unreadable input without
    echoing a path.  Structural or consistency failures raise
    :class:`SamplingFrameError` with a bounded public category.
    """

    raw = Path(path).read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise SamplingFrameError("frame is not valid UTF-8") from None
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        raise SamplingFrameError("frame is not valid JSON") from None

    data = _mapping(payload, "top level")
    _exact_fields(data, _TOP_LEVEL_FIELDS, "top level")

    schema_version = data["schema_version"]
    if schema_version != FRAME_SCHEMA_VERSION:
        raise SamplingFrameError("unsupported schema version")

    frame_origin = data["frame_origin"]
    if not isinstance(frame_origin, str) or frame_origin not in FRAME_ORIGINS:
        raise SamplingFrameError("frame_origin is not a supported value")

    status_date = _parse_status_date(data["status_date"])
    target = _label_counts(data["target"], where="target")
    if any(target[label] != SAMPLE_TARGETS[label] for label in LABELS):
        raise SamplingFrameError(
            "target must match the predeclared 200/200/50 sample target"
        )
    if target["total"] != SAMPLE_TARGET_TOTAL:
        raise SamplingFrameError(
            "target total must match the predeclared 450-case sample target"
        )
    labeled = _label_counts(data["labeled"], where="labeled")

    unlabeled = _mapping(data["unlabeled"], "unlabeled")
    _exact_fields(unlabeled, ("total",), "unlabeled")
    unlabeled_total = _count(unlabeled["total"], "unlabeled total")

    batches_mapping = _mapping(data["batches"], "batches")
    _exact_fields(batches_mapping, _BATCH_FIELDS, "batches")
    batches = {
        field: _count(batches_mapping[field], f"batches {field}")
        for field in _BATCH_FIELDS
    }
    if batches["unlabeled_candidates"] != unlabeled_total:
        raise SamplingFrameError(
            "batches unlabeled candidates do not reconcile with the total"
        )
    if batches["labeled"] != labeled["total"]:
        raise SamplingFrameError(
            "batches labeled count does not reconcile with the labeled total"
        )
    if batches["live_discovery"] > batches["total"]:
        raise SamplingFrameError(
            "live-discovery batches cannot exceed all batches"
        )
    if batches["network_used"] > batches["total"]:
        raise SamplingFrameError("network-used batches cannot exceed all batches")
    if batches["candidate_urls_visited"] != 0:
        raise SamplingFrameError(
            "the sampling frame must not record candidate URL visits"
        )

    strata_mapping = _mapping(data["strata"], "strata")
    _exact_fields(strata_mapping, STRATA, "strata")
    strata: dict[str, dict[str, int]] = {}
    for name in STRATA:
        entry = _mapping(strata_mapping[name], f"stratum {name}")
        _exact_fields(entry, _STRATUM_FIELDS, f"stratum {name}")
        strata[name] = {
            "labeled": _count(entry["labeled"], f"stratum {name} labeled"),
            "unlabeled_candidates": _count(
                entry["unlabeled_candidates"],
                f"stratum {name} unlabeled candidates",
            ),
        }
    if sum(entry["labeled"] for entry in strata.values()) != labeled["total"]:
        raise SamplingFrameError(
            "stratum labeled counts do not reconcile with the labeled total"
        )
    if (
        sum(entry["unlabeled_candidates"] for entry in strata.values())
        != unlabeled_total
    ):
        raise SamplingFrameError(
            "stratum candidate counts do not reconcile with the unlabeled total"
        )

    duplicates_collapsed = _count(
        data["duplicates_collapsed"], "duplicates_collapsed"
    )
    exclusions = _count(data["exclusions"], "exclusions")

    return SamplingFrame(
        schema_version=schema_version,
        frame_origin=frame_origin,
        status_date=status_date,
        target=target,
        labeled=labeled,
        unlabeled_total=unlabeled_total,
        batches=batches,
        strata=strata,
        duplicates_collapsed=duplicates_collapsed,
        exclusions=exclusions,
        sha256=hashlib.sha256(raw).hexdigest(),
    )


def summarize_sampling_frame(frame: SamplingFrame) -> dict[str, Any]:
    """Return the public counts-only summary for a validated frame."""

    return frame.to_public_summary()


def sampling_frame_note(summary: Mapping[str, Any]) -> str:
    """Build a fixed-format public note with counts and explicit shortfall."""

    target = summary["target"]
    labeled = summary["labeled"]
    shortfall = summary["shortfall"]
    return (
        f"Sampling frame: {labeled['total']}/{target['total']} target labels; "
        f"shortfall benign={shortfall['benign']} "
        f"dangerous={shortfall['dangerous']} "
        f"ambiguous={shortfall['ambiguous']}; "
        f"{summary['unlabeled_candidates']} unlabeled candidate(s) are not "
        "labels and do not reduce the shortfall. No quality claim is made."
    )
