"""Collect unlabeled evaluation candidates into a restricted local batch.

This tool is the candidate-discovery boundary for repair card L.  It is
deliberately **not** a labeler and **not** a scorer:

* a reviewer/operator can supply a small JSONL candidate list;
* or the tool can read one configured, public CERT Polska domain feed with an
  explicit ``--allow-network`` interlock;
* it writes de-identified candidate records under a caller-provided ``.local``
  or external directory;
* every record has ``label_status="unlabeled"`` and no label field;
* it never fetches, resolves or visits a candidate URL.

A feed entry is candidate-discovery evidence, never a label.  CERT is used only
for candidate discovery here.  PhishTank is not supported by this tool because
the checkout records no confirmed permission for recurring automated access.

Output safety
-------------
Inside the Git work tree, the output directory must be under ``.local/``.  A
tracked path is refused.  Outside the work tree, a caller-provided private
directory is accepted.  Candidate files can contain restricted URLs; never
commit them or copy them into a public report.  The reviewer packet contains
only public-safe templates and aggregate counts, but it is still written under
the restricted batch directory.  Campaign names are free text and may be
locators, so the public batch status and its packet copy expose the campaign
count only; campaign attribution stays in the restricted candidate file.

Input JSONL schema (one object per line)
---------------------------------------
Exactly one of ``url``, ``canonical_url`` or ``domain`` is required.  Other
fields::

    campaign             optional; defaults to --campaign
    candidate_provenance required; how the candidate was discovered
    discovered_at        optional ISO-8601 UTC; defaults to the run time
    strata               required non-empty list (or comma-separated string);
                         one or more of the supported stratum names
    group                 optional; if present must match the serving parser's
                          tenant/registrable-domain group

A ``label`` or ``label_status`` field is rejected.  Unknown fields, including
key/token/header fields, are rejected so a candidate file cannot carry secrets.
Duplicate canonical URLs are collapsed.  More unique candidates than the
batch cap (default 450, maximum 450) is an error; split the work into another
batch instead of silently dropping rows.  ``discovered_at`` must not be later
than the collection clock or the batch generation instant; future observations
are rejected before any output directory or file is created.

Capacity
--------
The protocol target is 200 benign / 200 dangerous / 50 ambiguous.  Candidates
are unlabeled, so this collector can enforce only the total 450-candidate batch
cap and records the class target in the batch status.  Class quotas are applied
later by the independent reviewer and the label-intake path.  The tool never
guesses a class from a feed.

Live CERT mode
--------------
``--source cert --allow-network`` performs one bounded read-only download of
the configured CERT Polska active-domain list, validates it with the existing
feed parser, and deterministically samples at most ``--max-candidates`` domain
entries.  It constructs a root URL for each selected domain locally for the
serving parser; it does not request that URL.  The live path is opt-in and has
an opt-in test; the default suite never performs network access.

Exit status
-----------
``0`` batch written
``1`` an output write failed
``2`` invalid input, capacity, path, network/source or CLI argument
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from threat_provider import feeds
from threat_provider.feeds import (
    CERT_CONFIG,
    DownloadResult,
    FeedError,
    isoformat_utc,
    utc_now,
)
from threat_provider.urls import URLInputError, normalize_domain, parse_url

TOOL_NAME = "tools.collect_candidates"
CANDIDATE_SCHEMA_VERSION = "candidate-collection/1"
BATCH_STATUS_VERSION = "candidate-batch-status/1"

LABEL_STATUS_UNLABELED = "unlabeled"
TARGET_CAPACITY: dict[str, int] = {
    "benign": 200,
    "dangerous": 200,
    "ambiguous": 50,
    "total": 450,
}
MAX_BATCH_CANDIDATES = TARGET_CAPACITY["total"]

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

SOURCE_INPUT = "reviewer_jsonl"
SOURCE_CERT = "cert"

ADMISSION_LIVE = "live_candidate_discovery"
ADMISSION_INPUT = "restricted_candidate_input"
ADMISSION_SEED = "seed_not_admissible"

INPUT_ALLOWED_FIELDS = frozenset(
    {
        "url",
        "canonical_url",
        "domain",
        "group",
        "campaign",
        "candidate_provenance",
        "discovered_at",
        "strata",
    }
)

_BATCH_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MAX_TEXT_BYTES = 8_192

_CERT_PROVENANCE = (
    "CERT Polska public active-domain list entry; domain-level candidate "
    "only, no label assigned"
)
_CERT_SOURCE_LABEL = "CERT Polska public active-domain list"
_INPUT_SOURCE_LABEL = "reviewer/operator-supplied candidate JSONL"
_BATCH_NOTES = (
    "Candidates are unlabeled. A feed entry is not a label. Do not score or "
    "claim recall until an operational snapshot and policy are frozen and a "
    "reviewer supplies independent labels. Candidate URLs were never visited."
)

_PACKET_DIRNAME = "reviewer-packet"


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class CandidateCollectionError(ValueError):
    """Base class for rejected candidate-collection input or output."""


class CandidateInputError(CandidateCollectionError):
    """A candidate source row is invalid or carries a forbidden field."""


class CandidateCapacityError(CandidateCollectionError):
    """The batch would exceed the total candidate cap."""


class CandidateOutputError(CandidateCollectionError):
    """The destination would write restricted material outside allowed paths."""


class CandidateSourceError(CandidateCollectionError):
    """The configured live candidate source could not produce a usable batch."""


class CandidateTimeError(CandidateCollectionError):
    """A candidate observation is later than the batch clock/generation time."""


# ---------------------------------------------------------------------------
# Values
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SourceCandidate:
    """A parsed candidate before case IDs and source identity are attached."""

    canonical_url: str
    group: str
    campaign: str
    candidate_provenance: str
    discovered_at: datetime
    strata: tuple[str, ...]
    source_entry_kind: str


@dataclass(frozen=True)
class Candidate:
    """One emitted, unlabeled candidate with a non-URL case ID."""

    case_id: str
    batch_id: str
    source_id: str
    canonical_url: str
    group: str
    campaign: str
    candidate_provenance: str
    discovered_at: datetime
    strata: tuple[str, ...]
    source_entry_kind: str
    source_sha256: str

    @property
    def label_status(self) -> str:
        return LABEL_STATUS_UNLABELED


@dataclass(frozen=True)
class CandidateBatch:
    batch_id: str
    source_id: str
    source_label: str
    live_discovery: bool
    network_used: bool
    admission_status: str
    seed_not_admissible: bool
    discovered_at: datetime
    source_sha256: str
    source_total_entries: int | None
    sampled: bool
    input_row_count: int
    duplicates_skipped: int
    max_candidates: int
    selection_method: str
    candidates: tuple[Candidate, ...]


@dataclass(frozen=True)
class BatchWriteResult:
    output_dir: Path
    candidates_path: Path
    status_path: Path
    packet_dir: Path
    status: Mapping[str, Any]


# ---------------------------------------------------------------------------
# Primitive validation
# ---------------------------------------------------------------------------


def _parse_utc(value: Any, *, field: str, line_number: int | None = None) -> datetime:
    location = f"input line {line_number}" if line_number is not None else "timestamp"
    if not isinstance(value, str):
        raise CandidateInputError(f"{location}: {field} must be an ISO-8601 string")
    text = value.strip()
    if not text:
        raise CandidateInputError(f"{location}: {field} is blank")
    parse_text = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(parse_text)
    except ValueError:
        raise CandidateInputError(
            f"{location}: {field} is not valid ISO-8601"
        ) from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise CandidateInputError(
            f"{location}: {field} must carry Z or +00:00, not a naive local time"
        )
    if parsed.utcoffset() != timedelta(0):
        raise CandidateInputError(
            f"{location}: {field} must be UTC, got offset {parsed.utcoffset()}"
        )
    return parsed.astimezone(timezone.utc)


def _nonempty_text(
    value: Any,
    *,
    field: str,
    line_number: int | None = None,
) -> str:
    location = f"input line {line_number}" if line_number is not None else field
    if not isinstance(value, str):
        raise CandidateInputError(f"{location}: {field} must be a string")
    text = value.strip()
    if not text:
        raise CandidateInputError(f"{location}: {field} is blank")
    if len(text.encode("utf-8")) > _MAX_TEXT_BYTES:
        raise CandidateInputError(f"{location}: {field} is too long")
    if _CONTROL_RE.search(text):
        raise CandidateInputError(f"{location}: {field} contains control characters")
    return text


def _validate_batch_id(batch_id: Any) -> str:
    if not isinstance(batch_id, str) or not _BATCH_ID_RE.fullmatch(batch_id):
        raise CandidateInputError(
            "batch id must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}"
        )
    if batch_id.endswith("."):
        raise CandidateInputError("batch id must not end with a dot")
    return batch_id


def _validate_campaign(campaign: Any) -> str:
    return _nonempty_text(campaign, field="campaign")


def _parse_strata(value: Any, *, line_number: int | None = None) -> tuple[str, ...]:
    location = f"input line {line_number}" if line_number is not None else "strata"
    if isinstance(value, str):
        items = [item.strip() for item in value.split(",") if item.strip()]
    elif isinstance(value, (list, tuple)):
        items = []
        for item in value:
            if not isinstance(item, str):
                raise CandidateInputError(f"{location}: strata entries must be strings")
            if item.strip():
                items.append(item.strip())
    else:
        raise CandidateInputError(
            f"{location}: strata must be a non-empty list or comma-separated string"
        )
    if not items:
        raise CandidateInputError(f"{location}: strata must not be empty")
    unknown = sorted({item for item in items if item not in STRATA})
    if unknown:
        raise CandidateInputError(
            f"{location}: unknown strata {unknown}; expected one of {', '.join(STRATA)}"
        )
    return tuple(sorted(set(items)))


def _validate_capacity(max_candidates: Any) -> int:
    if isinstance(max_candidates, bool) or not isinstance(max_candidates, int):
        raise CandidateInputError("max_candidates must be an integer")
    if not 1 <= max_candidates <= MAX_BATCH_CANDIDATES:
        raise CandidateCapacityError(
            f"max_candidates must be between 1 and {MAX_BATCH_CANDIDATES}"
        )
    return max_candidates


def _parse_candidate_locator(
    record: Mapping[str, Any],
    *,
    line_number: int,
) -> tuple[str, str, str]:
    """Return canonical URL, tenant group and source entry kind."""

    present = [
        key
        for key in ("url", "canonical_url", "domain")
        if record.get(key) is not None
    ]
    if len(present) != 1:
        raise CandidateInputError(
            f"input line {line_number}: provide exactly one of url, canonical_url "
            "or domain"
        )
    field = present[0]
    value = record[field]
    if not isinstance(value, str) or not value.strip():
        raise CandidateInputError(
            f"input line {line_number}: {field} must be a non-empty string"
        )
    text = value.strip()
    try:
        if field == "domain":
            domain = normalize_domain(text)
            canonical_url = f"https://{domain}/"
            source_entry_kind = "domain"
        else:
            canonical_url = text
            source_entry_kind = "url"
        parsed = parse_url(canonical_url)
    except URLInputError as exc:
        # Never echo the submitted URL; the reason code is enough for repair.
        raise CandidateInputError(
            f"input line {line_number}: {field} rejected by the serving parser "
            f"({exc.reason})"
        ) from None
    group = parsed.tenant_group or parsed.hostname
    return parsed.url, group, source_entry_kind


def _read_jsonl(path: Path) -> tuple[bytes, list[tuple[int, Mapping[str, Any]]]]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise CandidateInputError(f"candidate input could not be read: {exc}") from None
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise CandidateInputError("candidate input is not valid UTF-8") from None
    records: list[tuple[int, Mapping[str, Any]]] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise CandidateInputError(
                f"input line {line_number}: invalid JSON ({exc.msg})"
            ) from None
        if not isinstance(value, Mapping):
            raise CandidateInputError(
                f"input line {line_number}: expected a JSON object"
            )
        records.append((line_number, value))
    return raw, records


def _parse_input_candidate(
    record: Mapping[str, Any],
    *,
    line_number: int,
    default_campaign: str,
    default_discovered_at: datetime,
) -> SourceCandidate:
    extra = set(record) - INPUT_ALLOWED_FIELDS
    if extra:
        raise CandidateInputError(
            f"input line {line_number}: unsupported field(s) {sorted(extra)}; "
            "labels, keys, tokens and headers are not accepted"
        )
    canonical_url, derived_group, source_entry_kind = _parse_candidate_locator(
        record, line_number=line_number
    )
    declared_group = record.get("group")
    if declared_group is not None:
        declared_group = _nonempty_text(
            declared_group, field="group", line_number=line_number
        )
        if declared_group != derived_group:
            raise CandidateInputError(
                f"input line {line_number}: declared group does not match the "
                "serving parser's tenant group"
            )
    campaign_value = record.get("campaign")
    campaign = (
        default_campaign
        if campaign_value is None
        else _validate_campaign(campaign_value)
    )
    provenance = _nonempty_text(
        record.get("candidate_provenance"),
        field="candidate_provenance",
        line_number=line_number,
    )
    discovered_at = default_discovered_at
    if record.get("discovered_at") is not None:
        discovered_at = _parse_utc(
            record["discovered_at"],
            field="discovered_at",
            line_number=line_number,
        )
    if "strata" not in record:
        raise CandidateInputError(
            f"input line {line_number}: strata is required for a supplied candidate"
        )
    strata = _parse_strata(record["strata"], line_number=line_number)
    return SourceCandidate(
        canonical_url=canonical_url,
        group=derived_group,
        campaign=campaign,
        candidate_provenance=provenance,
        discovered_at=discovered_at,
        strata=strata,
        source_entry_kind=source_entry_kind,
    )


def _deduplicate(
    candidates: Sequence[SourceCandidate],
) -> tuple[tuple[SourceCandidate, ...], int]:
    seen: dict[str, SourceCandidate] = {}
    duplicates = 0
    for candidate in candidates:
        previous = seen.get(candidate.canonical_url)
        if previous is None:
            seen[candidate.canonical_url] = candidate
            continue
        if previous.campaign != candidate.campaign:
            raise CandidateInputError(
                "the same canonical URL appears in two campaigns; resolve the "
                "campaign assignment before collecting the batch"
            )
        if previous.group != candidate.group:
            raise CandidateInputError(
                "the same canonical URL has conflicting tenant groups"
            )
        merged = tuple(sorted(set(previous.strata) | set(candidate.strata)))
        seen[candidate.canonical_url] = replace(previous, strata=merged)
        duplicates += 1
    ordered = sorted(
        seen.values(),
        key=lambda item: (item.campaign, item.group, item.canonical_url),
    )
    return tuple(ordered), duplicates


def _materialize(
    candidates: Sequence[SourceCandidate],
    *,
    batch_id: str,
    source_id: str,
    source_sha256: str,
) -> tuple[Candidate, ...]:
    result: list[Candidate] = []
    for index, candidate in enumerate(candidates, start=1):
        result.append(
            Candidate(
                case_id=f"cand-{batch_id}-{index:04d}",
                batch_id=batch_id,
                source_id=source_id,
                canonical_url=candidate.canonical_url,
                group=candidate.group,
                campaign=candidate.campaign,
                candidate_provenance=candidate.candidate_provenance,
                discovered_at=candidate.discovered_at,
                strata=candidate.strata,
                source_entry_kind=candidate.source_entry_kind,
                source_sha256=source_sha256,
            )
        )
    return tuple(result)


# ---------------------------------------------------------------------------
# Input source
# ---------------------------------------------------------------------------


def _reject_future_observations(
    candidates: Sequence[Candidate | SourceCandidate],
    cutoff: datetime,
    *,
    stage: str,
) -> None:
    """Reject observations after the batch clock or generation instant."""

    future = [
        candidate for candidate in candidates if candidate.discovered_at > cutoff
    ]
    if future:
        raise CandidateTimeError(
            f"{len(future)} candidate observation(s) are after the {stage}; "
            "future observations cannot be admitted"
        )


def collect_from_input(
    input_path: str | Path,
    *,
    batch_id: str,
    campaign: str,
    max_candidates: int = MAX_BATCH_CANDIDATES,
    seed_not_admissible: bool = False,
    clock: Callable[[], datetime] = utc_now,
) -> CandidateBatch:
    """Read a reviewer/operator JSONL list and return an unlabeled batch."""

    batch_id = _validate_batch_id(batch_id)
    campaign = _validate_campaign(campaign)
    max_candidates = _validate_capacity(max_candidates)
    raw, records = _read_jsonl(Path(input_path))
    if not records:
        raise CandidateInputError("candidate input contains no rows")
    now = clock()
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise CandidateInputError("clock must return a timezone-aware datetime")
    default_discovered_at = now.astimezone(timezone.utc)
    parsed = [
        _parse_input_candidate(
            record,
            line_number=line_number,
            default_campaign=campaign,
            default_discovered_at=default_discovered_at,
        )
        for line_number, record in records
    ]
    _reject_future_observations(
        parsed, default_discovered_at, stage="batch clock"
    )
    unique, duplicates = _deduplicate(parsed)
    if len(unique) > max_candidates:
        raise CandidateCapacityError(
            f"input has {len(unique)} unique candidates, above the "
            f"{max_candidates}-candidate cap; split the batch instead of "
            "dropping candidates"
        )
    source_sha256 = hashlib.sha256(raw).hexdigest()
    candidates = _materialize(
        unique,
        batch_id=batch_id,
        source_id=SOURCE_INPUT,
        source_sha256=source_sha256,
    )
    return CandidateBatch(
        batch_id=batch_id,
        source_id=SOURCE_INPUT,
        source_label=_INPUT_SOURCE_LABEL,
        live_discovery=False,
        network_used=False,
        admission_status=(
            ADMISSION_SEED if seed_not_admissible else ADMISSION_INPUT
        ),
        seed_not_admissible=bool(seed_not_admissible),
        discovered_at=default_discovered_at,
        source_sha256=source_sha256,
        source_total_entries=None,
        sampled=False,
        input_row_count=len(records),
        duplicates_skipped=duplicates,
        max_candidates=max_candidates,
        selection_method="supplied input rows after canonical-URL deduplication",
        candidates=candidates,
    )


# ---------------------------------------------------------------------------
# Live CERT source
# ---------------------------------------------------------------------------


def _select_cert_entries(
    entries: Sequence[feeds.FeedEntry],
    *,
    batch_id: str,
    max_candidates: int,
) -> tuple[feeds.FeedEntry, ...]:
    if len(entries) <= max_candidates:
        return tuple(entries)
    # Deterministic hash ranking spreads the sample across the feed instead of
    # taking the first N rows.  The key is in memory only; it is not persisted
    # here and no candidate URL is requested.
    ranked = sorted(
        entries,
        key=lambda entry: hashlib.sha256(
            f"{batch_id}\0{entry.key}".encode("utf-8")
        ).digest(),
    )
    return tuple(ranked[:max_candidates])


def _cert_discovered_domains(
    entries: Sequence[feeds.FeedEntry],
    *,
    campaign: str,
    discovered_at: datetime,
) -> tuple[SourceCandidate, ...]:
    candidates: list[SourceCandidate] = []
    for entry in entries:
        canonical_url = f"https://{entry.key}/"
        try:
            parsed = parse_url(canonical_url)
        except URLInputError as exc:
            raise CandidateSourceError(
                f"CERT domain entry could not be canonicalized ({exc.reason})"
            ) from None
        group = parsed.tenant_group or parsed.hostname
        candidates.append(
            SourceCandidate(
                canonical_url=parsed.url,
                group=group,
                campaign=campaign,
                candidate_provenance=_CERT_PROVENANCE,
                discovered_at=discovered_at,
                strata=("unfamiliar_threat",),
                source_entry_kind="domain",
            )
        )
    return tuple(candidates)


def collect_from_cert(
    *,
    batch_id: str,
    campaign: str,
    max_candidates: int = MAX_BATCH_CANDIDATES,
    clock: Callable[[], datetime] = utc_now,
    downloader: Callable[..., DownloadResult] = feeds.download_source,
) -> CandidateBatch:
    """Read one configured CERT domain feed and return an unlabeled batch.

    The only network operation is the feed retrieval performed by
    ``downloader``.  The selected domains are parsed locally into candidate
    records; none of those candidate URLs is fetched or resolved.
    """

    batch_id = _validate_batch_id(batch_id)
    campaign = _validate_campaign(campaign)
    max_candidates = _validate_capacity(max_candidates)
    try:
        result = downloader(CERT_CONFIG, timeout=20.0, clock=clock)
    except FeedError as exc:
        raise CandidateSourceError(
            f"CERT candidate discovery failed ({exc.category})"
        ) from None
    if result.not_modified:
        raise CandidateSourceError(
            "CERT returned 304 without retained content; rerun without a "
            "conditional request"
        )
    if result.content is None:
        raise CandidateSourceError("CERT response contained no content")
    try:
        parsed_feed = feeds.parse_feed_with_stats(CERT_CONFIG, result.content)
        feeds.validate_feed(CERT_CONFIG, parsed_feed.entries)
    except FeedError as exc:
        raise CandidateSourceError(
            f"CERT feed validation failed ({exc.category})"
        ) from None
    entries = parsed_feed.entries
    selected = _select_cert_entries(
        entries, batch_id=batch_id, max_candidates=max_candidates
    )
    fetched_at = result.fetched_at
    if fetched_at is None:
        fetched_at = clock()
    fetched_at = _ensure_utc(fetched_at)
    content_sha256 = result.content_sha256
    if not content_sha256:
        content_sha256 = hashlib.sha256(result.content).hexdigest()
    source_candidates = _cert_discovered_domains(
        selected,
        campaign=campaign,
        discovered_at=fetched_at,
    )
    unique, duplicates = _deduplicate(source_candidates)
    if len(unique) > max_candidates:
        # Defensive; the selector already caps this.
        raise CandidateCapacityError("CERT selection exceeded the batch cap")
    candidates = _materialize(
        unique,
        batch_id=batch_id,
        source_id=SOURCE_CERT,
        source_sha256=content_sha256,
    )
    return CandidateBatch(
        batch_id=batch_id,
        source_id=SOURCE_CERT,
        source_label=_CERT_SOURCE_LABEL,
        live_discovery=True,
        network_used=True,
        admission_status=ADMISSION_LIVE,
        seed_not_admissible=False,
        discovered_at=fetched_at,
        source_sha256=content_sha256,
        source_total_entries=len(entries),
        sampled=len(entries) > max_candidates,
        input_row_count=0,
        duplicates_skipped=duplicates,
        max_candidates=max_candidates,
        selection_method=(
            "deterministic sha256(batch_id NUL domain) rank over the validated "
            "CERT domain feed; selected domain roots are parsed locally and "
            "never requested"
        ),
        candidates=candidates,
    )


def _ensure_utc(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise CandidateSourceError("source timestamp is not timezone-aware")
    return value.astimezone(timezone.utc)


# ---------------------------------------------------------------------------
# Output path safety and records
# ---------------------------------------------------------------------------


def _git_root(path: str | Path) -> Path | None:
    resolved = Path(path).resolve()
    for parent in (resolved, *resolved.parents):
        if (parent / ".git").exists():
            return parent
    return None


def ensure_safe_output_dir(path: str | Path) -> Path:
    """Return a resolved output directory, refusing tracked Git paths."""

    resolved = Path(path).resolve()
    root = _git_root(resolved)
    if root is not None:
        local_root = (root / ".local").resolve()
        try:
            relative = resolved.relative_to(local_root)
        except ValueError:
            raise CandidateOutputError(
                "inside the Git work tree, candidate output must be under "
                f"{local_root}; use .local/ or an external private directory"
            ) from None
        if not relative.parts:
            raise CandidateOutputError(
                "candidate output must be a batch directory under .local/, not "
                ".local itself"
            )
    if resolved.exists() and not resolved.is_dir():
        raise CandidateOutputError("candidate output path exists but is not a directory")
    return resolved


def _candidate_record(candidate: Candidate) -> dict[str, Any]:
    return {
        "schema_version": CANDIDATE_SCHEMA_VERSION,
        "case_id": candidate.case_id,
        "batch_id": candidate.batch_id,
        "source_id": candidate.source_id,
        "canonical_url": candidate.canonical_url,
        "group": candidate.group,
        "campaign": candidate.campaign,
        "candidate_provenance": candidate.candidate_provenance,
        "discovered_at": isoformat_utc(candidate.discovered_at),
        "strata": list(candidate.strata),
        "label_status": LABEL_STATUS_UNLABELED,
        "source_entry_kind": candidate.source_entry_kind,
        "source_sha256": candidate.source_sha256,
    }


def _stratum_counts(candidates: Sequence[Candidate]) -> dict[str, int]:
    counts = {stratum: 0 for stratum in STRATA}
    for candidate in candidates:
        for stratum in candidate.strata:
            counts[stratum] += 1
    return counts


def build_batch_status(
    batch: CandidateBatch,
    *,
    generated_at: datetime,
    candidates_sha256: str,
) -> dict[str, Any]:
    """Build a URL-free aggregate status object for a batch."""

    candidate_count = len(batch.candidates)
    campaigns = sorted({candidate.campaign for candidate in batch.candidates})
    return {
        "schema_version": BATCH_STATUS_VERSION,
        "tool": TOOL_NAME,
        "batch_id": batch.batch_id,
        "source_id": batch.source_id,
        "source_label": batch.source_label,
        "live_discovery": batch.live_discovery,
        "network_used": batch.network_used,
        "credentials_used": False,
        "candidate_urls_visited": 0,
        "admission_status": batch.admission_status,
        "seed_not_admissible": batch.seed_not_admissible,
        "candidate_count": candidate_count,
        "capacity": dict(TARGET_CAPACITY),
        "remaining_capacity": MAX_BATCH_CANDIDATES - candidate_count,
        "labeled": 0,
        "labels_emitted": 0,
        "label_status_counts": {LABEL_STATUS_UNLABELED: candidate_count},
        "stratum_counts": _stratum_counts(batch.candidates),
        "group_count": len({candidate.group for candidate in batch.candidates}),
        "campaign_count": len(campaigns),
        # Campaign names are free text and may themselves be locators.  Public
        # status and the copied reviewer packet expose the count only; the
        # restricted candidate file retains campaign attribution privately.
        "campaign_identifiers": "withheld_public_counts_only",
        "discovered_at": isoformat_utc(batch.discovered_at),
        "generated_at": isoformat_utc(generated_at),
        "source_sha256": batch.source_sha256,
        "source_total_entries": batch.source_total_entries,
        "sampled": batch.sampled,
        "input_row_count": batch.input_row_count,
        "duplicates_skipped": batch.duplicates_skipped,
        "max_candidates": batch.max_candidates,
        "selection_method": batch.selection_method,
        "candidate_schema_version": CANDIDATE_SCHEMA_VERSION,
        "candidates_file": "candidates.jsonl",
        "candidates_sha256": candidates_sha256,
        "reviewer_packet": _PACKET_DIRNAME,
        "notes": _BATCH_NOTES,
    }


# ---------------------------------------------------------------------------
# Reviewer packet and writing
# ---------------------------------------------------------------------------


def _default_template_dir() -> Path:
    return (
        Path(__file__).resolve().parents[1]
        / "fixtures"
        / "evaluation"
        / "collection-template"
    )


def _packet_readme(
    status: Mapping[str, Any],
    *,
    batch_dir_name: str,
) -> str:
    strata_rows = "\n".join(
        f"| `{stratum}` | {count} |"
        for stratum, count in status["stratum_counts"].items()
    )
    return f"""# Reviewer packet: {status['batch_id']}

**Restricted candidate batch — not a label set and not evidence.**

| Field | Value |
| --- | --- |
| Batch | `{status['batch_id']}` |
| Source | {status['source_label']} |
| Admission status | `{status['admission_status']}` |
| Candidates | {status['candidate_count']} |
| Labeled | {status['labeled']} |
| Label status | `{LABEL_STATUS_UNLABELED}` |
| Seed fallback | {str(status['seed_not_admissible']).lower()} |
| Batch directory | `{batch_dir_name}` |
| Candidate file | `../candidates.jsonl` (restricted) |
| Status file | `batch-status.json` (aggregate only) |

## Counts by stratum

| Stratum | Candidates |
| --- | ---: |
{strata_rows}

These rows are **candidate-discovery counts**, not labels.  A CERT feed entry
is not a dangerous label, and a clean candidate is not a benign label.

## Candidate file

`../candidates.jsonl` contains restricted canonical URLs and tenant groups.
Do not commit, publish or copy it into a public report.  The file has
`label_status="unlabeled"` on every row and contains no label field.  Never add
labels to it; the reviewer-held labels file is separate.

## Reviewer actions

1. Keep the candidate file and the real labels file outside Git.  This packet
   contains only public-safe templates and aggregate counts.
2. Establish each label independently of the Provider and feed.  Record
   `reviewer`, `provenance`, `label_time`, group and campaign.  Do not use CERT
   presence as the label.
3. Pin a real decision context per case: an operational snapshot ID and policy
   identity.  A synthetic demo snapshot is **not** valid for real-label
   evaluation.
4. Do not score candidates until that operational snapshot and policy are
   published/frozen.  Candidate collection is not a quality measurement.
5. Use `labels-template.jsonl` as a schema starting point and
   `custody-attestation-template.json` for the reviewer custody attestation.
   The placeholder digest must be replaced before the intake tool accepts it.
6. After freeze, use the intake tool with `--scope blind` and hand only the
   aggregate public report to the release-evidence owner.

## Capacity

The protocol target is 200 benign / 200 dangerous / 50 ambiguous.  Candidate
collection cannot assign classes; it enforces the total
{status['capacity']['total']}-candidate batch cap and records the class target.
Apply class quotas when the reviewer builds the final labels file.  This batch
has {status['remaining_capacity']} candidate slots remaining in the total cap.

## Privacy

This packet contains no candidate URL, no real label, no campaign name and no
reviewer identity.  The candidate file next to it is restricted.  Public reports
must contain only aggregate counts, rates, intervals and gate statuses.
"""


def _candidate_template() -> str:
    row = {
        "url": "https://candidate-template.test/pay",
        "group": "candidate-template.test",
        "campaign": "campaign-template-2026-11",
        "candidate_provenance": (
            "Replace with reviewer/operator discovery provenance; template "
            "only, not evidence."
        ),
        "discovered_at": "2026-11-22T00:00:00Z",
        "strata": ["unfamiliar_threat"],
    }
    return json.dumps(row, sort_keys=True) + "\n"


def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def write_batch(
    batch: CandidateBatch,
    output_dir: str | Path,
    *,
    generated_at: datetime | None = None,
    template_dir: str | Path | None = None,
) -> BatchWriteResult:
    """Write candidates, aggregate status and a public-safe reviewer packet."""

    destination = ensure_safe_output_dir(output_dir)
    if not batch.candidates:
        raise CandidateCapacityError("candidate batch is empty")
    if len(batch.candidates) > MAX_BATCH_CANDIDATES:
        raise CandidateCapacityError(
            f"candidate batch has {len(batch.candidates)} rows, above the "
            f"{MAX_BATCH_CANDIDATES}-candidate cap"
        )
    for name in ("candidates.jsonl", "batch-status.json", _PACKET_DIRNAME):
        if (destination / name).exists():
            raise CandidateOutputError(
                f"{destination} already contains {name}; use a new batch directory"
            )
    templates = (
        Path(template_dir).resolve()
        if template_dir is not None
        else _default_template_dir()
    )
    labels_template = templates / "labels-template.jsonl"
    custody_template = templates / "custody-attestation-template.json"
    if not labels_template.is_file() or not custody_template.is_file():
        raise CandidateOutputError(
            "public-safe collection templates are missing; expected "
            f"{labels_template} and {custody_template}"
        )
    generated = _ensure_utc(generated_at) if generated_at is not None else utc_now()
    _reject_future_observations(
        batch.candidates, generated, stage="batch generation time"
    )
    destination.mkdir(parents=True, exist_ok=True)
    candidates_path = destination / "candidates.jsonl"
    records = [_candidate_record(candidate) for candidate in batch.candidates]
    candidate_text = (
        "\n".join(
            json.dumps(record, sort_keys=True, ensure_ascii=False)
            for record in records
        )
        + "\n"
    )
    candidate_bytes = candidate_text.encode("utf-8")
    candidates_sha256 = hashlib.sha256(candidate_bytes).hexdigest()
    candidates_path.write_bytes(candidate_bytes)
    status = build_batch_status(
        batch,
        generated_at=generated,
        candidates_sha256=candidates_sha256,
    )
    status_path = destination / "batch-status.json"
    _write_json(status_path, status)

    packet_dir = destination / _PACKET_DIRNAME
    packet_dir.mkdir()
    (packet_dir / "README.md").write_text(
        _packet_readme(status, batch_dir_name=destination.name),
        encoding="utf-8",
    )
    (packet_dir / "candidate-template.jsonl").write_text(
        _candidate_template(), encoding="utf-8"
    )
    shutil.copyfile(labels_template, packet_dir / "labels-template.jsonl")
    shutil.copyfile(
        custody_template, packet_dir / "custody-attestation-template.json"
    )
    _write_json(packet_dir / "batch-status.json", status)
    return BatchWriteResult(
        output_dir=destination,
        candidates_path=candidates_path,
        status_path=status_path,
        packet_dir=packet_dir,
        status=status,
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

_EXAMPLES = """\
examples:
  python -m tools.collect_candidates --source input \\
      --input .local/collection/seed-candidates.jsonl \\
      --output-dir .local/collection/batch-001 \\
      --batch-id batch-001 --campaign seed-not-admissible-2026-11-22 \\
      --seed-not-admissible

  python -m tools.collect_candidates --source cert --allow-network \\
      --output-dir .local/collection/batch-001 \\
      --batch-id batch-001 --campaign cert-public-2026-11-22 \\
      --max-candidates 30

Candidates are unlabeled. A feed entry is not a label. The tool never visits a
candidate URL, never accepts labels/keys and refuses tracked Git output paths.
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tools.collect_candidates",
        description=(
            "Collect unlabeled candidates into a restricted local batch. "
            "No labels, no candidate URL visits and no PhishTank access."
        ),
        epilog=_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--source",
        choices=("input", "cert"),
        required=True,
        help="reviewer/operator JSONL input or the configured public CERT feed",
    )
    parser.add_argument(
        "--input",
        default=None,
        help="candidate JSONL when --source input is selected",
    )
    parser.add_argument(
        "--allow-network",
        action="store_true",
        help="explicit interlock required for --source cert",
    )
    parser.add_argument(
        "--seed-not-admissible",
        action="store_true",
        help=(
            "mark an input batch as a synthetic seed that is not admissible "
            "for real-label evaluation"
        ),
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        help="batch directory under .local/ or an external private directory",
    )
    parser.add_argument("--batch-id", required=True, help="short batch identifier")
    parser.add_argument("--campaign", required=True, help="discovery campaign identifier")
    parser.add_argument(
        "--max-candidates",
        type=int,
        default=MAX_BATCH_CANDIDATES,
        help=(
            "maximum candidates in this batch; default and hard maximum "
            f"{MAX_BATCH_CANDIDATES}"
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.source == "input":
        if args.input is None:
            parser.error("--source input requires --input")
        if args.allow_network:
            parser.error("--allow-network is only valid with --source cert")
    else:
        if args.input is not None:
            parser.error("--source cert does not accept --input")
        if not args.allow_network:
            parser.error("--source cert requires --allow-network")
        if args.seed_not_admissible:
            parser.error("--seed-not-admissible is only valid with --source input")
    try:
        _validate_capacity(args.max_candidates)
        _validate_batch_id(args.batch_id)
        _validate_campaign(args.campaign)
        ensure_safe_output_dir(args.output_dir)
    except CandidateCollectionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        if args.source == "input":
            batch = collect_from_input(
                args.input,
                batch_id=args.batch_id,
                campaign=args.campaign,
                max_candidates=args.max_candidates,
                seed_not_admissible=args.seed_not_admissible,
            )
        else:
            batch = collect_from_cert(
                batch_id=args.batch_id,
                campaign=args.campaign,
                max_candidates=args.max_candidates,
            )
    except (CandidateCollectionError, FeedError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        if args.source == "cert":
            print(
                "hint: if live CERT access is unavailable, create a JSONL seed "
                "candidate file and use --source input --seed-not-admissible.",
                file=sys.stderr,
            )
        return 2

    try:
        result = write_batch(batch, args.output_dir)
    except CandidateCollectionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: could not write candidate batch: {exc}", file=sys.stderr)
        return 1

    status = result.status
    print(
        "candidate_batch: "
        f"batch_id={status['batch_id']} "
        f"source={status['source_id']} "
        f"candidates={status['candidate_count']} "
        f"unlabeled={status['label_status_counts'][LABEL_STATUS_UNLABELED]} "
        f"labeled={status['labeled']} "
        f"admission_status={status['admission_status']} "
        f"output={result.output_dir}"
    )
    print(
        "strata: "
        + ", ".join(
            f"{name}={count}"
            for name, count in status["stratum_counts"].items()
            if count
        )
    )
    if status["seed_not_admissible"]:
        print(
            "note: seed_not_admissible; this batch is synthetic and is not "
            "valid real-label evidence."
        )
    print(
        "note: candidates are unlabeled; no candidate URL was visited. "
        "Operational snapshot/policy evidence is still required before scoring."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
