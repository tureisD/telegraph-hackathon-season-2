"""Immutable, generation-pinned SQLite snapshots for URL evidence.

Layout under ``state_dir``::

    current.json                       atomically replaced pointer
    snapshots/<snapshot_id>.sqlite     immutable generation database
    snapshots/<snapshot_id>.json       immutable generation metadata
    snapshots/.staging-<uuid>.sqlite   transient build file (same directory)
    .sync.lock                          OS-owned writer lock (never unlinked)

A writer builds the database in a unique staging file in ``snapshots/``,
commits it, runs ``PRAGMA integrity_check``, closes it, hashes the final bytes,
renames it to a unique filename, publishes the matching metadata JSON and only
then atomically replaces ``current.json``.  Readers open one generation per
decision through a read-only ``mode=ro&immutable=1`` URI, so a refresh never
changes evidence underneath an in-flight request.

Freshness is derived from each source's last successful check time, never from
process uptime or the generation's creation time.  The fresh interval is
``checked_at <= at < checked_at + stale_after_seconds``: the check instant is
fresh, and the exact TTL boundary is stale.  A decision instant before a
source's check time is ``future``, never fresh, and its ``age_seconds`` is a
negative number (the number of whole seconds between the decision instant and
the check).  Evidence from the future is excluded from lookup and readiness.

A 304 confirmation advances that check time while retaining the old digest,
count and entries, but only when the request carried a conditional validator
and the retained representation still matches it; an unconditional or
contradictory 304 is a failed retrieval.  A failed retrieval retains the old
check time, so the source keeps aging toward stale.  A 304 or failed
carry-forward requires a prior verified record from the same generation mode; a
synthetic record is never carried into a real generation.  Publication accepts
a ``RefreshPlan`` and merges sources the latest generation gained while a fetch
was in flight; a stale conditional check raises ``refresh_plan_stale``.  A plan
that expected a previous generation but finds ``current.json`` absent under the
writer lock raises ``refresh_plan_previous_missing`` and publishes nothing; the
same happens when the pointer is absent but immutable generation files remain,
because those files are ambiguous between pointer loss and an interrupted first
publication and are never adopted automatically.  Only a plan whose store has
neither an expected prior generation nor retained generation files may perform
a first publication.
Publication rejects source timestamps after ``created_at`` and rejects an
observation older than the prior verified check for that source, so a delayed
writer cannot reverse newer evidence.

Writer exclusion is owned by the operating system (``msvcrt.locking`` on
Windows, ``fcntl.flock`` on POSIX), so a crashed process releases the lock and
the ``.sync.lock`` path is never unlinked by a process that does not own it.

Stable ``SnapshotError`` codes for the time/provenance contract are:
``snapshot_id_invalid``, ``snapshot_not_found``, ``metadata_database_mismatch``,
``generation_mode_transition_carries_prior``, ``source_unchanged_without_prior``,
``source_unchanged_without_condition``, ``refresh_plan_stale``,
``refresh_plan_previous_missing``, ``fixture_over_operational_state``,
``source_checked_at_regressed``, ``source_checked_at_future``,
``source_fetched_at_future``, ``source_last_error_at_future`` and
``prior_generation_unreadable``.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import threading
import time
import urllib.parse
import uuid
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterator, Sequence

if os.name == "nt":
    import msvcrt
else:
    import fcntl

from .feeds import ensure_aware_utc, isoformat_utc, parse_iso8601_utc
from .health import ReadinessReport, SourceHealth, SourceStatus
from .urls import ParsedURL, URLInputError, domain_covers

SNAPSHOT_SCHEMA_VERSION = 1
POINTER_SCHEMA_VERSION = 1
SQLITE_USER_VERSION = 1
CURRENT_POINTER = "current.json"
SNAPSHOTS_DIR = "snapshots"
SNAPSHOT_ID_PATTERN = re.compile(r"^snap-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}$")
VALIDATED_CACHE_LIMIT = 8
_LOCK_DIAGNOSTIC_BYTES = 96

SOURCE_RESULTS = (
    "downloaded",
    "unchanged",
    "retained_after_error",
    "unavailable",
)


class SnapshotError(RuntimeError):
    """The pointer, metadata, digest or SQLite generation is not usable."""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class EvidenceMatch:
    """One fresh source entry matching a parsed URL.

    ``key`` is the matched entry key (an exact URL or a listed domain).  It is
    in-memory evidence and must not be written to request or readiness logs.
    """

    source_id: str
    scope: str
    key: str = field(repr=False)
    checked_at: datetime


@dataclass(frozen=True)
class SourceIdentity:
    """The published identity of one source that a refresh plan read.

    A later publication compares these values with the latest generation under
    the writer lock.  A 304 is only an unchanged confirmation when the retained
    digest, count and conditional validators still correspond.
    """

    source_id: str
    checked_at: datetime | None
    content_sha256: str | None
    entry_count: int
    etag: str | None
    last_modified: str | None


@dataclass(frozen=True)
class SourceRecord:
    """Per-source metadata retained in one generation."""

    source_id: str
    scope: str
    required: bool
    stale_after_seconds: int
    checked_at: datetime | None
    fetched_at: datetime | None
    content_sha256: str | None
    content_bytes: int
    entry_count: int
    etag: str | None
    last_modified: str | None
    last_result: str
    last_error_category: str | None
    last_error_at: datetime | None

    def identity(self) -> SourceIdentity:
        """Return the fields an operational refresh must bind before fetching."""

        return SourceIdentity(
            source_id=self.source_id,
            checked_at=self.checked_at,
            content_sha256=self.content_sha256,
            entry_count=self.entry_count,
            etag=self.etag,
            last_modified=self.last_modified,
        )

    def status_at(self, at: datetime) -> SourceStatus:
        """Classify this source at ``at``.

        The fresh interval is half-open: ``checked_at <= at`` and
        ``at - checked_at < stale_after_seconds``.  A decision instant before
        ``checked_at`` is ``future``; it is never fresh.
        """

        if self.checked_at is None:
            return "error" if self.last_error_category is not None else "missing"
        if at < self.checked_at:
            return "future"
        if (at - self.checked_at).total_seconds() < self.stale_after_seconds:
            return "fresh"
        return "stale"

    def age_at(self, at: datetime) -> int | None:
        """Whole seconds since the check, or a negative value for ``future``.

        ``None`` means there is no successful check at all.  Future evidence
        returns a negative number rather than silently clamping to zero, so a
        readiness consumer cannot mistake it for a just-completed check.
        """

        if self.checked_at is None:
            return None
        return _age_seconds(self.checked_at, at)


@dataclass(frozen=True)
class EntryInput:
    """One entry supplied by a feed adapter."""

    key: str = field(repr=False)
    source_timestamp: str | None = None


@dataclass(frozen=True)
class SourceUpdate:
    """The outcome of one refresh attempt for one source.

    ``downloaded`` carries parsed entries and a new successful check time.
    ``unchanged`` is a server-confirmed 304: the store carries the previous
    digest, count, entries and original fetch time, and advances only the check
    time.  ``failed`` carries the previous successful state forward and records
    the new error category without advancing freshness.

    For a real (non-synthetic) ``unchanged`` update, ``condition_sent`` and at
    least one of ``conditional_etag``/``conditional_last_modified`` must name
    the condition actually placed on the request.  The publisher also compares
    those values with the latest generation under its lock.
    """

    source_id: str
    scope: str
    required: bool
    stale_after_seconds: int
    result: str
    checked_at: datetime | None = None
    fetched_at: datetime | None = None
    entries: tuple[EntryInput, ...] = ()
    content_sha256: str | None = None
    content_bytes: int = 0
    etag: str | None = None
    last_modified: str | None = None
    error_category: str | None = None
    attempted_at: datetime | None = None
    condition_sent: bool = False
    conditional_etag: str | None = None
    conditional_last_modified: str | None = None

    def __post_init__(self) -> None:
        if self.result not in ("downloaded", "unchanged", "failed"):
            raise ValueError(f"unsupported source result: {self.result!r}")
        if self.scope not in ("domain", "exact_url"):
            raise ValueError(f"unsupported scope: {self.scope!r}")
        if self.stale_after_seconds <= 0:
            raise ValueError("stale_after_seconds must be positive")
        if self.result == "downloaded":
            if self.checked_at is None:
                raise ValueError("downloaded updates need checked_at")
            if self.content_sha256 is None:
                raise ValueError("downloaded updates need a content digest")
        elif self.result == "unchanged" and self.checked_at is None:
            raise ValueError("unchanged updates need the new checked_at")


@dataclass(frozen=True)
class RefreshPlan:
    """The generation and source identities an operational refresh read.

    ``snapshot_id`` is the current generation observed before fetching.  A
    publisher that finds a newer generation preserves sources absent from the
    supplied updates and rejects an ``unchanged`` update whose condition no
    longer matches the latest source.  When ``snapshot_id`` names a generation
    but the pointer is absent at publication, the plan is stale: publication
    aborts with ``refresh_plan_previous_missing`` until the pointer is restored
    through the explicit recovery path.  A plan with ``snapshot_id=None`` is
    only a valid first publication when no immutable generation files remain;
    otherwise the pointer was lost rather than never created.
    """

    snapshot_id: str | None
    sources: tuple[SourceIdentity, ...] = ()


@dataclass
class _ConnectionState:
    connection: sqlite3.Connection
    lock: threading.Lock = field(default_factory=threading.Lock)
    closed: bool = False


@dataclass(frozen=True)
class Snapshot:
    """A pinned read-only generation.

    W04 opens exactly one of these per decision and closes it when the decision
    is recorded.  Old snapshots stay answerable while a new generation is
    published.
    """

    snapshot_id: str
    created_at: datetime
    synthetic: bool
    fixture_clock: datetime | None
    path: Path
    checksum: str
    _sources: tuple[SourceRecord, ...] = field(repr=False, compare=False)
    _state: _ConnectionState = field(repr=False, compare=False)

    @property
    def connection(self) -> sqlite3.Connection:
        """The read-only connection, exposed only for diagnostics and tests."""

        if self._state.closed:
            raise SnapshotError("snapshot_closed")
        return self._state.connection

    def source_details(self) -> tuple[SourceRecord, ...]:
        return self._sources

    def source_health(self, at: datetime) -> tuple[SourceHealth, ...]:
        instant = ensure_aware_utc(at, field_name="at")
        return tuple(
            SourceHealth(
                source_id=record.source_id,
                status=record.status_at(instant),
                required=record.required,
                age_seconds=record.age_at(instant),
            )
            for record in self._sources
        )

    def _validate_instant(self, at: datetime) -> datetime:
        return ensure_aware_utc(at, field_name="at")

    def lookup(self, parsed: ParsedURL, at: datetime) -> tuple[EvidenceMatch, ...]:
        """Return only entries whose source is fresh at ``at``."""

        instant = self._validate_instant(at)
        fresh = {
            record.source_id: record
            for record in self._sources
            if record.status_at(instant) == "fresh"
        }
        if not fresh:
            return ()

        source_ids = tuple(sorted(fresh))
        placeholders = ",".join("?" for _ in source_ids)
        prefix = (
            "SELECT source_id, scope, key FROM entries "
            f"WHERE source_id IN ({placeholders}) AND "
        )
        params: list[object] = list(source_ids)
        rows: list[tuple[str, str, str]] = []
        with self._state.lock:
            if self._state.closed:
                raise SnapshotError("snapshot_closed")
            connection = self._state.connection
            exact = connection.execute(
                prefix + "scope = 'exact_url' AND key = ?",
                [*params, parsed.url],
            ).fetchall()
            rows.extend((row[0], row[1], row[2]) for row in exact)
            if not parsed.is_ip_literal:
                candidates = _domain_candidates(parsed.hostname)
                qmarks = ",".join("?" for _ in candidates)
                domain = connection.execute(
                    prefix + f"scope = 'domain' AND key IN ({qmarks})",
                    [*params, *candidates],
                ).fetchall()
                rows.extend((row[0], row[1], row[2]) for row in domain)

        matches: list[EvidenceMatch] = []
        for source_id, scope, key in rows:
            if scope == "domain":
                try:
                    if not domain_covers(key, parsed.hostname):
                        continue
                except URLInputError:
                    continue
            record = fresh[source_id]
            if record.checked_at is None:
                continue
            matches.append(
                EvidenceMatch(
                    source_id=source_id,
                    scope=scope,
                    key=key,
                    checked_at=record.checked_at,
                )
            )
        matches.sort(key=lambda match: (match.source_id, match.scope, match.key))
        return tuple(matches)

    def _source_entries(self, source_id: str) -> tuple[EntryInput, ...]:
        with self._state.lock:
            if self._state.closed:
                raise SnapshotError("snapshot_closed")
            rows = self._state.connection.execute(
                "SELECT key, source_timestamp FROM entries "
                "WHERE source_id = ? ORDER BY key",
                (source_id,),
            ).fetchall()
        return tuple(EntryInput(key=row[0], source_timestamp=row[1]) for row in rows)

    def close(self) -> None:
        with self._state.lock:
            if self._state.closed:
                return
            self._state.closed = True
            try:
                self._state.connection.close()
            except sqlite3.Error:
                pass


def _age_seconds(checked_at: datetime, at: datetime) -> int:
    """Floor whole elapsed seconds; negative when ``checked_at`` is in future."""

    return math.floor((at - checked_at).total_seconds())


def _domain_candidates(hostname: str) -> tuple[str, ...]:
    labels = hostname.split(".")
    return tuple(".".join(labels[index:]) for index in range(len(labels)))


class GenerationStore:
    """Readiness and per-request snapshot access over a state directory."""

    def __init__(
        self,
        state_dir: str | Path,
        *,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        if not callable(clock):
            raise TypeError("clock must be callable")
        self.state_dir = Path(state_dir)
        self.clock = clock
        self._validated_lock = threading.Lock()
        # Bounded LRU: recent generations stay validated while their pointer and
        # file identity are unchanged.  A rewritten file changes its stat
        # identity and therefore its key, forcing a fresh digest/integrity pass.
        self._validated: OrderedDict[tuple[object, ...], _ValidatedGeneration] = (
            OrderedDict()
        )

    def open_snapshot(self, snapshot_id: str | None = None) -> Snapshot | None:
        """Open the current generation, or one explicitly named generation.

        ``snapshot_id=None`` keeps current-pointer behavior.  An explicit id
        resolves only to ``snapshots/<id>.sqlite`` plus matching
        ``snapshots/<id>.json`` metadata.  Unknown ids raise
        ``SnapshotError("snapshot_not_found")``; malformed ids and traversal
        attempts raise ``SnapshotError("snapshot_id_invalid")``.  There is no
        silent fallback to the current pointer.
        """

        if snapshot_id is None:
            pointer = _parse_pointer(self.state_dir)
            if pointer is None:
                return None
        else:
            pointer = _pointer_for_snapshot_id(self.state_dir, snapshot_id)
        return _snapshot_from_generation(self._validated_generation(pointer))

    def generation_ids(self) -> tuple[str, ...]:
        """Return retained, valid generation ids, newest first.

        Candidates must use the published ``snap-<UTC>-<digest-prefix>``
        filename convention and pass the same metadata, digest, SQLite
        integrity and generation-identity checks as a reader.  Corrupt or
        incomplete candidates are skipped rather than returned.
        """

        snapshots = self.state_dir / SNAPSHOTS_DIR
        try:
            candidates = sorted(snapshots.glob("snap-*.sqlite"))
        except OSError:
            return ()
        found: list[tuple[datetime, str]] = []
        for candidate in candidates:
            snapshot_id = candidate.name[: -len(".sqlite")]
            if SNAPSHOT_ID_PATTERN.fullmatch(snapshot_id) is None:
                continue
            try:
                pointer = _pointer_for_snapshot_id(self.state_dir, snapshot_id)
                generation = self._validated_generation(pointer)
            except (SnapshotError, OSError):
                continue
            found.append((generation.pointer.created_at, snapshot_id))
        found.sort(key=lambda item: (item[0], item[1]), reverse=True)
        return tuple(snapshot_id for _, snapshot_id in found)

    def has_published_generations(self) -> bool:
        """True when immutable generation files exist without requiring a pointer.

        Callers can distinguish a genuinely empty store from a pointer-loss
        state that still holds recoverable evidence.
        """

        return _has_immutable_generations(self.state_dir)

    def _validated_generation(self, pointer: _Pointer) -> _ValidatedGeneration:
        with self._validated_lock:
            cached = self._validated.get(pointer.cache_key)
            if cached is not None:
                self._validated.move_to_end(pointer.cache_key)
                return cached
            validated = _validate_generation(pointer)
            self._validated[pointer.cache_key] = validated
            while len(self._validated) > VALIDATED_CACHE_LIMIT:
                self._validated.popitem(last=False)
            return validated

    def readiness(self) -> ReadinessReport:
        try:
            snapshot = self.open_snapshot()
        except SnapshotError:
            return ReadinessReport(reasons=("invalid_generation",))
        if snapshot is None:
            return ReadinessReport(reasons=("no_generation",))
        try:
            at = self.clock()
            sources = snapshot.source_health(at)
        finally:
            snapshot.close()

        reasons: list[str] = []
        required = [source for source in sources if source.required]
        if not required:
            reasons.append("no_required_sources")
        else:
            # Clock/provenance violation: a required source claims a check
            # later than the decision instant.  It blocks readiness even when
            # another required source is fresh, because the snapshot cannot be
            # trusted to describe the requested instant.
            if any(source.status == "future" for source in required):
                reasons.append("required_evidence_future")
            if not any(source.status == "fresh" for source in required):
                reasons.append("no_usable_required_source")
        return ReadinessReport(
            snapshot_id=snapshot.snapshot_id,
            sources=sources,
            reasons=tuple(reasons),
        )


# ---------------------------------------------------------------------------
# Pointer and metadata validation
# ---------------------------------------------------------------------------


def _pointer_path(state_dir: Path) -> Path:
    return state_dir / CURRENT_POINTER


def _read_text_with_retry(
    path: Path,
    *,
    attempts: int = 20,
    delay: float = 0.005,
) -> str:
    """Read a small JSON file across an atomic replacement on Windows.

    ``os.replace`` is atomic, but a Windows reader that already holds the
    destination open can briefly receive a sharing violation.  Retrying a
    handful of times preserves the old-or-new guarantee without widening the
    observable state.
    """

    for attempt in range(attempts):
        try:
            return path.read_text(encoding="utf-8")
        except PermissionError:
            if attempt + 1 >= attempts:
                raise
            time.sleep(delay)
    raise AssertionError("unreachable")


def _read_json_object(
    path: Path,
    label: str,
    *,
    missing_ok: bool = False,
) -> dict[str, object] | None:
    try:
        text = _read_text_with_retry(path)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise SnapshotError(f"{label}_missing") from None
    except OSError:
        raise SnapshotError(f"{label}_unreadable") from None
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        raise SnapshotError(f"{label}_invalid_json") from None
    if not isinstance(value, dict):
        raise SnapshotError(f"{label}_not_an_object")
    return value


def _relative_path(root: Path, value: object, label: str) -> Path:
    if not isinstance(value, str) or value == "":
        raise SnapshotError(f"{label}_invalid")
    candidate = Path(value)
    if candidate.is_absolute() or candidate.drive:
        raise SnapshotError(f"{label}_absolute")
    if any(part == ".." for part in candidate.parts):
        raise SnapshotError(f"{label}_traversal")
    resolved = (root / candidate).resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        raise SnapshotError(f"{label}_outside_state_dir") from None
    return resolved


def _optional_timestamp(value: object, label: str) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SnapshotError(f"{label}_invalid")
    try:
        return parse_iso8601_utc(value, field_name=label)
    except ValueError:
        raise SnapshotError(f"{label}_invalid") from None


def _required_timestamp(value: object, label: str) -> datetime:
    if not isinstance(value, str):
        raise SnapshotError(f"{label}_invalid")
    try:
        return parse_iso8601_utc(value, field_name=label)
    except ValueError:
        raise SnapshotError(f"{label}_invalid") from None


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        raise SnapshotError("database_unreadable") from None
    return digest.hexdigest()


def _readonly_uri(path: Path) -> str:
    encoded = urllib.parse.quote(path.as_posix(), safe="/:")
    return f"file:{encoded}?mode=ro&immutable=1"


def _open_readonly(path: Path) -> sqlite3.Connection:
    try:
        connection = sqlite3.connect(
            _readonly_uri(path),
            uri=True,
            timeout=5.0,
            check_same_thread=False,
        )
    except sqlite3.Error:
        raise SnapshotError("database_unopenable") from None
    try:
        connection.execute("PRAGMA query_only = ON")
    except sqlite3.Error:
        connection.close()
        raise SnapshotError("database_unopenable") from None
    return connection


def _verify_sqlite(connection: sqlite3.Connection) -> None:
    try:
        version = connection.execute("PRAGMA user_version").fetchone()
        if version is None or version[0] != SQLITE_USER_VERSION:
            raise SnapshotError("database_wrong_schema_version")
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        if not {"generations", "sources", "entries"} <= tables:
            raise SnapshotError("database_wrong_schema")
        integrity = connection.execute("PRAGMA integrity_check").fetchone()
        if integrity is None or integrity[0] != "ok":
            raise SnapshotError("database_integrity_check_failed")
    except sqlite3.Error:
        raise SnapshotError("database_invalid") from None


def _load_sources(connection: sqlite3.Connection) -> tuple[SourceRecord, ...]:
    try:
        rows = connection.execute(
            """
            SELECT source_id, scope, required, stale_after_seconds,
                   checked_at, fetched_at, content_sha256, content_bytes,
                   entry_count, etag, last_modified, last_result,
                   last_error_category, last_error_at
            FROM sources
            ORDER BY source_id
            """
        ).fetchall()
    except sqlite3.Error:
        raise SnapshotError("database_wrong_schema") from None

    records: list[SourceRecord] = []
    for row in rows:
        try:
            records.append(
                SourceRecord(
                    source_id=row[0],
                    scope=row[1],
                    required=bool(row[2]),
                    stale_after_seconds=int(row[3]),
                    checked_at=_optional_timestamp(row[4], "checked_at"),
                    fetched_at=_optional_timestamp(row[5], "fetched_at"),
                    content_sha256=row[6],
                    content_bytes=int(row[7]),
                    entry_count=int(row[8]),
                    etag=row[9],
                    last_modified=row[10],
                    last_result=row[11],
                    last_error_category=row[12],
                    last_error_at=_optional_timestamp(row[13], "last_error_at"),
                )
            )
        except (TypeError, ValueError):
            raise SnapshotError("database_source_row_invalid") from None
    return tuple(records)


@dataclass(frozen=True)
class _Pointer:
    snapshot_id: str
    checksum: str
    created_at: datetime
    synthetic: bool
    fixture_clock: datetime | None
    database_path: Path
    metadata_path: Path
    cache_key: tuple[object, ...]


@dataclass(frozen=True)
class _ValidatedGeneration:
    pointer: _Pointer
    sources: tuple[SourceRecord, ...]


def _parse_checksum(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdefABCDEF" for character in value)
    ):
        raise SnapshotError(label)
    return value.lower()


def _generation_cache_key(
    *,
    snapshot_id: str,
    checksum: str,
    created_at: datetime,
    synthetic: bool,
    fixture_clock: datetime | None,
    database_path: Path,
    metadata_path: Path,
    database_stat: os.stat_result,
    metadata_stat: os.stat_result,
) -> tuple[object, ...]:
    """Identity of one validated generation for the bounded cache.

    Any pointer rewrite or file rewrite changes at least one declared field,
    the mtime, the size or the inode and therefore the key, forcing a new
    digest and integrity check.  Validation is never reused just because the
    snapshot id is equal.
    """

    return (
        snapshot_id,
        checksum,
        isoformat_utc(created_at),
        synthetic,
        None if fixture_clock is None else isoformat_utc(fixture_clock),
        str(database_path),
        str(metadata_path),
        database_stat.st_ino,
        database_stat.st_mtime_ns,
        database_stat.st_size,
        metadata_stat.st_ino,
        metadata_stat.st_mtime_ns,
        metadata_stat.st_size,
    )


def _pointer_for_snapshot_id(state_dir: Path, snapshot_id: object) -> _Pointer:
    """Resolve one explicit snapshot id without consulting ``current.json``."""

    if (
        not isinstance(snapshot_id, str)
        or SNAPSHOT_ID_PATTERN.fullmatch(snapshot_id) is None
    ):
        raise SnapshotError("snapshot_id_invalid")
    snapshots = state_dir / SNAPSHOTS_DIR
    database_path = snapshots / f"{snapshot_id}.sqlite"
    metadata_path = snapshots / f"{snapshot_id}.json"
    try:
        database_stat = database_path.stat()
        metadata_stat = metadata_path.stat()
    except OSError:
        raise SnapshotError("snapshot_not_found") from None
    if not database_path.is_file() or not metadata_path.is_file():
        raise SnapshotError("snapshot_not_found")

    metadata = _read_json_object(metadata_path, "metadata")
    if metadata.get("schema_version") != SNAPSHOT_SCHEMA_VERSION:
        raise SnapshotError("metadata_wrong_schema_version")
    if metadata.get("snapshot_id") != snapshot_id:
        raise SnapshotError("metadata_snapshot_id_mismatch")
    if metadata.get("database") != f"{snapshot_id}.sqlite":
        raise SnapshotError("metadata_database_mismatch")
    checksum = _parse_checksum(
        metadata.get("database_sha256"), "metadata_checksum_invalid"
    )
    created_at = _required_timestamp(metadata.get("created_at"), "metadata_created_at")
    synthetic_value = metadata.get("synthetic")
    if not isinstance(synthetic_value, bool):
        raise SnapshotError("metadata_synthetic_invalid")
    fixture_clock = _optional_timestamp(
        metadata.get("fixture_clock"), "metadata_fixture_clock"
    )
    cache_key = _generation_cache_key(
        snapshot_id=snapshot_id,
        checksum=checksum,
        created_at=created_at,
        synthetic=synthetic_value,
        fixture_clock=fixture_clock,
        database_path=database_path,
        metadata_path=metadata_path,
        database_stat=database_stat,
        metadata_stat=metadata_stat,
    )
    return _Pointer(
        snapshot_id=snapshot_id,
        checksum=checksum,
        created_at=created_at,
        synthetic=synthetic_value,
        fixture_clock=fixture_clock,
        database_path=database_path,
        metadata_path=metadata_path,
        cache_key=cache_key,
    )


def _has_immutable_generations(state_dir: Path) -> bool:
    """True when generation files remain even though ``current.json`` is absent.

    A pointer-less directory with immutable generation files is not a fresh
    store: replacing it as a first publication could orphan evidence that an
    explicit pointer-restoration step can still recover.
    """

    snapshots = state_dir / SNAPSHOTS_DIR
    try:
        return any(
            path.is_file() and path.name.startswith("snap-")
            for path in snapshots.iterdir()
        )
    except OSError:
        return False


def _parse_pointer(state_dir: Path) -> _Pointer | None:
    pointer_path = _pointer_path(state_dir)
    pointer = _read_json_object(pointer_path, "pointer", missing_ok=True)
    if pointer is None:
        return None

    if pointer.get("schema_version") != POINTER_SCHEMA_VERSION:
        raise SnapshotError("pointer_wrong_schema_version")
    snapshot_id = pointer.get("snapshot_id")
    if not isinstance(snapshot_id, str) or snapshot_id == "":
        raise SnapshotError("pointer_snapshot_id_invalid")
    checksum = _parse_checksum(pointer.get("database_sha256"), "pointer_checksum_invalid")
    created_at = _required_timestamp(pointer.get("created_at"), "pointer_created_at")
    synthetic_value = pointer.get("synthetic")
    if not isinstance(synthetic_value, bool):
        raise SnapshotError("pointer_synthetic_invalid")
    fixture_clock = _optional_timestamp(
        pointer.get("fixture_clock"), "pointer_fixture_clock"
    )
    database_path = _relative_path(
        state_dir, pointer.get("database_path"), "pointer_database"
    )
    metadata_path = _relative_path(
        state_dir, pointer.get("metadata_path"), "pointer_metadata"
    )
    try:
        database_stat = database_path.stat()
        metadata_stat = metadata_path.stat()
    except OSError:
        raise SnapshotError("generation_unreadable") from None
    if not database_path.is_file():
        raise SnapshotError("database_missing")

    cache_key = _generation_cache_key(
        snapshot_id=snapshot_id,
        checksum=checksum,
        created_at=created_at,
        synthetic=synthetic_value,
        fixture_clock=fixture_clock,
        database_path=database_path,
        metadata_path=metadata_path,
        database_stat=database_stat,
        metadata_stat=metadata_stat,
    )
    return _Pointer(
        snapshot_id=snapshot_id,
        checksum=checksum,
        created_at=created_at,
        synthetic=synthetic_value,
        fixture_clock=fixture_clock,
        database_path=database_path,
        metadata_path=metadata_path,
        cache_key=cache_key,
    )


def _validate_generation(pointer: _Pointer) -> _ValidatedGeneration:
    metadata = _read_json_object(pointer.metadata_path, "metadata")
    if metadata.get("schema_version") != SNAPSHOT_SCHEMA_VERSION:
        raise SnapshotError("metadata_wrong_schema_version")
    if metadata.get("snapshot_id") != pointer.snapshot_id:
        raise SnapshotError("metadata_snapshot_id_mismatch")
    metadata_checksum = metadata.get("database_sha256")
    if not isinstance(metadata_checksum, str) or metadata_checksum.lower() != pointer.checksum:
        raise SnapshotError("metadata_checksum_mismatch")

    actual_checksum = _sha256_file(pointer.database_path)
    if actual_checksum != pointer.checksum:
        raise SnapshotError("database_digest_mismatch")

    connection = _open_readonly(pointer.database_path)
    try:
        _verify_sqlite(connection)
        generation = connection.execute(
            "SELECT snapshot_id, created_at, synthetic, fixture_clock "
            "FROM generations"
        ).fetchall()
        if len(generation) != 1:
            raise SnapshotError("database_generation_invalid")
        row = generation[0]
        if row[0] != pointer.snapshot_id:
            raise SnapshotError("database_snapshot_id_mismatch")
        database_created_at = _required_timestamp(row[1], "database_created_at")
        if database_created_at != pointer.created_at:
            raise SnapshotError("database_created_at_mismatch")
        if bool(row[2]) is not pointer.synthetic:
            raise SnapshotError("database_synthetic_mismatch")
        database_fixture_clock = _optional_timestamp(
            row[3], "database_fixture_clock"
        )
        if database_fixture_clock != pointer.fixture_clock:
            raise SnapshotError("database_fixture_clock_mismatch")
        sources = _load_sources(connection)
    except sqlite3.Error:
        connection.close()
        raise SnapshotError("database_invalid") from None
    except Exception:
        connection.close()
        raise
    connection.close()
    return _ValidatedGeneration(pointer=pointer, sources=sources)


def _snapshot_from_generation(generation: _ValidatedGeneration) -> Snapshot:
    pointer = generation.pointer
    connection = _open_readonly(pointer.database_path)
    try:
        row = connection.execute("SELECT snapshot_id FROM generations").fetchone()
        if row is None or row[0] != pointer.snapshot_id:
            raise SnapshotError("database_generation_invalid")
    except sqlite3.Error:
        connection.close()
        raise SnapshotError("database_invalid") from None
    except Exception:
        connection.close()
        raise
    return Snapshot(
        snapshot_id=pointer.snapshot_id,
        created_at=pointer.created_at,
        synthetic=pointer.synthetic,
        fixture_clock=pointer.fixture_clock,
        path=pointer.database_path,
        checksum=pointer.checksum,
        _sources=generation.sources,
        _state=_ConnectionState(connection=connection),
    )


def _open_snapshot(state_dir: Path) -> Snapshot | None:
    pointer = _parse_pointer(state_dir)
    if pointer is None:
        return None
    return _snapshot_from_generation(_validate_generation(pointer))


# ---------------------------------------------------------------------------
# Publication
# ---------------------------------------------------------------------------

_SCHEMA = f"""
PRAGMA user_version = {SQLITE_USER_VERSION};

CREATE TABLE generations (
    snapshot_id TEXT NOT NULL PRIMARY KEY,
    created_at TEXT NOT NULL,
    synthetic INTEGER NOT NULL CHECK (synthetic IN (0, 1)),
    fixture_clock TEXT
);

CREATE TABLE sources (
    source_id TEXT NOT NULL PRIMARY KEY,
    scope TEXT NOT NULL CHECK (scope IN ('exact_url', 'domain')),
    required INTEGER NOT NULL CHECK (required IN (0, 1)),
    stale_after_seconds INTEGER NOT NULL CHECK (stale_after_seconds > 0),
    checked_at TEXT,
    fetched_at TEXT,
    content_sha256 TEXT,
    content_bytes INTEGER NOT NULL DEFAULT 0 CHECK (content_bytes >= 0),
    entry_count INTEGER NOT NULL DEFAULT 0 CHECK (entry_count >= 0),
    etag TEXT,
    last_modified TEXT,
    last_result TEXT NOT NULL,
    last_error_category TEXT,
    last_error_at TEXT
);

CREATE TABLE entries (
    source_id TEXT NOT NULL REFERENCES sources(source_id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    scope TEXT NOT NULL CHECK (scope IN ('exact_url', 'domain')),
    source_timestamp TEXT,
    PRIMARY KEY (source_id, key)
) WITHOUT ROWID;

CREATE INDEX entries_key_scope ON entries(key, scope);
"""


@dataclass(frozen=True)
class _FinalSource:
    source_id: str
    scope: str
    required: bool
    stale_after_seconds: int
    checked_at: datetime | None
    fetched_at: datetime | None
    content_sha256: str | None
    content_bytes: int
    entry_count: int
    etag: str | None
    last_modified: str | None
    last_result: str
    last_error_category: str | None
    last_error_at: datetime | None
    entries: tuple[EntryInput, ...] = field(repr=False)

    def record(self) -> SourceRecord:
        return SourceRecord(
            source_id=self.source_id,
            scope=self.scope,
            required=self.required,
            stale_after_seconds=self.stale_after_seconds,
            checked_at=self.checked_at,
            fetched_at=self.fetched_at,
            content_sha256=self.content_sha256,
            content_bytes=self.content_bytes,
            entry_count=self.entry_count,
            etag=self.etag,
            last_modified=self.last_modified,
            last_result=self.last_result,
            last_error_category=self.last_error_category,
            last_error_at=self.last_error_at,
        )


_LOCKS_GUARD = threading.Lock()
_WRITER_LOCKS: dict[str, threading.Lock] = {}


def _process_writer_lock(state_dir: Path) -> threading.Lock:
    key = str(state_dir.resolve())
    with _LOCKS_GUARD:
        lock = _WRITER_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _WRITER_LOCKS[key] = lock
        return lock


def _try_os_lock(descriptor: int) -> bool:
    """Try one non-blocking OS advisory lock; return False on contention."""

    if os.name == "nt":
        try:
            os.lseek(descriptor, 0, os.SEEK_SET)
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _release_os_lock(descriptor: int) -> None:
    try:
        if os.name == "nt":
            os.lseek(descriptor, 0, os.SEEK_SET)
            msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
    except OSError:
        # Closing the descriptor also releases an OS advisory lock.
        pass


def _write_lock_diagnostics(descriptor: int) -> None:
    """Overwrite the diagnostic owner line; the OS lock is the real owner."""

    line = f"{os.getpid()} {isoformat_utc(utc_now())}\n".encode("ascii")
    try:
        os.lseek(descriptor, 0, os.SEEK_SET)
        os.write(descriptor, line.ljust(_LOCK_DIAGNOSTIC_BYTES, b" "))
    except OSError:
        pass


@contextmanager
def _writer_lock(
    state_dir: Path,
    *,
    timeout: float,
) -> Iterator[None]:
    """Exclusive writer entry guarded by an OS-owned advisory lock.

    The in-process thread lock serializes writers within one interpreter.  The
    ``.sync.lock`` file is kept for diagnostics but is never unlinked: its
    ownership is the OS lock, which is released automatically when the holding
    process exits.  File age is not evidence of staleness.
    """

    state_dir.mkdir(parents=True, exist_ok=True)
    process_lock = _process_writer_lock(state_dir)
    if not process_lock.acquire(timeout=timeout):
        raise SnapshotError("writer_lock_timeout")
    lock_path = state_dir / ".sync.lock"
    deadline = time.monotonic() + timeout
    descriptor: int | None = None
    try:
        while descriptor is None:
            try:
                descriptor = os.open(
                    lock_path,
                    os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0),
                    0o600,
                )
            except OSError:
                if time.monotonic() >= deadline:
                    raise SnapshotError("writer_lock_timeout") from None
                time.sleep(0.05)
        if os.fstat(descriptor).st_size == 0:
            # msvcrt.locking can lock beyond EOF, but starting with one byte
            # keeps the region concrete on every supported Windows runtime.
            os.write(descriptor, b" ")
        while not _try_os_lock(descriptor):
            if time.monotonic() >= deadline:
                raise SnapshotError("writer_lock_timeout")
            time.sleep(0.05)
        _write_lock_diagnostics(descriptor)
        try:
            yield
        finally:
            _release_os_lock(descriptor)
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        process_lock.release()


def _finalize_source(
    update: SourceUpdate,
    previous: Snapshot | None,
    previous_records: dict[str, SourceRecord],
    attempted_at: datetime,
    *,
    synthetic: bool,
) -> _FinalSource:
    previous_record = previous_records.get(update.source_id)
    previous_entries: tuple[EntryInput, ...] = ()
    if previous is not None and previous_record is not None:
        previous_entries = previous._source_entries(update.source_id)
    if previous_record is not None and previous_record.scope != update.scope:
        raise SnapshotError("source_scope_changed")

    if update.result == "downloaded":
        entries = tuple(sorted(update.entries, key=lambda entry: entry.key))
        if not entries:
            raise SnapshotError("source_has_no_entries")
        keys = [entry.key for entry in entries]
        if len(set(keys)) != len(keys):
            raise SnapshotError("source_has_duplicate_keys")
        return _FinalSource(
            source_id=update.source_id,
            scope=update.scope,
            required=update.required,
            stale_after_seconds=update.stale_after_seconds,
            checked_at=ensure_aware_utc(update.checked_at, field_name="checked_at"),
            fetched_at=ensure_aware_utc(
                update.fetched_at or update.checked_at, field_name="fetched_at"
            ),
            content_sha256=update.content_sha256,
            content_bytes=update.content_bytes,
            entry_count=len(entries),
            etag=update.etag,
            last_modified=update.last_modified,
            last_result="downloaded",
            last_error_category=None,
            last_error_at=None,
            entries=entries,
        )

    if update.result == "unchanged":
        if (
            previous_record is None
            or previous_record.checked_at is None
            or previous_record.content_sha256 is None
        ):
            # A 304 proves only that the retained representation is unchanged.
            # Without a prior verified check and digest there is nothing to
            # carry, so the update cannot establish provenance.
            raise SnapshotError("source_unchanged_without_prior")
        if not synthetic:
            # A real unchanged check must name the conditional request that
            # produced it.  The validator must still describe the retained
            # representation under the publication lock; otherwise another
            # writer replaced this source while the request was in flight.
            if not update.condition_sent or (
                update.conditional_etag is None
                and update.conditional_last_modified is None
            ):
                raise SnapshotError("source_unchanged_without_condition")
            if update.conditional_etag is not None and (
                previous_record.etag is None
                or previous_record.etag != update.conditional_etag
            ):
                raise SnapshotError("refresh_plan_stale")
            if update.conditional_last_modified is not None and (
                previous_record.last_modified is None
                or previous_record.last_modified != update.conditional_last_modified
            ):
                raise SnapshotError("refresh_plan_stale")
        return _FinalSource(
            source_id=update.source_id,
            scope=update.scope,
            required=update.required,
            stale_after_seconds=update.stale_after_seconds,
            checked_at=ensure_aware_utc(update.checked_at, field_name="checked_at"),
            fetched_at=previous_record.fetched_at,
            content_sha256=previous_record.content_sha256,
            content_bytes=previous_record.content_bytes,
            entry_count=len(previous_entries),
            etag=update.etag if update.etag is not None else previous_record.etag,
            last_modified=(
                update.last_modified
                if update.last_modified is not None
                else previous_record.last_modified
            ),
            last_result="unchanged",
            last_error_category=None,
            last_error_at=None,
            entries=previous_entries,
        )

    error_category = update.error_category
    if error_category is None:
        error_category = "download_failed"
    attempted = ensure_aware_utc(
        update.attempted_at if update.attempted_at is not None else attempted_at,
        field_name="attempted_at",
    )

    if previous_record is None:
        return _FinalSource(
            source_id=update.source_id,
            scope=update.scope,
            required=update.required,
            stale_after_seconds=update.stale_after_seconds,
            checked_at=None,
            fetched_at=None,
            content_sha256=None,
            content_bytes=0,
            entry_count=0,
            etag=None,
            last_modified=None,
            last_result="unavailable",
            last_error_category=error_category,
            last_error_at=attempted,
            entries=(),
        )

    return _FinalSource(
        source_id=update.source_id,
        scope=update.scope,
        required=update.required,
        stale_after_seconds=update.stale_after_seconds,
        checked_at=previous_record.checked_at,
        fetched_at=previous_record.fetched_at,
        content_sha256=previous_record.content_sha256,
        content_bytes=previous_record.content_bytes,
        entry_count=len(previous_entries),
        etag=previous_record.etag,
        last_modified=previous_record.last_modified,
        last_result="retained_after_error",
        last_error_category=error_category,
        last_error_at=attempted,
        entries=previous_entries,
    )


def _final_source_from_record(
    record: SourceRecord,
    entries: tuple[EntryInput, ...],
) -> _FinalSource:
    """Copy one published source unchanged for a merged refresh plan."""

    return _FinalSource(
        source_id=record.source_id,
        scope=record.scope,
        required=record.required,
        stale_after_seconds=record.stale_after_seconds,
        checked_at=record.checked_at,
        fetched_at=record.fetched_at,
        content_sha256=record.content_sha256,
        content_bytes=record.content_bytes,
        entry_count=record.entry_count,
        etag=record.etag,
        last_modified=record.last_modified,
        last_result=record.last_result,
        last_error_category=record.last_error_category,
        last_error_at=record.last_error_at,
        entries=entries,
    )


def _identity_matches(
    record: SourceRecord | None,
    identity: SourceIdentity,
) -> bool:
    """True when a latest source record still has the plan's captured identity."""

    if record is None:
        return False
    return (
        record.source_id == identity.source_id
        and record.checked_at == identity.checked_at
        and record.content_sha256 == identity.content_sha256
        and record.entry_count == identity.entry_count
        and record.etag == identity.etag
        and record.last_modified == identity.last_modified
    )


def _build_database(path: Path, generation: dict[str, object], sources: Sequence[_FinalSource]) -> None:
    connection = sqlite3.connect(path, timeout=30.0)
    try:
        connection.execute("PRAGMA journal_mode = DELETE")
        connection.execute("PRAGMA synchronous = FULL")
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executescript(_SCHEMA)
        with connection:
            connection.execute(
                "INSERT INTO generations (snapshot_id, created_at, synthetic, fixture_clock) "
                "VALUES (?, ?, ?, ?)",
                (
                    generation["snapshot_id"],
                    generation["created_at"],
                    generation["synthetic"],
                    generation["fixture_clock"],
                ),
            )
            for source in sources:
                connection.execute(
                    """
                    INSERT INTO sources (
                        source_id, scope, required, stale_after_seconds,
                        checked_at, fetched_at, content_sha256, content_bytes,
                        entry_count, etag, last_modified, last_result,
                        last_error_category, last_error_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        source.source_id,
                        source.scope,
                        int(source.required),
                        source.stale_after_seconds,
                        _database_time(source.checked_at),
                        _database_time(source.fetched_at),
                        source.content_sha256,
                        source.content_bytes,
                        source.entry_count,
                        source.etag,
                        source.last_modified,
                        source.last_result,
                        source.last_error_category,
                        _database_time(source.last_error_at),
                    ),
                )
                rows = [
                    (
                        source.source_id,
                        entry.key,
                        source.scope,
                        entry.source_timestamp,
                    )
                    for entry in source.entries
                ]
                for start in range(0, len(rows), 5000):
                    connection.executemany(
                        "INSERT INTO entries (source_id, key, scope, source_timestamp) "
                        "VALUES (?, ?, ?, ?)",
                        rows[start : start + 5000],
                    )
        for source in sources:
            actual = connection.execute(
                "SELECT COUNT(*) FROM entries WHERE source_id = ?",
                (source.source_id,),
            ).fetchone()[0]
            if actual != source.entry_count:
                raise SnapshotError("database_entry_count_mismatch")
        integrity = connection.execute("PRAGMA integrity_check").fetchone()
        if integrity is None or integrity[0] != "ok":
            raise SnapshotError("database_integrity_check_failed")
    finally:
        connection.close()


def _database_time(value: datetime | None) -> str | None:
    return None if value is None else isoformat_utc(value)


def _metadata_payload(
    *,
    snapshot_id: str,
    created_at: datetime,
    synthetic: bool,
    fixture_clock: datetime | None,
    database_name: str,
    checksum: str,
    database_bytes: int,
    sources: Sequence[_FinalSource],
) -> dict[str, object]:
    return {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "snapshot_id": snapshot_id,
        "created_at": isoformat_utc(created_at),
        "synthetic": synthetic,
        "fixture_clock": None if fixture_clock is None else isoformat_utc(fixture_clock),
        "database": database_name,
        "database_sha256": checksum,
        "database_bytes": database_bytes,
        "sources": [
            {
                "source_id": source.source_id,
                "scope": source.scope,
                "required": source.required,
                "stale_after_seconds": source.stale_after_seconds,
                "checked_at": _database_time(source.checked_at),
                "fetched_at": _database_time(source.fetched_at),
                "content_sha256": source.content_sha256,
                "content_bytes": source.content_bytes,
                "count": source.entry_count,
                "etag": source.etag,
                "last_modified": source.last_modified,
                "last_result": source.last_result,
                "last_error_category": source.last_error_category,
                "last_error_at": _database_time(source.last_error_at),
            }
            for source in sources
        ],
    }


def _replace_with_retry(
    source: Path,
    destination: Path,
    *,
    attempts: int = 20,
    delay: float = 0.005,
) -> None:
    """Atomically replace a file, tolerating a transient Windows reader."""

    for attempt in range(attempts):
        try:
            os.replace(source, destination)
            return
        except PermissionError:
            if attempt + 1 >= attempts:
                raise
            time.sleep(delay)


def _write_json_atomic(path: Path, payload: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        _replace_with_retry(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _summary_sources(
    sources: Sequence[_FinalSource], at: datetime
) -> list[dict[str, object]]:
    result: list[dict[str, object]] = []
    for source in sources:
        record = source.record()
        result.append(
            {
                "source_id": source.source_id,
                "scope": source.scope,
                "required": source.required,
                "status": record.status_at(at),
                "age_seconds": record.age_at(at),
                "checked_at": _database_time(source.checked_at),
                "fetched_at": _database_time(source.fetched_at),
                "count": source.entry_count,
                "last_result": source.last_result,
                "error_category": source.last_error_category,
            }
        )
    return result


def _prune_generations(
    state_dir: Path,
    *,
    keep: int,
    minimum_age_seconds: float = 3600.0,
) -> None:
    snapshots = state_dir / SNAPSHOTS_DIR
    if not snapshots.is_dir():
        return
    try:
        databases = sorted(
            snapshots.glob("snap-*.sqlite"),
            key=lambda path: path.stat().st_mtime,
            reverse=True,
        )
    except OSError:
        return
    keep_names = {database.name for database in databases[:keep]}
    keep_names |= {
        database.with_suffix(".json").name
        for database in databases[:keep]
    }
    # The pointer is authoritative even if its file mtime is unusual.  Never
    # prune a file that the current generation references.
    try:
        pointer = json.loads(
            (state_dir / CURRENT_POINTER).read_text(encoding="utf-8")
        )
        if isinstance(pointer, dict):
            for key in ("database_path", "metadata_path"):
                value = pointer.get(key)
                if isinstance(value, str) and value:
                    keep_names.add(Path(value).name)
    except (OSError, json.JSONDecodeError):
        pass
    now = time.time()
    for path in list(snapshots.iterdir()):
        try:
            if path.is_dir():
                continue
            if path.name in keep_names:
                continue
            if not (path.name.startswith("snap-") or path.name.startswith(".staging-")):
                continue
            if now - path.stat().st_mtime < minimum_age_seconds:
                continue
            path.unlink()
        except (FileNotFoundError, OSError):
            continue


def _content_snapshot_id(
    created: datetime,
    synthetic: bool,
    fixture: datetime | None,
    sources: Sequence[_FinalSource],
) -> str:
    """Derive a stable id from the exact generation content.

    A fixture-driven sync must reproduce the same snapshot identity so that a
    replay fixture can pin it.  Real refreshes carry wall-clock check times, so
    their ids still change with content.  The id is not a substitute for the
    database digest; it only names the immutable generation.
    """

    material: dict[str, object] = {
        "created_at": isoformat_utc(created),
        "synthetic": synthetic,
        "fixture_clock": None if fixture is None else isoformat_utc(fixture),
        "sources": [
            {
                "source_id": source.source_id,
                "scope": source.scope,
                "required": source.required,
                "stale_after_seconds": source.stale_after_seconds,
                "checked_at": _database_time(source.checked_at),
                "fetched_at": _database_time(source.fetched_at),
                "content_sha256": source.content_sha256,
                "content_bytes": source.content_bytes,
                "entry_count": source.entry_count,
                "etag": source.etag,
                "last_modified": source.last_modified,
                "last_result": source.last_result,
                "last_error_category": source.last_error_category,
                "last_error_at": _database_time(source.last_error_at),
                "entries": [
                    {"key": entry.key, "source_timestamp": entry.source_timestamp}
                    for entry in sorted(source.entries, key=lambda item: item.key)
                ],
            }
            for source in sorted(sources, key=lambda item: item.source_id)
        ],
    }
    canonical = json.dumps(
        material, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    suffix = hashlib.sha256(canonical).hexdigest()[:10]
    return f"snap-{created.strftime('%Y%m%dT%H%M%SZ')}-{suffix}"


def _carries_prior_records(
    updates: Sequence[SourceUpdate],
    previous_records: dict[str, SourceRecord],
) -> bool:
    """True when any update would retain a prior source record instead of replacing it."""

    return any(
        update.result != "downloaded" and update.source_id in previous_records
        for update in updates
    )


def _validate_source_ordering(
    update: SourceUpdate,
    previous_record: SourceRecord | None,
) -> None:
    """Reject an older observation replacing a newer verified one."""

    if update.result not in ("downloaded", "unchanged"):
        return
    if update.checked_at is None or previous_record is None:
        return
    if previous_record.checked_at is None:
        return
    checked_at = ensure_aware_utc(update.checked_at, field_name="checked_at")
    if checked_at < previous_record.checked_at:
        raise SnapshotError("source_checked_at_regressed")


def _validate_final_source_times(
    sources: Sequence[_FinalSource],
    created: datetime,
) -> None:
    """No published record may claim a timestamp after the generation instant."""

    for source in sources:
        if source.checked_at is not None and source.checked_at > created:
            raise SnapshotError("source_checked_at_future")
        if source.fetched_at is not None and source.fetched_at > created:
            raise SnapshotError("source_fetched_at_future")
        if source.last_error_at is not None and source.last_error_at > created:
            raise SnapshotError("source_last_error_at_future")


def publish_generation(
    state_dir: str | Path,
    updates: Sequence[SourceUpdate],
    *,
    created_at: datetime,
    synthetic: bool,
    fixture_clock: datetime | None = None,
    keep_generations: int = 5,
    lock_timeout: float = 5.0,
    lock_stale_after: float = 600.0,
    refresh_plan: RefreshPlan | None = None,
    reject_operational_prior: bool = False,
) -> dict[str, object]:
    """Build, verify and atomically publish one immutable generation.

    ``refresh_plan`` binds an operational refresh to the generation and source
    identities it read before fetching.  Under the writer lock, a newer
    generation's sources that are absent from ``updates`` are merged unchanged;
    an ``unchanged`` update whose digest or conditional validator no longer
    matches the latest source raises ``refresh_plan_stale`` and publishes
    nothing.  ``reject_operational_prior`` makes a synthetic publication refuse
    to replace a current operational generation.  If ``current.json`` exists but
    cannot be read or validated under the writer lock, publication aborts with
    ``prior_generation_unreadable`` and leaves the pointer and generations
    untouched.  A plan whose ``snapshot_id`` names a generation observed before
    fetching aborts with ``refresh_plan_previous_missing`` when the pointer is
    absent at publication; the absence and every immutable generation are
    preserved.  A plan that expected no previous generation
    (``snapshot_id is None``) is still rejected when immutable generation files
    remain, because those files are ambiguous between pointer loss and an
    interrupted first publication.  Only a plan with no expected prior and no
    retained generation files, or a publication without a plan, may perform a
    first publication.  Restoring an externally removed pointer is an explicit
    recovery action; a never-published store is recovered in a separate clean
    state directory.  The publisher never adopts orphan files automatically.

    ``lock_stale_after`` is accepted for callers written before OS-owned
    advisory locks; file age no longer expires an owner.  A crashed process
    releases the lock when its handle is closed by the operating system.
    """

    del lock_stale_after

    if not isinstance(updates, Sequence) or len(updates) == 0:
        raise ValueError("at least one source update is required")
    if not isinstance(synthetic, bool):
        raise ValueError("synthetic must be a boolean")
    if refresh_plan is not None and not isinstance(refresh_plan, RefreshPlan):
        raise ValueError("refresh_plan must be a RefreshPlan")
    if not isinstance(reject_operational_prior, bool):
        raise ValueError("reject_operational_prior must be a boolean")
    if keep_generations < 1:
        raise ValueError("keep_generations must be at least one")
    created = ensure_aware_utc(created_at, field_name="created_at")
    fixture = (
        None
        if fixture_clock is None
        else ensure_aware_utc(fixture_clock, field_name="fixture_clock")
    )

    root = Path(state_dir)
    root.mkdir(parents=True, exist_ok=True)
    snapshots = root / SNAPSHOTS_DIR
    snapshots.mkdir(parents=True, exist_ok=True)

    with _writer_lock(root, timeout=lock_timeout):
        try:
            previous = _open_snapshot(root)
        except (SnapshotError, OSError) as exc:
            # ``_open_snapshot`` returns ``None`` only when ``current.json`` is
            # genuinely absent.  Any exception means an existing pointer could
            # not be read or validated.  Continuing with ``previous=None``
            # would treat every source this update does not mention as gone and
            # silently drop retained evidence, so fail closed instead.
            raise SnapshotError("prior_generation_unreadable") from exc
        if previous is None and refresh_plan is not None and (
            refresh_plan.snapshot_id is not None
            or _has_immutable_generations(root)
        ):
            # Either the refresh read a generation before fetching, or the
            # pointer is absent while immutable generations remain.  Treating
            # either as a first publication would replace or orphan evidence.
            # Restoring an externally removed pointer is an explicit recovery
            # action, not a publisher fallback.
            raise SnapshotError("refresh_plan_previous_missing")
        try:
            previous_records = (
                {record.source_id: record for record in previous.source_details()}
                if previous is not None
                else {}
            )
            latest_snapshot_id = (
                previous.snapshot_id if previous is not None else None
            )
            if (
                reject_operational_prior
                and previous is not None
                and not previous.synthetic
            ):
                # A fixture generation must never replace operational evidence,
                # even when the fixture clock is newer and every source is
                # supplied as a full replacement.
                raise SnapshotError("fixture_over_operational_state")

            ids = [update.source_id for update in updates]
            if len(set(ids)) != len(ids):
                raise SnapshotError("duplicate_source_id")

            merged_records: dict[str, SourceRecord] = {}
            plan_status = "not_requested"
            if refresh_plan is not None:
                planned_ids = set(ids)
                plan_status = (
                    "current"
                    if refresh_plan.snapshot_id == latest_snapshot_id
                    else "merged"
                )
                if plan_status == "current":
                    for identity in refresh_plan.sources:
                        if not _identity_matches(
                            previous_records.get(identity.source_id), identity
                        ):
                            plan_status = "stale_merged"
                            break
                # A refresh only owns the sources it supplied.  Anything the
                # latest generation gained while this fetch was in flight is
                # copied forward exactly, including its entries and times.
                for source_id, record in previous_records.items():
                    if source_id not in planned_ids:
                        merged_records[source_id] = record
                plan_identities = {
                    identity.source_id: identity for identity in refresh_plan.sources
                }
            else:
                plan_identities = {}

            carries_prior = _carries_prior_records(updates, previous_records)
            if merged_records:
                carries_prior = True
            if (
                previous is not None
                and previous.synthetic != synthetic
                and carries_prior
            ):
                # A mode change must be an actual replacement: otherwise a
                # synthetic hit or digest could be relabelled as operational
                # evidence without the source ever proving a real check.
                raise SnapshotError("generation_mode_transition_carries_prior")
            for update in updates:
                if (
                    refresh_plan is not None
                    and not synthetic
                    and update.result == "unchanged"
                ):
                    identity = plan_identities.get(update.source_id)
                    latest_record = previous_records.get(update.source_id)
                    if identity is None or latest_record is None:
                        raise SnapshotError("refresh_plan_stale")
                    if (
                        identity.content_sha256 != latest_record.content_sha256
                        or identity.entry_count != latest_record.entry_count
                    ):
                        # The retained representation changed while the
                        # conditional request was in flight.  A 304 for the
                        # older representation cannot confirm the newer one.
                        raise SnapshotError("refresh_plan_stale")
                _validate_source_ordering(
                    update, previous_records.get(update.source_id)
                )
            final_sources = [
                _finalize_source(
                    update,
                    previous,
                    previous_records,
                    created,
                    synthetic=synthetic,
                )
                for update in updates
            ]
            for source_id in sorted(merged_records):
                entries = (
                    previous._source_entries(source_id)
                    if previous is not None
                    else ()
                )
                final_sources.append(
                    _final_source_from_record(merged_records[source_id], entries)
                )
        finally:
            if previous is not None:
                previous.close()

        if not any(source.checked_at is not None for source in final_sources):
            raise SnapshotError("no_publishable_sources")
        _validate_final_source_times(final_sources, created)

        snapshot_id = _content_snapshot_id(created, synthetic, fixture, final_sources)
        database_name = f"{snapshot_id}.sqlite"
        metadata_name = f"{snapshot_id}.json"
        staging = snapshots / f".staging-{uuid.uuid4().hex}.sqlite"
        final_database = snapshots / database_name
        metadata_path = snapshots / metadata_name
        generation = {
            "snapshot_id": snapshot_id,
            "created_at": isoformat_utc(created),
            "synthetic": int(synthetic),
            "fixture_clock": None if fixture is None else isoformat_utc(fixture),
        }
        try:
            _build_database(staging, generation, final_sources)
            checksum = _sha256_file(staging)
            database_bytes = staging.stat().st_size
            if final_database.exists():
                # A repeat sync of identical content reuses the immutable file
                # instead of replacing it, so open Windows readers are safe.
                if _sha256_file(final_database) != checksum:
                    raise SnapshotError("snapshot_filename_collision")
            else:
                _replace_with_retry(staging, final_database)
        finally:
            try:
                staging.unlink()
            except FileNotFoundError:
                pass

        metadata = _metadata_payload(
            snapshot_id=snapshot_id,
            created_at=created,
            synthetic=synthetic,
            fixture_clock=fixture,
            database_name=database_name,
            checksum=checksum,
            database_bytes=database_bytes,
            sources=final_sources,
        )
        if metadata_path.exists():
            try:
                existing_metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise SnapshotError("metadata_collision_unreadable") from exc
            if existing_metadata.get("database_sha256") != checksum:
                raise SnapshotError("metadata_collision_checksum")
        else:
            _write_json_atomic(metadata_path, metadata)

        # Verify the referenced database exactly as a reader would before the
        # pointer is replaced.  A failure leaves the previous pointer intact.
        verification = _open_readonly(final_database)
        try:
            _verify_sqlite(verification)
            row = verification.execute(
                "SELECT snapshot_id FROM generations WHERE snapshot_id = ?",
                (snapshot_id,),
            ).fetchone()
        finally:
            verification.close()
        # The database schema does not store its own digest; the metadata and
        # pointer carry it.  Re-hash the final bytes here so the pointer is only
        # published after the referenced file verifies end to end.
        if _sha256_file(final_database) != checksum:
            raise SnapshotError("database_digest_mismatch")
        if row is None or row[0] != snapshot_id:
            raise SnapshotError("database_generation_invalid")

        pointer = {
            "schema_version": POINTER_SCHEMA_VERSION,
            "snapshot_id": snapshot_id,
            "created_at": isoformat_utc(created),
            "synthetic": synthetic,
            "fixture_clock": None if fixture is None else isoformat_utc(fixture),
            "database_path": f"{SNAPSHOTS_DIR}/{database_name}",
            "metadata_path": f"{SNAPSHOTS_DIR}/{metadata_name}",
            "database_sha256": checksum,
        }
        _write_json_atomic(root / CURRENT_POINTER, pointer)

        at = fixture if fixture is not None else created
        summary = {
            "published": True,
            "snapshot_id": snapshot_id,
            "path": str(final_database),
            "metadata_path": str(metadata_path),
            "checksum": checksum,
            "created_at": isoformat_utc(created),
            "synthetic": synthetic,
            "fixture_clock": None if fixture is None else isoformat_utc(fixture),
            "sources": _summary_sources(final_sources, at),
        }
        if refresh_plan is not None:
            summary["refresh_plan"] = {
                "expected_snapshot_id": refresh_plan.snapshot_id,
                "status": plan_status,
                "merged_sources": sorted(merged_records),
            }
        _prune_generations(root, keep=keep_generations)
        return summary
