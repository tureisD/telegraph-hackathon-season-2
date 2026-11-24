"""Validate a reviewer-held label set against a frozen decisions/predictions file.

This tool is the intake boundary for repair card L.  It does **not** collect
labels, fit a model, call a Provider or measure real quality.  It accepts:

* a labels file outside the Git work tree, written by an independent reviewer;
* a public-safe predictions/decisions input produced from a frozen run: either
  the row-oriented JSONL/JSON/CSV schema below or one sealed
  ``evaluation-freeze/1`` artifact from ``tools.freeze_predictions``;
* a ``label-custody/1`` attestation binding the reviewer's custody statement to
  the SHA-256 of the labels file and, when a freeze artifact is supplied, to the
  SHA-256 of that artifact file.

It then validates schema, timestamps, duplicate/conflicting cases, custody and
label timing; joins labels to decisions; and computes aggregate counts,
per-class gates, Wilson intervals, review/abstention rates and separate
provider-projected / buyer-issued action counts.  The four primary gates are
reported separately from the exploratory ambiguous-coverage result.

Two outputs are supported:

``--public-report PATH``
    An allowlisted aggregate report.  It contains no case ID, URL, hostname,
    note, provenance text, reviewer name or case-to-label mapping.

``--private-diagnostics PATH``
    An explicit reviewer-only opt-in.  It contains case IDs, labels and
    provenance/notes for debugging.  It prints a warning; keep it outside Git
    and never publish it.

On rejection the public CLI prints only a bounded category, the affected count
and a safe location/field class.  Case IDs, field values, paths, filenames and
free text stay in the explicitly requested private diagnostics file, if any.

Output publication
------------------
Every success and private-failure output is written to a uniquely created
temporary sibling (``tempfile.mkstemp``), flushed and fsynced, then published
with an atomic replacement through :mod:`evaluation.output`.  The writer never
uses a deterministic ``<destination>.tmp`` name, so a pre-existing sibling
such as ``public.json.tmp`` is neither reserved nor consumed.

Before any writer runs, every final destination is validated against the other
destinations and against the labels, decisions and custody inputs, including
resolved-path aliases, hardlinks and symlinks.  A rejected layout leaves every
pre-existing input and output byte-for-byte intact.  When both success outputs
are requested, private diagnostics are staged and published first and the
aggregate public report is published last, so a failed second replacement
never leaves a new public success artifact.

The tool never claims real quality.  A passing gate on reviewer-attested
synthetic or development data is still not independent blind evidence.

Reuse and local math
--------------------
The tool imports the frozen gate thresholds, verdict/action mapping and Wilson
helper from :mod:`evaluation.metrics`.  It does not call that module's
``compute_metrics`` because it deliberately rejects a missing verdict, while
this intake must count a missing Provider answer as ``UNANSWERED`` in the
original denominator.  The small aggregate/gate code below preserves that
distinction exactly.  It also keeps the intake validator usable while the
dataset and report modules are revised by other work orders.

Input schemas
-------------

Labels (JSONL, JSON array or CSV), one object per case::

    case_id          required non-empty string
    label            required: benign | dangerous | ambiguous
    label_time       required ISO-8601 UTC with Z or +00:00
    reviewer         required non-empty string
    provenance       required non-empty string (how the label was established)
    group            required non-empty tenant/registrable-domain group
    campaign         required non-empty campaign identifier
    split            optional: train | validation | blind
    observation_time optional ISO-8601 UTC; must be <= decision_at and <= label_time
    notes            optional free text (never in the public report)
    url              optional; retained only as a canonical digest for a
                     sealed-artifact join and never published
    language         optional
    merchant_type    optional

Decisions (JSONL, JSON array or CSV), one object per case::

    case_id          required non-empty string
    provider_verdict required: Safe | Suspicious | Malicious | Unknown, or null
    decision_at      required ISO-8601 UTC
    observation_time optional ISO-8601 UTC; must be <= decision_at
    buyer_action     optional actual final invoice action:
                     RELEASE | HOLD | REVIEW, or null/absent = unmeasured
    run_type         optional: targeted | routed | independent | local |
                     synthetic | unspecified
    notes            optional free text (never in the public report)
    url              optional; accepted and deliberately discarded
    snapshot_id      optional pinned evidence identity
    policy_id        optional pinned policy identity

Custody (JSON object)::

    {
      "schema_version": "label-custody/1",
      "reviewer_custody": true,              // or "reviewer_held"
      "reviewer": "independent-reviewer",
      "attested_at": "2026-11-22T12:00:00Z",
      "labels_sha256": "<lowercase sha256 of the labels file>",
      "freeze_sha256": "<lowercase sha256 of the freeze artifact file>",
      "statement": "optional custody statement"
    }

Freeze artifact decisions
-------------------------
When ``--decisions`` names a verified ``evaluation-freeze/1`` artifact, every
case verdict, decision instant, split, snapshot id and policy id comes from the
sealed artifact.  The custodian's ``freeze_sha256`` must match the exact artifact
file bytes.  If custody contains ``freeze_sha256``, the decisions input must be
that sealed artifact; a flat row file is rejected even when it contains the same
case ID.  File identity is not enough to substitute a transcribed verdict.
Joined labels must agree with the frozen split where both supply one, and label
observation times must not be after the frozen decision instant.  When a label
row supplies an optional ``url``, it is canonicalized with the serving parser and
its digest must equal the frozen case's canonical URL digest; unparseable or
mismatched supplied URLs are rejected.  ID-only labels remain valid.  URL values
and per-case canonical digests are never published.  ``--scope blind`` requires
operational evidence: a ``synthetic_fixture`` or ``fixture_only`` artifact is
rejected.  The public report carries the verified artifact checksum, file
digest, evidence mode, policy identity, snapshot ids, aggregate URL-join counts
and timing mode (``historical_replay``, ``prospective`` or ``unrecorded`` for a
legacy artifact without the field) under ``freeze_binding``.  Timing mode is
read from the verified artifact only; a missing field is never inferred.  Ordinary row-oriented
decisions remain supported for existing callers only when custody does not
specify ``freeze_sha256``.  Freeze-artifact verification/binding and supplied
label-URL binding rejections occur before either success output and leave an
explicitly requested private diagnostics destination untouched.

Exit status
-----------
``0`` command completed.  A failed quality gate is a finding, not an error.
``2`` invalid input: schema, custody, duplicate/conflict, missing decision,
      freeze-artifact verification/binding, fixture evidence in blind scope,
      labels inside the Git work tree, unreadable input, invalid arguments or a
      final output that aliases another output or an input.
``1`` an unexpected output write failure.

Failure output is public-safe: one bounded category, a count and a safe
location class.  Detailed exception text is only written to the explicitly
requested private diagnostics file.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from fractions import Fraction
from pathlib import Path
from typing import Any, Mapping, Sequence

from evaluation.metrics import (
    BUYER_ACTION_ORDER,
    CONCLUSIVE_COVERAGE_MIN,
    DANGEROUS_PASS_MAX_RATE,
    DECISION_TO_BUYER_ACTION,
    FALSE_HOLD_MAX_RATE,
    LABEL_ORDER,
    VERDICT_ORDER,
    VERDICT_TO_DECISION,
    Interval,
    wilson_interval,
)
from evaluation.freeze import (
    EVIDENCE_OPERATIONAL,
    FREEZE_ARTIFACT_KIND,
    FREEZE_SCHEMA_VERSION,
    FreezeError,
    FrozenArtifact,
    FrozenCase,
    load_frozen_artifact_bytes,
)
from evaluation.output import (
    OutputLayoutError,
    publish_outputs_atomically,
    validate_output_layout,
)
from threat_provider.urls import URLInputError, parse_url

PUBLIC_REPORT_VERSION = "label-intake-public/1"
PRIVATE_DIAGNOSTICS_VERSION = "label-intake-private/1"
CUSTODY_SCHEMA_VERSION = "label-custody/1"
TOOL_NAME = "tools.label_intake"

LABELS: tuple[str, ...] = LABEL_ORDER
SPLITS: tuple[str, ...] = ("train", "validation", "blind")
BUYER_FINAL_ACTIONS: tuple[str, ...] = ("RELEASE", "HOLD", "REVIEW")
PROVIDER_ACTIONS: tuple[str, ...] = BUYER_ACTION_ORDER
RUN_TYPES: tuple[str, ...] = (
    "targeted",
    "routed",
    "independent",
    "local",
    "synthetic",
    "unspecified",
)
DEFAULT_RUN_TYPE = "unspecified"

SAMPLE_TARGETS: dict[str, int] = {
    "benign": 200,
    "dangerous": 200,
    "ambiguous": 50,
}

REQUIRED_LABEL_FIELDS: tuple[str, ...] = (
    "case_id",
    "label",
    "label_time",
    "reviewer",
    "provenance",
    "group",
    "campaign",
)
OPTIONAL_LABEL_FIELDS: tuple[str, ...] = (
    "split",
    "observation_time",
    "notes",
    "url",
    "language",
    "merchant_type",
)
REQUIRED_DECISION_FIELDS: tuple[str, ...] = (
    "case_id",
    "provider_verdict",
    "decision_at",
)
OPTIONAL_DECISION_FIELDS: tuple[str, ...] = (
    "observation_time",
    "buyer_action",
    "run_type",
    "notes",
    "url",
    "snapshot_id",
    "policy_id",
)
CUSTODY_FIELDS: tuple[str, ...] = (
    "schema_version",
    "reviewer_custody",
    "custody",
    "reviewer",
    "attested_at",
    "labels_sha256",
    "freeze_sha256",
    "statement",
)

_MAX_FIELD_BYTES = 16_384
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_CLAIM_NOTE = (
    "Label intake aggregates reviewer-attested labels against a frozen "
    "decisions input or verified freeze artifact. It does not establish "
    "independent labels, a reviewer-held blind set, a fitted model, calibration, "
    "external deployment or a buyer-issued invoice action set. A passing "
    "point-estimate gate is not a real quality claim."
)

_LIMITATIONS = (
    "This tool made no network request and visited no submitted link.",
    "The reviewer custody attestation is a declaration bound by file digest; it is not a substitute for independent audit.",
    "Wilson intervals describe row-level binomial uncertainty and do not model tenant or campaign clustering.",
    "A provider-projected HOLD is not a buyer-issued HOLD; buyer actions are counted only when explicitly supplied.",
    "Private diagnostics may contain case locators and reviewer free text; keep them outside Git and never publish them.",
)

_PRIVATE_WARNING = (
    "Reviewer-only diagnostics contain case IDs, labels, provenance and notes. "
    "Keep this file outside Git. Do not publish it."
)


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class LabelIntakeError(ValueError):
    """Base class for rejected intake input.

    ``str(exc)`` is operator detail and may contain case locators, field values
    or paths.  The public CLI may render only the bounded ``category``, the
    affected ``count`` and the safe ``location`` class below.  Keep the full
    message for tests and explicitly private diagnostics.
    """

    category = "invalid_input"
    location = "input"

    def __init__(self, message: str, *, count: int = 1) -> None:
        super().__init__(message)
        self.public_count = max(1, int(count))


class InputReadError(LabelIntakeError):
    """A labels, decisions or custody file could not be read or parsed."""

    category = "input_read"
    location = "input file"


class LabelSchemaError(LabelIntakeError):
    """A label row failed schema or timestamp validation."""

    category = "schema"
    location = "labels record"


class DecisionSchemaError(LabelIntakeError):
    """A decision row failed schema or timestamp validation."""

    category = "schema"
    location = "decisions record"


class DuplicateLabelError(LabelIntakeError):
    """The same case ID occurs more than once with the same label/time."""

    category = "duplicate"
    location = "labels case join key"


class ConflictingLabelError(LabelIntakeError):
    """The same case ID carries different labels or label times."""

    category = "conflict"
    location = "labels case join key"


class DuplicateDecisionError(LabelIntakeError):
    """The same case ID occurs more than once with the same decision context."""

    category = "duplicate"
    location = "decisions case join key"


class ConflictingDecisionError(LabelIntakeError):
    """The same case ID carries two different decisions or decision instants."""

    category = "conflict"
    location = "decisions case join key"


class MissingDecisionError(LabelIntakeError):
    """A labelled case has no frozen decision in the decisions file."""

    category = "missing_decision"
    location = "labels-to-decisions join"


class ScopeError(LabelIntakeError):
    """A split scope cannot be applied to the supplied labels."""

    category = "scope"
    location = "scope selection"


class CustodyError(LabelIntakeError):
    """The independent-reviewer custody attestation is missing or invalid."""

    category = "custody"
    location = "custody attestation or labels location"


class FreezeArtifactError(LabelIntakeError):
    """A supplied frozen prediction artifact failed verification."""

    category = "freeze_artifact"
    location = "freeze artifact"


class FreezeBindingError(LabelIntakeError):
    """The custody attestation does not bind the supplied freeze artifact."""

    category = "freeze_binding"
    location = "custody-to-freeze binding"


class FreezeRosterError(LabelIntakeError):
    """Labels and a verified freeze artifact disagree about a joined case."""

    category = "freeze_binding"
    location = "labels-to-freeze join"


class FreezeChoiceError(FreezeBindingError):
    """Custody names a freeze artifact but a different decisions input was given."""


class LabelUrlError(FreezeRosterError):
    """A supplied label URL cannot be bound to the frozen case URL."""


class FreezeEvidenceError(LabelIntakeError):
    """Fixture evidence was presented where operational blind evidence is required."""

    category = "evidence_mode"
    location = "freeze artifact evidence"


@dataclass(frozen=True)
class PublicFailure:
    """The only failure fields the public CLI may render."""

    category: str
    count: int
    location: str


def public_failure(
    exc: BaseException,
    *,
    category: str | None = None,
    location: str | None = None,
) -> PublicFailure:
    """Map an exception to a bounded, public-safe failure description."""

    if isinstance(exc, LabelIntakeError):
        return PublicFailure(
            category or exc.category,
            exc.public_count,
            location or exc.location,
        )
    return PublicFailure(
        category or "invalid_input",
        1,
        location or "input",
    )


def format_public_failure(
    exc: BaseException,
    *,
    category: str | None = None,
    location: str | None = None,
) -> str:
    """Render the fixed public form: category, count and safe location only."""

    failure = public_failure(exc, category=category, location=location)
    return (
        f"label_intake: rejected category={failure.category} "
        f"count={failure.count} location={failure.location}"
    )


# ---------------------------------------------------------------------------
# Input values
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ParsedInput:
    path: Path
    format: str
    sha256: str
    byte_count: int
    records: tuple[tuple[int, Mapping[str, Any]], ...]


@dataclass(frozen=True)
class LabelRecord:
    case_id: str
    label: str
    label_time: datetime
    reviewer: str
    provenance: str
    group: str
    campaign: str
    split: str | None
    observation_time: datetime | None
    notes: str | None
    language: str | None
    merchant_type: str | None
    line_number: int
    #: Optional reviewer-supplied URL, reduced to its serving-parser digest.
    url_present: bool = False
    canonical_url_sha256: str | None = field(default=None, repr=False)
    url_parse_reason: str | None = None


@dataclass(frozen=True)
class DecisionRecord:
    case_id: str
    provider_verdict: str | None
    decision_at: datetime
    observation_time: datetime | None
    buyer_action: str | None
    run_type: str
    notes: str | None
    snapshot_id: str | None
    policy_id: str | None
    line_number: int
    freeze_case: FrozenCase | None = None


@dataclass(frozen=True)
class CustodyAttestation:
    reviewer: str
    attested_at: datetime
    labels_sha256: str
    statement: str | None
    freeze_sha256: str | None = None


@dataclass(frozen=True)
class FreezeIntakeBinding:
    """One verified freeze artifact and its custody-attested file digest."""

    artifact: FrozenArtifact
    file_sha256: str
    file_bytes: int
    custody_attested_sha256: str


@dataclass(frozen=True)
class JoinedCase:
    label_record: LabelRecord
    decision_record: DecisionRecord

    @property
    def case_id(self) -> str:
        return self.label_record.case_id

    @property
    def label(self) -> str:
        return self.label_record.label

    @property
    def split(self) -> str | None:
        return self.label_record.split

    @property
    def group(self) -> str:
        return self.label_record.group

    @property
    def campaign(self) -> str:
        return self.label_record.campaign

    @property
    def provider_verdict(self) -> str | None:
        return self.decision_record.provider_verdict

    @property
    def provider_projected_action(self) -> str:
        return _provider_projected_action(self.provider_verdict)

    @property
    def buyer_action(self) -> str | None:
        return self.decision_record.buyer_action

    @property
    def label_after_decision(self) -> bool:
        return self.label_record.label_time > self.decision_record.decision_at


@dataclass(frozen=True)
class IntakeResult:
    labels: tuple[LabelRecord, ...]
    decisions: tuple[DecisionRecord, ...]
    joined: tuple[JoinedCase, ...]
    scope: str
    scope_joined: tuple[JoinedCase, ...]
    unmatched_decisions: tuple[DecisionRecord, ...]
    scope_excluded: tuple[JoinedCase, ...]
    custody: CustodyAttestation
    labels_input: ParsedInput
    decisions_input: ParsedInput
    custody_sha256: str
    custody_byte_count: int
    freeze: FreezeIntakeBinding | None = None


# ---------------------------------------------------------------------------
# Primitive parsing
# ---------------------------------------------------------------------------


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _read_text(path: Path, kind: str) -> tuple[bytes, str]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise InputReadError(f"{kind} file could not be read: {exc}") from None
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputReadError(f"{kind} file is not valid UTF-8") from None
    return raw, text


def _parse_jsonl(text: str, kind: str) -> tuple[tuple[int, Mapping[str, Any]], ...]:
    items: list[tuple[int, Mapping[str, Any]]] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            value = json.loads(line, object_pairs_hook=_reject_duplicate_keys)
        except (json.JSONDecodeError, ValueError) as exc:
            raise InputReadError(
                f"{kind} line {line_number}: invalid JSON ({exc})"
            ) from None
        if not isinstance(value, Mapping):
            raise InputReadError(
                f"{kind} line {line_number}: expected a JSON object, "
                f"got {type(value).__name__}"
            )
        items.append((line_number, value))
    return tuple(items)


def _parse_json_array(text: str, kind: str) -> tuple[tuple[int, Mapping[str, Any]], ...]:
    try:
        value = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as exc:
        raise InputReadError(f"{kind} file: invalid JSON ({exc})") from None
    if not isinstance(value, list):
        raise InputReadError(f"{kind} file: expected a JSON array of objects")
    items: list[tuple[int, Mapping[str, Any]]] = []
    for index, item in enumerate(value, start=1):
        if not isinstance(item, Mapping):
            raise InputReadError(
                f"{kind} row {index}: expected a JSON object, "
                f"got {type(item).__name__}"
            )
        items.append((index, item))
    return tuple(items)


def _parse_csv(text: str, kind: str) -> tuple[tuple[int, Mapping[str, Any]], ...]:
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        raise InputReadError(f"{kind} CSV has no header row")
    fieldnames = [name for name in reader.fieldnames if name is not None]
    if len(fieldnames) != len(set(fieldnames)):
        raise InputReadError(f"{kind} CSV has duplicate header names")
    items: list[tuple[int, Mapping[str, Any]]] = []
    for line_number, row in enumerate(reader, start=2):
        if None in row:
            raise InputReadError(
                f"{kind} CSV line {line_number}: more values than headers"
            )
        normalised: dict[str, Any] = {}
        for key, value in row.items():
            if key is None:
                continue
            normalised[key] = None if value is None or value.strip() == "" else value
        items.append((line_number, normalised))
    return tuple(items)


def _decode_input(
    resolved: Path,
    raw: bytes,
    text: str,
    *,
    kind: str,
) -> ParsedInput:
    suffix = resolved.suffix.lower()
    if suffix == ".csv":
        records = _parse_csv(text, kind)
        format_name = "csv"
    elif suffix == ".json":
        records = _parse_json_array(text, kind)
        format_name = "json"
    elif suffix in (".jsonl", ".ndjson"):
        records = _parse_jsonl(text, kind)
        format_name = "jsonl"
    else:
        raise InputReadError(
            f"{kind} file must end in .jsonl, .ndjson, .json or .csv"
        )
    return ParsedInput(
        path=resolved,
        format=format_name,
        sha256=hashlib.sha256(raw).hexdigest(),
        byte_count=len(raw),
        records=records,
    )


def _read_input(path: str | Path, *, kind: str) -> ParsedInput:
    resolved = Path(path)
    raw, text = _read_text(resolved, kind)
    return _decode_input(resolved, raw, text, kind=kind)


def _looks_like_freeze_artifact(text: str) -> bool:
    """Return True only for the sealed freeze artifact's object shape."""

    if not text.lstrip().startswith("{"):
        return False
    try:
        value = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError):
        return False
    if not isinstance(value, Mapping):
        return False
    return (
        value.get("artifact_kind") == FREEZE_ARTIFACT_KIND
        or value.get("schema_version") == FREEZE_SCHEMA_VERSION
    )


def _where(kind: str, line_number: int, case_id: str | None = None) -> str:
    prefix = f"{kind} line {line_number}"
    return f"{prefix} case {case_id!r}" if case_id else prefix


def _required_string(
    record: Mapping[str, Any],
    field: str,
    *,
    kind: str,
    line_number: int,
    case_id: str | None = None,
) -> str:
    location = _where(kind, line_number, case_id)
    if field not in record or record[field] is None:
        raise (LabelSchemaError if kind == "labels" else DecisionSchemaError)(
            f"{location}: required field {field!r} is missing"
        )
    value = record[field]
    if not isinstance(value, str):
        raise (LabelSchemaError if kind == "labels" else DecisionSchemaError)(
            f"{location}: field {field!r} must be a string"
        )
    text = value.strip()
    if not text:
        raise (LabelSchemaError if kind == "labels" else DecisionSchemaError)(
            f"{location}: field {field!r} is blank"
        )
    if len(text.encode("utf-8")) > _MAX_FIELD_BYTES:
        raise (LabelSchemaError if kind == "labels" else DecisionSchemaError)(
            f"{location}: field {field!r} is too long"
        )
    if _CONTROL_RE.search(text):
        raise (LabelSchemaError if kind == "labels" else DecisionSchemaError)(
            f"{location}: field {field!r} contains control characters"
        )
    return text


def _optional_string(
    record: Mapping[str, Any],
    field: str,
    *,
    kind: str,
    line_number: int,
    case_id: str | None = None,
) -> str | None:
    if field not in record or record[field] is None:
        return None
    value = record[field]
    if not isinstance(value, str):
        raise (LabelSchemaError if kind == "labels" else DecisionSchemaError)(
            f"{_where(kind, line_number, case_id)}: field {field!r} must be a "
            "string or null"
        )
    text = value.strip()
    if not text:
        return None
    if len(text.encode("utf-8")) > _MAX_FIELD_BYTES:
        raise (LabelSchemaError if kind == "labels" else DecisionSchemaError)(
            f"{_where(kind, line_number, case_id)}: field {field!r} is too long"
        )
    if _CONTROL_RE.search(text):
        raise (LabelSchemaError if kind == "labels" else DecisionSchemaError)(
            f"{_where(kind, line_number, case_id)}: field {field!r} contains "
            "control characters"
        )
    return text


def _ignore_url(
    record: Mapping[str, Any],
    *,
    kind: str,
    line_number: int,
    case_id: str | None = None,
) -> None:
    """Accept a URL field for compatibility but never retain or emit it."""

    if "url" not in record or record["url"] is None:
        return
    if not isinstance(record["url"], str):
        raise (LabelSchemaError if kind == "labels" else DecisionSchemaError)(
            f"{_where(kind, line_number, case_id)}: field 'url' must be a "
            "string or null"
        )


def _label_url_identity(
    record: Mapping[str, Any],
    *,
    line_number: int,
    case_id: str,
) -> tuple[bool, str | None, str | None]:
    """Reduce an optional label URL to the serving parser's canonical digest.

    The raw value is not retained.  An unparseable supplied URL is reported to
    the caller instead of being silently discarded; whether that is fatal
    depends on whether a sealed freeze is being joined.
    """

    value = _optional_string(
        record, "url", kind="labels", line_number=line_number, case_id=case_id
    )
    if value is None:
        return False, None, None
    try:
        parsed = parse_url(value)
    except URLInputError as exc:
        return True, None, exc.reason
    return (
        True,
        hashlib.sha256(parsed.url.encode("utf-8")).hexdigest(),
        None,
    )


def _parse_utc(
    value: Any,
    *,
    field: str,
    kind: str,
    line_number: int,
    case_id: str | None = None,
) -> datetime:
    location = _where(kind, line_number, case_id)
    error_type = {
        "labels": LabelSchemaError,
        "decisions": DecisionSchemaError,
        "custody": CustodyError,
    }.get(kind, LabelIntakeError)
    if not isinstance(value, str):
        raise error_type(f"{location}: {field} must be an ISO-8601 string")
    text = value.strip()
    if not text:
        raise error_type(f"{location}: {field} is blank")
    parse_text = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(parse_text)
    except ValueError:
        raise error_type(f"{location}: {field} is not valid ISO-8601") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise error_type(
            f"{location}: {field} must carry Z or +00:00, not a naive local time"
        )
    if parsed.utcoffset() != timedelta(0):
        raise error_type(
            f"{location}: {field} must be UTC, got offset {parsed.utcoffset()}"
        )
    return parsed.astimezone(timezone.utc)


def _parse_label(
    record: Mapping[str, Any],
    line_number: int,
) -> LabelRecord:
    extra = set(record) - set(REQUIRED_LABEL_FIELDS) - set(OPTIONAL_LABEL_FIELDS)
    if extra:
        raise LabelSchemaError(
            f"labels line {line_number}: unsupported field(s): {sorted(extra)}"
        )
    case_id = _required_string(
        record, "case_id", kind="labels", line_number=line_number
    )
    label = _required_string(
        record, "label", kind="labels", line_number=line_number, case_id=case_id
    )
    if label not in LABELS:
        raise LabelSchemaError(
            f"{_where('labels', line_number, case_id)}: unknown label {label!r}; "
            f"expected one of {', '.join(LABELS)}"
        )
    label_time = _parse_utc(
        record.get("label_time"),
        field="label_time",
        kind="labels",
        line_number=line_number,
        case_id=case_id,
    )
    reviewer = _required_string(
        record, "reviewer", kind="labels", line_number=line_number, case_id=case_id
    )
    provenance = _required_string(
        record, "provenance", kind="labels", line_number=line_number, case_id=case_id
    )
    group = _required_string(
        record, "group", kind="labels", line_number=line_number, case_id=case_id
    )
    campaign = _required_string(
        record, "campaign", kind="labels", line_number=line_number, case_id=case_id
    )
    split = _optional_string(
        record, "split", kind="labels", line_number=line_number, case_id=case_id
    )
    if split is not None and split not in SPLITS:
        raise LabelSchemaError(
            f"{_where('labels', line_number, case_id)}: unknown split {split!r}; "
            f"expected one of {', '.join(SPLITS)}"
        )
    observation_time = None
    if record.get("observation_time") is not None:
        observation_time = _parse_utc(
            record["observation_time"],
            field="observation_time",
            kind="labels",
            line_number=line_number,
            case_id=case_id,
        )
    if observation_time is not None and label_time < observation_time:
        raise LabelSchemaError(
            f"{_where('labels', line_number, case_id)}: label_time is earlier "
            "than observation_time"
        )
    notes = _optional_string(
        record, "notes", kind="labels", line_number=line_number, case_id=case_id
    )
    language = _optional_string(
        record, "language", kind="labels", line_number=line_number, case_id=case_id
    )
    merchant_type = _optional_string(
        record, "merchant_type", kind="labels", line_number=line_number, case_id=case_id
    )
    url_present, canonical_url_sha256, url_parse_reason = _label_url_identity(
        record, line_number=line_number, case_id=case_id
    )
    return LabelRecord(
        case_id=case_id,
        label=label,
        label_time=label_time,
        reviewer=reviewer,
        provenance=provenance,
        group=group,
        campaign=campaign,
        split=split,
        observation_time=observation_time,
        notes=notes,
        language=language,
        merchant_type=merchant_type,
        line_number=line_number,
        url_present=url_present,
        canonical_url_sha256=canonical_url_sha256,
        url_parse_reason=url_parse_reason,
    )


def _parse_decision(
    record: Mapping[str, Any],
    line_number: int,
) -> DecisionRecord:
    extra = set(record) - set(REQUIRED_DECISION_FIELDS) - set(OPTIONAL_DECISION_FIELDS)
    if extra:
        raise DecisionSchemaError(
            f"decisions line {line_number}: unsupported field(s): {sorted(extra)}"
        )
    case_id = _required_string(
        record, "case_id", kind="decisions", line_number=line_number
    )
    if "provider_verdict" not in record:
        raise DecisionSchemaError(
            f"{_where('decisions', line_number, case_id)}: required field "
            "'provider_verdict' is missing; use null for no answer"
        )
    raw_verdict = record["provider_verdict"]
    if raw_verdict is None:
        provider_verdict = None
    elif isinstance(raw_verdict, str) and raw_verdict.strip() in VERDICT_ORDER:
        provider_verdict = raw_verdict.strip()
    else:
        raise DecisionSchemaError(
            f"{_where('decisions', line_number, case_id)}: provider_verdict must "
            f"be one of {', '.join(VERDICT_ORDER)} or null"
        )
    decision_at = _parse_utc(
        record.get("decision_at"),
        field="decision_at",
        kind="decisions",
        line_number=line_number,
        case_id=case_id,
    )
    observation_time = None
    if record.get("observation_time") is not None:
        observation_time = _parse_utc(
            record["observation_time"],
            field="observation_time",
            kind="decisions",
            line_number=line_number,
            case_id=case_id,
        )
    if observation_time is not None and observation_time > decision_at:
        raise DecisionSchemaError(
            f"{_where('decisions', line_number, case_id)}: observation_time is "
            "after decision_at; the decision must not see the future"
        )
    buyer_action = _optional_string(
        record, "buyer_action", kind="decisions", line_number=line_number,
        case_id=case_id,
    )
    if buyer_action is not None and buyer_action not in BUYER_FINAL_ACTIONS:
        raise DecisionSchemaError(
            f"{_where('decisions', line_number, case_id)}: buyer_action must be "
            f"one of {', '.join(BUYER_FINAL_ACTIONS)} or null"
        )
    run_type = _optional_string(
        record, "run_type", kind="decisions", line_number=line_number,
        case_id=case_id,
    ) or DEFAULT_RUN_TYPE
    if run_type not in RUN_TYPES:
        raise DecisionSchemaError(
            f"{_where('decisions', line_number, case_id)}: unknown run_type "
            f"{run_type!r}; expected one of {', '.join(RUN_TYPES)}"
        )
    notes = _optional_string(
        record, "notes", kind="decisions", line_number=line_number, case_id=case_id
    )
    snapshot_id = _optional_string(
        record, "snapshot_id", kind="decisions", line_number=line_number,
        case_id=case_id,
    )
    policy_id = _optional_string(
        record, "policy_id", kind="decisions", line_number=line_number,
        case_id=case_id,
    )
    _ignore_url(record, kind="decisions", line_number=line_number, case_id=case_id)
    return DecisionRecord(
        case_id=case_id,
        provider_verdict=provider_verdict,
        decision_at=decision_at,
        observation_time=observation_time,
        buyer_action=buyer_action,
        run_type=run_type,
        notes=notes,
        snapshot_id=snapshot_id,
        policy_id=policy_id,
        line_number=line_number,
    )


def _decisions_from_freeze(
    artifact: FrozenArtifact,
) -> tuple[DecisionRecord, ...]:
    """Convert verified freeze cases to the ordinary intake decision records.

    The artifact is the sole source of the frozen verdict, decision instant,
    snapshot and policy here; labels never supply those values.  Buyer actions
    and run type are absent from the freeze artifact, so they stay unmeasured
    and unspecified rather than being invented.
    """

    return tuple(
        DecisionRecord(
            case_id=case.case_id,
            provider_verdict=case.verdict,
            decision_at=case.decision_at,
            observation_time=None,
            buyer_action=None,
            run_type=DEFAULT_RUN_TYPE,
            notes=None,
            snapshot_id=case.snapshot_id,
            policy_id=case.policy_id,
            line_number=index,
            freeze_case=case,
        )
        for index, case in enumerate(artifact.cases, start=1)
    )


def _read_decisions_input(
    path: str | Path,
) -> tuple[ParsedInput, tuple[DecisionRecord, ...], tuple[FrozenArtifact, str, int] | None]:
    """Read row-oriented decisions or one verified freeze artifact.

    The freeze artifact path is selected only for the sealed object shape; an
    ordinary JSON/JSONL/CSV decisions input keeps its existing schema and
    validation.  The file digest returned with the artifact is computed from
    the exact bytes that were verified.
    """

    resolved = Path(path)
    raw, text = _read_text(resolved, "decisions")
    if _looks_like_freeze_artifact(text):
        try:
            artifact = load_frozen_artifact_bytes(raw)
        except FreezeError as exc:
            raise FreezeArtifactError(
                f"the frozen prediction artifact failed verification ({exc.reason})"
            ) from None
        decisions = _decisions_from_freeze(artifact)
        parsed = ParsedInput(
            path=resolved,
            format="freeze",
            sha256=hashlib.sha256(raw).hexdigest(),
            byte_count=len(raw),
            records=(),
        )
        return parsed, decisions, (artifact, parsed.sha256, len(raw))
    parsed = _decode_input(resolved, raw, text, kind="decisions")
    decisions = tuple(
        _parse_decision(record, line_number)
        for line_number, record in parsed.records
    )
    return parsed, decisions, None


# ---------------------------------------------------------------------------
# Duplicate, conflict and custody checks
# ---------------------------------------------------------------------------


def _index_labels(labels: Sequence[LabelRecord]) -> dict[str, LabelRecord]:
    seen: dict[str, LabelRecord] = {}
    duplicate_ids: list[str] = []
    conflict_ids: list[str] = []
    for label in labels:
        previous = seen.get(label.case_id)
        if previous is None:
            seen[label.case_id] = label
            continue
        if (
            previous.label != label.label
            or previous.label_time != label.label_time
            or previous.group != label.group
            or previous.campaign != label.campaign
            or previous.split != label.split
            or previous.url_present != label.url_present
            or previous.canonical_url_sha256 != label.canonical_url_sha256
            or previous.url_parse_reason != label.url_parse_reason
        ):
            conflict_ids.append(label.case_id)
        else:
            duplicate_ids.append(label.case_id)
    if conflict_ids:
        unique = sorted(set(conflict_ids))
        raise ConflictingLabelError(
            f"{len(unique)} case ID(s) carry conflicting label records; "
            f"examples: {', '.join(unique[:5])}. Resolve each conflict outside "
            "the tool and retain the audit.",
            count=len(unique),
        )
    if duplicate_ids:
        unique = sorted(set(duplicate_ids))
        raise DuplicateLabelError(
            f"{len(unique)} duplicate label case ID(s); examples: "
            f"{', '.join(unique[:5])}. A case must appear once.",
            count=len(unique),
        )
    return seen


def _index_decisions(decisions: Sequence[DecisionRecord]) -> dict[str, DecisionRecord]:
    seen: dict[str, DecisionRecord] = {}
    duplicate_ids: list[str] = []
    conflict_ids: list[str] = []
    for decision in decisions:
        previous = seen.get(decision.case_id)
        if previous is None:
            seen[decision.case_id] = decision
            continue
        if (
            previous.provider_verdict != decision.provider_verdict
            or previous.decision_at != decision.decision_at
            or previous.observation_time != decision.observation_time
            or previous.buyer_action != decision.buyer_action
            or previous.run_type != decision.run_type
            or previous.snapshot_id != decision.snapshot_id
            or previous.policy_id != decision.policy_id
        ):
            conflict_ids.append(decision.case_id)
        else:
            duplicate_ids.append(decision.case_id)
    if conflict_ids:
        unique = sorted(set(conflict_ids))
        raise ConflictingDecisionError(
            f"{len(unique)} case ID(s) carry conflicting frozen decisions; "
            f"examples: {', '.join(unique[:5])}. One case must have one "
            "decision context.",
            count=len(unique),
        )
    if duplicate_ids:
        unique = sorted(set(duplicate_ids))
        raise DuplicateDecisionError(
            f"{len(unique)} duplicate decision case ID(s); examples: "
            f"{', '.join(unique[:5])}.",
            count=len(unique),
        )
    return seen


def _load_custody(
    path: str | Path,
    *,
    labels_sha256: str,
    labels: Sequence[LabelRecord],
) -> tuple[CustodyAttestation, str, int]:
    custody_path = Path(path)
    try:
        raw, text = _read_text(custody_path, "custody")
    except InputReadError as exc:
        raise CustodyError(str(exc)) from None
    try:
        value = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as exc:
        raise CustodyError(f"custody file is not valid JSON: {exc}") from None
    if not isinstance(value, Mapping):
        raise CustodyError("custody file must be a JSON object")
    extra = set(value) - set(CUSTODY_FIELDS)
    if extra:
        raise CustodyError(f"custody file has unsupported field(s): {sorted(extra)}")
    if value.get("schema_version") != CUSTODY_SCHEMA_VERSION:
        raise CustodyError(
            f"custody schema_version must be {CUSTODY_SCHEMA_VERSION!r}"
        )
    custody_flag = value.get("reviewer_custody")
    if not (custody_flag is True or custody_flag == "reviewer_held"):
        raise CustodyError(
            "reviewer_custody must be true or 'reviewer_held'; the labels must "
            "be retained by an independent reviewer"
        )
    if "custody" in value and value["custody"] != "reviewer_held":
        raise CustodyError("custody flag must be 'reviewer_held'")
    reviewer = value.get("reviewer")
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise CustodyError("custody reviewer must be a non-empty string")
    attested_at = _parse_utc(
        value.get("attested_at"),
        field="attested_at",
        kind="custody",
        line_number=1,
        case_id=None,
    )
    expected_digest = value.get("labels_sha256")
    if not isinstance(expected_digest, str) or not _HEX_RE.match(
        expected_digest.strip()
    ):
        raise CustodyError("custody labels_sha256 must be a 64-character hex digest")
    if expected_digest.strip().lower() != labels_sha256:
        raise CustodyError(
            "custody labels_sha256 does not match the supplied labels file"
        )
    freeze_digest = value.get("freeze_sha256")
    if freeze_digest is not None:
        if not isinstance(freeze_digest, str) or not _HEX_RE.match(
            freeze_digest.strip()
        ):
            raise CustodyError(
                "custody freeze_sha256 must be a 64-character hex digest or null"
            )
        freeze_digest = freeze_digest.strip().lower()
    if labels:
        latest_label = max(label.label_time for label in labels)
        if attested_at < latest_label:
            raise CustodyError(
                "custody attested_at is earlier than the latest label_time"
            )
    statement = value.get("statement")
    if statement is not None and not isinstance(statement, str):
        raise CustodyError("custody statement must be a string or null")
    return (
        CustodyAttestation(
            reviewer=reviewer.strip(),
            attested_at=attested_at,
            labels_sha256=expected_digest.strip().lower(),
            statement=statement,
            freeze_sha256=freeze_digest,
        ),
        hashlib.sha256(raw).hexdigest(),
        len(raw),
    )


def _git_root(path: str | Path) -> Path | None:
    resolved = Path(path).resolve()
    for parent in (resolved, *resolved.parents):
        if (parent / ".git").exists():
            return parent
    return None


def _assert_outside_repository(path: str | Path, *, kind: str) -> None:
    root = _git_root(path)
    if root is not None:
        raise CustodyError(
            f"{kind} must live outside the Git work tree (repository root: "
            f"{root}); keep case-to-label material private"
        )


# ---------------------------------------------------------------------------
# Loading and joining
# ---------------------------------------------------------------------------


def _bind_freeze_input(
    freeze_input: tuple[FrozenArtifact, str, int],
    custody: CustodyAttestation,
    *,
    scope: str,
) -> FreezeIntakeBinding:
    """Require operational blind evidence and the custody-recorded file digest."""

    artifact, file_sha256, file_bytes = freeze_input
    if scope == "blind" and (
        artifact.evidence_mode != EVIDENCE_OPERATIONAL or artifact.fixture_only
    ):
        raise FreezeEvidenceError(
            "blind intake requires a sealed operational freeze artifact; "
            "synthetic/fixture evidence is tool validation only"
        )
    if custody.freeze_sha256 is None:
        raise FreezeBindingError(
            "freeze artifact intake requires the custodian's freeze_sha256 in "
            "the custody attestation"
        )
    if custody.freeze_sha256 != file_sha256:
        raise FreezeBindingError(
            "custody freeze_sha256 does not match the supplied freeze artifact"
        )
    return FreezeIntakeBinding(
        artifact=artifact,
        file_sha256=file_sha256,
        file_bytes=file_bytes,
        custody_attested_sha256=custody.freeze_sha256,
    )


def load_intake(
    labels_path: str | Path,
    decisions_path: str | Path,
    custody_path: str | Path,
    *,
    scope: str = "all",
) -> IntakeResult:
    """Read, validate and join a reviewer labels file and a decisions input.

    ``decisions_path`` may be the ordinary row-oriented file or one verified
    ``evaluation-freeze/1`` artifact.  A freeze artifact must be bound by the
    custody attestation's ``freeze_sha256``; ``scope='blind'`` additionally
    requires operational, non-fixture evidence.
    """

    if scope not in ("all", *SPLITS):
        raise ScopeError(
            f"scope must be 'all' or one of {', '.join(SPLITS)}; got {scope!r}"
        )
    _assert_outside_repository(labels_path, kind="labels file")
    labels_input = _read_input(labels_path, kind="labels")
    decisions_input, decisions, freeze_input = _read_decisions_input(decisions_path)
    labels = tuple(
        _parse_label(record, line_number)
        for line_number, record in labels_input.records
    )
    if not labels:
        raise LabelSchemaError("labels file contains no rows")
    if not decisions:
        raise DecisionSchemaError("decisions file contains no rows")

    custody, custody_sha256, custody_bytes = _load_custody(
        custody_path,
        labels_sha256=labels_input.sha256,
        labels=labels,
    )
    freeze = (
        None
        if freeze_input is None
        else _bind_freeze_input(freeze_input, custody, scope=scope)
    )
    if freeze_input is None and custody.freeze_sha256 is not None:
        raise FreezeChoiceError(
            "custody names a frozen prediction artifact but the decisions input "
            "is not that verified sealed artifact; supply the sealed artifact "
            "or omit freeze_sha256 for legacy row input"
        )
    label_index = _index_labels(labels)
    decision_index = _index_decisions(decisions)

    missing = sorted(set(label_index) - set(decision_index))
    if missing:
        raise MissingDecisionError(
            f"{len(missing)} labelled case(s) have no frozen decision; "
            f"examples: {', '.join(missing[:5])}. Produce the decisions export "
            "for every labelled case before scoring.",
            count=len(missing),
        )

    joined_all: list[JoinedCase] = []
    for case_id in sorted(label_index):
        label_record = label_index[case_id]
        decision_record = decision_index[case_id]
        freeze_case = decision_record.freeze_case
        if freeze_case is not None:
            if (
                freeze_case.snapshot_id != decision_record.snapshot_id
                or freeze_case.policy_id != decision_record.policy_id
            ):
                raise FreezeRosterError(
                    f"case {case_id!r}: freeze case snapshot/policy identity "
                    "disagrees with the decision record"
                )
            if label_record.url_present:
                if label_record.url_parse_reason is not None:
                    raise LabelUrlError(
                        f"case {case_id!r}: supplied label URL is not accepted "
                        f"by the serving parser ({label_record.url_parse_reason})"
                    )
                if (
                    label_record.canonical_url_sha256
                    != freeze_case.canonical_url_sha256
                ):
                    raise LabelUrlError(
                        f"case {case_id!r}: supplied label URL does not match "
                        "the frozen case canonical URL"
                    )
            if (
                label_record.split is not None
                and freeze_case.split is not None
                and label_record.split != freeze_case.split
            ):
                raise FreezeRosterError(
                    f"case {case_id!r}: label split disagrees with the frozen "
                    "case split"
                )
            if scope == "blind" and freeze_case.split is None:
                raise FreezeRosterError(
                    f"case {case_id!r}: freeze artifact has no split; blind "
                    "intake requires a frozen split assignment"
                )
        if (
            label_record.observation_time is not None
            and label_record.observation_time > decision_record.decision_at
        ):
            raise LabelSchemaError(
                f"case {case_id!r}: label observation_time is after the frozen "
                "decision_at; the decision would see the future"
            )
        joined_all.append(JoinedCase(label_record, decision_record))

    unmatched_ids = sorted(set(decision_index) - set(label_index))
    unmatched = tuple(decision_index[case_id] for case_id in unmatched_ids)

    if scope == "all":
        scope_joined = tuple(joined_all)
        scope_excluded: tuple[JoinedCase, ...] = ()
    else:
        unassigned = [case.case_id for case in joined_all if case.split is None]
        if unassigned:
            raise ScopeError(
                f"cannot apply --scope {scope}: {len(unassigned)} labelled "
                f"case(s) have no split; examples: {', '.join(unassigned[:5])}",
                count=len(unassigned),
            )
        scope_joined = tuple(case for case in joined_all if case.split == scope)
        scope_excluded = tuple(case for case in joined_all if case.split != scope)

    return IntakeResult(
        labels=labels,
        decisions=decisions,
        joined=tuple(joined_all),
        scope=scope,
        scope_joined=scope_joined,
        unmatched_decisions=unmatched,
        scope_excluded=scope_excluded,
        custody=custody,
        labels_input=labels_input,
        decisions_input=decisions_input,
        custody_sha256=custody_sha256,
        custody_byte_count=custody_bytes,
        freeze=freeze,
    )


# ---------------------------------------------------------------------------
# Aggregate math
# ---------------------------------------------------------------------------


def _provider_projected_action(verdict: str | None) -> str:
    if verdict is None:
        return "UNANSWERED"
    decision = VERDICT_TO_DECISION[verdict]
    return DECISION_TO_BUYER_ACTION[decision]


def _rate(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _interval_dict(interval: Interval | None) -> dict[str, Any] | None:
    if interval is None:
        return None
    return {
        "low": interval.low,
        "high": interval.high,
        "method": interval.method,
        "level": interval.level,
    }


def _wilson(count: int, total: int) -> dict[str, Any] | None:
    return _interval_dict(wilson_interval(count, total))


def _empty_action_counts(actions: Sequence[str]) -> dict[str, int]:
    return {action: 0 for action in actions}


def _class_metrics(cases: Sequence[JoinedCase], label: str) -> dict[str, Any]:
    subset = [case for case in cases if case.label == label]
    total = len(subset)
    verdict_counts: dict[str, int] = {
        verdict: 0 for verdict in (*VERDICT_ORDER, "UNANSWERED")
    }
    provider_counts = _empty_action_counts(PROVIDER_ACTIONS)
    buyer_counts: dict[str, int] = {
        action: 0 for action in (*BUYER_FINAL_ACTIONS, "UNMEASURED")
    }
    for case in subset:
        action = case.provider_projected_action
        provider_counts[action] += 1
        if case.provider_verdict is None:
            verdict_counts["UNANSWERED"] += 1
        else:
            verdict_counts[case.provider_verdict] += 1
        if case.buyer_action is None:
            buyer_counts["UNMEASURED"] += 1
        else:
            buyer_counts[case.buyer_action] += 1

    conclusive = provider_counts["RELEASE"] + provider_counts["HOLD"]
    reviews = provider_counts["REVIEW"]
    unanswered = provider_counts["UNANSWERED"]
    abstentions = reviews + unanswered
    buyer_measured = total - buyer_counts["UNMEASURED"]
    false_holds = provider_counts["HOLD"] if label == "benign" else 0
    dangerous_passes = provider_counts["RELEASE"] if label == "dangerous" else 0
    return {
        "label": label,
        "total": total,
        "verdict_counts": verdict_counts,
        "provider_action_counts": provider_counts,
        "buyer_action_counts": buyer_counts,
        "buyer_action_measured": buyer_measured,
        "conclusive": conclusive,
        "coverage": _rate(conclusive, total),
        "coverage_interval": _wilson(conclusive, total),
        "reviews": reviews,
        "review_rate": _rate(reviews, total),
        "review_interval": _wilson(reviews, total),
        "unanswered": unanswered,
        "unanswered_rate": _rate(unanswered, total),
        "unanswered_interval": _wilson(unanswered, total),
        "abstentions": abstentions,
        "abstention_rate": _rate(abstentions, total),
        "abstention_interval": _wilson(abstentions, total),
        "false_holds": false_holds,
        "false_hold_rate": _rate(false_holds, total),
        "false_hold_interval": _wilson(false_holds, total),
        "dangerous_passes": dangerous_passes,
        "dangerous_pass_rate": _rate(dangerous_passes, total),
        "dangerous_pass_interval": _wilson(dangerous_passes, total),
        "buyer_review_rate": _rate(buyer_counts["REVIEW"], buyer_measured),
        "buyer_hold_rate": _rate(buyer_counts["HOLD"], buyer_measured),
        "buyer_release_rate": _rate(buyer_counts["RELEASE"], buyer_measured),
    }


def _overall_metrics(cases: Sequence[JoinedCase]) -> dict[str, Any]:
    total = len(cases)
    label_counts = {
        label: sum(1 for case in cases if case.label == label) for label in LABELS
    }
    provider_counts = _empty_action_counts(PROVIDER_ACTIONS)
    buyer_counts: dict[str, int] = {
        action: 0 for action in (*BUYER_FINAL_ACTIONS, "UNMEASURED")
    }
    for case in cases:
        provider_counts[case.provider_projected_action] += 1
        if case.buyer_action is None:
            buyer_counts["UNMEASURED"] += 1
        else:
            buyer_counts[case.buyer_action] += 1
    conclusive = provider_counts["RELEASE"] + provider_counts["HOLD"]
    reviews = provider_counts["REVIEW"]
    unanswered = provider_counts["UNANSWERED"]
    abstentions = reviews + unanswered
    buyer_measured = total - buyer_counts["UNMEASURED"]
    return {
        "total": total,
        "label_counts": label_counts,
        "provider_action_counts": provider_counts,
        "buyer_action_counts": buyer_counts,
        "conclusive": conclusive,
        "coverage": _rate(conclusive, total),
        "coverage_interval": _wilson(conclusive, total),
        "reviews": reviews,
        "review_rate": _rate(reviews, total),
        "review_interval": _wilson(reviews, total),
        "unanswered": unanswered,
        "unanswered_rate": _rate(unanswered, total),
        "unanswered_interval": _wilson(unanswered, total),
        "abstentions": abstentions,
        "abstention_rate": _rate(abstentions, total),
        "abstention_interval": _wilson(abstentions, total),
        "buyer_action_measured": buyer_measured,
        "buyer_review_rate": _rate(buyer_counts["REVIEW"], buyer_measured),
        "buyer_hold_rate": _rate(buyer_counts["HOLD"], buyer_measured),
        "buyer_release_rate": _rate(buyer_counts["RELEASE"], buyer_measured),
    }


def _compute_metrics(cases: Sequence[JoinedCase]) -> dict[str, Any]:
    return {
        "overall": _overall_metrics(cases),
        "classes": {label: _class_metrics(cases, label) for label in LABELS},
    }


def _observed(numerator: int, denominator: int) -> str:
    if denominator == 0:
        return "0/0 (unmeasured)"
    rate = numerator / denominator
    return f"{numerator}/{denominator} = {rate:.4f} ({rate:.2%})"


def _gate(
    *,
    gate: str,
    description: str,
    numerator: int,
    denominator: int,
    threshold: float,
    comparison: str,
    target: int,
    exploratory: bool = False,
) -> dict[str, Any]:
    interval = wilson_interval(numerator, denominator)
    if denominator == 0:
        status = "unmeasured"
        interval_meets: bool | None = None
        note = "No cases in the denominator; the gate is unmeasured, not passed."
    elif comparison == "max":
        passed = Fraction(numerator, denominator) <= Fraction(str(threshold))
        status = "passed_point_estimate" if passed else "failed"
        interval_meets = (
            interval.high <= threshold if interval is not None else None
        )
        note = (
            "Point estimate meets the target, but the interval, sample target, "
            "independent labels and custody still determine a real claim."
            if passed
            else "Point estimate misses the target; the gate failed regardless of interval width."
        )
    else:
        passed = Fraction(numerator, denominator) >= Fraction(str(threshold))
        status = "passed_point_estimate" if passed else "failed"
        interval_meets = (
            interval.low >= threshold if interval is not None else None
        )
        note = (
            "Point estimate meets the target, but the interval, sample target, "
            "independent labels and custody still determine a real claim."
            if passed
            else "Point estimate misses the target; the gate failed regardless of interval width."
        )
    return {
        "gate": gate,
        "gate_class": "exploratory" if exploratory else "primary",
        "description": description,
        "status": status,
        "observed": _observed(numerator, denominator),
        "numerator": numerator,
        "denominator": denominator,
        "point_estimate": _rate(numerator, denominator),
        "threshold": threshold,
        "comparison": comparison,
        "interval": _interval_dict(interval),
        "interval_meets_target": interval_meets,
        "sample_target": target,
        "sample_target_met": denominator >= target,
        "exploratory": exploratory,
        "note": note,
    }


def _evaluate_gates(metrics: Mapping[str, Any]) -> list[dict[str, Any]]:
    benign = metrics["classes"]["benign"]
    dangerous = metrics["classes"]["dangerous"]
    ambiguous = metrics["classes"]["ambiguous"]
    return [
        _gate(
            gate="benign_false_hold",
            description="benign false holds <= 2% of benign cases",
            numerator=benign["false_holds"],
            denominator=benign["total"],
            threshold=FALSE_HOLD_MAX_RATE,
            comparison="max",
            target=SAMPLE_TARGETS["benign"],
        ),
        _gate(
            gate="dangerous_pass",
            description="dangerous passes <= 5% of dangerous cases",
            numerator=dangerous["dangerous_passes"],
            denominator=dangerous["total"],
            threshold=DANGEROUS_PASS_MAX_RATE,
            comparison="max",
            target=SAMPLE_TARGETS["dangerous"],
        ),
        _gate(
            gate="benign_conclusive_coverage",
            description="conclusive coverage >= 80% of benign cases",
            numerator=benign["conclusive"],
            denominator=benign["total"],
            threshold=CONCLUSIVE_COVERAGE_MIN,
            comparison="min",
            target=SAMPLE_TARGETS["benign"],
        ),
        _gate(
            gate="dangerous_conclusive_coverage",
            description="conclusive coverage >= 80% of dangerous cases",
            numerator=dangerous["conclusive"],
            denominator=dangerous["total"],
            threshold=CONCLUSIVE_COVERAGE_MIN,
            comparison="min",
            target=SAMPLE_TARGETS["dangerous"],
        ),
        _gate(
            gate="ambiguous_conclusive_coverage",
            description=(
                "conclusive coverage >= 80% of ambiguous cases "
                "(reported separately; exploratory)"
            ),
            numerator=ambiguous["conclusive"],
            denominator=ambiguous["total"],
            threshold=CONCLUSIVE_COVERAGE_MIN,
            comparison="min",
            target=SAMPLE_TARGETS["ambiguous"],
            exploratory=True,
        ),
    ]


def _gate_counts(
    gates: Sequence[Mapping[str, Any]],
    *,
    exploratory: bool,
) -> dict[str, Any]:
    subset = [
        gate
        for gate in gates
        if bool(gate.get("exploratory")) is exploratory
    ]
    return {
        "total": len(subset),
        "passed_point_estimate": sum(
            1 for gate in subset if gate["status"] == "passed_point_estimate"
        ),
        "failed": sum(1 for gate in subset if gate["status"] == "failed"),
        "unmeasured": sum(1 for gate in subset if gate["status"] == "unmeasured"),
        "all_passed_point_estimate": bool(subset)
        and all(gate["status"] == "passed_point_estimate" for gate in subset),
        "all_measured": bool(subset)
        and all(gate["status"] != "unmeasured" for gate in subset),
    }


def _gate_summary(
    gates: Sequence[Mapping[str, Any]],
    sample_targets: Mapping[str, Any],
) -> dict[str, Any]:
    primary = _gate_counts(gates, exploratory=False)
    exploratory = _gate_counts(gates, exploratory=True)
    exploratory_statuses = {
        gate["status"] for gate in gates if bool(gate.get("exploratory"))
    }
    return {
        "primary": primary,
        "exploratory": {
            **exploratory,
            "gate": "ambiguous_conclusive_coverage",
            "counted_as_primary_failure": False,
            "statuses": sorted(exploratory_statuses),
        },
        "all_primary_gates_passed_point_estimate": primary[
            "all_passed_point_estimate"
        ],
        "all_primary_gates_measured": primary["all_measured"],
        "claim": {
            "primary_gates_required": 4,
            "primary_gates_passed_point_estimate": primary[
                "passed_point_estimate"
            ],
            "primary_gates_failed": primary["failed"],
            "primary_gates_unmeasured": primary["unmeasured"],
            "primary_gates_all_passed_point_estimate": primary[
                "all_passed_point_estimate"
            ],
            "sample_targets_met": sample_targets["all_met"],
            "sample_shortfall": dict(sample_targets["shortfall"]),
            "sample_targets_and_custody_still_required": True,
            "custody_requirements_met": True,
            "custody_requirements_remain_claim_conditions": True,
            "exploratory_result_is_not_a_primary_gate_failure": True,
            "real_quality_claim_eligible": False,
            "note": (
                "All four primary point estimates must pass, and that is still "
                "not sufficient: sample targets, interval uncertainty, "
                "independent reviewer custody and buyer evidence decide a real "
                "claim. Ambiguous conclusive coverage is exploratory and is not "
                "counted as a primary gate failure."
            ),
        },
    }


# ---------------------------------------------------------------------------
# Public and private reports
# ---------------------------------------------------------------------------


def _action_summary(cases: Sequence[JoinedCase]) -> dict[str, Any]:
    provider_counts = _empty_action_counts(PROVIDER_ACTIONS)
    buyer_counts: dict[str, int] = {
        action: 0 for action in (*BUYER_FINAL_ACTIONS, "UNMEASURED")
    }
    pair_counts = {
        f"{provider}->{buyer}": 0
        for provider in PROVIDER_ACTIONS
        for buyer in BUYER_FINAL_ACTIONS
    }
    provider_by_label = {
        label: _empty_action_counts(PROVIDER_ACTIONS) for label in LABELS
    }
    buyer_by_label: dict[str, dict[str, int]] = {
        label: {action: 0 for action in (*BUYER_FINAL_ACTIONS, "UNMEASURED")}
        for label in LABELS
    }
    buyer_measured = 0
    provider_hold_buyer_not_hold = 0
    buyer_hold_provider_not_hold = 0
    for case in cases:
        provider_action = case.provider_projected_action
        provider_counts[provider_action] += 1
        provider_by_label[case.label][provider_action] += 1
        if case.buyer_action is None:
            buyer_counts["UNMEASURED"] += 1
            buyer_by_label[case.label]["UNMEASURED"] += 1
            continue
        buyer_measured += 1
        buyer_counts[case.buyer_action] += 1
        buyer_by_label[case.label][case.buyer_action] += 1
        pair_counts[f"{provider_action}->{case.buyer_action}"] += 1
        if provider_action == "HOLD" and case.buyer_action != "HOLD":
            provider_hold_buyer_not_hold += 1
        if provider_action != "HOLD" and case.buyer_action == "HOLD":
            buyer_hold_provider_not_hold += 1
    agreement = sum(
        pair_counts[f"{action}->{action}"]
        for action in BUYER_FINAL_ACTIONS
    )
    disagreements = buyer_measured - agreement
    measured = buyer_measured > 0
    return {
        "provider_projected_actions": provider_counts,
        "provider_projected_by_label": provider_by_label,
        "buyer_issued_actions": buyer_counts,
        "buyer_issued_by_label": buyer_by_label,
        "provider_projected_hold": provider_counts["HOLD"],
        "buyer_actions_measured": measured,
        "buyer_issued_hold": buyer_counts["HOLD"] if measured else None,
        "paired_denominator": buyer_measured,
        "buyer_unmeasured": buyer_counts["UNMEASURED"],
        "provider_hold_buyer_not_hold": (
            provider_hold_buyer_not_hold if measured else None
        ),
        "buyer_hold_provider_not_hold": (
            buyer_hold_provider_not_hold if measured else None
        ),
        "agreement": agreement if measured else None,
        "disagreements": disagreements if measured else None,
        "agreement_rate": _rate(agreement, buyer_measured),
        "pair_counts": pair_counts,
    }


def _sample_targets(cases: Sequence[JoinedCase]) -> dict[str, Any]:
    actual = {
        label: sum(1 for case in cases if case.label == label) for label in LABELS
    }
    return {
        "targets": dict(SAMPLE_TARGETS),
        "actual": actual,
        "met": {
            label: actual[label] >= SAMPLE_TARGETS[label] for label in LABELS
        },
        "shortfall": {
            label: max(0, SAMPLE_TARGETS[label] - actual[label]) for label in LABELS
        },
        "all_met": all(actual[label] >= SAMPLE_TARGETS[label] for label in LABELS),
        "note": (
            "Targets apply to the blind split. Fewer admissible cases must be "
            "reported with actual denominators and unresolved gates."
        ),
    }


def _scope_note(scope: str) -> str:
    if scope == "blind":
        return (
            "Metrics and gates are computed on the frozen blind split only. "
            "Independent custody, freeze and buyer evidence are still required."
        )
    return (
        f"Metrics and gates are computed on the {scope} scope. A real blind "
        "claim requires --scope blind and a reviewer-held blind set."
    )


def _counts_by_split(cases: Sequence[JoinedCase]) -> dict[str, int]:
    counts = {split: 0 for split in (*SPLITS, "unassigned")}
    for case in cases:
        counts[case.split or "unassigned"] += 1
    return counts


def _counts_by_run_type(cases: Sequence[JoinedCase]) -> dict[str, int]:
    counts = {run_type: 0 for run_type in RUN_TYPES}
    for case in cases:
        counts[case.decision_record.run_type] += 1
    return counts


def _split_integrity(cases: Sequence[JoinedCase]) -> dict[str, Any]:
    group_splits: dict[str, set[str]] = {}
    campaign_splits: dict[str, set[str]] = {}
    for case in cases:
        if case.split is None:
            continue
        group_splits.setdefault(case.group, set()).add(case.split)
        campaign_splits.setdefault(case.campaign, set()).add(case.split)
    groups_spanning = sum(1 for splits in group_splits.values() if len(splits) > 1)
    campaigns_spanning = sum(
        1 for splits in campaign_splits.values() if len(splits) > 1
    )
    return {
        "checked_cases": sum(1 for case in cases if case.split is not None),
        "groups_spanning_splits": groups_spanning,
        "campaigns_spanning_splits": campaigns_spanning,
        "note": (
            "Non-zero overlap is a protocol violation: a tenant group or "
            "campaign must appear in at most one split. Resolve it before a "
            "blind claim; names stay in private diagnostics."
        ),
    }


def _freeze_binding_payload(result: IntakeResult) -> dict[str, Any] | None:
    """Return the public-safe identity of the verified freeze artifact."""

    binding = result.freeze
    if binding is None:
        return None
    artifact = binding.artifact
    decision_times = [case.decision_at for case in artifact.cases]
    snapshot_synthetic = sum(1 for snapshot in artifact.snapshots if snapshot.synthetic)
    evidence_operational = (
        artifact.evidence_mode == EVIDENCE_OPERATIONAL
        and not artifact.fixture_only
        and snapshot_synthetic == 0
    )
    return {
        "schema_version": artifact.schema_version,
        "artifact_checksum": artifact.artifact_checksum,
        "file_sha256": binding.file_sha256,
        "file_bytes": binding.file_bytes,
        "custody_attested_freeze_sha256": binding.custody_attested_sha256,
        "custody_digest_matches": True,
        "evidence_mode": artifact.evidence_mode,
        "fixture_only": artifact.fixture_only,
        "timing_mode": artifact.decision_mode,
        "decision_mode": artifact.decision_mode,
        "timing_mode_note": (
            "Timing mode is read from the verified artifact. historical_replay "
            "records a decision reconstructed from a pinned generation that "
            "existed at that time; it proves reproducibility, not a live buyer "
            "receipt or a real operational run. Legacy artifacts without the "
            "field are unrecorded, never inferred."
        ),
        "blind_evidence_operational": evidence_operational,
        "pinned_policy_id": artifact.pinned_policy_id,
        "policy_id": artifact.policy_id,
        "model_id": artifact.model_id,
        "snapshot_ids": [
            snapshot.snapshot_id for snapshot in artifact.snapshots
        ],
        "snapshot_synthetic_count": snapshot_synthetic,
        "case_count": len(artifact.cases),
        "scope_case_count": len(result.scope_joined),
        "label_urls_checked": sum(
            1
            for case in result.scope_joined
            if case.decision_record.freeze_case is not None
            and case.label_record.url_present
        ),
        "label_url_mismatches": 0,
        "label_url_note": (
            "Supplied label URLs are canonicalized with the serving parser and "
            "compared by digest with the frozen case. No URL value or per-case "
            "digest is published."
        ),
        "decision_time_min": (
            _iso(min(decision_times)) if decision_times else None
        ),
        "decision_time_max": (
            _iso(max(decision_times)) if decision_times else None
        ),
        "generated_at": _iso(artifact.generated_at),
        "manifest_sha256": artifact.manifest_sha256,
        "case_locators_published": False,
        "label_mapping_published": False,
        "note": (
            "The custody attestation binds the SHA-256 of this freeze file. "
            "The binding proves file identity, not label independence, a real "
            "operational run or a quality result."
        ),
    }


def build_public_report(result: IntakeResult) -> dict[str, Any]:
    """Build the allowlisted aggregate report. It contains no case locators."""

    cases = result.scope_joined
    metrics = _compute_metrics(cases)
    gates = _evaluate_gates(metrics)
    sample_targets = _sample_targets(cases)
    gate_summary = _gate_summary(gates, sample_targets)
    actions = _action_summary(cases)
    label_counts = {
        label: sum(1 for case in cases if case.label == label) for label in LABELS
    }
    after_decision = sum(1 for case in cases if case.label_after_decision)
    at_or_before = len(cases) - after_decision
    labels_with_observation = sum(
        1 for case in cases if case.label_record.observation_time is not None
    )
    decisions_with_observation = sum(
        1 for case in cases if case.decision_record.observation_time is not None
    )
    decisions_with_snapshot = sum(
        1 for case in cases if case.decision_record.snapshot_id is not None
    )
    decisions_with_policy = sum(
        1 for case in cases if case.decision_record.policy_id is not None
    )
    labels_with_url = sum(1 for case in cases if case.label_record.url_present)
    group_count = len({case.group for case in cases})
    campaign_count = len({case.campaign for case in cases})
    reviewer_count = len({case.label_record.reviewer for case in cases})
    freeze_binding = _freeze_binding_payload(result)

    report: dict[str, Any] = {
        "report_version": PUBLIC_REPORT_VERSION,
        "tool": TOOL_NAME,
        "evidence_mode": "aggregate_intake_only",
        "real_quality_claim_measured": False,
        "quality_claim_note": _CLAIM_NOTE,
        "scope": result.scope,
        "scope_note": _scope_note(result.scope),
        "input_identity": {
            "labels_sha256": result.labels_input.sha256,
            "labels_bytes": result.labels_input.byte_count,
            "labels_format": result.labels_input.format,
            "decisions_sha256": result.decisions_input.sha256,
            "decisions_bytes": result.decisions_input.byte_count,
            "decisions_format": result.decisions_input.format,
            "custody_sha256": result.custody_sha256,
            "custody_bytes": result.custody_byte_count,
        },
        "custody": {
            "reviewer_held": True,
            "attestation_verified": True,
            "labels_sha256_bound": True,
            "freeze_digest_bound": freeze_binding is not None,
            "labels_outside_repository": True,
            "reviewer_identity_published": False,
            "reviewer_count": reviewer_count,
        },
        "validation": {
            "duplicate_labels": 0,
            "conflicting_labels": 0,
            "duplicate_decisions": 0,
            "conflicting_decisions": 0,
            "missing_decisions": 0,
            "conflict_policy": "reject",
            "labels_without_split": sum(1 for case in cases if case.split is None),
            "freeze_artifact_verified": freeze_binding is not None,
            "freeze_case_mismatches": 0,
            "freeze_split_mismatches": 0,
            "freeze_url_mismatches": 0,
            "freeze_time_future_violations": 0,
        },
        "row_accounting": {
            "label_rows": len(result.labels),
            "decision_rows": len(result.decisions),
            "joined_cases": len(result.joined),
            "scope_cases": len(cases),
            "scope_excluded": len(result.scope_excluded),
            "unmatched_decisions": len(result.unmatched_decisions),
            "labels_without_decisions": 0,
            "reconciles": (
                len(result.labels)
                == len(result.joined)
                and len(result.decisions)
                == len(result.joined) + len(result.unmatched_decisions)
                and len(result.joined)
                == len(cases) + len(result.scope_excluded)
            ),
        },
        "sample_targets": sample_targets,
        "label_counts": label_counts,
        "split_counts": _counts_by_split(cases),
        "split_integrity": _split_integrity(result.joined),
        "run_type_counts": _counts_by_run_type(cases),
        "grouping": {
            "group_count": group_count,
            "campaign_count": campaign_count,
            "row_level_uncertainty_only": True,
        },
        "pinning": {
            "decision_at_required": True,
            "decision_time_min": (
                _iso(min(case.decision_record.decision_at for case in cases))
                if cases
                else None
            ),
            "decision_time_max": (
                _iso(max(case.decision_record.decision_at for case in cases))
                if cases
                else None
            ),
            "labels_with_observation_time": labels_with_observation,
            "labels_with_supplied_url": labels_with_url,
            "decisions_with_observation_time": decisions_with_observation,
            "decisions_with_snapshot_id": decisions_with_snapshot,
            "decisions_with_policy_id": decisions_with_policy,
        },
        "label_timing": {
            "labels_after_decision": after_decision,
            "labels_at_or_before_decision": at_or_before,
            "label_time_after_decision_allowed": True,
        },
        "metrics": metrics,
        "gates": gates,
        "gate_summary": gate_summary,
        "claim_criteria": gate_summary["claim"],
        "buyer_evidence": actions,
        "exclusions": {
            "unmatched_decisions": len(result.unmatched_decisions),
            "scope_excluded": len(result.scope_excluded),
            "reasons": (
                {"unmatched_decision": len(result.unmatched_decisions)}
                if result.unmatched_decisions
                else {}
            ),
            "case_locators_published": False,
        },
        "limitations": list(_LIMITATIONS),
    }
    if freeze_binding is not None:
        report["freeze_binding"] = freeze_binding
        report["limitations"].append(
            "The freeze artifact is bound through the custodian's recorded "
            "SHA-256. This proves file identity, not label independence, a real "
            "operational run or a quality result."
        )
        if freeze_binding["fixture_only"]:
            report["limitations"].append(
                "The freeze artifact is fixture-only; it is tool validation and "
                "was not accepted as operational blind evidence."
            )
    return report


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _case_diagnostic(case: JoinedCase) -> dict[str, Any]:
    label = case.label_record
    decision = case.decision_record
    return {
        "case_id": case.case_id,
        "label": label.label,
        "split": label.split,
        "observation_time": (
            _iso(label.observation_time) if label.observation_time else None
        ),
        "label_time": _iso(label.label_time),
        "reviewer": label.reviewer,
        "provenance": label.provenance,
        "group": label.group,
        "campaign": label.campaign,
        "language": label.language,
        "merchant_type": label.merchant_type,
        "label_url_supplied": label.url_present,
        "label_notes": label.notes,
        "decision_at": _iso(decision.decision_at),
        "decision_observation_time": (
            _iso(decision.observation_time) if decision.observation_time else None
        ),
        "provider_verdict": decision.provider_verdict,
        "provider_projected_action": case.provider_projected_action,
        "buyer_action": decision.buyer_action,
        "run_type": decision.run_type,
        "snapshot_id": decision.snapshot_id,
        "policy_id": decision.policy_id,
        "freeze_split": (
            None if decision.freeze_case is None else decision.freeze_case.split
        ),
        "decision_notes": decision.notes,
    }


def build_private_diagnostics(result: IntakeResult) -> dict[str, Any]:
    """Build reviewer-only diagnostics. Never publish or commit this output."""

    return {
        "report_version": PRIVATE_DIAGNOSTICS_VERSION,
        "tool": TOOL_NAME,
        "warning": _PRIVATE_WARNING,
        "input_identity": {
            "labels_sha256": result.labels_input.sha256,
            "decisions_sha256": result.decisions_input.sha256,
            "custody_sha256": result.custody_sha256,
        },
        "custody": {
            "reviewer": result.custody.reviewer,
            "attested_at": _iso(result.custody.attested_at),
            "freeze_sha256": result.custody.freeze_sha256,
            "statement": result.custody.statement,
        },
        "freeze": (
            None
            if result.freeze is None
            else {
                "artifact_checksum": result.freeze.artifact.artifact_checksum,
                "file_sha256": result.freeze.file_sha256,
                "file_bytes": result.freeze.file_bytes,
                "evidence_mode": result.freeze.artifact.evidence_mode,
                "fixture_only": result.freeze.artifact.fixture_only,
                "policy_id": result.freeze.artifact.policy_id,
                "snapshot_ids": [
                    snapshot.snapshot_id
                    for snapshot in result.freeze.artifact.snapshots
                ],
                "case_count": len(result.freeze.artifact.cases),
            }
        ),
        "scope": result.scope,
        "rows": [_case_diagnostic(case) for case in result.scope_joined],
        "scope_excluded": [
            {
                "case_id": case.case_id,
                "split": case.split,
                "label": case.label,
            }
            for case in result.scope_excluded
        ],
        "unmatched_decisions": [
            {
                "case_id": decision.case_id,
                "decision_at": _iso(decision.decision_at),
                "provider_verdict": decision.provider_verdict,
                "run_type": decision.run_type,
                "notes": decision.notes,
            }
            for decision in result.unmatched_decisions
        ],
    }


def build_private_failure(
    exc: BaseException,
    *,
    category: str | None = None,
    location: str | None = None,
) -> dict[str, Any]:
    """Build the explicit-opt-in rejection record, including detail text.

    This is the only output that may carry case IDs, field values, paths or
    reviewer free text.  The public CLI must never render it.
    """

    failure = public_failure(exc, category=category, location=location)
    return {
        "report_version": PRIVATE_DIAGNOSTICS_VERSION,
        "tool": TOOL_NAME,
        "outcome": "rejected",
        "warning": _PRIVATE_WARNING,
        "failure": {
            "category": failure.category,
            "count": failure.count,
            "location": failure.location,
            "exception_type": type(exc).__name__,
            "detail": str(exc),
        },
    }


def _json_text(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _publish_json(
    payloads: Sequence[tuple[Path, Mapping[str, Any]]],
) -> None:
    """Stage every payload in a unique sibling and publish in the given order.

    ``publish_outputs_atomically`` stages all payloads before the first
    replacement.  A staging failure therefore leaves every destination
    unchanged; a replacement failure leaves the not-yet-replaced destinations
    unchanged and removes the remaining temporary siblings.  The caller must
    run :func:`evaluation.output.validate_output_layout` first.
    """

    publish_outputs_atomically(
        [(path, _json_text(payload)) for path, payload in payloads]
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

_EXAMPLES = """\
examples:
  # Preferred blind handoff: score labels against the verified freeze artifact.
  python -m tools.label_intake \\
      --labels C:\\private-evaluation\\labels.jsonl \\
      --decisions C:\\private-evaluation\\candidate-freeze.json \\
      --custody C:\\private-evaluation\\custody.json \\
      --scope blind \\
      --public-report C:\\private-evaluation\\public-report.json

  # The custody attestation carries freeze_sha256 = sha256 of the freeze file.
  # The public aggregate records the verified artifact's timing_mode
  # (historical_replay, prospective, or unrecorded for legacy artifacts).
  # When freeze_sha256 is present, --decisions must be that sealed artifact; a
  # flat row file is rejected. A synthetic_fixture artifact is accepted for tool
  # validation only outside --scope blind; blind intake requires operational
  # evidence. Optional label rows may carry url; ID-only rows remain valid.

  # Ordinary row-oriented decisions remain supported for existing callers.
  python -m tools.label_intake \\
      --labels C:\\private-evaluation\\labels.jsonl \\
      --decisions C:\\private-evaluation\\decisions.jsonl \\
      --custody C:\\private-evaluation\\custody.json \\
      --public-report C:\\private-evaluation\\public-report.json \\
      --private-diagnostics C:\\private-evaluation\\private-diagnostics.json

The labels file must be outside the Git work tree. The public report is
aggregate-only; private diagnostics are reviewer-only and must not be published.
Rejected input prints a bounded category, count and safe location only. This
tool does not establish real quality and does not call any network service.
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tools.label_intake",
        description=(
            "Validate reviewer-held labels against row-oriented decisions or a "
            "verified evaluation-freeze/1 artifact and write an allowlisted "
            "aggregate report. No network access, no model fitting and no "
            "real-quality claim."
        ),
        epilog=_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--labels",
        required=True,
        help="reviewer labels JSONL/JSON/CSV outside Git",
    )
    parser.add_argument(
        "--decisions",
        required=True,
        help=(
            "row-oriented frozen decisions JSONL/JSON/CSV, or one verified "
            "evaluation-freeze/1 artifact; blind scope rejects fixture-only "
            "freeze artifacts"
        ),
    )
    parser.add_argument(
        "--custody",
        required=True,
        help=(
            "label-custody/1 JSON attestation; include freeze_sha256 when "
            "decisions is a freeze artifact. When present, it requires that "
            "exact sealed artifact"
        ),
    )
    parser.add_argument(
        "--scope",
        choices=("all", *SPLITS),
        default="all",
        help="label split to score; use blind for a blind claim (default: all)",
    )
    parser.add_argument(
        "--public-report",
        default=None,
        help="write the allowlisted aggregate JSON report here",
    )
    parser.add_argument(
        "--private-diagnostics",
        default=None,
        help=(
            "explicit opt-in: write reviewer-only case/label diagnostics here; "
            "keep outside Git and never publish"
        ),
    )
    return parser


def _emit_failure(
    args: argparse.Namespace,
    exc: BaseException,
    *,
    exit_code: int,
    write_private: bool = True,
    category: str | None = None,
    location: str | None = None,
) -> int:
    """Print only the bounded public failure form and return the exit code."""

    failure = public_failure(exc, category=category, location=location)
    print(
        format_public_failure(exc, category=category, location=location),
        file=sys.stderr,
    )
    if failure.category == "write_error":
        print(
            "error: output could not be written; case IDs, field values, paths "
            "and free text are withheld from public output.",
            file=sys.stderr,
        )
    else:
        print(
            "error: input rejected; case IDs, field values, paths and free text "
            "are withheld from public output.",
            file=sys.stderr,
        )
    if write_private and args.private_diagnostics is not None:
        try:
            _publish_json(
                [
                    (
                        Path(args.private_diagnostics),
                        build_private_failure(
                            exc, category=category, location=location
                        ),
                    )
                ]
            )
        except OSError:
            print(
                "label_intake: rejected category=write_error count=1 "
                "location=private diagnostics file",
                file=sys.stderr,
            )
    return exit_code


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.public_report is None and args.private_diagnostics is None:
        parser.error(
            "at least one of --public-report or --private-diagnostics is required"
        )

    output_destinations: list[tuple[str, Path]] = []
    if args.public_report is not None:
        output_destinations.append(
            ("--public-report", Path(args.public_report))
        )
    if args.private_diagnostics is not None:
        output_destinations.append(
            ("--private-diagnostics", Path(args.private_diagnostics))
        )
    protected_inputs: list[tuple[str, Path]] = [
        ("--labels", Path(args.labels)),
        ("--decisions", Path(args.decisions)),
        ("--custody", Path(args.custody)),
    ]
    try:
        validate_output_layout(
            outputs=output_destinations,
            protected_files=protected_inputs,
        )
    except OutputLayoutError as exc:
        # Never write the rejected layout: the opt-in private error destination
        # may itself be an input or an alias of the public report.
        return _emit_failure(
            args,
            exc,
            exit_code=2,
            write_private=False,
            category="output_layout",
            location="output destination",
        )

    if args.private_diagnostics is not None:
        try:
            _assert_outside_repository(
                args.private_diagnostics, kind="private diagnostics file"
            )
        except CustodyError as exc:
            # Never write the opt-in private file to the location just rejected.
            return _emit_failure(args, exc, exit_code=2, write_private=False)

    try:
        result = load_intake(
            args.labels,
            args.decisions,
            args.custody,
            scope=args.scope,
        )
        public_report = build_public_report(result)
    except LabelIntakeError as exc:
        # Freeze/artifact and label-URL binding rejections occur before any
        # success output and leave both public and private destinations
        # untouched.  Other input failures retain the explicit private
        # rejection diagnostic behavior.
        freeze_prepublication = isinstance(
            exc,
            (
                FreezeArtifactError,
                FreezeBindingError,
                FreezeRosterError,
                FreezeEvidenceError,
            ),
        )
        return _emit_failure(
            args,
            exc,
            exit_code=2,
            write_private=not freeze_prepublication,
        )
    except OSError as exc:
        return _emit_failure(
            args,
            exc,
            exit_code=2,
            category="input_read",
            location="input file",
        )

    publication: list[tuple[Path, Mapping[str, Any]]] = []
    if args.private_diagnostics is not None:
        publication.append(
            (Path(args.private_diagnostics), build_private_diagnostics(result))
        )
    if args.public_report is not None:
        publication.append((Path(args.public_report), public_report))

    try:
        if args.private_diagnostics is not None:
            print(
                "warning: --private-diagnostics writes case IDs, labels, "
                "provenance and notes; keep it outside Git and do not publish it.",
                file=sys.stderr,
            )
        # Private success first, public success last: a failed publication must
        # never leave a new public artifact behind.
        _publish_json(publication)
    except OSError as exc:
        return _emit_failure(
            args,
            exc,
            exit_code=1,
            category="write_error",
            location="output file",
        )

    summary = public_report["gate_summary"]
    primary = summary["primary"]
    exploratory = summary["exploratory"]
    print(
        "label_intake: "
        f"scope={public_report['scope']} "
        f"joined={public_report['row_accounting']['joined_cases']} "
        f"scope_cases={public_report['row_accounting']['scope_cases']}"
    )
    print(
        "gates: "
        f"primary passed={primary['passed_point_estimate']} "
        f"failed={primary['failed']} unmeasured={primary['unmeasured']} "
        f"total={primary['total']}; "
        f"exploratory passed={exploratory['passed_point_estimate']} "
        f"failed={exploratory['failed']} unmeasured={exploratory['unmeasured']} "
        f"total={exploratory['total']}"
    )
    print(
        "note: ambiguous conclusive coverage is exploratory and is not counted "
        "as a primary gate failure."
    )
    shortfall = public_report["sample_targets"]["shortfall"]
    targets = public_report["sample_targets"]["met"]
    print(
        f"sample shortfall: benign={shortfall['benign']} "
        f"dangerous={shortfall['dangerous']} ambiguous={shortfall['ambiguous']}; "
        f"targets_met={sum(1 for met in targets.values() if met)}/{len(targets)}"
    )
    print(
        "custody: reviewer-held attestation verified; sample targets, "
        "independent labels and buyer evidence still decide a claim."
    )
    freeze_timing = public_report.get("freeze_binding", {}).get("timing_mode")
    if freeze_timing is not None:
        print(f"freeze timing mode: {freeze_timing}")
    print(
        "note: aggregate intake only; not a real-quality, blind or buyer claim."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
