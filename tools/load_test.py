"""Local-only load driver for the Telegraph URL reputation Provider (W07).

The driver sends a fixed, declared mix of synthetic requests to the frozen W04
HTTP surface and writes a sanitized JSON report.  It never records request
bodies, submitted URLs or response bodies.  Fixture identifiers and categories
are sufficient to reproduce a run.

Documented command::

    python -m tools.load_test --base-url http://127.0.0.1:8000 \
        --concurrency 50 --seconds 600 --report .local/load-report.json

Safety
------
* The base URL must be loopback.  ``--allow-remote`` overrides the refusal but
  prints a warning: this tool does not authorize an external load run.
* ``httpx`` is a development dependency of this tool, not a runtime service
  dependency.  HTTP proxy environment variables are ignored on purpose.
* No request or response body, query value or credential is written to the
  report or standard output.

Declared mix
------------
The cycle contains fresh exact hits, unique misses (one new synthetic host and
case value per request), repeated identical inputs, malformed 422 cases and
planned inconclusive 409 cases.  Enum responses for clean misses are 200
``Unknown`` and therefore count as review signals.  Every input uses a
reserved ``.test`` name.  See ``fixtures/load/README.md``.

Early-window and warm samples
-----------------------------
Warmup is excluded from every measured metric.  Within the measured window,
the first ``--early-window-samples`` completed responses (default 100) are the
**early window** samples (``latency_ms.early_window``).  Every later completed
measured response is a **warm** sample.  The early window is an ordering
boundary inside an already-running measured window; it is **not** evidence of
a cold process start.  Use ``python -m tools.cold_start`` for a freshly
started-process measurement.  Percentiles use nearest rank:
``index = ceil(p / 100 * n) - 1`` on sorted samples, clamped to the sample
range.

Report schema
-------------
Schema 2 renames the former top-level ``latency_ms.cold`` block to
``latency_ms.early_window`` and adds ``source_fingerprint``.  Schema-1 reports
retain their original field names and are **not** reinterpreted: their ``cold``
block was always an early-window sample, not a cold-process measurement.

Exit codes
----------
0  completed with no correctness failure (target miss only fails with
   ``--fail-on-target``)
2  invalid input or an unreachable/unhealthy base URL
3  correctness failure (wrong decision, malformed success, 5xx, timeout,
   connection error or unexpected status) or a target miss under
   ``--fail-on-target``
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import os
import platform
import re
import signal
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

TOOL_NAME = "telegraph-load-test"
TOOL_VERSION = "0.3.0"
REPORT_SCHEMA_VERSION = 2

TARGET_P95_MS = 150.0
DEFAULT_EARLY_WINDOW_SAMPLES = 100
DEFAULT_RSS_INTERVAL_S = 0.2

REPO_ROOT = Path(__file__).resolve().parents[1]

# Source fingerprint inclusion rule (also written into every report).
# The fingerprint is intentionally independent of Git: the checkout has no
# commit, and a dirty tree must still identify the exact executable source.
#
# Rule version 2 adds the public reproduction inputs that rule 1 omitted:
# evaluation ``.jsonl`` manifests and both ``cert_domains.txt`` feed texts.
# The rule version is part of the aggregate so a rule change cannot silently
# reuse a digest computed over the same files.
FINGERPRINT_RULE_VERSION = 2
FINGERPRINT_INCLUDE_DIRS = (
    "deploy",
    "evaluation",
    "fixtures",
    "miners",
    "tests",
    "threat_provider",
    "tools",
)
FINGERPRINT_INCLUDE_ROOT_FILES = ("pyproject.toml", "requirements.lock")
FINGERPRINT_INCLUDE_SUFFIXES = frozenset(
    {".py", ".json", ".yaml", ".yml", ".toml", ".lock"}
)
FINGERPRINT_INCLUDE_FILENAMES = frozenset(
    {"Dockerfile", "Dockerfile.dockerignore"}
)
FINGERPRINT_PRIVATE_EVIDENCE_MARKERS = (
    "blind",
    "private",
    "restricted",
    "holdout",
    "label",
)
FINGERPRINT_EXCLUDE_DIR_NAMES = frozenset(
    {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
)
SOURCE_FINGERPRINT_RULE = (
    "Version 2. Sorted repository-relative POSIX paths. Included: (a) files "
    "with suffix .py/.json/.yaml/.yml/.toml/.lock under deploy/, evaluation/, "
    "fixtures/, miners/, tests/, threat_provider/ and tools/; (b) public "
    "reproduction inputs under fixtures/ with suffix .jsonl or filename "
    "cert_domains.txt; (c) the root files pyproject.toml and "
    "requirements.lock; (d) deploy/Dockerfile and "
    "deploy/Dockerfile.dockerignore. Excluded: .git, .venv, .local, cache "
    "directories, generated reports, CODE_REVIEW.md, all Markdown and other "
    "documentation-only files, and fixture data files whose filename contains "
    "blind/private/restricted/holdout/label (private labels stay outside the "
    "fingerprint). Aggregate = SHA-256 over the UTF-8 domain separator "
    "'telegraph-source-fingerprint-v2' and one NUL byte, then for each file in "
    "sorted order: UTF-8 path, one NUL byte, then the 32 raw bytes of the "
    "file's SHA-256. No Git commit is required."
)

EXIT_OK = 0
EXIT_INPUT_ERROR = 2
EXIT_CORRECTNESS_FAILURE = 3

FAILURE_WRONG_DECISION = "wrong_decision"
FAILURE_MALFORMED_SUCCESS = "malformed_success"
FAILURE_SERVER_ERROR = "server_error"
FAILURE_TIMEOUT = "timeout"
FAILURE_CONNECTION_ERROR = "connection_error"
FAILURE_UNEXPECTED_STATUS = "unexpected_status"

FAILURE_CATEGORIES = (
    FAILURE_WRONG_DECISION,
    FAILURE_MALFORMED_SUCCESS,
    FAILURE_SERVER_ERROR,
    FAILURE_TIMEOUT,
    FAILURE_CONNECTION_ERROR,
    FAILURE_UNEXPECTED_STATUS,
)

ENUM_VERDICTS = ("Safe", "Suspicious", "Malicious", "Unknown")
UNIQUE_MISS_CATEGORY = "distinct_miss"


class LoadTestInputError(ValueError):
    """Invalid command input or a base URL that cannot serve the run."""


class RssUnavailable(RuntimeError):
    """The platform RSS helper cannot read the requested process."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# ---------------------------------------------------------------------------
# Deterministic source fingerprint
# ---------------------------------------------------------------------------


def _is_public_reproduction_input(relative: Path) -> bool:
    """True for the public fixture inputs needed to reproduce a measurement."""

    if not relative.parts or relative.parts[0] != "fixtures":
        return False
    if relative.suffix.lower() == ".jsonl":
        return True
    return relative.name.lower() == "cert_domains.txt"


def _is_private_evidence_file(relative: Path) -> bool:
    """Conservative guard for restricted label data placed under fixtures/."""

    if not relative.parts or relative.parts[0] != "fixtures":
        return False
    if relative.suffix.lower() not in {".json", ".jsonl", ".txt", ".yaml", ".yml"}:
        return False
    lowered = relative.name.lower()
    return any(marker in lowered for marker in FINGERPRINT_PRIVATE_EVIDENCE_MARKERS)


def _fingerprint_candidates(root: Path) -> list[Path]:
    """Return included files under ``root`` in deterministic path order."""

    selected: dict[str, Path] = {}
    for directory in FINGERPRINT_INCLUDE_DIRS:
        base = root / directory
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if not path.is_file():
                continue
            relative = path.relative_to(root)
            if FINGERPRINT_EXCLUDE_DIR_NAMES.intersection(relative.parts[:-1]):
                continue
            if _is_private_evidence_file(relative):
                continue
            if (
                path.name in FINGERPRINT_INCLUDE_FILENAMES
                or path.suffix.lower() in FINGERPRINT_INCLUDE_SUFFIXES
                or _is_public_reproduction_input(relative)
            ):
                selected[relative.as_posix()] = path
    for name in FINGERPRINT_INCLUDE_ROOT_FILES:
        path = root / name
        if path.is_file():
            selected[name] = path
    return [selected[key] for key in sorted(selected)]


def _public_input_entries(files: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Return the explicit dataset/feed hashes carried by a fingerprint."""

    evaluation_manifests = [
        dict(entry)
        for entry in files
        if str(entry["path"]).startswith("fixtures/evaluation/")
        and str(entry["path"]).endswith(".jsonl")
    ]
    feed_inputs = [
        dict(entry)
        for entry in files
        if str(entry["path"]).startswith("fixtures/")
        and str(entry["path"]).endswith("/cert_domains.txt")
    ]
    return {
        "evaluation_manifests": evaluation_manifests,
        "feed_inputs": feed_inputs,
    }


def repository_fingerprint(root: str | Path | None = None) -> dict[str, Any]:
    """Fingerprint the implementation, test and public fixture source.

    The checkout has no Git commit.  This digest binds a report to the exact
    executable file contents instead of to a mutable working tree.  It is
    deterministic for identical file contents and independent of timestamps,
    Git metadata and local generated evidence.  Rule version 2 also binds the
    evaluation manifests and CERT feed texts that determine a measurement.
    """

    base = Path(root) if root is not None else REPO_ROOT
    aggregate = hashlib.sha256()
    aggregate.update(
        f"telegraph-source-fingerprint-v{FINGERPRINT_RULE_VERSION}\0".encode(
            "utf-8"
        )
    )
    files: list[dict[str, Any]] = []
    for path in _fingerprint_candidates(base):
        relative = path.relative_to(base).as_posix()
        try:
            payload = path.read_bytes()
        except OSError as exc:
            raise LoadTestInputError(
                f"source_fingerprint_unreadable_{type(exc).__name__}"
            ) from None
        digest = hashlib.sha256(payload).hexdigest()
        aggregate.update(relative.encode("utf-8"))
        aggregate.update(b"\0")
        aggregate.update(bytes.fromhex(digest))
        files.append(
            {"path": relative, "sha256": digest, "bytes": len(payload)}
        )
    return {
        "algorithm": (
            "sha256('telegraph-source-fingerprint-v2'+NUL + "
            "path+NUL+sha256(file)) over sorted files"
        ),
        "rule_version": FINGERPRINT_RULE_VERSION,
        "aggregate_sha256": aggregate.hexdigest(),
        "file_count": len(files),
        "inclusion_rule": SOURCE_FINGERPRINT_RULE,
        "public_inputs": _public_input_entries(files),
        "files": files,
    }


# ---------------------------------------------------------------------------
# Declared synthetic mix
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FixtureSpec:
    """One declared request shape and its expected outcome.

    ``request_body`` is kept in memory only.  It is never serialized into the
    report, stdout or an exception message.
    """

    fixture_id: str
    category: str
    route: str
    expected_status: int
    weight: int = 1
    expected_safe: bool | None = None
    expected_verdict: str | None = None
    expected_detections: int | None = None
    counts_as_review: bool = False
    request_body: Mapping[str, Any] | None = None
    unique_miss: bool = False
    description: str = ""

    def __post_init__(self) -> None:
        if self.weight < 1:
            raise ValueError("fixture weight must be positive")
        if self.expected_status == 200:
            has_boolean = self.expected_safe is not None
            has_enum = self.expected_verdict is not None
            if has_boolean == has_enum:
                raise ValueError(
                    f"fixture {self.fixture_id} needs exactly one 200 expectation"
                )
        if self.unique_miss and self.request_body is not None:
            raise ValueError("a unique-miss fixture supplies its own body")
        if not self.unique_miss and self.request_body is None:
            raise ValueError(f"fixture {self.fixture_id} needs a request body")


FIXTURES: tuple[FixtureSpec, ...] = (
    # The leading order puts a hit, a planned 409 and a malformed 422 in the
    # first three assignments.  A short or heavily loaded smoke therefore
    # still exercises those categories; the weights below set the real mix.
    FixtureSpec(
        fixture_id="fresh_hit_boolean",
        category="fresh_exact_hit",
        route="/v1/url-verdict",
        expected_status=200,
        weight=2,
        expected_safe=False,
        request_body={"url": "https://checkout.test/a"},
        description="fresh PhishTank exact hit, Malicious, Boolean false",
    ),
    FixtureSpec(
        fixture_id="repeated_miss_boolean",
        category="repeated_input",
        route="/v1/url-verdict",
        expected_status=409,
        weight=2,
        request_body={"url": "https://shop.test/b"},
        counts_as_review=True,
        description="same clean miss repeatedly, Boolean inconclusive",
    ),
    FixtureSpec(
        fixture_id="invalid_url_text",
        category="malformed_input",
        route="/v1/url-verdict",
        expected_status=422,
        weight=1,
        request_body={"url": "not-a-url"},
        description="bare text is not an absolute HTTP(S) URL",
    ),
    FixtureSpec(
        fixture_id="unique_miss_enum",
        category=UNIQUE_MISS_CATEGORY,
        route="/v1/url-reputation",
        expected_status=200,
        weight=6,
        expected_verdict="Unknown",
        expected_detections=0,
        counts_as_review=True,
        unique_miss=True,
        description="one fresh synthetic .test host and case value per request",
    ),
    FixtureSpec(
        fixture_id="fresh_hit_both_enum",
        category="fresh_exact_hit",
        route="/v1/url-reputation",
        expected_status=200,
        weight=1,
        expected_verdict="Malicious",
        expected_detections=2,
        request_body={"url": "https://both.test/pay"},
        description="both required sources flag the same URL, detections 2",
    ),
    FixtureSpec(
        fixture_id="invalid_scheme",
        category="malformed_input",
        route="/v1/url-verdict",
        expected_status=422,
        weight=1,
        request_body={"url": "ftp://merchant.test/pay"},
        description="unsupported scheme",
    ),
    FixtureSpec(
        fixture_id="repeated_miss_enum",
        category="repeated_input",
        route="/v1/url-reputation",
        expected_status=200,
        weight=3,
        expected_verdict="Unknown",
        expected_detections=0,
        counts_as_review=True,
        request_body={"url": "https://checkout.test/b"},
        description="same clean miss repeatedly, enum Unknown",
    ),
    FixtureSpec(
        fixture_id="invalid_missing_field",
        category="malformed_input",
        route="/v1/url-reputation",
        expected_status=422,
        weight=1,
        request_body={},
        description="missing required url field",
    ),
    FixtureSpec(
        fixture_id="fresh_hit_shop_enum",
        category="fresh_exact_hit",
        route="/v1/url-reputation",
        expected_status=200,
        weight=1,
        expected_verdict="Malicious",
        expected_detections=1,
        request_body={"url": "https://shop.test/a"},
        description="fresh exact hit, Malicious, detections 1",
    ),
    FixtureSpec(
        fixture_id="invalid_wrong_type",
        category="malformed_input",
        route="/v1/url-reputation",
        expected_status=422,
        weight=1,
        request_body={"url": 7},
        description="url is not a string",
    ),
    FixtureSpec(
        fixture_id="planned_inconclusive_boolean",
        category="planned_inconclusive",
        route="/v1/url-verdict",
        expected_status=409,
        weight=1,
        request_body={"url": "https://merchant.test/pay"},
        counts_as_review=True,
        description="fresh sources, no hit, valid input, inconclusive Boolean",
    ),
)


def unique_miss_url(sequence: int) -> str:
    """Return a deterministic, unique URL on a reserved ``.test`` name."""

    if sequence < 0:
        raise ValueError("sequence must be non-negative")
    token = f"{sequence:012d}"
    return f"https://m{token}.load.test/checkout?case={token}"


def payload_for(spec: FixtureSpec, sequence: int) -> dict[str, Any]:
    """Build the in-memory JSON body for one request."""

    if spec.unique_miss:
        return {"url": unique_miss_url(sequence)}
    return dict(spec.request_body or {})


def build_cycle(fixtures: Sequence[FixtureSpec] = FIXTURES) -> tuple[FixtureSpec, ...]:
    """Expand weights into a deterministic, broadly interleaved cycle."""

    fixtures = tuple(fixtures)
    if len({spec.fixture_id for spec in fixtures}) != len(fixtures):
        raise ValueError("fixture ids must be unique")
    remaining = {spec.fixture_id: spec.weight for spec in fixtures}
    cycle: list[FixtureSpec] = []
    while any(value > 0 for value in remaining.values()):
        for spec in fixtures:
            if remaining[spec.fixture_id] > 0:
                cycle.append(spec)
                remaining[spec.fixture_id] -= 1
    if not cycle:
        raise ValueError("the mix has no fixtures")
    return tuple(cycle)


# ---------------------------------------------------------------------------
# Response classification
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Classification:
    """Outcome of one response, with a short sanitized detail code."""

    failure: str | None = None
    detail: str | None = None
    review: bool = False

    @property
    def ok(self) -> bool:
        return self.failure is None


def _json_object(body: bytes) -> dict[str, Any] | None:
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _malformed(detail: str) -> Classification:
    return Classification(FAILURE_MALFORMED_SUCCESS, detail)


def _wrong(detail: str, *, review: bool = False) -> Classification:
    return Classification(FAILURE_WRONG_DECISION, detail, review)


def classify_response(
    spec: FixtureSpec, status_code: int, body: bytes
) -> Classification:
    """Compare one response with the fixture's declared expectation.

    Planned 409/422 responses are expected outcomes, never service failures.
    A 5xx, a status other than the declared one, a 2xx schema violation or a
    wrong Boolean/enum value is a failure category.
    """

    if status_code >= 500:
        return Classification(FAILURE_SERVER_ERROR, "server_status")
    if status_code != spec.expected_status:
        return Classification(
            FAILURE_UNEXPECTED_STATUS,
            "status_mismatch",
            review=status_code == 409,
        )

    if status_code in (409, 422):
        obj = _json_object(body)
        if obj is not None and ("safe" in obj or "verdict" in obj):
            return _wrong(
                "decisive_field_on_error", review=status_code == 409
            )
        return Classification(review=status_code == 409)

    obj = _json_object(body)
    if obj is None:
        return _malformed("not_json_object")

    if spec.expected_safe is not None:
        if "safe" not in obj:
            return _malformed("missing_safe")
        value = obj["safe"]
        if type(value) is not bool:
            return _malformed("safe_not_bool")
        if value is not spec.expected_safe:
            return _wrong("safe_mismatch")
        return Classification()

    if spec.expected_verdict is not None:
        url = obj.get("url")
        if not isinstance(url, str) or not url:
            return _malformed("url_not_string")
        verdict = obj.get("verdict")
        if not isinstance(verdict, str):
            return _malformed("missing_verdict")
        if verdict not in ENUM_VERDICTS:
            return _malformed("unknown_verdict")
        detections = obj.get("detections")
        if type(detections) is not int:
            return _malformed("detections_not_int")
        if not 0 <= detections <= 1000:
            return _malformed("detections_out_of_range")
        summary = obj.get("summary")
        if not isinstance(summary, str):
            return _malformed("missing_summary")

        review = verdict == "Unknown"
        if verdict != spec.expected_verdict:
            return _wrong("verdict_mismatch", review=review)
        if detections != spec.expected_detections:
            return _wrong("detections_mismatch", review=review)
        return Classification(review=review)

    raise ValueError(f"fixture {spec.fixture_id} has no 200 expectation")


def classify_transport_error(exc: BaseException) -> tuple[str, str]:
    """Map a transport exception to a failure category and a safe detail code."""

    detail = type(exc).__name__
    if isinstance(exc, httpx.TimeoutException):
        return FAILURE_TIMEOUT, detail
    return FAILURE_CONNECTION_ERROR, detail


# ---------------------------------------------------------------------------
# Percentiles and accounting
# ---------------------------------------------------------------------------


def percentile(samples: Sequence[float], p: float) -> float | None:
    """Nearest-rank percentile; ``None`` for an empty sample."""

    if not samples:
        return None
    if not 0 < p <= 100:
        raise ValueError("percentile must be in (0, 100]")
    ordered = sorted(samples)
    rank = math.ceil(p / 100.0 * len(ordered))
    index = min(max(rank - 1, 0), len(ordered) - 1)
    return ordered[index]


def summarize_latency(samples: Sequence[float]) -> dict[str, Any]:
    """Return count and p50/p95/p99 for a latency sample in milliseconds."""

    if not samples:
        return {
            "count": 0,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "min_ms": None,
            "max_ms": None,
            "mean_ms": None,
        }
    ordered = sorted(samples)
    return {
        "count": len(ordered),
        "p50_ms": round(percentile(ordered, 50) or 0.0, 3),
        "p95_ms": round(percentile(ordered, 95) or 0.0, 3),
        "p99_ms": round(percentile(ordered, 99) or 0.0, 3),
        "min_ms": round(ordered[0], 3),
        "max_ms": round(ordered[-1], 3),
        "mean_ms": round(sum(ordered) / len(ordered), 3),
    }


class PhaseStats:
    """Thread-safe accounting for one warmup or measured phase."""

    def __init__(
        self,
        fixtures: Sequence[FixtureSpec],
        *,
        measured: bool,
        early_window_limit: int = 0,
    ) -> None:
        self._fixtures = tuple(fixtures)
        self._cycle = build_cycle(self._fixtures)
        self._measured = measured
        self._early_window_limit = max(0, early_window_limit)
        self._lock = threading.Lock()
        self._next_sequence = 0
        self._attempted = 0
        self._completed = 0
        self._failures: Counter[str] = Counter()
        self._statuses: Counter[int] = Counter()
        self._review_signals = 0
        self._early_window: list[float] = []
        self._warm: list[float] = []
        self._per_fixture: dict[str, dict[str, Any]] = {
            spec.fixture_id: {
                "assigned": 0,
                "completed": 0,
                "failures": Counter(),
            }
            for spec in self._fixtures
        }

    @property
    def measured(self) -> bool:
        return self._measured

    def assign(self) -> tuple[FixtureSpec, int]:
        """Reserve the next request index and return its fixture."""

        with self._lock:
            sequence = self._next_sequence
            self._next_sequence += 1
            self._attempted += 1
            spec = self._cycle[sequence % len(self._cycle)]
            self._per_fixture[spec.fixture_id]["assigned"] += 1
            return spec, sequence

    def record_response(
        self,
        spec: FixtureSpec,
        status_code: int,
        latency_ms: float,
        classification: Classification,
    ) -> None:
        with self._lock:
            self._completed += 1
            self._statuses[status_code] += 1
            self._per_fixture[spec.fixture_id]["completed"] += 1
            if classification.review:
                self._review_signals += 1
            if classification.failure is not None:
                self._failures[classification.failure] += 1
                self._per_fixture[spec.fixture_id]["failures"][
                    classification.failure
                ] += 1
            if not self._measured:
                return
            if len(self._early_window) < self._early_window_limit:
                self._early_window.append(latency_ms)
            else:
                self._warm.append(latency_ms)

    def record_transport_failure(
        self, spec: FixtureSpec, failure: str, detail: str
    ) -> None:
        del detail  # The class name is retained only for in-memory debugging.
        with self._lock:
            self._failures[failure] += 1
            self._per_fixture[spec.fixture_id]["failures"][failure] += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            failures = {
                category: self._failures.get(category, 0)
                for category in FAILURE_CATEGORIES
            }
            planned_statuses: Counter[int] = Counter()
            for spec in self._fixtures:
                planned_statuses[spec.expected_status] += self._per_fixture[
                    spec.fixture_id
                ]["assigned"]
            per_fixture = [
                {
                    "fixture_id": spec.fixture_id,
                    "category": spec.category,
                    "route": spec.route,
                    "expected_status": spec.expected_status,
                    "expected_safe": spec.expected_safe,
                    "expected_verdict": spec.expected_verdict,
                    "expected_detections": spec.expected_detections,
                    "counts_as_review": spec.counts_as_review,
                    "weight": spec.weight,
                    "planned_assigned": self._per_fixture[spec.fixture_id][
                        "assigned"
                    ],
                    "completed": self._per_fixture[spec.fixture_id]["completed"],
                    "failed": sum(
                        self._per_fixture[spec.fixture_id]["failures"].values()
                    ),
                    "failure_categories": {
                        category: self._per_fixture[spec.fixture_id]["failures"].get(
                            category, 0
                        )
                        for category in FAILURE_CATEGORIES
                    },
                }
                for spec in self._fixtures
            ]
            early_window = summarize_latency(self._early_window)
            warm = summarize_latency(self._warm)
            all_measured = summarize_latency(self._early_window + self._warm)
            review_rate = (
                round(self._review_signals / self._completed, 6)
                if self._completed
                else None
            )
            return {
                "attempted": self._attempted,
                "completed": self._completed,
                "failed": sum(failures.values()),
                "failure_counts": failures,
                "wrong_decisions": failures[FAILURE_WRONG_DECISION],
                "malformed_successes": failures[FAILURE_MALFORMED_SUCCESS],
                "server_errors": failures[FAILURE_SERVER_ERROR],
                "timeouts": failures[FAILURE_TIMEOUT],
                "connection_errors": failures[FAILURE_CONNECTION_ERROR],
                "unexpected_statuses": failures[FAILURE_UNEXPECTED_STATUS],
                "planned_409": planned_statuses.get(409, 0),
                "actual_409": self._statuses.get(409, 0),
                "planned_422": planned_statuses.get(422, 0),
                "actual_422": self._statuses.get(422, 0),
                "planned_200": planned_statuses.get(200, 0),
                "planned_statuses": {
                    str(status): count
                    for status, count in sorted(planned_statuses.items())
                },
                "actual_statuses": {
                    str(status): count
                    for status, count in sorted(self._statuses.items())
                },
                "review_signals": self._review_signals,
                "review_rate": review_rate,
                "latency_ms": {
                    "early_window": early_window,
                    "warm": warm,
                    "all_measured": all_measured,
                },
                "per_fixture": per_fixture,
            }


# ---------------------------------------------------------------------------
# RSS and host information
# ---------------------------------------------------------------------------


def read_rss_bytes(pid: int) -> int:
    """Read the current resident set size of ``pid`` in bytes.

    Raises ``RssUnavailable`` with a short reason instead of leaking an OS
    message or crashing a run.
    """

    if pid <= 0:
        raise RssUnavailable("invalid_pid")
    if sys.platform.startswith("linux"):
        return _read_linux_rss(pid)
    if sys.platform == "win32":
        return _read_windows_rss(pid)
    raise RssUnavailable("unsupported_platform")


def _read_linux_rss(pid: int) -> int:
    path = f"/proc/{int(pid)}/status"
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return int(parts[1]) * 1024
    except FileNotFoundError:
        raise RssUnavailable("process_not_found") from None
    except PermissionError:
        raise RssUnavailable("permission_denied") from None
    except OSError:
        raise RssUnavailable("read_failed") from None
    except ValueError:
        raise RssUnavailable("malformed_status") from None
    raise RssUnavailable("rss_field_missing")


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("PageFaultCount", ctypes.c_ulong),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _read_windows_rss(pid: int) -> int:
    try:
        from ctypes import wintypes
    except ImportError:  # pragma: no cover - always present on win32
        raise RssUnavailable("unsupported_platform") from None

    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
    except (AttributeError, OSError):
        raise RssUnavailable("helper_unavailable") from None

    kernel32.OpenProcess.argtypes = [
        wintypes.DWORD,
        wintypes.BOOL,
        wintypes.DWORD,
    ]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_ProcessMemoryCounters),
        wintypes.DWORD,
    ]
    psapi.GetProcessMemoryInfo.restype = wintypes.BOOL

    process_query_limited_information = 0x1000
    handle = kernel32.OpenProcess(
        process_query_limited_information, False, int(pid)
    )
    if not handle:
        error = ctypes.get_last_error()
        if error == 5:
            raise RssUnavailable("permission_denied")
        if error in (87, 1168):
            raise RssUnavailable("process_not_found")
        raise RssUnavailable("open_failed")

    try:
        counters = _ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(_ProcessMemoryCounters)
        if not psapi.GetProcessMemoryInfo(
            handle, ctypes.byref(counters), ctypes.sizeof(counters)
        ):
            raise RssUnavailable("read_failed")
        return int(counters.WorkingSetSize)
    finally:
        kernel32.CloseHandle(handle)


def total_memory_bytes() -> int | None:
    """Best-effort physical memory size; never raises."""

    try:
        if sys.platform.startswith("linux"):
            with open("/proc/meminfo", encoding="utf-8") as handle:
                for line in handle:
                    if line.startswith("MemTotal:"):
                        return int(line.split()[1]) * 1024
            return None
        if sys.platform == "win32":
            class _MemoryStatusEx(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            status = _MemoryStatusEx()
            status.dwLength = ctypes.sizeof(_MemoryStatusEx)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return int(status.ullTotalPhys)
    except Exception:  # noqa: BLE001 - host reporting must never fail a run
        return None
    return None


class RssSampler:
    """Background sampled working-set peak for the driver and optional server."""

    def __init__(
        self,
        *,
        server_pid: int | None,
        interval_s: float = DEFAULT_RSS_INTERVAL_S,
    ) -> None:
        self._server_pid = server_pid
        self._interval_s = max(0.02, interval_s)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._driver_peak: int | None = None
        self._driver_samples = 0
        self._driver_reason: str | None = None
        self._server_peak: int | None = None
        self._server_samples = 0
        self._server_reason: str | None = (
            None if server_pid is not None else "not_requested"
        )

    def start(self) -> None:
        self._sample_once()
        self._thread = threading.Thread(
            target=self._loop, name="rss-sampler", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._sample_once()

    def _loop(self) -> None:
        while not self._stop.wait(self._interval_s):
            self._sample_once()

    def _sample_once(self) -> None:
        self._sample_pid(os.getpid(), "driver")
        if self._server_pid is not None:
            self._sample_pid(self._server_pid, "server")

    def _sample_pid(self, pid: int, label: str) -> None:
        if label == "driver" and self._driver_reason is not None:
            return
        if label == "server" and self._server_reason is not None:
            return
        try:
            value = read_rss_bytes(pid)
        except RssUnavailable as exc:
            if label == "driver":
                self._driver_reason = exc.reason
            else:
                self._server_reason = exc.reason
            return
        except Exception as exc:  # noqa: BLE001 - sampling must never fail a run
            if label == "driver":
                self._driver_reason = f"unexpected_{type(exc).__name__}"
            else:
                self._server_reason = f"unexpected_{type(exc).__name__}"
            return
        if label == "driver":
            self._driver_samples += 1
            self._driver_peak = max(self._driver_peak or 0, value)
        else:
            self._server_samples += 1
            self._server_peak = max(self._server_peak or 0, value)

    @staticmethod
    def _rss_block(
        pid: int | None, peak: int | None, samples: int, reason: str | None
    ) -> dict[str, Any]:
        return {
            "pid": pid,
            "metric": "sampled_working_set_peak",
            "peak_bytes": peak,
            "peak_mib": round(peak / (1024 * 1024), 3) if peak else None,
            "samples": samples,
            "reason": reason,
        }

    def result(self) -> dict[str, Any]:
        return {
            "sampling_interval_ms": round(self._interval_s * 1000),
            "driver": self._rss_block(
                os.getpid(),
                self._driver_peak,
                self._driver_samples,
                self._driver_reason,
            ),
            "server": self._rss_block(
                self._server_pid,
                self._server_peak,
                self._server_samples,
                self._server_reason,
            ),
        }


# ---------------------------------------------------------------------------
# Owned-process cleanup
# ---------------------------------------------------------------------------

_WINDOWS_SYNCHRONIZE = 0x00100000
_WINDOWS_PROCESS_TERMINATE = 0x0001
_WINDOWS_WAIT_OBJECT_0 = 0x00000000


def _windows_stop_pid(pid: int, timeout_s: float) -> bool:
    """Terminate one Windows process by handle; return True when it exited.

    ``os.kill(pid, 0)`` is deliberately never used on Windows: signal zero is
    ``CTRL_C_EVENT`` there and can interrupt the calling console process.
    """

    try:
        from ctypes import wintypes
    except ImportError:  # pragma: no cover - always present on win32
        return False

    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except (AttributeError, OSError):  # pragma: no cover - win32 only
        return False

    kernel32.OpenProcess.argtypes = [
        wintypes.DWORD,
        wintypes.BOOL,
        wintypes.DWORD,
    ]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    handle = kernel32.OpenProcess(
        _WINDOWS_PROCESS_TERMINATE | _WINDOWS_SYNCHRONIZE, False, int(pid)
    )
    if not handle:
        # Already gone, or not openable.  SIGTERM is safe on Windows (it is
        # TerminateProcess); only signal zero is the dangerous console event.
        try:
            os.kill(int(pid), signal.SIGTERM)
        except OSError:
            return True
        return True
    try:
        if kernel32.WaitForSingleObject(handle, 0) == _WINDOWS_WAIT_OBJECT_0:
            return True
        kernel32.TerminateProcess(handle, 1)
        millis = max(1, int(timeout_s * 1000))
        return (
            kernel32.WaitForSingleObject(handle, millis)
            == _WINDOWS_WAIT_OBJECT_0
        )
    finally:
        kernel32.CloseHandle(handle)


def _posix_process_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def stop_process_tree(
    *targets: int | subprocess.Popen[Any] | None,
    timeout_s: float = 5.0,
) -> None:
    """Stop processes owned by a local tool without signalling the caller.

    ``targets`` may mix positive PIDs and ``subprocess.Popen`` objects.  On
    Windows the helper opens process handles and uses
    ``WaitForSingleObject``/``TerminateProcess`` plus ``Popen.wait()``; it
    never calls ``os.kill(pid, 0)``, because zero is the console Ctrl+C event
    value on that platform.  On POSIX it retains SIGTERM, bounded polling and
    SIGKILL for PIDs that are not owned Popen objects.
    """

    if not math.isfinite(timeout_s) or timeout_s < 0:
        raise ValueError("timeout_s must be finite and non-negative")
    processes: list[subprocess.Popen[Any]] = []
    pids: list[int] = []
    for target in targets:
        if target is None:
            continue
        if isinstance(target, subprocess.Popen):
            if target not in processes:
                processes.append(target)
            pid = int(target.pid)
        elif isinstance(target, int) and not isinstance(target, bool):
            pid = int(target)
        else:
            raise ValueError(
                "process targets must be positive PIDs or subprocess.Popen"
            )
        if pid <= 0:
            raise ValueError("process id must be positive")
        if pid not in pids:
            pids.append(pid)
    if not pids:
        return

    if sys.platform == "win32":
        for pid in pids:
            _windows_stop_pid(pid, timeout_s)
        for process in processes:
            if process.poll() is None:
                try:
                    process.terminate()
                except OSError:
                    pass
            try:
                process.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                try:
                    process.kill()
                except OSError:
                    pass
                try:
                    process.wait(timeout=timeout_s)
                except subprocess.TimeoutExpired:
                    pass
        return

    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    owned = {int(process.pid) for process in processes}
    for process in processes:
        try:
            process.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            try:
                process.kill()
            except OSError:
                pass
            try:
                process.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                pass
    deadline = time.monotonic() + timeout_s
    remaining = [
        pid for pid in pids if pid not in owned and _posix_process_alive(pid)
    ]
    while remaining and time.monotonic() < deadline:
        time.sleep(0.02)
        remaining = [pid for pid in remaining if _posix_process_alive(pid)]
    for pid in remaining:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# URL guard, preflight and report policy
# ---------------------------------------------------------------------------


def _is_loopback_host(host: str) -> bool:
    import ipaddress

    candidate = host.rstrip(".").lower()
    if candidate == "localhost":
        return True
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def validate_base_url(
    raw: str, *, allow_remote: bool
) -> tuple[str, str | None]:
    """Validate and normalize a base URL.

    Returns ``(normalized, warning)``.  The warning is present only when a
    non-loopback base was allowed explicitly.
    """

    try:
        parsed = urlsplit(raw.strip())
    except ValueError:
        raise LoadTestInputError("invalid_base_url") from None
    if parsed.scheme not in ("http", "https"):
        raise LoadTestInputError("base_url_scheme")
    if not parsed.hostname:
        raise LoadTestInputError("base_url_host")
    if parsed.username is not None or parsed.password is not None:
        raise LoadTestInputError("base_url_credentials")
    if parsed.query or parsed.fragment:
        raise LoadTestInputError("base_url_query_or_fragment")
    if parsed.path not in ("", "/"):
        raise LoadTestInputError("base_url_path")
    try:
        port = parsed.port
    except ValueError:
        raise LoadTestInputError("base_url_port") from None

    host = parsed.hostname
    display_host = f"[{host}]" if ":" in host else host
    normalized = f"{parsed.scheme}://{display_host}"
    if port is not None:
        normalized = f"{normalized}:{port}"

    warning = None
    if not _is_loopback_host(host):
        if not allow_remote:
            raise LoadTestInputError("base_url_not_loopback")
        warning = (
            f"WARNING: base host {host!r} is not loopback. Remote or external "
            "load runs are not authorized by this tool; obtain explicit "
            "operator authorization. Proceeding only because --allow-remote "
            "was given."
        )
    return normalized, warning


def _safe_reason(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = re.sub(r"[^a-z0-9_-]", "_", value.lower())[:64].strip("_")
    return cleaned or None


def preflight(base_url: str, *, timeout_s: float) -> dict[str, Any]:
    """Require liveness and record readiness without making it fatal."""

    timeout = httpx.Timeout(timeout_s)
    try:
        with httpx.Client(
            base_url=base_url,
            timeout=timeout,
            trust_env=False,
            follow_redirects=False,
        ) as client:
            try:
                health = client.get("/healthz")
            except httpx.HTTPError as exc:
                raise LoadTestInputError(
                    f"base_unreachable_{type(exc).__name__}"
                ) from None
            if health.status_code != 200:
                raise LoadTestInputError("healthz_status")
            try:
                health_body = health.json()
            except ValueError:
                health_body = None
            if (
                not isinstance(health_body, dict)
                or health_body.get("status") != "ok"
            ):
                raise LoadTestInputError("healthz_body")

            ready_status: int | None = None
            ready_ready: bool | None = None
            ready_mode: str | None = None
            ready_pinned_clock: bool | None = None
            ready_synthetic: bool | None = None
            ready_degraded: bool | None = None
            ready_reasons: list[str] = []
            ready_sources: list[dict[str, Any]] = []
            ready_error: str | None = None
            try:
                ready = client.get("/readyz")
                ready_status = ready.status_code
                try:
                    ready_body = ready.json()
                except ValueError:
                    ready_body = None
                if isinstance(ready_body, dict):
                    ready_ready = (
                        ready_body.get("status") == "ready"
                        and ready.status_code == 200
                    )
                    mode = ready_body.get("mode")
                    if isinstance(mode, str):
                        ready_mode = _safe_reason(mode)
                    pinned_clock = ready_body.get("pinned_clock")
                    if isinstance(pinned_clock, bool):
                        ready_pinned_clock = pinned_clock
                    synthetic = ready_body.get("synthetic")
                    if isinstance(synthetic, bool):
                        ready_synthetic = synthetic
                    degraded = ready_body.get("degraded")
                    if isinstance(degraded, bool):
                        ready_degraded = degraded
                    raw_reasons = ready_body.get("reasons")
                    if isinstance(raw_reasons, list):
                        ready_reasons = [
                            reason
                            for reason in (
                                _safe_reason(item) for item in raw_reasons[:8]
                            )
                            if reason is not None
                        ]
                    raw_sources = ready_body.get("sources")
                    if isinstance(raw_sources, list):
                        for item in raw_sources[:16]:
                            if not isinstance(item, dict):
                                continue
                            source_id = _safe_reason(item.get("source_id"))
                            source_status = _safe_reason(item.get("status"))
                            if source_id is None or source_status is None:
                                continue
                            required = item.get("required")
                            age_seconds = item.get("age_seconds")
                            ready_sources.append(
                                {
                                    "source_id": source_id,
                                    "status": source_status,
                                    "required": (
                                        required
                                        if isinstance(required, bool)
                                        else None
                                    ),
                                    "age_seconds": (
                                        age_seconds
                                        if type(age_seconds) is int
                                        else None
                                    ),
                                }
                            )
                else:
                    ready_ready = ready.status_code == 200
            except httpx.HTTPError as exc:
                ready_error = f"unreachable_{type(exc).__name__}"
    except LoadTestInputError:
        raise
    except httpx.HTTPError as exc:
        raise LoadTestInputError(
            f"base_unreachable_{type(exc).__name__}"
        ) from None

    return {
        "healthz_status": 200,
        "healthz_ok": True,
        "readyz_status": ready_status,
        "readyz_ready": ready_ready,
        "readyz_mode": ready_mode,
        "readyz_pinned_clock": ready_pinned_clock,
        "readyz_synthetic": ready_synthetic,
        "readyz_degraded": ready_degraded,
        "readyz_reasons": ready_reasons,
        "readyz_sources": ready_sources,
        "readyz_error": ready_error,
    }


def evaluate_target(
    warm_summary: Mapping[str, Any],
    all_summary: Mapping[str, Any],
    target_p95_ms: float,
) -> dict[str, Any]:
    """Compare the measured p95 with the proposed local target."""

    if warm_summary.get("count"):
        basis = "warm"
        p95 = warm_summary.get("p95_ms")
    elif all_summary.get("count"):
        basis = "all_measured"
        p95 = all_summary.get("p95_ms")
    else:
        return {
            "target_p95_ms": target_p95_ms,
            "basis": "none",
            "p95_ms": None,
            "result": "not_evaluated",
            "met": None,
        }

    met = float(p95) <= target_p95_ms
    return {
        "target_p95_ms": target_p95_ms,
        "basis": basis,
        "p95_ms": p95,
        "result": "met" if met else "missed",
        "met": met,
    }


def compute_exit_code(
    *,
    correctness_passed: bool,
    target_result: str,
    fail_on_target: bool,
) -> int:
    if not correctness_passed:
        return EXIT_CORRECTNESS_FAILURE
    if fail_on_target and target_result == "missed":
        return EXIT_CORRECTNESS_FAILURE
    return EXIT_OK


# ---------------------------------------------------------------------------
# Run configuration and execution
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LoadConfig:
    base_url: str = "http://127.0.0.1:8000"
    concurrency: int = 50
    seconds: float = 600.0
    warmup_seconds: float = 5.0
    early_window_samples: int = DEFAULT_EARLY_WINDOW_SAMPLES
    timeout_ms: int = 3000
    report_path: str | None = None
    server_pid: int | None = None
    fail_on_target: bool = False
    allow_remote: bool = False
    target_p95_ms: float = TARGET_P95_MS


def _utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _client_factory(config: LoadConfig) -> Callable[[], httpx.Client]:
    timeout = httpx.Timeout(config.timeout_ms / 1000.0)

    def make() -> httpx.Client:
        return httpx.Client(
            base_url=config.base_url,
            timeout=timeout,
            trust_env=False,
            follow_redirects=False,
            limits=httpx.Limits(
                max_connections=max(1, config.concurrency),
                max_keepalive_connections=max(1, config.concurrency),
            ),
            headers={"user-agent": f"{TOOL_NAME}/{TOOL_VERSION}"},
        )

    return make


def _run_phase(
    config: LoadConfig,
    *,
    seconds: float,
    measured: bool,
    early_window_samples: int,
) -> tuple[PhaseStats, float]:
    stats = PhaseStats(
        FIXTURES,
        measured=measured,
        early_window_limit=early_window_samples if measured else 0,
    )
    if seconds <= 0:
        return stats, 0.0

    factory = _client_factory(config)
    stop_at = time.perf_counter() + seconds
    phase_start = time.perf_counter()
    worker_errors: list[str] = []
    error_lock = threading.Lock()

    def worker() -> None:
        try:
            with factory() as client:
                while True:
                    spec, sequence = stats.assign()
                    payload = payload_for(spec, sequence)
                    started = time.perf_counter()
                    try:
                        response = client.post(spec.route, json=payload)
                    except Exception as exc:  # noqa: BLE001 - classify, never kill
                        failure, detail = classify_transport_error(exc)
                        stats.record_transport_failure(spec, failure, detail)
                        if time.perf_counter() >= stop_at:
                            break
                        continue
                    latency_ms = (time.perf_counter() - started) * 1000.0
                    classification = classify_response(
                        spec, response.status_code, response.content
                    )
                    stats.record_response(
                        spec, response.status_code, latency_ms, classification
                    )
                    if time.perf_counter() >= stop_at:
                        break
        except Exception as exc:  # noqa: BLE001 - report an unexpected driver error
            with error_lock:
                worker_errors.append(type(exc).__name__)

    threads = [
        threading.Thread(target=worker, name=f"load-worker-{index}", daemon=True)
        for index in range(max(1, config.concurrency))
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    phase_end = time.perf_counter()

    if worker_errors:
        raise LoadTestInputError(
            "driver_worker_failed_" + worker_errors[0]
        ) from None
    return stats, max(0.0, phase_end - phase_start)


def _host_spec() -> dict[str, Any]:
    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor() or None,
        "cpu_count": os.cpu_count(),
        "memory_total_bytes": total_memory_bytes(),
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
    }


def _mix_report() -> dict[str, Any]:
    cycle = build_cycle(FIXTURES)
    expected: Counter[int] = Counter(spec.expected_status for spec in cycle)
    return {
        "cycle_length": len(cycle),
        "fixtures": [
            {
                "fixture_id": spec.fixture_id,
                "category": spec.category,
                "route": spec.route,
                "method": "POST",
                "weight": spec.weight,
                "expected_status": spec.expected_status,
                "expected_safe": spec.expected_safe,
                "expected_verdict": spec.expected_verdict,
                "expected_detections": spec.expected_detections,
                "counts_as_review": spec.counts_as_review,
                "input": (
                    "unique synthetic .test URL per request; values not recorded"
                    if spec.unique_miss
                    else "synthetic reserved .test fixture; body not recorded"
                ),
                "description": spec.description,
            }
            for spec in FIXTURES
        ],
        "expected_status_counts_per_cycle": {
            str(status): count for status, count in sorted(expected.items())
        },
    }


def _timing_report(
    *,
    warmup_seconds: float,
    warmup_actual: float,
    measured_seconds: float,
    measured_actual: float,
    total_actual: float,
    early_window_samples: int,
) -> dict[str, Any]:
    return {
        "warmup_seconds_planned": warmup_seconds,
        "warmup_seconds_actual": round(warmup_actual, 3),
        "measured_seconds_planned": measured_seconds,
        "measured_seconds_actual": round(measured_actual, 3),
        "total_seconds_actual": round(total_actual, 3),
        "early_window_sample_limit": early_window_samples,
        "early_window_boundary": (
            "Warmup is excluded. Within the measured window, the first "
            f"{early_window_samples} completed responses form the early "
            "window; every later completed response is a warm sample. The "
            "early window is an ordering boundary, not a cold-process "
            "measurement. Percentiles use nearest rank."
        ),
        "cold_process_note": (
            "No cold-process claim is made here. The service was already "
            "running when this driver began. Use tools.cold_start with a "
            "freshly started process for cold-start latency."
        ),
    }


def build_report(
    config: LoadConfig,
    *,
    preflight_result: Mapping[str, Any],
    warmup: PhaseStats,
    warmup_actual: float,
    measured: PhaseStats,
    measured_actual: float,
    total_actual: float,
    rss: Mapping[str, Any],
    source_fingerprint: Mapping[str, Any],
    started_at: str,
    finished_at: str,
) -> dict[str, Any]:
    warmup_snapshot = warmup.snapshot()
    measured_snapshot = measured.snapshot()
    target = evaluate_target(
        measured_snapshot["latency_ms"]["warm"],
        measured_snapshot["latency_ms"]["all_measured"],
        config.target_p95_ms,
    )
    failure_counts = {
        category: measured_snapshot["failure_counts"][category]
        for category in FAILURE_CATEGORIES
        if measured_snapshot["failure_counts"][category]
    }
    correctness_passed = not failure_counts
    exit_code = compute_exit_code(
        correctness_passed=correctness_passed,
        target_result=target["result"],
        fail_on_target=config.fail_on_target,
    )
    loopback_base = _is_loopback_host(urlsplit(config.base_url).hostname or "")
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "tool": {
            "name": TOOL_NAME,
            "version": TOOL_VERSION,
            "python_version": platform.python_version(),
            "httpx_version": httpx.__version__,
        },
        "generated_at_utc": finished_at,
        "started_at_utc": started_at,
        "finished_at_utc": finished_at,
        "source_fingerprint": dict(source_fingerprint),
        "base_url": config.base_url,
        "remote_allowed": config.allow_remote,
        "authorization_note": (
            "loopback-only local run"
            if loopback_base
            else "non-loopback base explicitly allowed by --allow-remote; "
            "external runs are not authorized by this tool"
        ),
        "concurrency": config.concurrency,
        "host": _host_spec(),
        "timing": _timing_report(
            warmup_seconds=config.warmup_seconds,
            warmup_actual=warmup_actual,
            measured_seconds=config.seconds,
            measured_actual=measured_actual,
            total_actual=total_actual,
            early_window_samples=config.early_window_samples,
        ),
        "preflight": dict(preflight_result),
        "mix": _mix_report(),
        "throughput": {
            "measured_completed_per_second": (
                round(measured_snapshot["completed"] / measured_actual, 3)
                if measured_actual > 0
                else None
            ),
            "measured_attempted_per_second": (
                round(measured_snapshot["attempted"] / measured_actual, 3)
                if measured_actual > 0
                else None
            ),
            "warmup_completed_per_second": (
                round(warmup_snapshot["completed"] / warmup_actual, 3)
                if warmup_actual > 0
                else None
            ),
            "definition": "completed measured responses divided by actual "
            "measured wall time; warmup is excluded",
        },
        "latency_ms": measured_snapshot["latency_ms"],
        "counts": {
            "attempted": measured_snapshot["attempted"],
            "completed": measured_snapshot["completed"],
            "failed": measured_snapshot["failed"],
            "wrong_decisions": measured_snapshot["wrong_decisions"],
            "malformed_successes": measured_snapshot["malformed_successes"],
            "server_errors": measured_snapshot["server_errors"],
            "timeouts": measured_snapshot["timeouts"],
            "connection_errors": measured_snapshot["connection_errors"],
            "unexpected_statuses": measured_snapshot["unexpected_statuses"],
            "planned_409": measured_snapshot["planned_409"],
            "actual_409": measured_snapshot["actual_409"],
            "planned_422": measured_snapshot["planned_422"],
            "actual_422": measured_snapshot["actual_422"],
            "planned_200": measured_snapshot["planned_200"],
            "planned_statuses": measured_snapshot["planned_statuses"],
            "actual_statuses": measured_snapshot["actual_statuses"],
            "review_signals": measured_snapshot["review_signals"],
            "review_rate": measured_snapshot["review_rate"],
            "review_rate_definition": (
                "409 responses plus valid 200 /v1/url-reputation Unknown "
                "verdicts, divided by completed measured responses"
            ),
            "review_rate_note": (
                "Review rate depends on the declared synthetic mix and is not "
                "a review rate for live traffic."
            ),
            "warmup": {
                "attempted": warmup_snapshot["attempted"],
                "completed": warmup_snapshot["completed"],
                "failed": warmup_snapshot["failed"],
                "failure_counts": warmup_snapshot["failure_counts"],
                "note": "warmup is informational and excluded from "
                "throughput, latency, review rate and the exit code",
            },
        },
        "per_fixture": measured_snapshot["per_fixture"],
        "rss": dict(rss),
        "target": {
            **target,
            "fail_on_target": config.fail_on_target,
            "note": (
                "The target is enforced only with --fail-on-target. A target "
                "miss without that flag is reported but does not change the "
                "exit code."
            ),
        },
        "correctness": {
            "passed": correctness_passed,
            "failure_categories": failure_counts,
            "definition": (
                "Any wrong decision, malformed success, 5xx, timeout, "
                "connection error or unexpected status in the measured window "
                "is a correctness failure. Planned 409 and 422 responses are "
                "expected outcomes."
            ),
        },
        "exit_code": exit_code,
        "notes": [
            "All inputs are synthetic reserved .test fixtures. Request bodies, "
            "response bodies and query values are not recorded.",
            "Peak RSS is a sampled working-set peak, not a lifetime high-water "
            "mark. Server sampling is optional and its failure never aborts a "
            "run.",
            "A successful HTTP response with a wrong or stale verdict is a "
            "quality failure; review rate alone is not a correctness signal.",
        ],
    }


def run_load(config: LoadConfig) -> dict[str, Any]:
    """Run preflight, warmup and the measured window; return the report."""

    normalized, warning = validate_base_url(
        config.base_url, allow_remote=config.allow_remote
    )
    if warning:
        print(warning, file=sys.stderr)
    config = replace(config, base_url=normalized)

    started_at = _utc_now_iso()
    run_started = time.perf_counter()
    fingerprint = repository_fingerprint()
    preflight_result = preflight(
        config.base_url, timeout_s=min(5.0, config.timeout_ms / 1000.0)
    )
    sampler = RssSampler(server_pid=config.server_pid)
    sampler.start()
    try:
        warmup, warmup_actual = _run_phase(
            config,
            seconds=config.warmup_seconds,
            measured=False,
            early_window_samples=0,
        )
        measured, measured_actual = _run_phase(
            config,
            seconds=config.seconds,
            measured=True,
            early_window_samples=config.early_window_samples,
        )
    finally:
        sampler.stop()
    total_actual = time.perf_counter() - run_started
    finished_at = _utc_now_iso()

    return build_report(
        config,
        preflight_result=preflight_result,
        warmup=warmup,
        warmup_actual=warmup_actual,
        measured=measured,
        measured_actual=measured_actual,
        total_actual=total_actual,
        rss=sampler.result(),
        source_fingerprint=fingerprint,
        started_at=started_at,
        finished_at=finished_at,
    )


# ---------------------------------------------------------------------------
# Report output and CLI
# ---------------------------------------------------------------------------


def _write_report(path: str, report: Mapping[str, Any]) -> None:
    target = Path(path)
    if target.parent and str(target.parent) not in ("", "."):
        target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    target.write_text(text, encoding="utf-8")


def _format_rate(value: Any) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def _summary_lines(report: Mapping[str, Any]) -> list[str]:
    counts = report["counts"]
    latency = report["latency_ms"]
    early_window = latency["early_window"]
    warm = latency["warm"]
    target = report["target"]
    rss = report["rss"]
    fingerprint = report["source_fingerprint"]
    driver = rss["driver"]
    server = rss["server"]
    driver_rss = (
        f"{driver['peak_mib']} MiB" if driver["peak_mib"] is not None else "n/a"
    )
    server_rss = (
        f"{server['peak_mib']} MiB (pid {server['pid']})"
        if server["peak_mib"] is not None
        else f"unavailable ({server['reason']})"
    )
    lines = [
        f"{TOOL_NAME} {TOOL_VERSION} schema {report['schema_version']}: "
        f"{counts['completed']} completed in "
        f"{report['timing']['measured_seconds_actual']:.3f}s "
        f"({report['throughput']['measured_completed_per_second']} req/s), "
        f"concurrency {report['concurrency']}",
        "latency ms: "
        f"early-window p50={early_window['p50_ms']} "
        f"p95={early_window['p95_ms']} p99={early_window['p99_ms']} "
        f"(n={early_window['count']}); "
        f"warm p50={warm['p50_ms']} p95={warm['p95_ms']} "
        f"p99={warm['p99_ms']} (n={warm['count']})",
        "failures: "
        f"wrong={counts['wrong_decisions']} "
        f"malformed={counts['malformed_successes']} "
        f"5xx={counts['server_errors']} "
        f"timeouts={counts['timeouts']} "
        f"connection={counts['connection_errors']} "
        f"unexpected_status={counts['unexpected_statuses']}",
        "planned/actual: "
        f"409={counts['planned_409']}/{counts['actual_409']} "
        f"422={counts['planned_422']}/{counts['actual_422']}",
        f"review rate: {_format_rate(counts['review_rate'])}",
        f"RSS: driver peak {driver_rss}; server peak {server_rss}",
        (
            f"target: {target['result']} (p95={target['p95_ms']} ms on "
            f"{target['basis']}, target {target['target_p95_ms']} ms, "
            f"fail_on_target={target['fail_on_target']})"
        ),
        f"source fingerprint: {fingerprint['aggregate_sha256']} "
        f"({fingerprint['file_count']} files)",
        f"correctness: {'passed' if report['correctness']['passed'] else 'FAILED'}",
        f"exit code: {report['exit_code']}",
    ]
    return lines


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tools.load_test",
        description=(
            "Local-only load driver for the Telegraph URL reputation Provider. "
            "It exercises /healthz, /readyz and the two frozen W04 inference "
            "routes with a declared synthetic mix and writes a sanitized JSON "
            "report."
        ),
        epilog=(
            "Declared mix: fresh exact hits, unique misses (new .test host and "
            "case value per request), repeated identical inputs, malformed 422 "
            "cases and planned inconclusive 409 cases.\n\n"
            "Early window/warm: warmup is excluded; the first "
            "--early-window-samples completed measured responses form the early "
            "window, every later one is warm. The early window is not a "
            "cold-process measurement; use tools.cold_start for that.\n\n"
            "Exit codes: 0 = completed without correctness failure (a target "
            "miss fails only with --fail-on-target); 2 = invalid input or an "
            "unreachable/unhealthy base; 3 = correctness failure or an "
            "enforced target miss.\n\n"
            "The report never contains request bodies, response bodies, "
            "submitted URLs or query values. It carries a deterministic source "
            "fingerprint so a result stays bound to executable file contents "
            "even when the checkout has no Git commit. The default bind is "
            "loopback; a non-loopback base requires --allow-remote and is not "
            "authorized by this tool."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8000",
        help="service base URL (default: http://127.0.0.1:8000)",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=50,
        help="concurrent client threads (default: 50; max: 1000)",
    )
    parser.add_argument(
        "--seconds",
        type=float,
        default=600.0,
        help="measured window in seconds (default: 600)",
    )
    parser.add_argument(
        "--warmup-seconds",
        type=float,
        default=5.0,
        help="warmup window in seconds before measurement (default: 5)",
    )
    parser.add_argument(
        "--early-window-samples",
        type=int,
        default=DEFAULT_EARLY_WINDOW_SAMPLES,
        help=(
            "completed measured responses that form the early window before "
            f"switching to warm (default: {DEFAULT_EARLY_WINDOW_SAMPLES}); "
            "this is not a cold-process measurement"
        ),
    )
    parser.add_argument(
        "--timeout-ms",
        type=int,
        default=3000,
        help="per-request timeout in milliseconds (default: 3000)",
    )
    parser.add_argument(
        "--report",
        default=None,
        help="write the sanitized JSON report to this path (optional)",
    )
    parser.add_argument(
        "--server-pid",
        type=int,
        default=None,
        help=(
            "service process id for sampled peak RSS; on Windows a .venv "
            "launcher may spawn the real interpreter, so pass the child "
            "listener PID; omit to report null with a reason"
        ),
    )
    parser.add_argument(
        "--target-p95-ms",
        type=float,
        default=TARGET_P95_MS,
        help=f"proposed local p95 target in milliseconds (default: {TARGET_P95_MS:g})",
    )
    parser.add_argument(
        "--fail-on-target",
        action="store_true",
        help=(
            "return exit code 3 when measured warm p95 exceeds the target "
            "(falls back to all measured samples when warm is empty)"
        ),
    )
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help=(
            "allow a non-loopback base; prints a warning because external load "
            "runs are not authorized by this tool"
        ),
    )
    parser.add_argument(
        "--fingerprint-only",
        action="store_true",
        help=(
            "print the deterministic source fingerprint as JSON and exit "
            "without contacting a service"
        ),
    )
    return parser


def _validate_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if not 1 <= args.concurrency <= 1000:
        parser.error("--concurrency must be between 1 and 1000")
    if not math.isfinite(args.seconds) or not args.seconds > 0:
        parser.error("--seconds must be a finite positive number")
    if not math.isfinite(args.warmup_seconds) or args.warmup_seconds < 0:
        parser.error("--warmup-seconds must be a finite zero or positive number")
    if args.early_window_samples < 0:
        parser.error("--early-window-samples must be zero or positive")
    if not 1 <= args.timeout_ms <= 600_000:
        parser.error("--timeout-ms must be between 1 and 600000")
    if not math.isfinite(args.target_p95_ms) or args.target_p95_ms <= 0:
        parser.error("--target-p95-ms must be a finite positive number")
    if args.server_pid is not None and args.server_pid <= 0:
        parser.error("--server-pid must be positive")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    _validate_args(parser, args)

    if args.fingerprint_only:
        try:
            fingerprint = repository_fingerprint()
        except LoadTestInputError as exc:
            print(f"load test input error: {exc}", file=sys.stderr)
            return EXIT_INPUT_ERROR
        print(json.dumps(fingerprint, indent=2, sort_keys=True))
        return EXIT_OK

    config = LoadConfig(
        base_url=args.base_url,
        concurrency=args.concurrency,
        seconds=args.seconds,
        warmup_seconds=args.warmup_seconds,
        early_window_samples=args.early_window_samples,
        timeout_ms=args.timeout_ms,
        report_path=args.report,
        server_pid=args.server_pid,
        fail_on_target=args.fail_on_target,
        allow_remote=args.allow_remote,
        target_p95_ms=args.target_p95_ms,
    )

    try:
        report = run_load(config)
    except LoadTestInputError as exc:
        print(f"load test input error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    if args.report:
        try:
            _write_report(args.report, report)
        except OSError as exc:
            print(
                f"load test input error: cannot write report ({type(exc).__name__})",
                file=sys.stderr,
            )
            return EXIT_INPUT_ERROR

    for line in _summary_lines(report):
        print(line)
    if args.report:
        print(f"report: {args.report}")
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
