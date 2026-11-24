"""Feed retrieval, parsing and validation for the URL reputation Provider.

Retrieval, parsing and publication are deliberately separate.  A download
failure or a parser error is reported as a small, stable error category; the
snapshot writer then retains the last successful copy of that source instead of
advancing its freshness.

Configured live sources
-----------------------

CERT Polska Warning List
    Endpoint: ``https://hole.cert.pl/domains/v2/domains.txt`` (text, one
    active domain per line).  CERT asks integrators to refresh every five
    minutes and to block the listed domain and its subdomains, but not its
    parent.  Its published data-usage policy permits any use, including
    commercial use, without attribution.  Domains remain listed for up to six
    months.  Checked 21 November 2026.

PhishTank verified online
    Endpoint: ``https://data.phishtank.com/data/online-valid.json``.  The JSON
    feed is an array whose records use ``phish_id``, ``url`` and the string
    flags ``verified``/``online`` (``"yes"``/``"no"``).  The feed is updated
    hourly.  PhishTank's developer instructions require an application key for
    automatic downloads (``/data/<app key>/online-valid.json``); without it a
    client is limited to a few downloads per day.  Key registration returned
    sign-ups disabled during the November 2026 feasibility check.  A one-time
    public download established that the feed is reachable, not that recurring
    automated access is permitted.  Do not make this source a launch dependency
    until the operator confirms a key or other permitted access.

Only the HTTPS endpoints above (and the documented PhishTank app-key path) are
accepted for the initial request.  Responses are read with hard compressed and
decompressed byte limits.  Gzip and bzip2 payloads are supported; the research
snapshot used bzip2.  Redirects are restricted to the configured HTTPS vendor
host.  urllib reports a normal ``304 Not Modified`` as
``urllib.error.HTTPError``; both that shape and a response object carrying
status 304 are translated to an unchanged result only when the request carried
a validator.  An unconditional 304 or a 304 whose validator contradicts the
request is a failed retrieval.  No module-level code performs network access
and the default test suite injects a fake opener instead.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import http.client
import io
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, Sequence

from .urls import URLInputError, normalize_domain, parse_url

#: Stable error categories.  These are safe to include in a summary.
ENDPOINT_NOT_ALLOWED = "endpoint_not_allowed"
OVERSIZE_COMPRESSED = "oversize_compressed"
OVERSIZE_DECOMPRESSED = "oversize_decompressed"
CORRUPT_GZIP = "corrupt_gzip"
CORRUPT_BZIP2 = "corrupt_bzip2"
EMPTY_FEED = "empty_feed"
INVALID_ENCODING = "invalid_encoding"
INVALID_JSON = "invalid_json"
INVALID_ROW = "invalid_row"
TOO_MANY_INVALID_ROWS = "too_many_invalid_rows"
TOO_FEW_ENTRIES = "too_few_entries"
TOO_MANY_ENTRIES = "too_many_entries"
COUNT_DROP = "anomalous_count_drop"
WRONG_CONTENT_TYPE = "wrong_content_type"
HTTP_STATUS = "http_status"
NETWORK_ERROR = "network_error"
INVALID_RESPONSE = "invalid_response"
NO_PRIOR_SOURCE = "no_prior_source"
UNCONDITIONAL_NOT_MODIFIED = "unconditional_not_modified"
UNVERIFIED_NOT_MODIFIED = "unverified_not_modified"

#: PhishTank exceptions measured on the November 2026 snapshot.  A handful of
#: unsupported individual URLs must not discard an otherwise usable download,
#: but a larger malformed share indicates a corrupt or truncated payload.
PHISHTANK_INVALID_ROW_FLOOR = 10
PHISHTANK_INVALID_ROW_FRACTION = 0.01


class FeedError(Exception):
    """A retrieval, parsing or validation failure with a stable category."""

    def __init__(
        self,
        category: str,
        detail: str = "",
        *,
        metrics: Mapping[str, int] | None = None,
    ) -> None:
        self.category = category
        self.detail = detail
        self.metrics = dict(metrics) if metrics else {}
        super().__init__(f"{category}: {detail}" if detail else category)


@dataclass(frozen=True)
class SourceConfig:
    """A configured vendor feed and its measured safety limits.

    The production entry-count thresholds are based on the measured sample in
    ``RESEARCH.md`` (43,133 PhishTank URLs and 126,479 CERT domains).  Synthetic
    demo plans replace them with tiny explicit values.
    """

    source_id: str
    scope: str
    endpoint: str
    allowed_hosts: tuple[str, ...]
    allowed_path_pattern: str
    cadence_seconds: int
    stale_after_seconds: int
    required: bool
    content_types: tuple[str, ...]
    accept: str
    max_compressed_bytes: int
    max_decompressed_bytes: int
    max_entries: int
    min_entries: int
    max_drop_fraction: float | None
    synthetic: bool = False
    # Row-level rejection policy for feeds whose vendor supplies loosely typed
    # records.  CERT's domain list is strict; PhishTank permits a measured
    # number of unsupported individual URLs before the whole download is
    # rejected as corrupt.
    invalid_row_floor: int = 0
    invalid_row_fraction: float = 0.0

    def __post_init__(self) -> None:
        if self.scope not in ("domain", "exact_url"):
            raise ValueError(f"unsupported scope: {self.scope!r}")
        if self.max_compressed_bytes <= 0 or self.max_decompressed_bytes <= 0:
            raise ValueError("payload limits must be positive")
        if self.max_entries <= 0 or self.min_entries < 0:
            raise ValueError("entry limits are invalid")
        if self.min_entries > self.max_entries:
            raise ValueError("min_entries exceeds max_entries")
        if self.max_drop_fraction is not None and not 0.0 <= self.max_drop_fraction < 1.0:
            raise ValueError("max_drop_fraction must be in [0, 1)")
        if self.invalid_row_floor < 0:
            raise ValueError("invalid_row_floor must be non-negative")
        if not 0.0 <= self.invalid_row_fraction < 1.0:
            raise ValueError("invalid_row_fraction must be in [0, 1)")

    def invalid_row_allowance(self, total_rows: int) -> int:
        """The largest tolerated invalid-row count for one download."""

        return max(self.invalid_row_floor, int(total_rows * self.invalid_row_fraction))


CERT_CONFIG = SourceConfig(
    source_id="cert",
    scope="domain",
    endpoint="https://hole.cert.pl/domains/v2/domains.txt",
    allowed_hosts=("hole.cert.pl",),
    allowed_path_pattern=r"/domains/v2/domains\.txt",
    cadence_seconds=300,
    stale_after_seconds=30 * 60,
    required=True,
    content_types=("text/plain",),
    accept="text/plain",
    # The measured text snapshot was a few megabytes.  These limits leave room
    # for growth while making a decompression bomb harmless.
    max_compressed_bytes=16 * 1024 * 1024,
    max_decompressed_bytes=64 * 1024 * 1024,
    max_entries=1_000_000,
    min_entries=10_000,
    max_drop_fraction=0.5,
)

PHISHTANK_CONFIG = SourceConfig(
    source_id="phishtank",
    scope="exact_url",
    # A configured app key replaces "data" with the key segment, e.g.
    # https://data.phishtank.com/data/<key>/online-valid.json.  The key is
    # supplied by an operator at refresh time and never committed.
    endpoint="https://data.phishtank.com/data/online-valid.json",
    allowed_hosts=("data.phishtank.com",),
    allowed_path_pattern=r"/data/(?:[A-Za-z0-9_.-]+/)?online-valid\.json(?:\.gz|\.bz2)?",
    cadence_seconds=60 * 60,
    stale_after_seconds=3 * 60 * 60,
    required=True,
    # The research snapshot was distributed as bzip2.  Accept the JSON media
    # types and the compressed container types the vendor may label it with.
    content_types=(
        "application/json",
        "text/json",
        "application/x-bzip2",
        "application/bzip2",
        "application/gzip",
        "application/x-gzip",
        "application/octet-stream",
    ),
    accept="application/json",
    # 43,133 measured URL strings.  JSON is larger than the domain list, so the
    # limits are deliberately generous while still bounded.
    max_compressed_bytes=64 * 1024 * 1024,
    max_decompressed_bytes=256 * 1024 * 1024,
    max_entries=500_000,
    min_entries=1_000,
    max_drop_fraction=0.5,
    invalid_row_floor=PHISHTANK_INVALID_ROW_FLOOR,
    invalid_row_fraction=PHISHTANK_INVALID_ROW_FRACTION,
)

LIVE_CONFIGS: dict[str, SourceConfig] = {
    CERT_CONFIG.source_id: CERT_CONFIG,
    PHISHTANK_CONFIG.source_id: PHISHTANK_CONFIG,
}


@dataclass(frozen=True)
class FeedEntry:
    """One parsed feed row.  ``key`` is in-memory evidence, never for logs."""

    key: str = field(repr=False)
    source_timestamp: str | None = None


@dataclass(frozen=True)
class ParsedFeed:
    """Parsed entries plus non-sensitive row accounting for the summary."""

    entries: tuple[FeedEntry, ...]
    total_rows: int
    invalid_rows: int = 0
    skipped_rows: int = 0
    invalid_rows_allowed: int = 0


@dataclass(frozen=True)
class DownloadResult:
    """The bounded result of one conditional HTTP retrieval.

    ``endpoint`` is hidden from the representation because an app-key endpoint
    can contain a credential.  ``condition_sent`` and the two ``sent_*`` fields
    record the condition actually placed on the request, so a 304 can be tied to
    the representation it was meant to revalidate.
    """

    source_id: str
    endpoint: str = field(repr=False)
    not_modified: bool
    content: bytes | None = field(default=None, repr=False)
    content_sha256: str | None = None
    content_bytes: int = 0
    etag: str | None = None
    last_modified: str | None = None
    fetched_at: datetime | None = None
    content_type: str | None = None
    condition_sent: bool = False
    sent_etag: str | None = None
    sent_last_modified: str | None = None


@dataclass(frozen=True)
class SourceSnapshotData:
    """Validated content ready for a snapshot writer."""

    entries: tuple[FeedEntry, ...]
    content_sha256: str
    content_bytes: int
    fetched_at: datetime
    etag: str | None = None
    last_modified: str | None = None


@dataclass(frozen=True)
class DemoSourcePlan:
    """One synthetic source in a demo fixture generation."""

    config: SourceConfig
    checked_at: datetime
    result: str  # "downloaded" | "unchanged" | "failed"
    content_file: str | None
    content_encoding: str | None
    content_type: str | None
    etag: str | None
    last_modified: str | None
    error_category: str | None


@dataclass(frozen=True)
class DemoPlan:
    """A deterministic synthetic generation description."""

    fixture_clock: datetime
    synthetic: bool
    sources: tuple[DemoSourcePlan, ...]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_aware_utc(value: datetime, *, field_name: str = "datetime") -> datetime:
    """Return an aware datetime in UTC; reject naive values explicitly."""

    if not isinstance(value, datetime):
        raise ValueError(f"{field_name} must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware")
    return value.astimezone(timezone.utc)


def parse_iso8601_utc(value: str, *, field_name: str = "datetime") -> datetime:
    """Parse an ISO-8601 timestamp and require an explicit UTC offset."""

    if not isinstance(value, str) or value == "":
        raise ValueError(f"{field_name} must be an ISO-8601 string")
    text = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"{field_name} is not valid ISO-8601: {exc}") from None
    return ensure_aware_utc(parsed, field_name=field_name)


def isoformat_utc(value: datetime) -> str:
    """Serialize an aware datetime as ISO-8601 UTC with a ``Z`` suffix."""

    return ensure_aware_utc(value).isoformat().replace("+00:00", "Z")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Retrieval
# ---------------------------------------------------------------------------


class _Response(Protocol):
    headers: Mapping[str, str]

    def read(self, amount: int = -1) -> bytes: ...

    def close(self) -> None: ...


def _header(headers: Mapping[str, str] | None, name: str) -> str | None:
    if headers is None:
        return None
    getter = getattr(headers, "get", None)
    if callable(getter):
        value = getter(name)
        if value is None:
            value = getter(name.lower())
        if isinstance(value, str):
            return value
    for key, value in headers.items():
        if str(key).lower() == name.lower() and isinstance(value, str):
            return value
    return None


def _response_status(response: object) -> int:
    status = getattr(response, "status", None)
    if not isinstance(status, int):
        getcode = getattr(response, "getcode", None)
        status = getcode() if callable(getcode) else None
    if isinstance(status, bool) or not isinstance(status, int):
        raise FeedError(INVALID_RESPONSE, "response has no integer status")
    return status


def validate_endpoint(source: SourceConfig, endpoint: str | None = None) -> str:
    """Validate an endpoint against the explicit vendor allowlist."""

    candidate = source.endpoint if endpoint is None else endpoint
    if not isinstance(candidate, str) or candidate == "":
        raise FeedError(ENDPOINT_NOT_ALLOWED, "endpoint is empty")
    parsed = urllib.parse.urlsplit(candidate)
    if parsed.scheme != "https":
        raise FeedError(ENDPOINT_NOT_ALLOWED, "endpoint must use HTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise FeedError(ENDPOINT_NOT_ALLOWED, "endpoint must not embed credentials")
    if parsed.hostname not in source.allowed_hosts:
        raise FeedError(ENDPOINT_NOT_ALLOWED, "endpoint host is not configured")
    try:
        port = parsed.port
    except ValueError:
        raise FeedError(ENDPOINT_NOT_ALLOWED, "endpoint port is invalid") from None
    if port not in (None, 443):
        raise FeedError(ENDPOINT_NOT_ALLOWED, "endpoint port is not configured")
    if parsed.query or parsed.fragment:
        raise FeedError(ENDPOINT_NOT_ALLOWED, "endpoint must not carry a query or fragment")
    if re.fullmatch(source.allowed_path_pattern, parsed.path) is None:
        raise FeedError(ENDPOINT_NOT_ALLOWED, "endpoint path is not configured")
    return candidate


def validate_redirect(source: SourceConfig, endpoint: str) -> str:
    """Validate a redirect destination against the configured vendor host.

    The initial request uses the stricter endpoint allowlist.  A redirect may
    legitimately move to another path on the same HTTPS vendor host, so this
    check fixes the host, scheme, port and credential rules without requiring
    the original query-free path.
    """

    if not isinstance(endpoint, str) or endpoint == "":
        raise FeedError(ENDPOINT_NOT_ALLOWED, "redirect is empty")
    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.scheme != "https":
        raise FeedError(ENDPOINT_NOT_ALLOWED, "redirect must use HTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise FeedError(ENDPOINT_NOT_ALLOWED, "redirect must not embed credentials")
    if parsed.hostname not in source.allowed_hosts:
        raise FeedError(ENDPOINT_NOT_ALLOWED, "redirect host is not configured")
    try:
        port = parsed.port
    except ValueError:
        raise FeedError(ENDPOINT_NOT_ALLOWED, "redirect port is invalid") from None
    if port not in (None, 443):
        raise FeedError(ENDPOINT_NOT_ALLOWED, "redirect port is not configured")
    return endpoint


class _AllowedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject redirects that leave the configured vendor host."""

    def __init__(self, source: SourceConfig) -> None:
        self._source = source

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        validate_redirect(self._source, newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _read_bounded(response: _Response, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = response.read(64 * 1024)
        if not isinstance(chunk, bytes):
            raise FeedError(INVALID_RESPONSE, "response returned non-bytes data")
        if chunk == b"":
            break
        total += len(chunk)
        if total > limit:
            raise FeedError(OVERSIZE_COMPRESSED, f"response exceeds {limit} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def _gunzip_bounded(raw: bytes, limit: int) -> bytes:
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as decompressor:
            data = decompressor.read(limit + 1)
    except (OSError, EOFError, ValueError):
        raise FeedError(CORRUPT_GZIP, "gzip payload could not be decompressed") from None
    if len(data) > limit:
        raise FeedError(OVERSIZE_DECOMPRESSED, f"payload exceeds {limit} bytes")
    return data


def _bunzip_bounded(raw: bytes, limit: int) -> bytes:
    try:
        decompressor = bz2.BZ2Decompressor()
        data = decompressor.decompress(raw, limit + 1)
    except (OSError, EOFError, ValueError):
        raise FeedError(CORRUPT_BZIP2, "bzip2 payload could not be decompressed") from None
    if len(data) > limit:
        raise FeedError(OVERSIZE_DECOMPRESSED, f"payload exceeds {limit} bytes")
    if not decompressor.eof:
        raise FeedError(CORRUPT_BZIP2, "bzip2 payload is truncated")
    return data


def _decode_payload(
    raw: bytes,
    content_encoding: str | None,
    source: SourceConfig,
) -> bytes:
    """Apply gzip/bzip2 and the separate compressed/decompressed size policy.

    ``raw`` has already passed the compressed byte limit in
    ``_read_bounded``.  Decompressed output is bounded again here, so a small
    compressed bomb cannot allocate the configured decompressed limit plus an
    unbounded remainder.
    """

    encoding = (content_encoding or "").strip().lower()
    if encoding in ("gzip", "x-gzip"):
        kind = "gzip"
    elif encoding in ("bzip2", "x-bzip2"):
        kind = "bzip2"
    elif encoding in ("", "identity"):
        if raw[:2] == b"\x1f\x8b":
            kind = "gzip"
        elif raw[:3] == b"BZh":
            kind = "bzip2"
        else:
            kind = "plain"
    else:
        raise FeedError(WRONG_CONTENT_TYPE, "unsupported content encoding")

    if kind == "gzip":
        data = _gunzip_bounded(raw, source.max_decompressed_bytes)
    elif kind == "bzip2":
        data = _bunzip_bounded(raw, source.max_decompressed_bytes)
    else:
        data = raw
        if len(data) > source.max_decompressed_bytes:
            raise FeedError(OVERSIZE_DECOMPRESSED, "payload exceeds the decompressed limit")
    if not data:
        raise FeedError(EMPTY_FEED, "downloaded payload is empty")
    return data


def _check_content_type(content_type: str | None, source: SourceConfig) -> None:
    if content_type is None or content_type.strip() == "":
        # A missing header is tolerated; a contradicting one is not.
        return
    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type not in source.content_types:
        raise FeedError(WRONG_CONTENT_TYPE, "response content type is not configured")


def _not_modified_result(
    source: SourceConfig,
    url: str,
    *,
    etag: str | None,
    last_modified: str | None,
    fetched_at: datetime,
    content_type: str | None,
    response_etag: str | None,
    response_modified: str | None,
) -> DownloadResult:
    """Validate and describe a 304 against the condition actually sent."""

    condition_sent = etag is not None or last_modified is not None
    if not condition_sent:
        # RFC 9110 gives 304 meaning only in response to a conditional GET.
        # An unconditional 304 is a transport or proxy defect, not a
        # confirmation that the retained representation is still current.
        raise FeedError(
            UNCONDITIONAL_NOT_MODIFIED,
            "304 received without a conditional request",
        )
    if (
        response_etag is not None
        and etag is not None
        and response_etag != etag
    ):
        raise FeedError(
            UNVERIFIED_NOT_MODIFIED,
            "304 ETag does not match the conditional request",
        )
    if (
        response_modified is not None
        and last_modified is not None
        and response_modified != last_modified
    ):
        raise FeedError(
            UNVERIFIED_NOT_MODIFIED,
            "304 Last-Modified does not match the conditional request",
        )
    return DownloadResult(
        source_id=source.source_id,
        endpoint=url,
        not_modified=True,
        etag=response_etag if response_etag is not None else etag,
        last_modified=(
            response_modified if response_modified is not None else last_modified
        ),
        fetched_at=fetched_at,
        content_type=content_type,
        condition_sent=True,
        sent_etag=etag,
        sent_last_modified=last_modified,
    )


def download_source(
    source: SourceConfig,
    *,
    endpoint: str | None = None,
    etag: str | None = None,
    last_modified: str | None = None,
    timeout: float = 15.0,
    opener: Callable[[urllib.request.Request, float], _Response] | None = None,
    clock: Callable[[], datetime] = utc_now,
) -> DownloadResult:
    """Download one configured feed with bounded reads and conditional headers.

    ``opener`` is the test seam.  When omitted the standard-library opener is
    used with a redirect handler that re-checks the vendor allowlist.

    urllib reports a normal ``304 Not Modified`` as ``urllib.error.HTTPError``
    rather than as a successful response object.  Both shapes are translated to
    ``not_modified=True`` only when a validator was sent and any returned
    validator agrees with it.  The caller still has to verify that the retained
    source matches the condition before treating the result as unchanged.
    """

    if timeout <= 0:
        raise ValueError("timeout must be positive")
    url = validate_endpoint(source, endpoint)
    request = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": "telegraph-threat-provider/0.1",
            "Accept": source.accept,
            "Accept-Encoding": "gzip, bzip2",
        },
    )
    if etag is not None:
        request.add_header("If-None-Match", etag)
    if last_modified is not None:
        request.add_header("If-Modified-Since", last_modified)

    fetch_time = ensure_aware_utc(clock())
    response: _Response | None = None
    try:
        if opener is None:
            vendor_opener = urllib.request.build_opener(_AllowedRedirectHandler(source))
            response = vendor_opener.open(request, timeout=timeout)
        else:
            response = opener(request, timeout)
        status = _response_status(response)
        headers = getattr(response, "headers", None)
        response_type = _header(headers, "Content-Type")
        response_etag = _header(headers, "ETag")
        response_modified = _header(headers, "Last-Modified")
        if status == 304:
            return _not_modified_result(
                source,
                url,
                etag=etag,
                last_modified=last_modified,
                fetched_at=fetch_time,
                content_type=response_type,
                response_etag=response_etag,
                response_modified=response_modified,
            )
        if status != 200:
            raise FeedError(HTTP_STATUS, f"unexpected HTTP status {status}")
        _check_content_type(response_type, source)
        raw = _read_bounded(response, source.max_compressed_bytes)
        content_encoding = _header(headers, "Content-Encoding")
        data = _decode_payload(raw, content_encoding, source)
        return DownloadResult(
            source_id=source.source_id,
            endpoint=url,
            not_modified=False,
            content=data,
            content_sha256=_sha256(data),
            content_bytes=len(data),
            etag=response_etag,
            last_modified=response_modified,
            fetched_at=fetch_time,
            content_type=response_type,
        )
    except FeedError:
        raise
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            headers = exc.headers
            try:
                return _not_modified_result(
                    source,
                    url,
                    etag=etag,
                    last_modified=last_modified,
                    fetched_at=fetch_time,
                    content_type=_header(headers, "Content-Type"),
                    response_etag=_header(headers, "ETag"),
                    response_modified=_header(headers, "Last-Modified"),
                )
            finally:
                try:
                    exc.close()
                except OSError:
                    pass
        try:
            exc.close()
        except OSError:
            pass
        raise FeedError(HTTP_STATUS, f"unexpected HTTP status {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
        raise FeedError(NETWORK_ERROR, type(exc).__name__) from None
    finally:
        if response is not None:
            try:
                response.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Parsing and validation
# ---------------------------------------------------------------------------


def _parse_cert_domains(data: bytes) -> ParsedFeed:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise FeedError(INVALID_ENCODING, "domain list is not UTF-8") from None
    entries: list[FeedEntry] = []
    seen: set[str] = set()
    total = 0
    skipped = 0
    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped == "" or stripped.startswith("#"):
            continue
        total += 1
        try:
            key = normalize_domain(stripped)
        except URLInputError as exc:
            # Never echo the domain value or entry key in an error message.
            raise FeedError(INVALID_ROW, f"line {line_number}: {exc.reason}") from None
        if key in seen:
            skipped += 1
            continue
        seen.add(key)
        entries.append(FeedEntry(key=key))
    return ParsedFeed(
        entries=tuple(entries),
        total_rows=total,
        invalid_rows=0,
        skipped_rows=skipped,
    )


def _phish_flag_value(record: Mapping[str, Any], name: str) -> bool | None:
    """Return a supported PhishTank flag, or ``None`` for an invalid value."""

    if name not in record:
        return None
    value = record[name]
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "yes":
            return True
        if lowered == "no":
            return False
    return None


def _parse_phishtank(data: bytes, config: SourceConfig) -> ParsedFeed:
    try:
        payload = json.loads(data.decode("utf-8-sig"))
    except UnicodeDecodeError:
        raise FeedError(INVALID_ENCODING, "PhishTank payload is not UTF-8") from None
    except json.JSONDecodeError:
        raise FeedError(INVALID_JSON, "PhishTank payload is not valid JSON") from None
    if not isinstance(payload, list):
        raise FeedError(INVALID_JSON, "PhishTank payload must be a JSON array")

    entries: list[FeedEntry] = []
    seen: set[str] = set()
    total = len(payload)
    invalid = 0
    skipped = 0
    for index, record in enumerate(payload):
        if not isinstance(record, dict):
            invalid += 1
            continue
        phish_id = record.get("phish_id")
        if isinstance(phish_id, bool) or not isinstance(phish_id, (str, int)) or phish_id == "":
            invalid += 1
            continue
        url = record.get("url")
        if not isinstance(url, str) or url == "":
            invalid += 1
            continue
        verified = _phish_flag_value(record, "verified")
        online = _phish_flag_value(record, "online")
        if verified is None or online is None:
            invalid += 1
            continue
        if not (verified and online):
            # A well-formed record that the vendor marks offline or unverified
            # is intentionally excluded, not malformed.
            skipped += 1
            continue
        try:
            parsed = parse_url(url)
        except URLInputError:
            # An individual unsupported URL is skipped up to the configured
            # allowance.  The value itself is never included in an error.
            invalid += 1
            continue
        if parsed.url in seen:
            skipped += 1
            continue
        submission = record.get("submission_time")
        if submission is not None and not isinstance(submission, str):
            invalid += 1
            continue
        seen.add(parsed.url)
        entries.append(FeedEntry(key=parsed.url, source_timestamp=submission))

    allowance = config.invalid_row_allowance(total)
    if invalid > allowance:
        raise FeedError(
            TOO_MANY_INVALID_ROWS,
            f"{invalid} invalid rows exceeds the allowance of {allowance}",
            metrics={
                "total_rows": total,
                "invalid_rows": invalid,
                "invalid_rows_allowed": allowance,
            },
        )
    return ParsedFeed(
        entries=tuple(entries),
        total_rows=total,
        invalid_rows=invalid,
        skipped_rows=skipped,
        invalid_rows_allowed=allowance,
    )


def parse_feed_with_stats(source: SourceConfig, data: bytes) -> ParsedFeed:
    """Parse feed bytes into deduplicated keys and row accounting."""

    if source.source_id == CERT_CONFIG.source_id:
        return _parse_cert_domains(data)
    if source.source_id == PHISHTANK_CONFIG.source_id:
        return _parse_phishtank(data, source)
    raise FeedError(INVALID_ROW, "unsupported source")


def parse_feed(source_id: str, data: bytes) -> tuple[FeedEntry, ...]:
    """Parse feed bytes into deduplicated matching keys.

    This compatibility wrapper keeps the demo loader on the same parser as the
    operational path.  Callers that need invalid-row counts use
    :func:`parse_feed_with_stats`.
    """

    config = LIVE_CONFIGS.get(source_id)
    if config is None:
        raise FeedError(INVALID_ROW, "unsupported source")
    return parse_feed_with_stats(config, data).entries


def validate_feed(
    source: SourceConfig,
    entries: Sequence[FeedEntry],
    *,
    previous_count: int | None = None,
) -> None:
    """Reject empty, truncated, oversize or anomalously shrunken results."""

    count = len(entries)
    if count == 0:
        raise FeedError(EMPTY_FEED, "feed contains no usable entries")
    if count < source.min_entries:
        raise FeedError(TOO_FEW_ENTRIES, f"{count} entries is below the configured minimum")
    if count > source.max_entries:
        raise FeedError(TOO_MANY_ENTRIES, f"{count} entries exceeds the configured maximum")
    keys = [entry.key for entry in entries]
    if len(set(keys)) != len(keys):
        raise FeedError(INVALID_ROW, "feed contains duplicate matching keys")
    if (
        previous_count is not None
        and previous_count > 0
        and source.max_drop_fraction is not None
    ):
        floor = previous_count * (1.0 - source.max_drop_fraction)
        if count < floor:
            raise FeedError(
                COUNT_DROP,
                f"{count} entries is an anomalous drop from {previous_count}",
            )


# ---------------------------------------------------------------------------
# Deterministic demo fixtures
# ---------------------------------------------------------------------------


def _expect_mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    return value


def _resolve_under(root: Path, value: str) -> Path:
    candidate = Path(value)
    if candidate.is_absolute() or candidate.drive:
        raise ValueError("fixture content path must be relative")
    if ".." in candidate.parts:
        raise ValueError("fixture content path must not traverse upward")
    resolved = (root / candidate).resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        raise ValueError("fixture content path escapes the fixture directory") from None
    return resolved


def _read_fixture_bytes(path: Path, limit: int) -> bytes:
    try:
        size = path.stat().st_size
    except OSError:
        raise FeedError("missing_content", "fixture content file is missing") from None
    if size > limit:
        raise FeedError(OVERSIZE_COMPRESSED, f"fixture exceeds {limit} bytes")
    try:
        with path.open("rb") as handle:
            data = handle.read(limit + 1)
    except OSError:
        raise FeedError("missing_content", "fixture content file is unreadable") from None
    if len(data) > limit:
        raise FeedError(OVERSIZE_COMPRESSED, f"fixture exceeds {limit} bytes")
    return data


def load_demo_plan(fixture_dir: str | Path) -> DemoPlan:
    """Read and validate ``meta.json`` for a synthetic fixture generation."""

    root = Path(fixture_dir)
    meta_path = root / "meta.json"
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ValueError(f"missing demo metadata: {meta_path}") from None
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"demo metadata is unreadable: {type(exc).__name__}") from None
    meta = _expect_mapping(meta, "meta.json")

    if meta.get("schema_version") != 1:
        raise ValueError("meta.json schema_version must be 1")
    if meta.get("synthetic") is not True:
        raise ValueError("demo metadata must declare synthetic=true")
    fixture_clock = parse_iso8601_utc(meta.get("fixture_clock"), field_name="fixture_clock")

    raw_sources = meta.get("sources")
    if not isinstance(raw_sources, list) or not raw_sources:
        raise ValueError("meta.json must list at least one source")

    plans: list[DemoSourcePlan] = []
    seen_ids: set[str] = set()
    for index, raw in enumerate(raw_sources):
        source_meta = _expect_mapping(raw, f"sources[{index}]")
        source_id = source_meta.get("source_id")
        if not isinstance(source_id, str) or source_id not in LIVE_CONFIGS:
            raise ValueError(f"sources[{index}] has an unsupported source_id")
        if source_id in seen_ids:
            raise ValueError(f"sources[{index}] repeats source_id {source_id!r}")
        seen_ids.add(source_id)
        base = LIVE_CONFIGS[source_id]

        scope = source_meta.get("scope", base.scope)
        if scope != base.scope:
            raise ValueError(f"{source_id} scope must be {base.scope!r}")
        required = source_meta.get("required", base.required)
        if not isinstance(required, bool):
            raise ValueError(f"{source_id} required must be a boolean")
        stale_after = source_meta.get("stale_after_seconds", base.stale_after_seconds)
        if isinstance(stale_after, bool) or not isinstance(stale_after, int) or stale_after <= 0:
            raise ValueError(f"{source_id} stale_after_seconds must be a positive integer")
        checked_at = parse_iso8601_utc(
            source_meta.get("checked_at"), field_name=f"{source_id}.checked_at"
        )
        result = source_meta.get("result", "downloaded")
        if result not in ("downloaded", "unchanged", "error"):
            raise ValueError(f"{source_id} result must be downloaded, unchanged or error")
        result = "failed" if result == "error" else result

        content_file = source_meta.get("content_file")
        if content_file is not None and not isinstance(content_file, str):
            raise ValueError(f"{source_id} content_file must be a string")
        if result == "downloaded" and content_file is None:
            raise ValueError(f"{source_id} downloaded entries need content_file")

        content_encoding = source_meta.get("content_encoding")
        if content_encoding not in (None, "gzip", "bzip2"):
            raise ValueError(f"{source_id} content_encoding must be null, gzip or bzip2")
        content_type = source_meta.get("content_type")
        if content_type is not None and not isinstance(content_type, str):
            raise ValueError(f"{source_id} content_type must be a string")
        etag = source_meta.get("etag")
        if etag is not None and not isinstance(etag, str):
            raise ValueError(f"{source_id} etag must be a string")
        last_modified = source_meta.get("last_modified")
        if last_modified is not None and not isinstance(last_modified, str):
            raise ValueError(f"{source_id} last_modified must be a string")
        error_category = source_meta.get("error_category", "download_failed")
        if not isinstance(error_category, str) or error_category == "":
            raise ValueError(f"{source_id} error_category must be a non-empty string")

        min_entries = source_meta.get("min_entries", 1)
        if isinstance(min_entries, bool) or not isinstance(min_entries, int) or min_entries < 0:
            raise ValueError(f"{source_id} min_entries must be a non-negative integer")
        max_drop_fraction = source_meta.get("max_drop_fraction")
        if max_drop_fraction is not None:
            if isinstance(max_drop_fraction, bool) or not isinstance(
                max_drop_fraction, (int, float)
            ):
                raise ValueError(f"{source_id} max_drop_fraction must be a number or null")
            if not 0.0 <= float(max_drop_fraction) < 1.0:
                raise ValueError(f"{source_id} max_drop_fraction must be in [0, 1)")
            max_drop_fraction = float(max_drop_fraction)

        config = replace(
            base,
            stale_after_seconds=stale_after,
            required=required,
            synthetic=True,
            min_entries=min_entries,
            max_drop_fraction=max_drop_fraction,
            max_compressed_bytes=2 * 1024 * 1024,
            max_decompressed_bytes=8 * 1024 * 1024,
        )
        plans.append(
            DemoSourcePlan(
                config=config,
                checked_at=checked_at,
                result=result,
                content_file=content_file,
                content_encoding=content_encoding,
                content_type=content_type,
                etag=etag,
                last_modified=last_modified,
                error_category=error_category,
            )
        )

    return DemoPlan(fixture_clock=fixture_clock, synthetic=True, sources=tuple(plans))


def prepare_demo_source(
    source: DemoSourcePlan,
    fixture_dir: str | Path,
    *,
    previous_count: int | None = None,
) -> SourceSnapshotData:
    """Read, decompress, parse and validate one downloaded demo source."""

    if source.result != "downloaded":
        raise ValueError("only downloaded demo sources carry content")
    if source.content_file is None:
        raise ValueError("demo source has no content file")
    root = Path(fixture_dir)
    path = _resolve_under(root, source.content_file)
    raw = _read_fixture_bytes(path, source.config.max_compressed_bytes)
    if source.content_encoding == "gzip" or path.name.lower().endswith(".gz"):
        content_encoding: str | None = "gzip"
    elif source.content_encoding == "bzip2" or path.name.lower().endswith(".bz2"):
        content_encoding = "bzip2"
    else:
        content_encoding = None
    data = _decode_payload(raw, content_encoding, source.config)
    if source.content_type is not None:
        _check_content_type(source.content_type, source.config)
    entries = parse_feed_with_stats(source.config, data).entries
    validate_feed(source.config, entries, previous_count=previous_count)
    return SourceSnapshotData(
        entries=entries,
        content_sha256=_sha256(data),
        content_bytes=len(data),
        fetched_at=source.checked_at,
        etag=source.etag,
        last_modified=source.last_modified,
    )
