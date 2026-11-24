"""URL normalization, exact-match keys and domain matching for the Provider.

One WHATWG-compatible parser is shared by ingestion, replay and inference.  The
``ada_url`` parser (ada-url 4.1.1) supplies the serialized absolute URL used as
the exact-match key and the canonical ASCII hostname used for domain matching.
Parsing is local and pure: it performs no DNS lookup, no HTTP request, no source
refresh and no filesystem write.

Tenant grouping uses ``tldextract`` 5.4.0 with its bundled Public Suffix List
snapshot, version ``2025-04-07_15-51-09_UTC``.  The private section of that
snapshot is included, so private suffixes such as ``github.io`` group tenants
separately.  The extractor is constructed with ``suffix_list_urls=()`` and
``cache_dir=None``: it never fetches the list and never writes a cache.

Reserved domains such as ``.test`` have no entry in the public suffix list.
For those hosts the parser falls back to the whole normalized hostname as a
conservative tenant group, which never merges distinct hosts.  Callers that
need true private-suffix semantics for a reserved fixture can pass
``tenant_suffixes=("tenants.test",)`` to :func:`parse_url`; those suffixes are
merged into the pinned snapshot with the same semantics as its private section.
This optional keyword keeps the required ``parse_url(raw, *, max_bytes=...)``
call signature intact.

The original input text is retained only in memory on :class:`ParsedURL` and
is excluded from its repr.  Callers must not log it; submitted URLs can carry
invoice or payment secrets.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Iterable

import tldextract
from ada_url import parse_url as _ada_parse_url

DEFAULT_MAX_BYTES = 4096

# Metadata for the pinned dependency snapshot.  The test suite verifies both
# values against the installed package so a dependency bump fails loudly.
TLDEXTRACT_VERSION = "5.4.0"
PSL_SNAPSHOT_VERSION = "2025-04-07_15-51-09_UTC"

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_PORT_RE = re.compile(r"[0-9]+\Z", re.ASCII)
_LABEL_RE = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\Z", re.ASCII)
_SCHEME_RE = re.compile(r"^([a-z][a-z0-9+.\-]*):")

# ASCII characters that may appear in a feed domain entry before IDNA
# conversion.  Non-ASCII characters are allowed through to the WHATWG parser,
# which applies UTS #46 conversion and produces punycode labels.
_ALLOWED_ASCII_DOMAIN_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-_")

# WHATWG treats these code points as label separators in hosts.
_UNICODE_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})


class URLInputError(ValueError):
    """Base class for rejected URL or domain input.

    ``reason`` is a small stable code.  Callers may compare it without parsing
    the human-readable message.
    """

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason}: {detail}" if detail else reason)


class InvalidURL(URLInputError):
    """The input is not an acceptable absolute HTTP(S) URL or domain entry."""


class UnsupportedURL(URLInputError):
    """The input is well formed but uses a scheme outside HTTP(S)."""


class OversizeURL(URLInputError):
    """The input exceeds the configured UTF-8 byte limit."""


@dataclass(frozen=True)
class ParsedURL:
    """A parsed request or feed URL.

    ``input_url`` is the original text and must stay in memory.  ``url`` is the
    WHATWG-serialized absolute URL and is the exact-match key; path case,
    duplicate query keys and their order, percent-encoding and fragments are
    preserved.  ``hostname`` is lowercase ASCII compatibility form (punycode
    for IDNs) with a terminal DNS root dot removed.  Bracketed IPv6 literals
    keep their brackets.  ``tenant_group`` is ``None`` for IP literals and for
    a host that is itself a public suffix.
    """

    input_url: str = field(repr=False)
    url: str
    hostname: str
    scheme: str
    port: int | None
    is_ip_literal: bool
    tenant_group: str | None


@lru_cache(maxsize=32)
def _extractor_for(suffixes: tuple[str, ...]) -> tldextract.TLDExtract:
    """Return a network-free PSL extractor with optional extra suffixes."""

    return tldextract.TLDExtract(
        cache_dir=None,
        suffix_list_urls=(),
        fallback_to_snapshot=True,
        include_psl_private_domains=True,
        extra_suffixes=suffixes,
    )


# Created once; snapshot parsing is deferred until the first extraction.
_PSL_EXTRACTOR = _extractor_for(())


def _validate_hostname(hostname: str, reason: str) -> None:
    """Validate an ASCII hostname after WHATWG and IDNA normalization."""

    if hostname == "":
        raise InvalidURL(reason, "hostname is empty")
    if len(hostname) > 253:
        raise InvalidURL(reason, "hostname exceeds 253 characters")
    if not hostname.isascii():
        raise InvalidURL(reason, "hostname is not ASCII after IDNA conversion")
    if hostname != hostname.lower():
        raise InvalidURL(reason, "hostname is not lowercase after normalization")
    for label in hostname.split("."):
        if label == "":
            raise InvalidURL(reason, "hostname contains an empty label")
        if len(label) > 63:
            raise InvalidURL(reason, "hostname label exceeds 63 characters")
        if _LABEL_RE.fullmatch(label) is None:
            raise InvalidURL(reason, "hostname label has an invalid form")


def normalize_domain(value: str) -> str:
    """Normalize a feed domain entry to a lowercase ASCII hostname.

    A single terminal DNS root dot is removed.  Scheme, credentials, path,
    query, fragment, port, surrounding whitespace, control characters and
    empty labels are rejected.  Internationalized names are converted with the
    same WHATWG/UTS #46 rules as URL hosts.
    """

    if not isinstance(value, str):
        raise InvalidURL("not_a_string", f"expected str, got {type(value).__name__}")
    if value == "":
        raise InvalidURL("empty_domain", "domain entry is empty")
    if _CONTROL_RE.search(value):
        raise InvalidURL("control_character", "domain entry contains a control character")
    if any(character.isspace() for character in value):
        raise InvalidURL("whitespace_in_domain", "domain entry contains whitespace")
    if "\\" in value:
        raise InvalidURL("backslash", "domain entry contains a backslash")

    text = value.translate(_UNICODE_DOTS).lower()
    if any(character in text for character in "/?#@:"):
        raise InvalidURL(
            "invalid_domain",
            "domain entry must not include a scheme, path, port or credentials",
        )
    for character in text:
        if ord(character) < 128 and character not in _ALLOWED_ASCII_DOMAIN_CHARS:
            raise InvalidURL("invalid_domain", "domain entry has unsupported characters")

    if text == "" or text.startswith(".") or ".." in text:
        raise InvalidURL("invalid_domain", "domain entry has an empty label")
    if text.endswith("."):
        text = text[:-1]
    if text == "":
        raise InvalidURL("invalid_domain", "domain entry has an empty label")

    try:
        parsed = _ada_parse_url(f"http://{text}/")
    except (TypeError, ValueError):
        raise InvalidURL("invalid_domain", "domain entry could not be parsed") from None
    if not isinstance(parsed, dict):
        raise InvalidURL("invalid_domain", "parser returned an unexpected value")

    hostname = parsed.get("hostname")
    if not isinstance(hostname, str) or hostname == "":
        raise InvalidURL("invalid_domain", "domain entry has no hostname")
    if hostname.endswith("."):
        hostname = hostname[:-1]
    _validate_hostname(hostname, "invalid_domain")
    return hostname


def domain_covers(entry_domain: str, hostname: str) -> bool:
    """Return whether a domain entry covers a hostname on a label boundary.

    The entry covers itself and descendants such as ``shop.example.test``.
    It never covers a parent, a sibling, or a string suffix without a dot
    boundary such as ``notexample.test``.  A bracketed IPv6 literal cannot be
    covered by a domain entry and returns ``False``.
    """

    entry = normalize_domain(entry_domain)
    if not isinstance(hostname, str):
        raise InvalidURL("not_a_string", f"expected str, got {type(hostname).__name__}")
    if hostname.startswith("[") and hostname.endswith("]"):
        return False
    host = normalize_domain(hostname)
    return host == entry or host.endswith("." + entry)


def _normalize_tenant_suffixes(tenant_suffixes: Iterable[str] | str | None) -> tuple[str, ...]:
    if tenant_suffixes is None:
        return ()
    if isinstance(tenant_suffixes, str):
        candidates: tuple[object, ...] = (tenant_suffixes,)
    else:
        try:
            candidates = tuple(tenant_suffixes)
        except TypeError:
            raise InvalidURL(
                "invalid_tenant_suffix", "tenant_suffixes must be a string or an iterable"
            ) from None

    normalized: list[str] = []
    for candidate in candidates:
        if not isinstance(candidate, str):
            raise InvalidURL("invalid_tenant_suffix", "tenant suffix must be a string")
        normalized.append(normalize_domain(candidate))
    # dict preserves insertion order while removing duplicates.
    return tuple(dict.fromkeys(normalized))


def _tenant_group(hostname: str, suffixes: tuple[str, ...]) -> str | None:
    """Group a hostname under the pinned PSL, including private suffixes."""

    extractor = _PSL_EXTRACTOR if suffixes == () else _extractor_for(suffixes)
    result = extractor(hostname)
    group = result.top_domain_under_public_suffix
    if group != "":
        return group
    if result.suffix != "":
        # The hostname is itself a public or private suffix; there is no
        # registrable tenant beneath it.
        return None
    # No PSL entry exists (for example the reserved .test TLD).  Use the whole
    # normalized host as a deterministic, conservative group so distinct
    # hosts are never merged.
    return hostname


def _split_authority(authority: str) -> tuple[str, str | None]:
    """Split a URL authority into host text and an optional raw port."""

    if authority.startswith("["):
        end = authority.find("]")
        if end == -1:
            raise InvalidURL("invalid_host", "IPv6 literal is missing its closing bracket")
        host = authority[: end + 1]
        remainder = authority[end + 1 :]
        if remainder == "":
            return host, None
        if not remainder.startswith(":"):
            raise InvalidURL("invalid_host", "unexpected text after an IPv6 literal")
        return host, remainder[1:]
    if authority.count(":") > 1:
        raise InvalidURL("invalid_host", "IPv6 literals must be enclosed in brackets")
    if ":" in authority:
        host, _, port_text = authority.rpartition(":")
        return host, port_text
    return authority, None


def _validated_port(port_text: str | None) -> int | None:
    if port_text is None or port_text == "":
        # An empty port is allowed by the URL Standard and normalizes away.
        return None
    if _PORT_RE.fullmatch(port_text) is None:
        raise InvalidURL("invalid_port", "port must be an ASCII decimal number")
    # Strip leading zeros before converting so an oversized decimal string can
    # never reach int() as a very large value.
    digits = port_text.lstrip("0") or "0"
    if len(digits) > 5 or (len(digits) == 5 and digits > "65535"):
        raise InvalidURL("invalid_port", "port exceeds the 16-bit TCP range")
    return int(digits)


def _validate_ip_literal(hostname: str, host_type: int) -> None:
    try:
        if host_type == 1:
            ipaddress.IPv4Address(hostname)
        else:
            ipaddress.IPv6Address(hostname[1:-1])
    except ValueError:
        raise InvalidURL("invalid_host", "IP literal is malformed") from None


def parse_url(
    raw: str,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    tenant_suffixes: Iterable[str] | str | None = None,
) -> ParsedURL:
    """Parse one absolute HTTP(S) URL into normalized matching keys.

    ``max_bytes`` bounds the UTF-8 encoding of the input before any parsing.
    ``tenant_suffixes`` is an optional extension for reserved private suffixes
    used by fixtures; production callers normally omit it.
    """

    if not isinstance(raw, str):
        raise InvalidURL("not_a_string", f"expected str, got {type(raw).__name__}")
    if raw == "":
        raise InvalidURL("empty", "URL text is empty")
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")

    try:
        encoded = raw.encode("utf-8")
    except UnicodeEncodeError:
        raise InvalidURL("invalid_encoding", "URL text is not encodable as UTF-8") from None
    if len(encoded) > max_bytes:
        raise OversizeURL("oversize", f"URL is {len(encoded)} bytes; limit is {max_bytes}")

    if raw != raw.strip():
        raise InvalidURL(
            "leading_or_trailing_whitespace", "URL must not have surrounding whitespace"
        )
    if _CONTROL_RE.search(raw):
        raise InvalidURL("control_character", "URL contains a control character")
    if "\\" in raw:
        raise InvalidURL("backslash", "backslash is ambiguous in URLs and is not accepted")

    lowered = raw.lower()
    if lowered.startswith("//"):
        raise InvalidURL(
            "protocol_relative", "URL must include an explicit http:// or https:// scheme"
        )
    if not (lowered.startswith("http://") or lowered.startswith("https://")):
        scheme_match = _SCHEME_RE.match(lowered)
        if scheme_match is None:
            raise InvalidURL("missing_scheme", "expected an absolute http:// or https:// URL")
        scheme_name = scheme_match.group(1)
        if scheme_name in ("http", "https"):
            raise InvalidURL("malformed_scheme", "expected http:// or https:// with two slashes")
        after_colon = lowered[scheme_match.end() :]
        if "." in scheme_name or re.match(r"[0-9]+(?:[/?#]|$)", after_colon):
            # A bare host with a port, for example merchant.test:8443/pay.
            raise InvalidURL("missing_scheme", "expected an absolute http:// or https:// URL")
        raise UnsupportedURL("unsupported_scheme", f"scheme {scheme_name!r} is not supported")

    rest = raw.split("://", 1)[1]
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    if authority == "":
        raise InvalidURL("empty_host", "URL has an empty host")
    if "@" in authority:
        raise InvalidURL("credentials", "embedded credentials are not accepted")

    host_text, port_text = _split_authority(authority)
    if host_text == "":
        raise InvalidURL("empty_host", "URL has an empty host")
    declared_port = _validated_port(port_text)

    try:
        parsed = _ada_parse_url(raw)
    except (TypeError, ValueError):
        raise InvalidURL("invalid_url", "URL could not be parsed") from None
    if not isinstance(parsed, dict):
        raise InvalidURL("invalid_url", "parser returned an unexpected value")

    protocol = parsed.get("protocol")
    if protocol not in ("http:", "https:"):
        raise UnsupportedURL("unsupported_scheme", "only HTTP and HTTPS URLs are supported")

    username = parsed.get("username")
    password = parsed.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        raise InvalidURL("invalid_url", "parser omitted credential fields")
    if username != "" or password != "":
        raise InvalidURL("credentials", "embedded credentials are not accepted")

    hostname_raw = parsed.get("hostname")
    if not isinstance(hostname_raw, str) or hostname_raw == "":
        raise InvalidURL("missing_hostname", "parser returned no hostname")

    href = parsed.get("href")
    if not isinstance(href, str) or href == "":
        raise InvalidURL("invalid_url", "parser returned no serialized URL")

    port_raw = parsed.get("port")
    if not isinstance(port_raw, str):
        raise InvalidURL("invalid_url", "parser omitted the port field")
    port = int(port_raw) if port_raw != "" else None
    if declared_port is not None and port is not None and declared_port != port:
        raise InvalidURL("invalid_port", "port changed during normalization")

    host_type = parsed.get("host_type")
    # ada-url exposes an IntEnum here; accept an integer-like host type only.
    if isinstance(host_type, bool) or not isinstance(host_type, int):
        raise InvalidURL("invalid_host", "parser returned an unknown host type")
    host_type_value = int(host_type)
    if host_type_value not in (0, 1, 2):
        raise InvalidURL("invalid_host", "parser returned an unknown host type")
    is_ip_literal = host_type_value in (1, 2)

    if is_ip_literal:
        _validate_ip_literal(hostname_raw, host_type_value)
        hostname = hostname_raw
        tenant_group = None
    else:
        hostname = hostname_raw[:-1] if hostname_raw.endswith(".") else hostname_raw
        _validate_hostname(hostname, "invalid_host")
        suffixes = _normalize_tenant_suffixes(tenant_suffixes)
        tenant_group = _tenant_group(hostname, suffixes)

    return ParsedURL(
        input_url=raw,
        url=href,
        hostname=hostname,
        scheme=protocol[:-1],
        port=port,
        is_ip_literal=is_ip_literal,
        tenant_group=tenant_group,
    )
