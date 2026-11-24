"""W02 URL parsing, exact-key and domain-matching tests.

Every fixture is synthetic.  Hosts use RFC 6761/2606 reserved names
(``.test``/``.example``), documentation IP ranges, or a synthetic record on a
real private suffix (``github.io``) to exercise the PSL private section.  No
test resolves a name, opens a connection or visits a URL.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest
import tldextract

from threat_provider import urls as urls_module
from threat_provider.urls import (
    DEFAULT_MAX_BYTES,
    PSL_SNAPSHOT_VERSION,
    TLDEXTRACT_VERSION,
    InvalidURL,
    OversizeURL,
    UnsupportedURL,
    URLInputError,
    domain_covers,
    normalize_domain,
    parse_url,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PSL_FIXTURE = REPO_ROOT / "fixtures" / "psl" / "tenant_groups.json"


def load_psl_fixture() -> dict[str, Any]:
    with PSL_FIXTURE.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def test_exact_path_key_distinguishes_sibling_and_parent_paths() -> None:
    base = parse_url("https://merchant.test/pay")
    sibling = parse_url("https://merchant.test/refund")
    parent = parse_url("https://merchant.test/")

    assert base.url == "https://merchant.test/pay"
    assert sibling.url == "https://merchant.test/refund"
    assert parent.url == "https://merchant.test/"
    assert base.url != sibling.url
    assert base.url != parent.url
    assert base.hostname == sibling.hostname == parent.hostname == "merchant.test"


def test_exact_key_preserves_path_case_and_fragments() -> None:
    lower = parse_url("https://merchant.test/pay")
    upper = parse_url("https://merchant.test/Pay")
    fragment = parse_url("https://merchant.test/pay#step-2")
    other_fragment = parse_url("https://merchant.test/pay#step-3")

    assert lower.url == "https://merchant.test/pay"
    assert upper.url == "https://merchant.test/Pay"
    assert lower.url != upper.url
    assert fragment.url == "https://merchant.test/pay#step-2"
    assert fragment.url != lower.url
    assert fragment.url != other_fragment.url


def test_empty_path_serializes_to_the_root_path() -> None:
    assert parse_url("https://merchant.test").url == "https://merchant.test/"


def test_domain_covers_self_child_and_deeper_descendant() -> None:
    assert domain_covers("example.test", "example.test") is True
    assert domain_covers("Example.TEST.", "shop.example.test") is True
    assert domain_covers("example.test", "a.b.example.test") is True


def test_domain_covers_rejects_parent_sibling_and_bare_suffix() -> None:
    assert domain_covers("example.test", "test") is False
    assert domain_covers("example.test", "other.test") is False
    assert domain_covers("example.test", "notexample.test") is False
    assert domain_covers("shop.example.test", "example.test") is False
    assert domain_covers("example.test", "example.test.evil") is False


def test_terminal_dns_dot_and_idn_in_feed_domain_entries() -> None:
    assert normalize_domain("Example.TEST.") == "example.test"
    assert normalize_domain("b\u00fccher.example.") == "xn--bcher-kva.example"
    assert domain_covers("example.test.", "shop.example.test") is True
    assert domain_covers("b\u00fccher.example", "shop.xn--bcher-kva.example") is True


def test_url_hostname_drops_a_terminal_dns_dot() -> None:
    parsed = parse_url("https://merchant.test./pay")

    assert parsed.hostname == "merchant.test"
    # The exact key keeps the WHATWG serialization, dot included.
    assert parsed.url == "https://merchant.test./pay"


def test_legitimate_idn_serializes_to_ascii_punycode() -> None:
    parsed = parse_url("https://b\u00fccher.example/pay")

    assert parsed.hostname == "xn--bcher-kva.example"
    assert parsed.hostname.isascii()
    assert parsed.url == "https://xn--bcher-kva.example/pay"
    assert parsed.scheme == "https"


def test_duplicate_query_parameters_keep_their_order() -> None:
    first = parse_url("https://merchant.test/pay?a=1&b=2")
    second = parse_url("https://merchant.test/pay?b=2&a=1")
    duplicated = parse_url("https://merchant.test/pay?a=1&a=2")

    assert first.url == "https://merchant.test/pay?a=1&b=2"
    assert second.url == "https://merchant.test/pay?b=2&a=1"
    assert duplicated.url == "https://merchant.test/pay?a=1&a=2"
    assert len({first.url, second.url, duplicated.url}) == 3


def test_percent_encoding_distinctions_are_preserved() -> None:
    encoded = parse_url("https://merchant.test/pay?account=%41")
    literal = parse_url("https://merchant.test/pay?account=A")

    assert encoded.url == "https://merchant.test/pay?account=%41"
    assert literal.url == "https://merchant.test/pay?account=A"
    assert encoded.url != literal.url


@pytest.mark.parametrize(
    "raw",
    [
        "javascript:alert(1)",
        "data:text/html,hello",
        "file:///etc/passwd",
        "ftp://files.test/payload",
        "mailto:buyer@merchant.test",
    ],
)
def test_non_http_schemes_are_unsupported(raw: str) -> None:
    with pytest.raises(UnsupportedURL) as caught:
        parse_url(raw)
    assert caught.value.reason == "unsupported_scheme"


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ("//merchant.test/pay", "protocol_relative"),
        ("///merchant.test/pay", "protocol_relative"),
        ("merchant.test/pay", "missing_scheme"),
        ("merchant.test", "missing_scheme"),
        ("merchant.test:8443/pay", "missing_scheme"),
        ("localhost:8443/pay", "missing_scheme"),
        ("https:/merchant.test/pay", "malformed_scheme"),
        ("https:merchant.test/pay", "malformed_scheme"),
        ("https:///merchant.test/pay", "empty_host"),
        ("https://", "empty_host"),
        ("https://?next=pay", "empty_host"),
    ],
)
def test_bare_relative_and_malformed_inputs_are_rejected(raw: str, reason: str) -> None:
    with pytest.raises(InvalidURL) as caught:
        parse_url(raw)
    assert caught.value.reason == reason


@pytest.mark.parametrize(
    "raw",
    [
        "https://user:pass@merchant.test/pay",
        "https://user@merchant.test/pay",
        "https://@merchant.test/pay",
        "https://user%40name@merchant.test/pay",
    ],
)
def test_embedded_credentials_are_rejected(raw: str) -> None:
    with pytest.raises(InvalidURL) as caught:
        parse_url(raw)
    assert caught.value.reason == "credentials"


def test_at_sign_outside_the_authority_is_not_credentials() -> None:
    raw = "https://merchant.test/pay?email=buyer@merchant.test#@receipt"
    parsed = parse_url(raw)

    assert parsed.hostname == "merchant.test"
    assert parsed.url == raw


@pytest.mark.parametrize(
    "raw",
    [
        " https://merchant.test/pay",
        "https://merchant.test/pay ",
        "\thttps://merchant.test/pay",
        "https://merchant.test/pay\n",
    ],
)
def test_surrounding_whitespace_is_rejected(raw: str) -> None:
    with pytest.raises(InvalidURL) as caught:
        parse_url(raw)
    assert caught.value.reason == "leading_or_trailing_whitespace"


@pytest.mark.parametrize(
    "raw",
    [
        "https://merchant.test/pa\x00y",
        "https://merchant.test/pa\x1fy",
        "https://merchant.test/pa\x7fy",
        "https://merchant.test/pa\u0085y",
    ],
)
def test_interior_control_characters_are_rejected(raw: str) -> None:
    with pytest.raises(InvalidURL) as caught:
        parse_url(raw)
    assert caught.value.reason == "control_character"


@pytest.mark.parametrize(
    "raw",
    [
        "https://merchant.test\\pay",
        "https:\\\\merchant.test\\pay",
        "https://merchant.test/pay\\?a=1",
        "https://merchant.test\\@evil.test/pay",
    ],
)
def test_backslash_ambiguity_is_rejected(raw: str) -> None:
    with pytest.raises(InvalidURL) as caught:
        parse_url(raw)
    assert caught.value.reason == "backslash"


def test_utf8_byte_boundary_accepts_exactly_the_limit() -> None:
    prefix = "https://merchant.test/"
    raw = prefix + "a" * (DEFAULT_MAX_BYTES - len(prefix))

    assert len(raw.encode("utf-8")) == DEFAULT_MAX_BYTES
    assert parse_url(raw).url == raw


def test_utf8_byte_boundary_rejects_one_byte_over() -> None:
    prefix = "https://merchant.test/"
    raw = prefix + "a" * (DEFAULT_MAX_BYTES - len(prefix) + 1)

    assert len(raw.encode("utf-8")) == DEFAULT_MAX_BYTES + 1
    with pytest.raises(OversizeURL) as caught:
        parse_url(raw)
    assert caught.value.reason == "oversize"


def test_multibyte_url_over_the_byte_limit_is_rejected_before_parsing() -> None:
    prefix = "https://merchant.test/"
    raw = prefix + "\u00e9" * 2040

    assert len(raw) < DEFAULT_MAX_BYTES
    assert len(raw.encode("utf-8")) > DEFAULT_MAX_BYTES
    with pytest.raises(OversizeURL) as caught:
        parse_url(raw)
    assert caught.value.reason == "oversize"


def test_custom_byte_limit_is_inclusive() -> None:
    raw = "https://merchant.test/x"
    limit = len(raw.encode("utf-8"))

    assert parse_url(raw, max_bytes=limit).url == raw
    with pytest.raises(OversizeURL):
        parse_url(raw, max_bytes=limit - 1)


def test_ip_literals_parse_and_are_flagged() -> None:
    ipv4 = parse_url("https://127.0.0.1:8443/pay")
    assert ipv4.hostname == "127.0.0.1"
    assert ipv4.port == 8443
    assert ipv4.is_ip_literal is True
    assert ipv4.tenant_group is None

    ipv6 = parse_url("https://[2001:db8::1]/pay")
    assert ipv6.hostname == "[2001:db8::1]"
    assert ipv6.is_ip_literal is True
    assert ipv6.tenant_group is None

    domain = parse_url("https://merchant.test/pay")
    assert domain.is_ip_literal is False
    assert domain.tenant_group == "merchant.test"


def test_whatwg_ipv4_shorthand_is_canonicalized() -> None:
    parsed = parse_url("https://127.1/pay")

    assert parsed.hostname == "127.0.0.1"
    assert parsed.url == "https://127.0.0.1/pay"
    assert parsed.is_ip_literal is True


def test_default_ports_are_removed_from_the_key() -> None:
    assert parse_url("https://merchant.test:443/pay").url == "https://merchant.test/pay"
    assert parse_url("https://merchant.test:443/pay").port is None
    assert parse_url("http://merchant.test:80/pay").port is None
    assert parse_url("https://merchant.test:8443/pay").port == 8443
    assert parse_url("https://merchant.test:0008443/pay").port == 8443
    assert parse_url("https://merchant.test:/pay").url == "https://merchant.test/pay"


def test_two_tenants_on_one_private_suffix_are_grouped_distinctly() -> None:
    fixture = load_psl_fixture()
    suffixes = tuple(fixture["explicit_private_suffixes"])
    parsed = {
        case["url"]: parse_url(case["url"], tenant_suffixes=suffixes)
        for case in fixture["cases"]
    }

    tenant_a = parsed["https://tenant-a.tenants.test/pay"]
    tenant_b = parsed["https://tenant-b.tenants.test/pay"]
    tenant_a_www = parsed["https://www.tenant-a.tenants.test/pay"]

    assert tenant_a.tenant_group == "tenant-a.tenants.test"
    assert tenant_b.tenant_group == "tenant-b.tenants.test"
    assert tenant_a.tenant_group != tenant_b.tenant_group
    assert tenant_a_www.tenant_group == tenant_a.tenant_group
    for case in fixture["cases"]:
        assert parsed[case["url"]].tenant_group == case["tenant_group"]


def test_psl_fixture_pins_the_bundled_snapshot() -> None:
    fixture = load_psl_fixture()

    assert fixture["psl"]["version"] == TLDEXTRACT_VERSION == tldextract.__version__
    assert fixture["psl"]["snapshot_version"] == PSL_SNAPSHOT_VERSION
    assert fixture["psl"]["include_private_domains"] is True
    assert fixture["psl"]["network_access"] is False

    snapshot = Path(tldextract.__file__).parent / ".tld_set_snapshot"
    header = snapshot.read_text(encoding="utf-8").splitlines()[:10]
    assert any(PSL_SNAPSHOT_VERSION in line for line in header)


def test_unknown_psl_suffix_uses_the_whole_host_as_a_conservative_group() -> None:
    plain = parse_url("https://tenant-a.tenants.test/pay")
    nested = parse_url("https://www.tenant-a.tenants.test/pay")

    assert plain.tenant_group == "tenant-a.tenants.test"
    assert nested.tenant_group == "www.tenant-a.tenants.test"
    assert plain.tenant_group != nested.tenant_group

    assert parse_url("https://shop-a.github.io/pay").tenant_group == "shop-a.github.io"
    assert parse_url("https://shop-b.github.io/pay").tenant_group == "shop-b.github.io"


def test_tenant_grouping_never_attempts_network_access(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("URL parsing attempted network access")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket.socket, "connect_ex", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)

    # A fresh suffix tuple forces a new extractor, so the bundled snapshot is
    # loaded while sockets are blocked.
    extractor = urls_module._extractor_for(("reserved-tenant.test",))
    assert extractor.suffix_list_urls == ()
    assert extractor.include_psl_private_domains is True
    assert extractor._cache.enabled is False
    assert (
        extractor("shop.reserved-tenant.test").top_domain_under_public_suffix
        == "shop.reserved-tenant.test"
    )

    parsed = parse_url("https://shop-a.github.io/pay")
    assert parsed.tenant_group == "shop-a.github.io"


@pytest.mark.parametrize("value", [None, b"https://merchant.test/", 42, 4.2, True, [], {}])
def test_non_string_url_input_is_rejected_with_a_stable_reason(value: object) -> None:
    with pytest.raises(InvalidURL) as caught:
        parse_url(value)  # type: ignore[arg-type]
    assert caught.value.reason == "not_a_string"


def test_empty_url_is_rejected_with_a_stable_reason() -> None:
    with pytest.raises(InvalidURL) as caught:
        parse_url("")
    assert caught.value.reason == "empty"


def test_normalize_domain_rejects_non_strings_and_empty() -> None:
    with pytest.raises(InvalidURL) as caught:
        normalize_domain(None)  # type: ignore[arg-type]
    assert caught.value.reason == "not_a_string"

    with pytest.raises(InvalidURL) as caught:
        normalize_domain("")
    assert caught.value.reason == "empty_domain"


@pytest.mark.parametrize(
    "value",
    [
        "https://example.test",
        "example.test/pay",
        "example.test:8080",
        "a..example.test",
        ".example.test",
        "example.test..",
        "user@example.test",
        "exa mple.test",
        "example.test\\pay",
    ],
)
def test_normalize_domain_rejects_scheme_path_port_and_empty_labels(value: str) -> None:
    with pytest.raises(InvalidURL) as caught:
        normalize_domain(value)
    assert caught.value.reason != ""


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ("https://.example.test/", "invalid_host"),
        ("https://a..example.test/", "invalid_host"),
        ("https://example.test../", "invalid_host"),
        ("https://-bad.example/", "invalid_host"),
        ("https://bad-.example/", "invalid_host"),
        ("https://exa mple.test/", "invalid_url"),
        ("https://[2001:db8::1/", "invalid_host"),
        ("https://2001:db8::1/", "invalid_host"),
        ("https://[2001:db8::1]x/", "invalid_host"),
    ],
)
def test_malformed_hosts_are_rejected(raw: str, reason: str) -> None:
    with pytest.raises(InvalidURL) as caught:
        parse_url(raw)
    assert caught.value.reason == reason


@pytest.mark.parametrize(
    "raw",
    [
        "https://merchant.test:65536/pay",
        "https://merchant.test:999999/pay",
        "https://merchant.test:abc/pay",
        "https://merchant.test:-1/pay",
    ],
)
def test_impossible_ports_are_rejected(raw: str) -> None:
    with pytest.raises(InvalidURL) as caught:
        parse_url(raw)
    assert caught.value.reason == "invalid_port"


def test_error_types_share_the_documented_base_class() -> None:
    assert issubclass(URLInputError, ValueError)
    for error_type in (InvalidURL, UnsupportedURL, OversizeURL):
        assert issubclass(error_type, URLInputError)
    assert not issubclass(OversizeURL, InvalidURL)


def test_domain_covers_rejects_a_non_string_hostname_with_a_typed_error() -> None:
    with pytest.raises(InvalidURL) as caught:
        domain_covers("example.test", None)  # type: ignore[arg-type]
    assert caught.value.reason == "not_a_string"


def test_input_text_is_preserved_while_the_key_is_serialized() -> None:
    raw = "HTTPS://Merchant.Test/Pay?b=2&a=1#Step-2"
    parsed = parse_url(raw)

    assert parsed.input_url == raw
    assert parsed.url == "https://merchant.test/Pay?b=2&a=1#Step-2"
    assert parsed.hostname == "merchant.test"
    assert parsed.scheme == "https"
