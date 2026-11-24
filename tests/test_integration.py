"""W06 offline integration tests for the miner manifest and its verifier.

No test in this module uses the public network.  The end-to-end tests start a
small Uvicorn server on 127.0.0.1 and run the documented
``python -m tools.verify_manifest`` command against it.  Every request URL is
on a reserved ``.test`` domain and every response is synthetic.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
import uvicorn
import yaml
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

import tools.replay as replay_module
from threat_provider import policy as policy_module
from threat_provider import store as store_module
from threat_provider import urls as urls_module
from threat_provider.intents import IntentCapture, ResponseField, load_capture
from threat_provider.store import EntryInput, SourceUpdate, publish_generation
from tools.replay import ReplayError, buyer_action, main as replay_main, run_replay
from tools.sync_feeds import sync_from_fixtures
from tools.verify_manifest import (
    ENDPOINT_ALLOWED,
    TOP_LEVEL_ALLOWED,
    classify_value,
    describe_base,
    describe_no_evidence_base,
    load_fixtures,
    resolve_path,
    sanitize_request_value,
    validate_manifest_schema,
    validate_mapping_coverage,
    values_equal,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PRIMARY_MANIFEST = REPO_ROOT / "miners" / "url-reputation" / "miner.yaml"
BOOLEAN_MANIFEST = REPO_ROOT / "miners" / "url-reputation" / "miner.boolean-candidate.yaml"
RESPONSES_DIR = REPO_ROOT / "fixtures" / "protocol" / "responses"
PROTOCOL_DIR = REPO_ROOT / "fixtures" / "protocol"
WORKFLOWS_DIR = REPO_ROOT / "fixtures" / "workflows"
DEMO_FIXTURES_DIR = REPO_ROOT / "fixtures" / "feeds" / "demo"
DEMO_SNAPSHOT_ID = "snap-20261121T120000Z-01d6f6e9d9"
FIXTURE_CLOCK = "2026-11-21T12:00:00Z"


def _load_manifest(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _captures() -> dict[str, IntentCapture]:
    return {
        capture.intent_id: capture
        for capture in (load_capture(path) for path in sorted(PROTOCOL_DIR.glob("*.json")))
    }


def _fixtures() -> list[dict[str, Any]]:
    fixtures, issues, _ = load_fixtures(RESPONSES_DIR)
    assert issues == [], [issue.as_dict() for issue in issues]
    return fixtures


def _fixture_by_id(fixture_id: str) -> dict[str, Any]:
    return next(fixture for fixture in _fixtures() if fixture["fixture_id"] == fixture_id)


def _field(capture: IntentCapture, name: str) -> ResponseField:
    return next(field for field in capture.response_fields if field.name == name)


@pytest.fixture(scope="session")
def demo_state_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Publish the deterministic demo generation in a temporary state dir."""

    state_dir = tmp_path_factory.mktemp("demo-state")
    summary = sync_from_fixtures(DEMO_FIXTURES_DIR, state_dir)
    assert summary["snapshot_id"] == DEMO_SNAPSHOT_ID
    return state_dir


def _workflow_case(name: str) -> dict[str, Any]:
    return json.loads((WORKFLOWS_DIR / name).read_text(encoding="utf-8"))


def _write_case(tmp_path: Path, name: str, data: dict[str, Any]) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def _write_manifest(tmp_path: Path, name: str, data: dict[str, Any]) -> Path:
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


ENUM_MALICIOUS = _fixture_by_id("enum-malicious")
ENUM_MALICIOUS_URL = ENUM_MALICIOUS["request"]["url"]
ENUM_MALICIOUS_RESPONSE = dict(ENUM_MALICIOUS["response"])
BOOLEAN_FALSE_URL = _fixture_by_id("boolean-safe-false")["request"]["url"]
INCONCLUSIVE_URL = _fixture_by_id("boolean-inconclusive-409")["request"]["url"]
MODEL_ONLY_FIXTURE_IDS = {"enum-safe", "enum-suspicious", "boolean-safe-true"}


# ---------------------------------------------------------------------------
# Manifest schema and mapping coverage
# ---------------------------------------------------------------------------


def test_primary_manifest_passes_schema_and_mapping_coverage() -> None:
    data = _load_manifest(PRIMARY_MANIFEST)
    issues, warnings = validate_manifest_schema(data)

    assert issues == [], [issue.as_dict() for issue in issues]
    assert warnings == []
    assert validate_mapping_coverage(data, _captures()) == []


def test_boolean_manifest_passes_schema_and_mapping_coverage() -> None:
    data = _load_manifest(BOOLEAN_MANIFEST)
    issues, warnings = validate_manifest_schema(data)

    assert issues == [], [issue.as_dict() for issue in issues]
    assert warnings == []
    assert validate_mapping_coverage(data, _captures()) == []


@pytest.mark.parametrize(
    ("mutate", "expected_path"),
    [
        (lambda data: data.update({"custom_field": "x"}), "custom_field"),
        (lambda data: data.update({"slug": 42}), "slug"),
        (lambda data: data.update({"slug": "Telegraph_URL"}), "slug"),
        (lambda data: data.pop("slug"), "slug"),
        (lambda data: data["endpoints"][0].pop("description"), "endpoints.0.description"),
        (
            lambda data: data["endpoints"][0].update({"intents": ["URL_SCAN_VERDICT"]}),
            "endpoints.0.intents.0",
        ),
        (
            lambda data: data["intent_mapping"]["URL_SAFE_GENERAL"].update(
                {"endpoint": "/v1/missing"}
            ),
            "intent_mapping.URL_SAFE_GENERAL.endpoint",
        ),
        (
            lambda data: data["intent_mapping"]["URL_SAFE_GENERAL"]["output"][
                "verdict"
            ].update({"path": ""}),
            "intent_mapping.URL_SAFE_GENERAL.output.verdict.path",
        ),
        (
            lambda data: data["endpoints"][0].update({"input_schema": {}}),
            "endpoints.0.input_schema",
        ),
        (
            lambda data: data["endpoints"][0]["params"]["body"]["required"][0].update(
                {"type": "str"}
            ),
            "endpoints.0.params.body.required.0.type",
        ),
        (lambda data: data.pop("base_url"), "base_url"),
        (lambda data: data.update({"base_url": "ftp://127.0.0.1:8000"}), "base_url"),
        (lambda data: data.update({"id": "7310061"}), "id"),
        (lambda data: data.update({"version": 1}), "version"),
    ],
)
def test_schema_mutations_report_specific_paths(
    mutate: Any, expected_path: str
) -> None:
    data = _load_manifest(PRIMARY_MANIFEST)
    mutate(data)

    issues, _ = validate_manifest_schema(data)
    paths = {issue.path for issue in issues}

    assert expected_path in paths, [issue.as_dict() for issue in issues]


def test_manifest_has_no_custom_fields_and_maps_every_captured_field() -> None:
    captures = _captures()
    for manifest_path in (PRIMARY_MANIFEST, BOOLEAN_MANIFEST):
        data = _load_manifest(manifest_path)
        assert set(data) <= TOP_LEVEL_ALLOWED
        for endpoint in data["endpoints"]:
            assert set(endpoint) <= ENDPOINT_ALLOWED
        assert "type" not in data["semantics"]["signal_mapping"]

        assert validate_mapping_coverage(data, captures) == []
        for intent, entry in data["intent_mapping"].items():
            captured = {field.name for field in captures[intent].response_fields}
            assert set(entry["output"]) == captured


def test_upmapped_captured_field_is_reported() -> None:
    data = _load_manifest(PRIMARY_MANIFEST)
    del data["intent_mapping"]["URL_SAFE_GENERAL"]["output"]["summary"]

    issues = validate_mapping_coverage(data, _captures())

    assert any(
        issue.path == "intent_mapping.URL_SAFE_GENERAL.output"
        and "summary" in issue.message
        for issue in issues
    ), [issue.as_dict() for issue in issues]


def test_custom_mapped_output_field_is_reported() -> None:
    data = _load_manifest(PRIMARY_MANIFEST)
    data["intent_mapping"]["URL_SAFE_GENERAL"]["output"]["custom"] = {"path": "custom"}

    issues = validate_mapping_coverage(data, _captures())

    assert any(
        issue.path == "intent_mapping.URL_SAFE_GENERAL.output.custom"
        for issue in issues
    ), [issue.as_dict() for issue in issues]


def test_signal_mapping_must_reference_a_mapped_field() -> None:
    data = _load_manifest(PRIMARY_MANIFEST)
    data["semantics"]["signal_mapping"]["label_field"] = "verdictt"

    issues = validate_mapping_coverage(data, _captures())

    assert any(
        issue.path == "semantics.signal_mapping.label_field" for issue in issues
    ), [issue.as_dict() for issue in issues]


# ---------------------------------------------------------------------------
# Path resolution and captured type/enum/range checks
# ---------------------------------------------------------------------------


def test_resolve_path_distinguishes_missing_null_and_present() -> None:
    assert resolve_path({}, "a").status == "missing"
    assert resolve_path({"a": None}, "a").status == "null"
    assert resolve_path({"a": None}, "a.b").status == "null"
    assert resolve_path({"a": {"b": [10]}}, "a.b.0").status == "present"
    assert resolve_path({"a": {"b": [10]}}, "a.b.0").value == 10
    assert resolve_path({"a": {"b": [10]}}, "a.b.1").status == "missing"
    assert resolve_path({"a": {"b": [10]}}, "a.b.x").status == "missing"
    assert resolve_path({"a": 1}, "a.b").status == "missing"


def test_false_boolean_and_zero_detections_are_valid_values() -> None:
    captures = _captures()
    safe = _field(captures["URL_SCAN_VERDICT"], "safe")
    detections = _field(captures["URL_SAFE_GENERAL"], "detections")
    verdict = _field(captures["URL_SAFE_GENERAL"], "verdict")

    assert classify_value(False, safe)[0] == "pass"
    assert classify_value(True, safe)[0] == "pass"
    assert classify_value("true", safe)[0] == "wrong_type"
    assert classify_value(0, detections)[0] == "pass"
    assert classify_value("1", detections)[0] == "wrong_type"
    assert classify_value(-1, detections)[0] == "out_of_range"
    assert classify_value(1001, detections)[0] == "out_of_range"
    assert classify_value("safe", verdict)[0] == "out_of_enum"
    assert classify_value("Suspicious", verdict)[0] == "pass"

    assert values_equal(False, False)
    assert not values_equal(False, 0)
    assert not values_equal(0, False)
    assert values_equal(0, 0)
    assert not values_equal(0, 1)


def test_fixtures_are_synthetic_and_success_shapes_are_exact() -> None:
    fixtures = _fixtures()
    fixture_ids = {fixture["fixture_id"] for fixture in fixtures}
    assert {
        "enum-safe",
        "enum-suspicious",
        "enum-malicious",
        "enum-unknown",
        "boolean-safe-true",
        "boolean-safe-false",
        "enum-invalid-422",
        "boolean-invalid-422",
        "boolean-inconclusive-409",
        "enum-no-evidence-503",
        "boolean-no-evidence-503",
    } <= fixture_ids

    for fixture in fixtures:
        assert "synthetic" in fixture["note"].lower()
        request_url = fixture["request"].get("url")
        if isinstance(request_url, str) and request_url.startswith(("http://", "https://")):
            host = urlsplit(request_url).hostname or ""
            assert host == "test" or host.endswith(".test")
        if fixture["expected_http_status"] != 200:
            assert "no fabricated" in fixture["note"].lower()

    model_only = {
        fixture["fixture_id"]
        for fixture in fixtures
        if fixture.get("requires") == "model_injection"
    }
    assert model_only == MODEL_ONLY_FIXTURE_IDS
    for fixture in fixtures:
        if fixture["fixture_id"] in MODEL_ONLY_FIXTURE_IDS:
            assert fixture["expected_http_status"] == 200
            assert "model_not_injected" in fixture["note"]
        else:
            assert "requires" not in fixture
    assert ENUM_MALICIOUS_URL == "https://checkout.test/a"
    assert ENUM_MALICIOUS["response"]["url"] == "https://checkout.test/a"

    enum_success = [
        fixture
        for fixture in fixtures
        if fixture["intent"] == "URL_SAFE_GENERAL" and fixture["expected_http_status"] == 200
    ]
    assert len(enum_success) == 4
    for fixture in enum_success:
        assert set(fixture["response"]) == {"url", "verdict", "detections", "summary"}
        assert type(fixture["response"]["detections"]) is int
    assert {fixture["response"]["verdict"] for fixture in enum_success} == {
        "Safe",
        "Suspicious",
        "Malicious",
        "Unknown",
    }
    assert any(fixture["response"]["detections"] == 0 for fixture in enum_success)

    boolean_success = [
        fixture
        for fixture in fixtures
        if fixture["intent"] == "URL_SCAN_VERDICT" and fixture["expected_http_status"] == 200
    ]
    assert len(boolean_success) == 2
    for fixture in boolean_success:
        assert set(fixture["response"]) == {"safe"}
        assert type(fixture["response"]["safe"]) is bool
    assert {fixture["response"]["safe"] for fixture in boolean_success} == {True, False}


def test_sanitizer_keeps_reserved_test_urls_and_redacts_others() -> None:
    assert (
        sanitize_request_value("https://merchant.test/pay")
        == "https://merchant.test/pay"
    )
    assert sanitize_request_value("https://real-merchant.example/pay") == (
        "<redacted-non-test-url>"
    )
    assert sanitize_request_value("merchant.test/no-scheme") == "merchant.test/no-scheme"
    assert sanitize_request_value("secret-bearing-value") == "<redacted-non-test-input>"


def test_public_base_is_not_reported_as_verified() -> None:
    public = describe_base("https://provider.test", "https://provider.test")
    assert public["loopback"] is False
    assert public["node_reachable"] is None
    assert public["public_base_verified"] is False

    local = describe_base("https://provider.test", "http://127.0.0.1:8000")
    assert local["overridden"] is True
    assert local["loopback"] is True
    assert local["local_test_facility"] is True
    assert local["node_reachable"] is False
    assert local["public_base_verified"] is False
    assert "local test facility" in local["note"]

    credentialed = describe_base(
        "https://user:secret@provider.test", "https://user:secret@provider.test"
    )
    assert credentialed["invalid"] is True
    assert "credentials" in credentialed["note"]


def test_no_evidence_base_is_explicit_and_never_the_manifest_base() -> None:
    local = describe_no_evidence_base("http://127.0.0.1:8013")
    assert local["invalid"] is False
    assert local["loopback"] is True
    assert local["purpose"] == "HTTP 503 no-evidence branch only"
    assert "manifest base is not modified" in local["note"]

    invalid = describe_no_evidence_base("ftp://127.0.0.1:8013")
    assert invalid["invalid"] is True

    credentialed = describe_no_evidence_base("http://user:secret@127.0.0.1:8013")
    assert credentialed["invalid"] is True
    assert "credentials" in credentialed["note"]


# ---------------------------------------------------------------------------
# In-process Uvicorn fixture server
# ---------------------------------------------------------------------------


def _fixture_table() -> dict[tuple[str, str], tuple[int, dict[str, Any]]]:
    table: dict[tuple[str, str], tuple[int, dict[str, Any]]] = {}
    for fixture in _fixtures():
        request_url = fixture["request"].get("url")
        if isinstance(request_url, str):
            table[(fixture["endpoint"], request_url)] = (
                fixture["expected_http_status"],
                dict(fixture["response"]),
            )
    return table


def create_fake_app(
    overrides: dict[tuple[str, str], tuple[int, dict[str, Any]]] | None = None,
    alias_routes: dict[str, str] | None = None,
) -> FastAPI:
    """A small local app implementing the two documented JSON routes.

    ``alias_routes`` maps a deliberately different upstream path to a real
    fixture route, so tests can prove the verifier calls
    ``endpoints[].external_path`` rather than ``endpoints[].path``.
    """

    table = _fixture_table()
    if overrides:
        table.update(overrides)
    app = FastAPI()

    def respond(endpoint: str, body: Any) -> JSONResponse:
        if not isinstance(body, dict) or not isinstance(body.get("url"), str):
            return JSONResponse(
                status_code=422,
                content={"error": {"code": "invalid_url", "message": "url is required"}},
            )
        key = (endpoint, body["url"])
        if key not in table:
            return JSONResponse(
                status_code=500,
                content={"error": {"code": "unscripted_request"}},
            )
        status, payload = table[key]
        return JSONResponse(status_code=status, content=payload)

    @app.post("/v1/url-reputation")
    async def url_reputation(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001 - malformed JSON is a 422 request
            body = None
        return respond("/v1/url-reputation", body)

    @app.post("/v1/url-verdict")
    async def url_verdict(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001 - malformed JSON is a 422 request
            body = None
        return respond("/v1/url-verdict", body)

    for alias, target in (alias_routes or {}).items():

        def make_handler(target_endpoint: str):
            async def handler(request: Request) -> JSONResponse:
                try:
                    body = await request.json()
                except Exception:  # noqa: BLE001 - malformed JSON is a 422 request
                    body = None
                return respond(target_endpoint, body)

            return handler

        app.add_api_route(alias, make_handler(target), methods=["POST"])

    return app


def create_no_evidence_app(
    *,
    fabricated: dict[str, Any] | None = None,
    status_code: int = 503,
    alias_routes: tuple[str, ...] = (),
) -> FastAPI:
    """A separate in-process server with no readable evidence generation."""

    app = FastAPI()
    payload = fabricated or {
        "error": "service_unavailable",
        "reason_codes": ["no_generation"],
    }

    def unavailable() -> JSONResponse:
        return JSONResponse(status_code=status_code, content=payload)

    @app.post("/v1/url-reputation")
    async def url_reputation() -> JSONResponse:
        return unavailable()

    @app.post("/v1/url-verdict")
    async def url_verdict() -> JSONResponse:
        return unavailable()

    for alias in alias_routes:

        def make_handler():
            async def handler() -> JSONResponse:
                return unavailable()

            return handler

        app.add_api_route(alias, make_handler(), methods=["POST"])

    return app


@contextlib.contextmanager
def _run_server(app: FastAPI) -> Iterator[str]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="error",
        access_log=False,
        lifespan="off",
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        if not thread.is_alive():
            break
        time.sleep(0.01)
    if not server.started:
        server.should_exit = True
        thread.join(timeout=5)
        raise RuntimeError("uvicorn test server did not start")
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        assert not thread.is_alive()


def _run_verifier(
    manifest: Path,
    base_url: str,
    out_path: Path,
    fixtures_dir: Path | None = None,
    no_evidence_base_url: str | None = None,
    include_model_only: bool = False,
) -> subprocess.CompletedProcess[str]:
    try:
        manifest_arg = str(manifest.relative_to(REPO_ROOT))
    except ValueError:
        manifest_arg = str(manifest)
    args = [
        sys.executable,
        "-m",
        "tools.verify_manifest",
        "--manifest",
        manifest_arg,
        "--base-url",
        base_url,
        "--out",
        str(out_path),
    ]
    if fixtures_dir is not None:
        args.extend(["--fixtures-dir", str(fixtures_dir)])
    if no_evidence_base_url is not None:
        args.extend(["--no-evidence-base-url", no_evidence_base_url])
    if include_model_only:
        args.append("--include-model-only")
    return subprocess.run(
        args,
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
        timeout=90,
    )


def _read_result(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _check_by_id(result: dict[str, Any], fixture_id: str) -> dict[str, Any]:
    return next(
        check for check in result["checks"] if check["fixture_id"] == fixture_id
    )


def _field_check(check: dict[str, Any], field_name: str) -> dict[str, Any]:
    return next(field for field in check["fields"] if field["field"] == field_name)


# ---------------------------------------------------------------------------
# End-to-end verifier runs
# ---------------------------------------------------------------------------


def test_enum_baseline_flow_passes_and_skips_model_only(tmp_path: Path) -> None:
    with _run_server(create_fake_app()) as base_url:
        with _run_server(create_no_evidence_app()) as no_evidence_url:
            out_path = tmp_path / "enum-result.json"
            process = _run_verifier(
                PRIMARY_MANIFEST,
                base_url,
                out_path,
                no_evidence_base_url=no_evidence_url,
            )

            assert process.returncode == 0, process.stdout + process.stderr
            result = _read_result(out_path)
            expected_digest = hashlib.sha256(PRIMARY_MANIFEST.read_bytes()).hexdigest()

            assert result["schema"]["status"] == "pass"
            assert result["profile"]["name"] == "baseline"
            assert result["profile"]["model_injection"] == "not_injected"
            assert result["summary"]["status"] == "baseline_pass"
            assert result["summary"]["exit_code"] == 0
            assert result["summary"]["success_checks"] == {
                "passed": 2,
                "failed": 0,
                "incomplete": 0,
                "model_skipped": 2,
            }
            assert result["summary"]["model_injection"]["status"] == "not_exercised"
            assert set(result["summary"]["model_injection"]["fixtures"]) == {
                "enum-safe",
                "enum-suspicious",
            }
            assert result["manifest"]["sha256"] == expected_digest
            assert expected_digest in process.stdout
            assert "manifest_sha256:" in process.stdout
            assert "baseline_pass" in process.stdout
            assert "model_not_injected" in process.stdout

            malicious = _check_by_id(result, "enum-malicious")
            unknown = _check_by_id(result, "enum-unknown")
            assert malicious["status"] == "pass"
            assert unknown["status"] == "pass"
            assert _field_check(malicious, "verdict")["actual"] == "Malicious"
            assert _field_check(malicious, "detections")["actual"] == 1
            assert _field_check(malicious, "url")["actual"] == "https://checkout.test/a"
            assert _field_check(unknown, "verdict")["actual"] == "Unknown"
            assert _field_check(unknown, "detections")["actual"] == 0

            for fixture_id in ("enum-safe", "enum-suspicious"):
                skipped = _check_by_id(result, fixture_id)
                assert skipped["status"] == "not_exercised"
                assert skipped["skip_reason"] == "model_not_injected"
                assert skipped["actual_http_status"] is None
                assert skipped["fields"] == []

            assert result["branches"]["422"]["status"] == "pass"
            assert result["branches"]["409"]["status"] == "not_applicable"
            assert result["branches"]["503"]["status"] == "pass"
            assert result["branches"]["503"]["base_url"] == no_evidence_url

            assert result["base_url"]["declared"] == "http://127.0.0.1:8000"
            assert result["base_url"]["effective"] == base_url
            assert result["base_url"]["overridden"] is True
            assert result["base_url"]["loopback"] is True
            assert result["base_url"]["local_test_facility"] is True
            assert result["base_url"]["node_reachable"] is False
            assert result["base_url"]["public_base_verified"] is False


def test_boolean_baseline_flow_passes_false_and_skips_true(tmp_path: Path) -> None:
    with _run_server(create_fake_app()) as base_url:
        with _run_server(create_no_evidence_app()) as no_evidence_url:
            out_path = tmp_path / "boolean-result.json"
            process = _run_verifier(
                BOOLEAN_MANIFEST,
                base_url,
                out_path,
                no_evidence_base_url=no_evidence_url,
            )

            assert process.returncode == 0, process.stdout + process.stderr
            result = _read_result(out_path)

            assert result["summary"]["status"] == "baseline_pass"
            assert result["summary"]["success_checks"] == {
                "passed": 1,
                "failed": 0,
                "incomplete": 0,
                "model_skipped": 1,
            }
            false_check = _check_by_id(result, "boolean-safe-false")
            true_check = _check_by_id(result, "boolean-safe-true")
            assert false_check["status"] == "pass"
            assert _field_check(false_check, "safe")["actual"] is False
            assert _field_check(false_check, "safe")["status"] == "pass"
            assert true_check["status"] == "not_exercised"
            assert true_check["skip_reason"] == "model_not_injected"

            for branch in ("422", "409", "503"):
                assert result["branches"][branch]["status"] == "pass"
            for check in result["branches"]["409"]["checks"]:
                assert check["fixture_id"] == "boolean-inconclusive-409"
                assert check["detail"].startswith("expected failure status")


def test_full_profile_exercises_model_only_fixtures(tmp_path: Path) -> None:
    with _run_server(create_fake_app()) as base_url:
        with _run_server(create_no_evidence_app()) as no_evidence_url:
            enum_out = tmp_path / "enum-full.json"
            enum_process = _run_verifier(
                PRIMARY_MANIFEST,
                base_url,
                enum_out,
                no_evidence_base_url=no_evidence_url,
                include_model_only=True,
            )
            assert enum_process.returncode == 0, enum_process.stdout + enum_process.stderr
            enum_result = _read_result(enum_out)
            assert enum_result["profile"]["name"] == "full"
            assert enum_result["profile"]["model_injection"] == "requested"
            assert enum_result["summary"]["status"] == "pass"
            assert enum_result["summary"]["success_checks"]["model_skipped"] == 0
            assert enum_result["summary"]["model_injection"]["status"] == "exercised"
            for fixture_id in ("enum-safe", "enum-suspicious"):
                assert _check_by_id(enum_result, fixture_id)["status"] == "pass"

            boolean_out = tmp_path / "boolean-full.json"
            boolean_process = _run_verifier(
                BOOLEAN_MANIFEST,
                base_url,
                boolean_out,
                no_evidence_base_url=no_evidence_url,
                include_model_only=True,
            )
            assert boolean_process.returncode == 0, (
                boolean_process.stdout + boolean_process.stderr
            )
            boolean_result = _read_result(boolean_out)
            assert boolean_result["summary"]["status"] == "pass"
            assert _check_by_id(boolean_result, "boolean-safe-true")["status"] == "pass"


def test_no_evidence_branch_requires_an_explicit_base(tmp_path: Path) -> None:
    with _run_server(create_fake_app()) as base_url:
        out_path = tmp_path / "no-empty-base.json"
        process = _run_verifier(PRIMARY_MANIFEST, base_url, out_path)

        assert process.returncode == 2, process.stdout + process.stderr
        result = _read_result(out_path)
        assert result["summary"]["status"] == "incomplete"
        assert result["branches"]["422"]["status"] == "pass"
        assert result["branches"]["503"]["status"] == "not_exercised"
        assert "--no-evidence-base-url" in result["branches"]["503"]["detail"]
        assert result["branches"]["503"]["checks"] == []
        assert any(
            "--no-evidence-base-url" in reason
            for reason in result["summary"]["incomplete_reasons"]
        )


def test_no_evidence_branch_rejects_fabricated_success(tmp_path: Path) -> None:
    with _run_server(create_fake_app()) as base_url:
        with _run_server(
            create_no_evidence_app(fabricated={"safe": True})
        ) as no_evidence_url:
            out_path = tmp_path / "fabricated-no-evidence.json"
            process = _run_verifier(
                BOOLEAN_MANIFEST,
                base_url,
                out_path,
                no_evidence_base_url=no_evidence_url,
            )

            assert process.returncode == 1, process.stdout + process.stderr
            result = _read_result(out_path)
            branch = result["branches"]["503"]
            assert branch["status"] == "fail"
            check = branch["checks"][0]
            assert check["status"] == "fail"
            assert check["fabricated_fields"] == ["safe"]
            assert "fabricated" in check["detail"]


def test_invalid_no_evidence_base_fails_before_any_branch(tmp_path: Path) -> None:
    with _run_server(create_fake_app()) as base_url:
        out_path = tmp_path / "invalid-empty-base.json"
        process = _run_verifier(
            PRIMARY_MANIFEST,
            base_url,
            out_path,
            no_evidence_base_url="ftp://127.0.0.1:8013",
        )

        assert process.returncode == 1, process.stdout + process.stderr
        result = _read_result(out_path)
        assert result["summary"]["status"] == "fail"
        assert result["no_evidence_base_url"]["invalid"] is True


@pytest.mark.parametrize(
    ("payload", "expected_field", "expected_field_status"),
    [
        (
            {**ENUM_MALICIOUS_RESPONSE, "detections": "1"},
            "detections",
            "wrong_type",
        ),
        (
            {**ENUM_MALICIOUS_RESPONSE, "verdict": "safe"},
            "verdict",
            "out_of_enum",
        ),
        (
            {**ENUM_MALICIOUS_RESPONSE, "verdict": "Safe"},
            "verdict",
            "value_mismatch",
        ),
        (
            {
                key: value
                for key, value in ENUM_MALICIOUS_RESPONSE.items()
                if key != "verdict"
            },
            "verdict",
            "missing",
        ),
        (
            {**ENUM_MALICIOUS_RESPONSE, "verdict": None},
            "verdict",
            "null",
        ),
        (
            {**ENUM_MALICIOUS_RESPONSE, "detections": 1001},
            "detections",
            "out_of_range",
        ),
    ],
)
def test_mutated_enum_response_fails(
    tmp_path: Path,
    payload: dict[str, Any],
    expected_field: str,
    expected_field_status: str,
) -> None:
    overrides = {("/v1/url-reputation", ENUM_MALICIOUS_URL): (200, payload)}
    with _run_server(create_fake_app(overrides)) as base_url:
        out_path = tmp_path / "mutated-enum.json"
        process = _run_verifier(PRIMARY_MANIFEST, base_url, out_path)

        assert process.returncode == 1, process.stdout + process.stderr
        result = _read_result(out_path)
        assert result["summary"]["status"] == "fail"
        check = _check_by_id(result, "enum-malicious")
        assert check["status"] == "fail"
        field_check = _field_check(check, expected_field)
        assert field_check["status"] == expected_field_status, field_check


def test_mutated_boolean_type_fails(tmp_path: Path) -> None:
    overrides = {("/v1/url-verdict", BOOLEAN_FALSE_URL): (200, {"safe": "false"})}
    with _run_server(create_fake_app(overrides)) as base_url:
        out_path = tmp_path / "mutated-boolean.json"
        process = _run_verifier(BOOLEAN_MANIFEST, base_url, out_path)

        assert process.returncode == 1, process.stdout + process.stderr
        result = _read_result(out_path)
        check = _check_by_id(result, "boolean-safe-false")
        field_check = _field_check(check, "safe")
        assert field_check["status"] == "wrong_type", field_check


def test_expected_failure_with_fabricated_boolean_fails(tmp_path: Path) -> None:
    overrides = {("/v1/url-verdict", INCONCLUSIVE_URL): (200, {"safe": True})}
    with _run_server(create_fake_app(overrides)) as base_url:
        with _run_server(create_no_evidence_app()) as no_evidence_url:
            out_path = tmp_path / "fabricated-boolean.json"
            process = _run_verifier(
                BOOLEAN_MANIFEST,
                base_url,
                out_path,
                no_evidence_base_url=no_evidence_url,
            )

            assert process.returncode == 1, process.stdout + process.stderr
            result = _read_result(out_path)
            branch = result["branches"]["409"]
            assert branch["status"] == "fail"
            fabricated = branch["checks"][0]
            assert fabricated["status"] == "fail"
            assert "fabricated" in fabricated["detail"]
            assert fabricated["fabricated_fields"] == ["safe"]


def test_missing_branch_fixture_is_not_exercised(tmp_path: Path) -> None:
    fixtures_dir = tmp_path / "responses"
    shutil.copytree(RESPONSES_DIR, fixtures_dir)
    for path in fixtures_dir.rglob("*422*.json"):
        path.unlink()

    with _run_server(create_fake_app()) as base_url:
        with _run_server(create_no_evidence_app()) as no_evidence_url:
            out_path = tmp_path / "missing-branch.json"
            process = _run_verifier(
                PRIMARY_MANIFEST,
                base_url,
                out_path,
                fixtures_dir=fixtures_dir,
                no_evidence_base_url=no_evidence_url,
            )

            assert process.returncode == 2, process.stdout + process.stderr
            result = _read_result(out_path)
            assert result["summary"]["status"] == "incomplete"
            assert result["summary"]["exit_code"] == 2
            assert result["branches"]["422"]["status"] == "not_exercised"
            assert any(
                "422" in reason for reason in result["summary"]["incomplete_reasons"]
            )


def test_manifest_digest_is_stable_and_matches_file_bytes(tmp_path: Path) -> None:
    expected_digest = hashlib.sha256(PRIMARY_MANIFEST.read_bytes()).hexdigest()
    observed: list[str] = []

    with _run_server(create_fake_app()) as base_url:
        with _run_server(create_no_evidence_app()) as no_evidence_url:
            for name in ("first.json", "second.json"):
                out_path = tmp_path / name
                process = _run_verifier(
                    PRIMARY_MANIFEST,
                    base_url,
                    out_path,
                    no_evidence_base_url=no_evidence_url,
                )
                assert process.returncode == 0, process.stdout + process.stderr
                assert _read_result(out_path)["summary"]["status"] == "baseline_pass"
                observed.append(_read_result(out_path)["manifest"]["sha256"])

    assert observed[0] == observed[1] == expected_digest
    assert len(expected_digest) == 64
    assert expected_digest == expected_digest.lower()


def test_absent_routes_are_incomplete_not_pass(tmp_path: Path) -> None:
    """A 404 means the route was absent, not that a favorable verdict passed."""

    with _run_server(FastAPI()) as base_url:
        out_path = tmp_path / "absent-routes.json"
        process = _run_verifier(PRIMARY_MANIFEST, base_url, out_path)

        assert process.returncode == 2, process.stdout + process.stderr
        result = _read_result(out_path)
        assert result["summary"]["status"] == "incomplete"
        assert result["summary"]["exit_code"] == 2
        assert result["checks"]
        assert all(check["status"] == "not_exercised" for check in result["checks"])
        assert result["branches"]["422"]["status"] == "not_exercised"
        assert result["branches"]["503"]["status"] == "not_exercised"


def test_unknown_enum_value_fixture_runs_against_local_server(tmp_path: Path) -> None:
    """The Unknown enum is a successful 200 response, not a service outage."""

    with _run_server(create_fake_app()) as base_url:
        with _run_server(create_no_evidence_app()) as no_evidence_url:
            out_path = tmp_path / "unknown.json"
            process = _run_verifier(
                PRIMARY_MANIFEST,
                base_url,
                out_path,
                no_evidence_base_url=no_evidence_url,
            )

            assert process.returncode == 0, process.stdout + process.stderr
            result = _read_result(out_path)
            assert result["summary"]["status"] == "baseline_pass"
            unknown = _check_by_id(result, "enum-unknown")
            assert unknown["status"] == "pass"
            assert _field_check(unknown, "verdict")["actual"] == "Unknown"
            assert _field_check(unknown, "detections")["actual"] == 0


def test_verifier_calls_declared_external_path_not_logical_path(
    tmp_path: Path,
) -> None:
    """A served external_path that differs from path must be the call target."""

    data = _load_manifest(PRIMARY_MANIFEST)
    data["endpoints"][0]["external_path"] = "/v1/url-reputation-external"
    manifest = _write_manifest(tmp_path, "external-path.yaml", data)
    alias = {"/v1/url-reputation-external": "/v1/url-reputation"}

    with _run_server(create_fake_app(alias_routes=alias)) as base_url:
        with _run_server(
            create_no_evidence_app(alias_routes=("/v1/url-reputation-external",))
        ) as no_evidence_url:
            out_path = tmp_path / "external-path.json"
            process = _run_verifier(
                manifest,
                base_url,
                out_path,
                no_evidence_base_url=no_evidence_url,
            )

            assert process.returncode == 0, process.stdout + process.stderr
            result = _read_result(out_path)
            assert result["summary"]["status"] == "baseline_pass"
            malicious = _check_by_id(result, "enum-malicious")
            assert malicious["status"] == "pass"
            assert malicious["endpoint"] == "/v1/url-reputation"
            assert malicious["external_endpoint"] == "/v1/url-reputation-external"
            assert malicious["method"] == "POST"
            assert _field_check(malicious, "verdict")["actual"] == "Malicious"
            assert result["branches"]["422"]["checks"][0]["external_endpoint"] == (
                "/v1/url-reputation-external"
            )


def test_verifier_absent_external_path_is_not_a_pass(tmp_path: Path) -> None:
    """The old defect: a wrong external_path must never yield baseline_pass."""

    data = _load_manifest(PRIMARY_MANIFEST)
    data["endpoints"][0]["external_path"] = "/v1/absent-route"
    manifest = _write_manifest(tmp_path, "absent-external.yaml", data)

    with _run_server(create_fake_app()) as base_url:
        out_path = tmp_path / "absent-external.json"
        process = _run_verifier(manifest, base_url, out_path)

        assert process.returncode == 1, process.stdout + process.stderr
        result = _read_result(out_path)
        assert result["summary"]["status"] == "fail"
        assert result["checks"]
        assert all(check["status"] != "pass" for check in result["checks"])
        assert all(
            check["external_endpoint"] == "/v1/absent-route"
            for check in result["checks"]
        )
        first = result["checks"][0]
        assert first["error_code"] == "external_path_not_served"
        assert "logical path" in first["detail"]
        assert result["branches"]["422"]["status"] == "fail"


def test_verifier_wrong_declared_method_fails(tmp_path: Path) -> None:
    data = _load_manifest(PRIMARY_MANIFEST)
    data["endpoints"][0]["method"] = "GET"
    manifest = _write_manifest(tmp_path, "wrong-method.yaml", data)

    with _run_server(create_fake_app()) as base_url:
        out_path = tmp_path / "wrong-method.json"
        process = _run_verifier(manifest, base_url, out_path)

        assert process.returncode == 1, process.stdout + process.stderr
        result = _read_result(out_path)
        assert result["summary"]["status"] == "fail"
        check = _check_by_id(result, "enum-malicious")
        assert check["status"] == "fail"
        assert check["error_code"] == "method_not_allowed"
        assert check["method"] == "GET"
        assert check["actual_http_status"] == 405
        assert result["branches"]["422"]["status"] == "fail"


def test_verifier_wrong_input_mapping_fails(tmp_path: Path) -> None:
    data = _load_manifest(PRIMARY_MANIFEST)
    data["intent_mapping"]["URL_SAFE_GENERAL"]["input"]["url"] = {
        "from": "not_the_canonical_url"
    }
    manifest = _write_manifest(tmp_path, "wrong-input.yaml", data)

    with _run_server(create_fake_app()) as base_url:
        out_path = tmp_path / "wrong-input.json"
        process = _run_verifier(manifest, base_url, out_path)

        assert process.returncode == 1, process.stdout + process.stderr
        result = _read_result(out_path)
        check = _check_by_id(result, "enum-malicious")
        assert check["status"] == "fail"
        assert check["error_code"] == "unsupported_mapping"
        assert check["actual_http_status"] is None
        assert "not_the_canonical_url" in check["detail"]


def test_verifier_unsupported_transform_fails(tmp_path: Path) -> None:
    data = _load_manifest(PRIMARY_MANIFEST)
    data["intent_mapping"]["URL_SAFE_GENERAL"]["input"]["url"] = {"from": "now"}
    manifest = _write_manifest(tmp_path, "unsupported-transform.yaml", data)

    with _run_server(create_fake_app()) as base_url:
        out_path = tmp_path / "unsupported-transform.json"
        process = _run_verifier(manifest, base_url, out_path)

        assert process.returncode == 1, process.stdout + process.stderr
        result = _read_result(out_path)
        check = _check_by_id(result, "enum-malicious")
        assert check["status"] == "fail"
        assert check["error_code"] == "unsupported_mapping"
        assert "unsupported_mapping" in process.stdout


def test_verifier_unsupported_output_transform_fails(tmp_path: Path) -> None:
    data = _load_manifest(PRIMARY_MANIFEST)
    data["intent_mapping"]["URL_SAFE_GENERAL"]["output"]["detections"]["formula"] = (
        "detections * 2"
    )
    manifest = _write_manifest(tmp_path, "unsupported-output.yaml", data)

    with _run_server(create_fake_app()) as base_url:
        out_path = tmp_path / "unsupported-output.json"
        process = _run_verifier(manifest, base_url, out_path)

        assert process.returncode == 1, process.stdout + process.stderr
        result = _read_result(out_path)
        check = _check_by_id(result, "enum-malicious")
        assert check["status"] == "fail"
        assert check["error_code"] == "unsupported_mapping"
        assert "formula" in check["detail"]


def test_verifier_missing_required_mapped_param_fails(tmp_path: Path) -> None:
    data = _load_manifest(PRIMARY_MANIFEST)
    data["endpoints"][0]["params"]["body"]["required"].append(
        {
            "name": "token",
            "type": "string",
            "intents": ["*"],
            "description": "Synthetic required parameter for the mapping test.",
        }
    )
    manifest = _write_manifest(tmp_path, "missing-required.yaml", data)

    with _run_server(create_fake_app()) as base_url:
        out_path = tmp_path / "missing-required.json"
        process = _run_verifier(manifest, base_url, out_path)

        assert process.returncode == 1, process.stdout + process.stderr
        result = _read_result(out_path)
        check = _check_by_id(result, "enum-malicious")
        assert check["status"] == "fail"
        assert check["error_code"] == "missing_required_param"
        assert "token" in check["detail"]


def test_verifier_const_input_mapping_is_supported(tmp_path: Path) -> None:
    data = _load_manifest(PRIMARY_MANIFEST)
    data["endpoints"][0]["params"]["body"]["optional"] = [
        {
            "name": "locale",
            "type": "string",
            "intents": ["*"],
            "description": "Synthetic optional constant for the mapping test.",
        }
    ]
    data["intent_mapping"]["URL_SAFE_GENERAL"]["input"]["locale"] = {
        "from": "const",
        "value": "en",
    }
    manifest = _write_manifest(tmp_path, "const-input.yaml", data)

    with _run_server(create_fake_app()) as base_url:
        with _run_server(create_no_evidence_app()) as no_evidence_url:
            out_path = tmp_path / "const-input.json"
            process = _run_verifier(
                manifest,
                base_url,
                out_path,
                no_evidence_base_url=no_evidence_url,
            )

            assert process.returncode == 0, process.stdout + process.stderr
            result = _read_result(out_path)
            assert result["summary"]["status"] == "baseline_pass"
            check = _check_by_id(result, "enum-malicious")
            assert check["status"] == "pass"
            assert "locale" in check["request"]


# ---------------------------------------------------------------------------
# Buyer replay: hand-computed rule, fixtures and production wiring
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        ([], "RELEASE"),
        (["pass"], "RELEASE"),
        (["pass", "pass"], "RELEASE"),
        (["fail"], "HOLD"),
        (["fail", "unanswered"], "HOLD"),
        (["fail", "review", "unanswered"], "HOLD"),
        (["review"], "REVIEW"),
        (["unanswered"], "REVIEW"),
        (["pass", "review"], "REVIEW"),
        (["pass", "unanswered"], "REVIEW"),
    ],
)
def test_buyer_rule_is_hand_computed(
    statuses: list[str], expected: str
) -> None:
    findings = [
        {"name": f"finding-{index}", "status": status}
        for index, status in enumerate(statuses)
    ]
    assert buyer_action(findings) == expected


def test_buyer_rule_rejects_unknown_status() -> None:
    with pytest.raises(ReplayError, match="unknown finding status"):
        buyer_action([{"name": "website", "status": "safe"}])


def test_replay_swapped_produces_hold_against_archived_review(
    demo_state_dir: Path,
) -> None:
    record = run_replay(WORKFLOWS_DIR / "swapped.json", demo_state_dir)

    assert record["tool"] == "tools.replay"
    assert record["record_version"] == 1
    assert record["case_id"] == "swapped"
    assert record["evidence_mode"] == "synthetic"
    assert record["run_mode"] == "local_counterfactual"
    assert "not an archived capture" in record["run_mode_label"]
    assert "url" not in record
    assert record["as_of"] == FIXTURE_CLOCK
    assert record["snapshot"] == {
        "expected_id": DEMO_SNAPSHOT_ID,
        "actual_id": DEMO_SNAPSHOT_ID,
        "synthetic": True,
        "fixture_clock": FIXTURE_CLOCK,
        "checksum": record["snapshot"]["checksum"],
        "error": None,
    }
    assert record["policy"]["id"] == "baseline-feed-only-v1"
    assert record["actual"]["verdict"] == "Malicious"
    assert record["actual"]["website_finding"] == "fail"
    assert record["actual"]["matched_scope"] == "exact_url"
    assert record["actual"]["matched_sources"] == [
        {
            "source_id": "phishtank",
            "scope": "exact_url",
            "checked_at": FIXTURE_CLOCK,
        }
    ]
    assert record["final_action"] == "HOLD"
    assert record["archived"]["website_finding"] == "safe"
    assert record["archived"]["counterfactual_action"] == "REVIEW"
    assert record["archived"]["final_action"] == "REVIEW"
    assert record["archived"]["action_matches_reconstruction"] is True
    assert record["changed_from_archived"] is True
    assert record["findings"][0]["status"] == "fail"
    assert record["findings"][0]["website_finding"] == "fail"
    assert record["comparison"] is None


def test_replay_genuine_abstains_where_archive_released(
    demo_state_dir: Path,
) -> None:
    record = run_replay(WORKFLOWS_DIR / "genuine.json", demo_state_dir)

    assert record["evidence_mode"] == "archived"
    assert "url" not in record
    assert "provenance" not in record
    restricted = run_replay(
        WORKFLOWS_DIR / "genuine.json", demo_state_dir, include_restricted=True
    )
    assert restricted["url"] == "https://www.siemens.com/"
    assert restricted["provenance"] == _workflow_case("genuine.json")["provenance"]
    assert record["actual"]["verdict"] == "Unknown"
    assert record["actual"]["website_finding"] == "review"
    assert record["actual"]["matched_sources"] == []
    assert record["final_action"] == "REVIEW"
    assert record["archived"]["website_finding"] == "safe"
    assert record["archived"]["final_action"] == "RELEASE"
    assert record["changed_from_archived"] is True
    assert "supplier-mind" in restricted["provenance"]


def test_replay_historical_swapped_reports_archived_false_negative(
    demo_state_dir: Path,
) -> None:
    record = run_replay(WORKFLOWS_DIR / "historical-swapped.json", demo_state_dir)

    assert record["evidence_mode"] == "archived"
    assert "url" not in record
    assert record["actual"]["verdict"] == "Unknown"
    assert record["actual"]["website_finding"] == "review"
    assert record["actual"]["matched_sources"] == []
    assert record["final_action"] == "REVIEW"
    assert record["archived"]["website_finding"] == "safe"
    assert record["archived"]["counterfactual_action"] == "REVIEW"
    assert record["archived"]["final_action"] == "REVIEW"
    assert record["changed_from_archived"] is False
    restricted = run_replay(
        WORKFLOWS_DIR / "historical-swapped.json",
        demo_state_dir,
        include_restricted=True,
    )
    assert restricted["url"] == "http://testsafebrowsing.appspot.com/s/phishing.html"
    assert "Safe Browsing" in restricted["provenance"]
    assert "never fetched" in restricted["provenance"]


@pytest.mark.parametrize("name", ["processor.json", "unknown.json"])
def test_replay_legitimate_or_unknown_link_reviews(
    demo_state_dir: Path, name: str
) -> None:
    record = run_replay(WORKFLOWS_DIR / name, demo_state_dir)

    assert record["actual"]["verdict"] == "Unknown"
    assert record["actual"]["website_finding"] == "review"
    assert record["final_action"] == "REVIEW"
    assert record["archived"]["website_finding"] == "safe"
    assert record["archived"]["final_action"] == "RELEASE"
    assert record["changed_from_archived"] is True


def test_replay_same_host_sibling_keeps_exact_scope(
    demo_state_dir: Path,
) -> None:
    record = run_replay(WORKFLOWS_DIR / "sibling.json", demo_state_dir)

    assert "url" not in record
    assert record["actual"]["verdict"] == "Malicious"
    assert record["actual"]["website_finding"] == "fail"
    assert record["final_action"] == "HOLD"
    assert record["archived"]["final_action"] == "RELEASE"
    assert record["changed_from_archived"] is True

    comparison = record["comparison"]
    assert comparison is not None
    assert "url" not in comparison
    assert comparison["actual"]["verdict"] == "Unknown"
    assert comparison["actual"]["website_finding"] == "review"
    assert comparison["actual"]["matched_sources"] == []
    assert comparison["final_action"] == "REVIEW"
    assert comparison["changed_from_archived"] is True

    primary_other = [
        finding for finding in record["findings"] if finding["name"] != "website_url"
    ]
    comparison_other = [
        finding
        for finding in comparison["findings"]
        if finding["name"] != "website_url"
    ]
    assert primary_other == comparison_other


def test_replay_opens_exactly_one_snapshot_with_production_functions(
    demo_state_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert replay_module.parse_url is urls_module.parse_url
    assert replay_module.decide is policy_module.decide
    assert replay_module.GenerationStore is store_module.GenerationStore

    calls: list[str] = []
    original = store_module.GenerationStore.open_snapshot

    def counting_open(self: store_module.GenerationStore):
        calls.append(str(self.state_dir))
        return original(self)

    monkeypatch.setattr(store_module.GenerationStore, "open_snapshot", counting_open)
    run_replay(WORKFLOWS_DIR / "swapped.json", demo_state_dir)

    assert calls == [str(demo_state_dir)]


def test_replay_snapshot_mismatch_fails_clearly(
    tmp_path: Path, demo_state_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data = _workflow_case("swapped.json")
    data["snapshot_id"] = "snap-19990101T000000Z-0000000000"
    case_path = _write_case(tmp_path, "wrong-snapshot.json", data)

    with pytest.raises(ReplayError, match="snapshot id mismatch"):
        run_replay(case_path, demo_state_dir)

    code = replay_main(
        ["--case", str(case_path), "--state-dir", str(demo_state_dir)]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "snapshot id mismatch" in captured.err
    assert "https://checkout.test/a" not in captured.err


def test_replay_missing_state_dir_fails_clearly(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "missing-state"
    with pytest.raises(ReplayError, match="state directory not found"):
        run_replay(WORKFLOWS_DIR / "swapped.json", missing)

    code = replay_main(
        [
            "--case",
            str(WORKFLOWS_DIR / "swapped.json"),
            "--state-dir",
            str(missing),
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "state directory not found" in captured.err


def test_replay_empty_generation_maps_website_to_unanswered(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    empty_state = tmp_path / "empty-state"
    empty_state.mkdir()

    record = run_replay(WORKFLOWS_DIR / "unknown.json", empty_state)

    assert record["snapshot"]["actual_id"] is None
    assert record["actual"]["verdict"] is None
    assert record["actual"]["website_finding"] == "unanswered"
    assert record["actual"]["reason_codes"] == ["no_readable_generation"]
    assert record["final_action"] == "REVIEW"
    assert record["changed_from_archived"] is True

    code = replay_main(
        [
            "--case",
            str(WORKFLOWS_DIR / "unknown.json"),
            "--state-dir",
            str(empty_state),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert json.loads(captured.out)["actual"]["website_finding"] == "unanswered"


def test_replay_unreadable_generation_maps_website_to_unanswered(
    tmp_path: Path,
) -> None:
    corrupt_state = tmp_path / "corrupt-state"
    corrupt_state.mkdir()
    (corrupt_state / "current.json").write_text("{not json", encoding="utf-8")

    record = run_replay(WORKFLOWS_DIR / "unknown.json", corrupt_state)

    assert record["snapshot"]["actual_id"] is None
    assert record["snapshot"]["error"] == "pointer_invalid_json"
    assert record["actual"]["verdict"] is None
    assert record["actual"]["website_finding"] == "unanswered"
    assert record["actual"]["reason_codes"] == ["unreadable_generation"]
    assert record["final_action"] == "REVIEW"


@pytest.mark.parametrize(
    "name",
    [
        "swapped.json",
        "genuine.json",
        "historical-swapped.json",
        "processor.json",
        "sibling.json",
        "unknown.json",
    ],
)
def test_workflow_fixtures_label_evidence_modes(
    demo_state_dir: Path, name: str
) -> None:
    data = _workflow_case(name)
    record = run_replay(WORKFLOWS_DIR / name, demo_state_dir)
    restricted = run_replay(
        WORKFLOWS_DIR / name, demo_state_dir, include_restricted=True
    )

    assert record["evidence_mode"] == data["evidence_mode"]
    assert record["run_mode"] == "local_counterfactual"
    assert "local counterfactual" in record["run_mode_label"]
    assert "url" not in record
    assert "notes" not in record
    host = urlsplit(restricted["url"]).hostname or ""
    if data["evidence_mode"] == "synthetic":
        assert host == "test" or host.endswith(".test")
        assert record["archived"]["source"] == "synthetic fixture archived fields"
    else:
        assert not (host == "test" or host.endswith(".test"))
        assert record["archived"]["source"] == "archived fixture fields"
        assert "not used for tuning" in restricted["notes"]


def test_replay_archived_public_urls_make_no_network_call(
    demo_state_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Warm the pinned PSL extractor before disabling sockets.
    urls_module.parse_url("https://www.siemens.com/")

    def blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network access attempted during replay")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)

    for name in ("genuine.json", "historical-swapped.json"):
        record = run_replay(WORKFLOWS_DIR / name, demo_state_dir)
        assert record["actual"]["verdict"] == "Unknown"
        assert record["run_mode"] == "local_counterfactual"


def test_replay_output_omits_feed_entry_keys_and_secret_marker(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_dir = tmp_path / "secret-state"
    at = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    publish_generation(
        state_dir,
        [
            SourceUpdate(
                source_id="phishtank",
                scope="exact_url",
                required=True,
                stale_after_seconds=10800,
                result="downloaded",
                checked_at=at,
                fetched_at=at,
                entries=(
                    EntryInput(key="https://checkout.test/a"),
                    EntryInput(key="https://checkout.test/a#SECRET-ENTRY-KEY-9f3"),
                ),
                content_sha256="a" * 64,
                content_bytes=123,
            )
        ],
        created_at=at,
        synthetic=True,
        fixture_clock=at,
    )
    data = _workflow_case("swapped.json")
    data.pop("snapshot_id")
    case_path = _write_case(tmp_path, "secret-marker.json", data)

    record = run_replay(case_path, state_dir)
    serialized = json.dumps(record)
    assert "SECRET-ENTRY-KEY-9f3" not in serialized
    assert "entry_key" not in serialized
    assert "https://checkout.test/a" not in serialized

    restricted = run_replay(case_path, state_dir, include_restricted=True)
    restricted_serialized = json.dumps(restricted)
    assert "SECRET-ENTRY-KEY-9f3" not in restricted_serialized
    assert "entry_key" not in restricted_serialized
    assert "https://checkout.test/a" in restricted_serialized

    code = replay_main(["--case", str(case_path), "--state-dir", str(state_dir)])
    printed = capsys.readouterr().out
    assert code == 0
    assert "SECRET-ENTRY-KEY-9f3" not in printed
    assert "https://checkout.test/a" not in printed
    assert "phishtank (exact_url)" in printed


PRIVACY_MARKER = "PRIVACY-MARKER-7f2c9"


def _privacy_case(tmp_path: Path) -> tuple[str, Path]:
    """A sibling case with the marker in both URLs and every free-text field."""

    data = _workflow_case("sibling.json")
    data["url"] = f"https://shop.test/a?token={PRIVACY_MARKER}"
    data["comparison_url"] = f"https://shop.test/b?token={PRIVACY_MARKER}"
    data["notes"] = f"Synthetic privacy note {PRIVACY_MARKER}."
    data["provenance"] = f"Synthetic privacy provenance {PRIVACY_MARKER}."
    return PRIVACY_MARKER, _write_case(tmp_path, "privacy-case.json", data)


def test_replay_default_record_is_allowlisted(
    tmp_path: Path, demo_state_dir: Path
) -> None:
    marker, case_path = _privacy_case(tmp_path)

    record = run_replay(case_path, demo_state_dir)
    serialized = json.dumps(record)

    assert marker not in serialized
    assert set(record) == {
        "tool",
        "record_version",
        "case_id",
        "case_sha256",
        "evidence_mode",
        "run_mode",
        "run_mode_label",
        "as_of",
        "snapshot",
        "policy",
        "actual",
        "findings",
        "final_action",
        "archived",
        "changed_from_archived",
        "comparison",
    }
    assert "url" not in record
    assert "provenance" not in record
    assert "notes" not in record
    assert "limitations" not in record
    assert "url" not in record["comparison"]
    assert all("provenance" not in finding for finding in record["findings"])
    assert all(
        "provenance" not in finding
        for finding in record["archived"]["other_findings"]
    )
    assert record["case_sha256"] == hashlib.sha256(case_path.read_bytes()).hexdigest()
    # Zero and empty values remain present and typed, not collapsed to missing.
    assert record["actual"]["detections"] == 0
    assert record["actual"]["matched_sources"] == []
    assert record["actual"]["website_finding"] == "review"
    assert record["final_action"] == "REVIEW"
    assert record["comparison"]["actual"]["detections"] == 0
    assert record["comparison"]["final_action"] == "REVIEW"


def test_replay_cli_default_outputs_are_private(
    tmp_path: Path,
    demo_state_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    marker, case_path = _privacy_case(tmp_path)
    common = ["--case", str(case_path), "--state-dir", str(demo_state_dir)]

    assert replay_main(common) == 0
    human = capsys.readouterr()
    assert marker not in human.out + human.err
    assert "https://shop.test/a" not in human.out
    assert "https://shop.test/b" not in human.out
    assert "notes:" not in human.out
    assert "provenance:" not in human.out
    assert "case: sibling" in human.out
    assert "actual_verdict: Unknown" in human.out
    assert "final_action: REVIEW" in human.out

    out_path = tmp_path / "private-record.json"
    assert replay_main([*common, "--json", "--out", str(out_path)]) == 0
    captured = capsys.readouterr()
    printed = json.loads(captured.out)
    written = json.loads(out_path.read_text(encoding="utf-8"))
    assert marker not in captured.out + captured.err
    assert marker not in out_path.read_text(encoding="utf-8")
    assert "url" not in printed
    assert "notes" not in printed
    assert "url" not in written
    assert "notes" not in written
    assert printed["final_action"] == "REVIEW"


def test_replay_include_restricted_adds_urls_and_notes_only_on_request(
    tmp_path: Path,
    demo_state_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    marker, case_path = _privacy_case(tmp_path)
    common = [
        "--case",
        str(case_path),
        "--state-dir",
        str(demo_state_dir),
        "--include-restricted",
    ]

    record = run_replay(case_path, demo_state_dir, include_restricted=True)
    assert record["url"] == f"https://shop.test/a?token={marker}"
    assert record["comparison"]["url"] == f"https://shop.test/b?token={marker}"
    assert marker in record["notes"]
    assert marker in record["provenance"]
    assert "limitations" in record
    assert any(
        "provenance" in finding for finding in record["findings"]
    )

    assert replay_main([*common, "--json"]) == 0
    captured = capsys.readouterr()
    assert marker in captured.out
    assert "warning: --include-restricted" in captured.err
    printed = json.loads(captured.out)
    assert printed["url"].endswith(marker)
    assert marker in printed["notes"]

    assert replay_main(common) == 0
    human = capsys.readouterr()
    assert marker in human.out
    assert f"url: https://shop.test/a?token={marker}" in human.out
    assert "warning: --include-restricted" in human.err
    assert "notes:" in human.out
    assert "provenance:" in human.out


def test_replay_errors_do_not_echo_urls_or_notes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data = _workflow_case("swapped.json")
    data["url"] = f"https://real-merchant.example/pay?token={PRIVACY_MARKER}"
    data["comparison_url"] = f"https://other-merchant.example/pay?token={PRIVACY_MARKER}"
    data["notes"] = f"Private note {PRIVACY_MARKER}."
    data["provenance"] = f"Private provenance {PRIVACY_MARKER}."
    case_path = _write_case(tmp_path, "private-error.json", data)

    code = replay_main(
        ["--case", str(case_path), "--state-dir", str(tmp_path)]
    )
    captured = capsys.readouterr()

    assert code == 1
    assert "reserved .test host" in captured.err
    assert PRIVACY_MARKER not in captured.out + captured.err
    assert "real-merchant.example" not in captured.out + captured.err


def test_replay_cli_writes_sanitized_json_and_fails_on_diff(
    tmp_path: Path, demo_state_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_path = tmp_path / "replay-record.json"
    swapped = str(WORKFLOWS_DIR / "swapped.json")
    common = ["--state-dir", str(demo_state_dir)]

    code = replay_main(["--case", swapped, *common, "--json", "--out", str(out_path)])
    printed = json.loads(capsys.readouterr().out)
    written = json.loads(out_path.read_text(encoding="utf-8"))
    assert code == 0
    assert printed == written
    assert written["final_action"] == "HOLD"
    assert written["changed_from_archived"] is True

    assert replay_main(["--case", swapped, *common, "--fail-on-diff"]) == 2
    historical = str(WORKFLOWS_DIR / "historical-swapped.json")
    assert replay_main(["--case", historical, *common, "--fail-on-diff"]) == 0


def test_replay_rejects_inconsistent_archived_action(tmp_path: Path) -> None:
    data = _workflow_case("swapped.json")
    data["archived_final_action"] = "RELEASE"
    case_path = _write_case(tmp_path, "inconsistent.json", data)

    with pytest.raises(ReplayError, match="archived fixture is inconsistent"):
        run_replay(case_path, tmp_path)


def test_replay_rejects_non_test_synthetic_url(tmp_path: Path) -> None:
    data = _workflow_case("swapped.json")
    data["url"] = "https://real-merchant.example/pay"
    case_path = _write_case(tmp_path, "non-test.json", data)

    with pytest.raises(ReplayError, match="reserved .test host"):
        run_replay(case_path, tmp_path)
