"""W04 FastAPI adapter acceptance tests.

Every request is served in-process by FastAPI's test client.  The demo
generation is built from the synthetic fixture directory in a temporary state
directory; no test performs a live feed request or visits a submitted URL.
"""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import json
import logging
import socket
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from threat_provider.api import (
    AS_OF_ENV,
    DEFAULT_POLICY,
    MAX_REQUEST_BODY_BYTES,
    MODE_ENV,
    STATE_DIR_ENV,
    _build_entrypoint_app,
    _entrypoint_clock,
    create_app,
)
from threat_provider.policy import Policy
from threat_provider.store import (
    EntryInput,
    GenerationStore,
    Snapshot,
    SourceUpdate,
    publish_generation,
)
from tools.sync_feeds import sync_from_fixtures

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = REPO_ROOT / "fixtures" / "feeds" / "demo"
FIXTURE_CLOCK = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
CLEAN_URL = "https://merchant.test/pay"
CHECKOUT_URL = "https://checkout.test/a"
THRESHOLD_POLICY = Policy(
    policy_id="model-thresholds-test-v1",
    low_threshold=0.2,
    high_threshold=0.8,
)


class FixedModel:
    """Test-only model adapter; production never constructs this."""

    model_id = "test-only-model-v1"

    def __init__(self, score: object, *, accepts: bool = True) -> None:
        self._score = score
        self._accepts = accepts

    def accepts(self, parsed: object) -> bool:
        return self._accepts

    def score(self, parsed: object) -> object:
        return self._score

    def describe(self) -> dict[str, object]:
        return {
            "artifact_id": self.model_id,
            "feature_order": ["url_bytes"],
            "scope": {
                "max_url_bytes": 4096,
                "allowed_schemes": ["http", "https"],
            },
        }


class RaisingModel(FixedModel):
    def score(self, parsed: object) -> object:
        raise RuntimeError("scorer failed")


class MissingIdentityModel(FixedModel):
    model_id = ""


class MismatchedIdentityModel(FixedModel):
    def describe(self) -> dict[str, object]:
        details = super().describe()
        details["artifact_id"] = "different-artifact-v1"
        return details


class NoManifestModel(FixedModel):
    describe = None  # type: ignore[assignment]


class NonSyntheticStore:
    """A test wrapper that presents a real demo generation as operational."""

    def __init__(self, inner: GenerationStore) -> None:
        self._inner = inner

    def open_snapshot(self) -> Snapshot | None:
        snapshot = self._inner.open_snapshot()
        if snapshot is None:
            return None
        return dataclasses.replace(snapshot, synthetic=False)


def downloaded_update(
    source_id: str,
    scope: str,
    *,
    checked_at: datetime,
    entries: tuple[str, ...],
    stale_after_seconds: int,
) -> SourceUpdate:
    return SourceUpdate(
        source_id=source_id,
        scope=scope,
        required=True,
        stale_after_seconds=stale_after_seconds,
        result="downloaded",
        checked_at=checked_at,
        fetched_at=checked_at,
        entries=tuple(EntryInput(key=entry) for entry in entries),
        content_sha256=hashlib.sha256(
            "|".join(entries).encode("utf-8")
        ).hexdigest(),
        content_bytes=sum(len(entry) for entry in entries),
    )


@pytest.fixture(scope="session")
def demo_state(tmp_path_factory: pytest.TempPathFactory) -> Path:
    state_dir = tmp_path_factory.mktemp("w04-api") / "state"
    sync_from_fixtures(DEMO_DIR, state_dir)
    return state_dir


def make_app(
    state_dir: Path,
    *,
    at: datetime = FIXTURE_CLOCK,
    policy: Policy | None = DEFAULT_POLICY,
    model: object | None = None,
    mode: str = "demo",
    pinned_clock: bool = True,
):
    return create_app(
        store=GenerationStore(state_dir, clock=lambda: at),
        policy=policy,
        model=model,  # type: ignore[arg-type]
        mode=mode,
        clock=lambda: at,
        pinned_clock=pinned_clock,
    )


@pytest.fixture
def client(demo_state: Path) -> TestClient:
    with TestClient(make_app(demo_state)) as test_client:
        yield test_client


def test_healthz_returns_exact_ok(client: TestClient) -> None:
    response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


# ---------------------------------------------------------------------------
# Wire types and enum spellings
# ---------------------------------------------------------------------------


def test_malicious_exact_hit_projects_boolean_false_and_enum_malicious(
    client: TestClient,
) -> None:
    boolean = client.post("/v1/url-verdict", json={"url": CHECKOUT_URL})
    enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert boolean.status_code == 200
    assert boolean.json() == {"safe": False}
    assert boolean.json()["safe"] is False

    assert enum.status_code == 200
    body = enum.json()
    assert set(body) == {"url", "verdict", "detections", "summary"}
    assert body["url"] == CHECKOUT_URL
    assert body["verdict"] == "Malicious"
    assert type(body["detections"]) is int
    assert body["detections"] is not False
    assert body["detections"] == 1
    assert CHECKOUT_URL not in body["summary"]
    assert "checkout.test" not in body["summary"]


def test_both_sources_project_two_detections(client: TestClient) -> None:
    response = client.post(
        "/v1/url-reputation", json={"url": "https://both.test/pay"}
    )

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "Malicious"
    assert type(body["detections"]) is int
    assert body["detections"] == 2


def test_clean_miss_projects_unknown_and_integer_zero(client: TestClient) -> None:
    response = client.post("/v1/url-reputation", json={"url": CLEAN_URL})

    assert response.status_code == 200
    body = response.json()
    assert body["url"] == CLEAN_URL
    assert body["verdict"] == "Unknown"
    assert type(body["detections"]) is int
    assert body["detections"] is not False
    assert body["detections"] == 0
    assert body["summary"] == (
        "No fresh match and insufficient evidence for a conclusive verdict."
    )


def test_boolean_unknown_is_409_without_a_safe_key(client: TestClient) -> None:
    response = client.post("/v1/url-verdict", json={"url": CLEAN_URL})

    assert response.status_code == 409
    body = response.json()
    assert "safe" not in body
    assert body["error"] == "inconclusive"
    assert "no_fresh_match" in body["reason_codes"]


def test_boolean_suspicious_is_409_without_a_safe_key(demo_state: Path) -> None:
    app = make_app(
        demo_state,
        policy=THRESHOLD_POLICY,
        model=FixedModel(0.9),
    )
    with TestClient(app) as client:
        boolean = client.post("/v1/url-verdict", json={"url": CLEAN_URL})
        enum = client.post("/v1/url-reputation", json={"url": CLEAN_URL})

    assert boolean.status_code == 409
    assert "safe" not in boolean.json()
    assert boolean.json()["error"] == "inconclusive"

    assert enum.status_code == 200
    body = enum.json()
    assert body["verdict"] == "Suspicious"
    assert body["detections"] == 0
    assert type(body["detections"]) is int


@pytest.mark.parametrize(
    "hostname",
    ["merchant.test", "another-merchant.test", "deep.shop.test"],
)
def test_injected_model_safe_projects_boolean_true(
    demo_state: Path, hostname: str
) -> None:
    app = make_app(
        demo_state,
        policy=THRESHOLD_POLICY,
        model=FixedModel(0.0),
    )
    with TestClient(app) as client:
        boolean = client.post(
            "/v1/url-verdict", json={"url": f"https://{hostname}/checkout"}
        )
        enum = client.post(
            "/v1/url-reputation", json={"url": f"https://{hostname}/checkout"}
        )

    assert boolean.status_code == 200
    assert boolean.json() == {"safe": True}
    assert boolean.json()["safe"] is True

    assert enum.status_code == 200
    body = enum.json()
    assert body["verdict"] == "Safe"
    assert body["detections"] == 0
    assert type(body["detections"]) is int


# ---------------------------------------------------------------------------
# Sanitized 422 responses
# ---------------------------------------------------------------------------


INVALID_REQUESTS: list[tuple[str, dict[str, Any]]] = [
    (
        "malformed_json",
        {
            "content": b'{"url": "https://checkout.test/a"',
            "headers": {"Content-Type": "application/json"},
        },
    ),
    ("missing_url", {"json": {}}),
    ("wrong_type", {"json": {"url": 123}}),
    (
        "extra_field",
        {"json": {"url": CHECKOUT_URL, "unexpected": "value"}},
    ),
    ("bare_host", {"json": {"url": "checkout.test/a"}}),
    ("unsupported_scheme", {"json": {"url": "ftp://checkout.test/a"}}),
    (
        "credentials",
        {"json": {"url": "https://user:sekret-marker@checkout.test/a"}},
    ),
    ("control_character", {"json": {"url": "https://checkout.test/a\x01"}}),
    ("backslash", {"json": {"url": "https://checkout.test\\a"}}),
    (
        "oversize",
        {"json": {"url": "https://checkout.test/" + "a" * 4100}},
    ),
]


@pytest.mark.parametrize(
    ("case_id", "request_kwargs"),
    INVALID_REQUESTS,
    ids=[case[0] for case in INVALID_REQUESTS],
)
def test_invalid_input_is_sanitized_422(
    client: TestClient,
    caplog: pytest.LogCaptureFixture,
    case_id: str,
    request_kwargs: dict[str, Any],
) -> None:
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        verdict = client.post("/v1/url-verdict", **request_kwargs)
        reputation = client.post("/v1/url-reputation", **request_kwargs)

    for response in (verdict, reputation):
        assert response.status_code == 422
        body = response.json()
        assert body["error"] == "invalid_request"
        assert isinstance(body["reason_codes"], list)
        assert body["reason_codes"]
        assert "safe" not in body
        assert "sekret-marker" not in response.text
        assert "checkout.test" not in response.text

    assert "sekret-marker" not in caplog.text
    assert "checkout.test" not in caplog.text


# ---------------------------------------------------------------------------
# Unavailable evidence
# ---------------------------------------------------------------------------


def test_empty_state_dir_returns_503_without_a_boolean(tmp_path: Path) -> None:
    app = make_app(tmp_path / "empty")
    with TestClient(app) as client:
        ready = client.get("/readyz")
        boolean = client.post("/v1/url-verdict", json={"url": CHECKOUT_URL})
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert ready.status_code == 503
    assert ready.json()["reasons"] == ["no_generation"]

    for response in (boolean, enum):
        assert response.status_code == 503
        body = response.json()
        assert "safe" not in body
        assert "no_generation" in body["reason_codes"]


def test_corrupted_pointer_returns_503(tmp_path: Path) -> None:
    state_dir = tmp_path / "broken"
    state_dir.mkdir()
    (state_dir / "current.json").write_text("{not json", encoding="utf-8")
    app = make_app(state_dir)
    with TestClient(app) as client:
        ready = client.get("/readyz")
        boolean = client.post("/v1/url-verdict", json={"url": CHECKOUT_URL})
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert ready.status_code == 503
    assert "invalid_generation" in ready.json()["reasons"]
    for response in (boolean, enum):
        assert response.status_code == 503
        assert "safe" not in response.json()
        assert "invalid_generation" in response.json()["reason_codes"]


def test_no_policy_returns_503(demo_state: Path) -> None:
    app = make_app(demo_state, policy=None)
    with TestClient(app) as client:
        ready = client.get("/readyz")
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert ready.status_code == 503
    assert "no_policy" in ready.json()["reasons"]
    assert enum.status_code == 503
    assert "no_policy" in enum.json()["reason_codes"]
    assert "safe" not in enum.json()


def test_readable_but_stale_generation_still_answers_unknown(
    demo_state: Path,
) -> None:
    # At +4 h both required demo sources are stale: readiness fails, but the
    # enum contract returns a readable Unknown rather than 503.
    app = make_app(demo_state, at=FIXTURE_CLOCK + timedelta(hours=4))
    with TestClient(app) as client:
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})
        boolean = client.post("/v1/url-verdict", json={"url": CHECKOUT_URL})

    assert enum.status_code == 200
    body = enum.json()
    assert body["verdict"] == "Unknown"
    assert body["detections"] == 0
    assert boolean.status_code == 409
    assert "safe" not in boolean.json()


# ---------------------------------------------------------------------------
# Readiness
# ---------------------------------------------------------------------------


def test_readyz_without_any_store_is_503(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(STATE_DIR_ENV, raising=False)
    with TestClient(create_app()) as client:
        response = client.get("/readyz")

    body = response.json()
    assert response.status_code == 503
    assert body["status"] == "not_ready"
    assert body["mode"] == "production"
    assert body["synthetic"] is None
    assert body["pinned_clock"] is False
    assert body["snapshot_id"] is None
    assert body["sources"] == []
    assert "no_store" in body["reasons"]
    assert "url" not in body


def test_readyz_is_ready_for_the_fresh_synthetic_demo(client: TestClient) -> None:
    response = client.get("/readyz")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ready"
    assert body["mode"] == "demo"
    assert body["synthetic"] is True
    assert body["pinned_clock"] is True
    assert body["degraded"] is False
    assert body["policy_id"] == DEFAULT_POLICY.policy_id
    assert body["snapshot_id"].startswith("snap-20261121T120000Z-")
    assert body["sources"] == [
        {
            "source_id": "cert",
            "status": "fresh",
            "required": True,
            "age_seconds": 0,
        },
        {
            "source_id": "phishtank",
            "status": "fresh",
            "required": True,
            "age_seconds": 0,
        },
    ]
    rendered = response.text
    assert "checkout.test" not in rendered
    assert "both.test" not in rendered


def test_readyz_reports_degraded_but_ready_when_one_required_source_is_stale(
    demo_state: Path,
) -> None:
    # At +1 h CERT is stale and PhishTank is still fresh.
    app = make_app(demo_state, at=FIXTURE_CLOCK + timedelta(hours=1))
    with TestClient(app) as client:
        response = client.get("/readyz")

    body = response.json()
    assert response.status_code == 200
    assert body["status"] == "ready"
    assert body["degraded"] is True
    assert {source["source_id"]: source["status"] for source in body["sources"]} == {
        "cert": "stale",
        "phishtank": "fresh",
    }


def test_readyz_is_503_when_every_required_source_is_stale(
    demo_state: Path,
) -> None:
    app = make_app(demo_state, at=FIXTURE_CLOCK + timedelta(hours=4))
    with TestClient(app) as client:
        response = client.get("/readyz")

    body = response.json()
    assert response.status_code == 503
    assert body["status"] == "not_ready"
    assert body["synthetic"] is True
    assert body["degraded"] is True
    assert "no_usable_required_source" in body["reasons"]
    assert {source["status"] for source in body["sources"]} == {"stale"}
    assert "checkout.test" not in response.text


def test_state_dir_environment_variable_is_the_default_store(
    demo_state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(STATE_DIR_ENV, str(demo_state))
    app = create_app(
        mode="demo",
        clock=lambda: FIXTURE_CLOCK,
        pinned_clock=True,
    )
    with TestClient(app) as client:
        response = client.get("/readyz")

    assert response.status_code == 200
    assert response.json()["synthetic"] is True


def test_store_clock_is_used_when_only_the_store_is_injected(
    demo_state: Path,
) -> None:
    # W03 callers pass GenerationStore(state, clock=...); the adapter should
    # honour that reproducible instant when no separate app clock is supplied.
    app = create_app(
        store=GenerationStore(demo_state, clock=lambda: FIXTURE_CLOCK),
        mode="demo",
        pinned_clock=True,
    )
    with TestClient(app) as client:
        ready = client.get("/readyz")
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert ready.status_code == 200
    assert enum.status_code == 200
    assert enum.json()["verdict"] == "Malicious"


def test_entrypoint_clock_pins_the_documented_demo_instant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(AS_OF_ENV, "2026-11-21T12:00:00Z")
    assert _entrypoint_clock()() == FIXTURE_CLOCK

    monkeypatch.setenv(AS_OF_ENV, "not-a-time")
    with pytest.raises(RuntimeError):
        _entrypoint_clock()


def test_entrypoint_build_reads_the_explicit_environment_contract(
    demo_state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(MODE_ENV, "demo")
    monkeypatch.setenv(STATE_DIR_ENV, str(demo_state))
    monkeypatch.setenv(AS_OF_ENV, "2026-11-21T12:00:00Z")

    app = _build_entrypoint_app()
    with TestClient(app) as client:
        health = client.get("/healthz")
        ready = client.get("/readyz")
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert health.status_code == 200
    assert ready.status_code == 200
    assert ready.json()["mode"] == "demo"
    assert enum.status_code == 200
    assert enum.json()["verdict"] == "Malicious"


def test_entrypoint_without_state_dir_has_no_hidden_demo_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(STATE_DIR_ENV, raising=False)
    monkeypatch.delenv(MODE_ENV, raising=False)
    monkeypatch.delenv(AS_OF_ENV, raising=False)

    app = _build_entrypoint_app()
    with TestClient(app) as client:
        health = client.get("/healthz")
        ready = client.get("/readyz")
        verdict = client.post("/v1/url-verdict", json={"url": CHECKOUT_URL})

    assert health.status_code == 200
    assert ready.status_code == 503
    assert ready.json()["mode"] == "production"
    assert "no_store" in ready.json()["reasons"]
    assert verdict.status_code == 503
    assert "no_store" in verdict.json()["reason_codes"]
    assert "safe" not in verdict.json()


def test_entrypoint_empty_mode_uses_the_production_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(MODE_ENV, "")
    monkeypatch.delenv(STATE_DIR_ENV, raising=False)
    monkeypatch.delenv(AS_OF_ENV, raising=False)

    app = _build_entrypoint_app()
    with TestClient(app) as client:
        ready = client.get("/readyz")

    assert ready.status_code == 503
    assert ready.json()["mode"] == "production"
    assert ready.json()["pinned_clock"] is False
    assert "no_store" in ready.json()["reasons"]


def test_entrypoint_invalid_pinned_clock_keeps_liveness_and_fails_closed(
    demo_state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(MODE_ENV, "demo")
    monkeypatch.setenv(STATE_DIR_ENV, str(demo_state))
    monkeypatch.setenv(AS_OF_ENV, "not-a-time")

    app = _build_entrypoint_app()
    with TestClient(app) as client:
        health = client.get("/healthz")
        ready = client.get("/readyz")
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert health.status_code == 200
    assert ready.status_code == 503
    assert "clock_invalid" in ready.json()["reasons"]
    assert enum.status_code == 503
    assert "clock_invalid" in enum.json()["reason_codes"]
    assert "safe" not in enum.json()


# ---------------------------------------------------------------------------
# Operating modes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["production", "demo", "replay"])
def test_healthz_is_200_in_every_mode(
    demo_state: Path, mode: str
) -> None:
    app = make_app(demo_state, mode=mode, pinned_clock=mode != "production")
    with TestClient(app) as client:
        response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_production_without_a_store_is_503(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(STATE_DIR_ENV, raising=False)
    app = create_app(mode="production", pinned_clock=False)
    with TestClient(app) as client:
        health = client.get("/healthz")
        ready = client.get("/readyz")
        boolean = client.post("/v1/url-verdict", json={"url": CHECKOUT_URL})
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert health.status_code == 200
    assert ready.status_code == 503
    body = ready.json()
    assert body["mode"] == "production"
    assert body["synthetic"] is None
    assert body["pinned_clock"] is False
    assert "no_store" in body["reasons"]
    for response in (boolean, enum):
        assert response.status_code == 503
        assert "no_store" in response.json()["reason_codes"]
        assert "safe" not in response.json()


def test_production_rejects_a_synthetic_snapshot(demo_state: Path) -> None:
    app = make_app(demo_state, mode="production", pinned_clock=False)
    with TestClient(app) as client:
        ready = client.get("/readyz")
        boolean = client.post("/v1/url-verdict", json={"url": CHECKOUT_URL})
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert ready.status_code == 503
    body = ready.json()
    assert body["mode"] == "production"
    assert body["synthetic"] is True
    assert "synthetic_evidence_forbidden" in body["reasons"]
    for response in (boolean, enum):
        assert response.status_code == 503
        assert "synthetic_evidence_forbidden" in response.json()["reason_codes"]
        assert "safe" not in response.json()


def test_production_rejects_a_pinned_clock(demo_state: Path) -> None:
    store = NonSyntheticStore(
        GenerationStore(demo_state, clock=lambda: FIXTURE_CLOCK)
    )
    app = create_app(
        store=store,
        mode="production",
        clock=lambda: FIXTURE_CLOCK,
        pinned_clock=True,
    )
    with TestClient(app) as client:
        ready = client.get("/readyz")
        boolean = client.post("/v1/url-verdict", json={"url": CHECKOUT_URL})
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert ready.status_code == 503
    body = ready.json()
    assert body["mode"] == "production"
    assert body["synthetic"] is False
    assert body["pinned_clock"] is True
    assert "misconfigured_pinned_clock" in body["reasons"]
    for response in (boolean, enum):
        assert response.status_code == 503
        assert "misconfigured_pinned_clock" in response.json()["reason_codes"]
        assert "safe" not in response.json()


def test_production_accepts_a_non_synthetic_operational_generation(
    demo_state: Path,
) -> None:
    store = NonSyntheticStore(
        GenerationStore(demo_state, clock=lambda: FIXTURE_CLOCK)
    )
    app = create_app(
        store=store,
        mode="production",
        clock=lambda: FIXTURE_CLOCK,
        pinned_clock=False,
    )
    with TestClient(app) as client:
        ready = client.get("/readyz")
        boolean = client.post("/v1/url-verdict", json={"url": CHECKOUT_URL})
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert ready.status_code == 200
    body = ready.json()
    assert body["mode"] == "production"
    assert body["synthetic"] is False
    assert body["pinned_clock"] is False
    assert boolean.status_code == 200
    assert boolean.json() == {"safe": False}
    assert enum.status_code == 200
    assert enum.json()["verdict"] == "Malicious"


def test_demo_synthetic_pinned_classifies_and_reports_mode(
    client: TestClient,
) -> None:
    ready = client.get("/readyz")
    boolean = client.post("/v1/url-verdict", json={"url": CHECKOUT_URL})
    enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert ready.status_code == 200
    body = ready.json()
    assert body["mode"] == "demo"
    assert body["synthetic"] is True
    assert body["pinned_clock"] is True
    assert boolean.status_code == 200
    assert boolean.json() == {"safe": False}
    assert enum.status_code == 200
    assert enum.json()["verdict"] == "Malicious"


def test_demo_requires_a_pinned_clock(demo_state: Path) -> None:
    app = make_app(demo_state, mode="demo", pinned_clock=False)
    with TestClient(app) as client:
        ready = client.get("/readyz")
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert ready.status_code == 503
    assert "mode_requires_pinned_clock" in ready.json()["reasons"]
    assert enum.status_code == 503
    assert "mode_requires_pinned_clock" in enum.json()["reason_codes"]
    assert "safe" not in enum.json()


def test_demo_rejects_a_non_synthetic_generation(demo_state: Path) -> None:
    store = NonSyntheticStore(
        GenerationStore(demo_state, clock=lambda: FIXTURE_CLOCK)
    )
    app = create_app(
        store=store,
        mode="demo",
        clock=lambda: FIXTURE_CLOCK,
        pinned_clock=True,
    )
    with TestClient(app) as client:
        ready = client.get("/readyz")
        boolean = client.post("/v1/url-verdict", json={"url": CHECKOUT_URL})
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert ready.status_code == 503
    body = ready.json()
    assert body["mode"] == "demo"
    assert body["synthetic"] is False
    assert body["pinned_clock"] is True
    assert "demo_mode_requires_synthetic" in body["reasons"]
    for response in (boolean, enum):
        assert response.status_code == 503
        assert "demo_mode_requires_synthetic" in response.json()["reason_codes"]
        assert "safe" not in response.json()


@pytest.mark.parametrize("mode", ["replay"])
def test_replay_synthetic_pinned_classifies(
    demo_state: Path, mode: str
) -> None:
    app = make_app(demo_state, mode=mode, pinned_clock=True)
    with TestClient(app) as client:
        ready = client.get("/readyz")
        boolean = client.post("/v1/url-verdict", json={"url": CHECKOUT_URL})
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert ready.status_code == 200
    body = ready.json()
    assert body["mode"] == "replay"
    assert body["synthetic"] is True
    assert body["pinned_clock"] is True
    assert boolean.status_code == 200
    assert boolean.json() == {"safe": False}
    assert enum.status_code == 200
    assert enum.json()["verdict"] == "Malicious"
    assert enum.json()["detections"] == 1


def test_replay_rejects_a_non_synthetic_generation(demo_state: Path) -> None:
    store = NonSyntheticStore(
        GenerationStore(demo_state, clock=lambda: FIXTURE_CLOCK)
    )
    app = create_app(
        store=store,
        mode="replay",
        clock=lambda: FIXTURE_CLOCK,
        pinned_clock=True,
    )
    with TestClient(app) as client:
        ready = client.get("/readyz")
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert ready.status_code == 503
    assert ready.json()["mode"] == "replay"
    assert "demo_mode_requires_synthetic" in ready.json()["reasons"]
    assert enum.status_code == 503
    assert "demo_mode_requires_synthetic" in enum.json()["reason_codes"]


def test_unknown_mode_fails_closed(demo_state: Path) -> None:
    app = make_app(demo_state, mode="staging", pinned_clock=True)
    with TestClient(app) as client:
        health = client.get("/healthz")
        ready = client.get("/readyz")
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert health.status_code == 200
    assert ready.status_code == 503
    assert "invalid_mode" in ready.json()["reasons"]
    assert enum.status_code == 503
    assert "invalid_mode" in enum.json()["reason_codes"]


def test_mode_is_fixed_after_app_creation(
    demo_state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = make_app(demo_state, mode="demo", pinned_clock=True)
    monkeypatch.setenv(MODE_ENV, "production")
    monkeypatch.delenv(AS_OF_ENV, raising=False)
    with TestClient(app) as client:
        ready = client.get("/readyz")
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert ready.status_code == 200
    assert ready.json()["mode"] == "demo"
    assert enum.status_code == 200
    assert enum.json()["verdict"] == "Malicious"
    assert app.state.mode == "demo"


def test_readyz_never_leaks_feed_or_input_identifiers(client: TestClient) -> None:
    response = client.get("/readyz")

    rendered = response.text
    assert response.status_code == 200
    assert "checkout.test" not in rendered
    assert "both.test" not in rendered
    assert "http://" not in rendered
    assert "https://" not in rendered


def test_one_snapshot_and_one_clock_value_per_decision(demo_state: Path) -> None:
    inner = GenerationStore(demo_state, clock=lambda: FIXTURE_CLOCK)
    clock_values: list[datetime] = []
    opens: list[int] = []

    class CountingStore:
        def open_snapshot(self) -> Snapshot | None:
            opens.append(1)
            return inner.open_snapshot()

    app = create_app(
        store=CountingStore(),  # type: ignore[arg-type]
        mode="demo",
        clock=lambda: clock_values.append(FIXTURE_CLOCK) or FIXTURE_CLOCK,  # type: ignore[func-returns-value]
        pinned_clock=True,
    )
    with TestClient(app) as client:
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert enum.status_code == 200
    assert enum.json()["verdict"] == "Malicious"
    assert len(opens) == 1
    assert len(clock_values) == 1


# ---------------------------------------------------------------------------
# Future evidence
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["demo", "production"])
def test_required_future_source_is_503_in_every_mode(
    demo_state: Path, mode: str
) -> None:
    at = FIXTURE_CLOCK - timedelta(hours=1)
    store: object = GenerationStore(demo_state, clock=lambda: at)
    if mode == "production":
        store = NonSyntheticStore(store)  # type: ignore[arg-type]
    app = create_app(
        store=store,  # type: ignore[arg-type]
        mode=mode,
        clock=lambda: at,
        pinned_clock=mode == "demo",
    )
    with TestClient(app) as client:
        ready = client.get("/readyz")
        boolean = client.post("/v1/url-verdict", json={"url": CHECKOUT_URL})
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert ready.status_code == 503
    body = ready.json()
    assert body["status"] == "not_ready"
    assert body["mode"] == mode
    assert body["synthetic"] is (mode == "demo")
    assert body["pinned_clock"] is (mode == "demo")
    assert "required_evidence_future" in body["reasons"]
    assert "no_usable_required_source" in body["reasons"]
    assert {
        source["source_id"]: source["status"] for source in body["sources"]
    } == {"cert": "future", "phishtank": "future"}
    assert {
        source["source_id"]: source["age_seconds"] for source in body["sources"]
    } == {"cert": -3600, "phishtank": -3600}
    assert all(
        isinstance(source["age_seconds"], int) and source["age_seconds"] < 0
        for source in body["sources"]
    )
    assert "checkout.test" not in ready.text
    assert "both.test" not in ready.text
    assert "https://" not in ready.text

    # Future evidence is not usable for a favorable verdict.
    assert boolean.status_code == 409
    assert "safe" not in boolean.json()
    assert "required_evidence_stale_or_missing" in boolean.json()["reason_codes"]
    assert enum.status_code == 200
    enum_body = enum.json()
    assert enum_body["verdict"] == "Unknown"
    assert enum_body["verdict"] not in {"Safe", "Malicious"}
    assert enum_body["detections"] == 0
    assert type(enum_body["detections"]) is int


@pytest.mark.parametrize("mode", ["demo", "production"])
def test_fresh_adverse_hit_survives_a_future_required_source(
    tmp_path: Path, mode: str
) -> None:
    at = FIXTURE_CLOCK
    cert_checked = at - timedelta(minutes=10)
    state_dir = tmp_path / mode
    publish_generation(
        state_dir,
        [
            downloaded_update(
                "cert",
                "domain",
                checked_at=cert_checked,
                entries=("mixed.test",),
                stale_after_seconds=30 * 60,
            ),
            downloaded_update(
                "phishtank",
                "exact_url",
                checked_at=at,
                entries=("https://future-only.test/a",),
                stale_after_seconds=3 * 60 * 60,
            ),
        ],
        created_at=at,
        synthetic=mode == "demo",
        fixture_clock=at if mode == "demo" else None,
    )
    between = at - timedelta(minutes=5)
    app = create_app(
        store=GenerationStore(state_dir, clock=lambda: between),
        mode=mode,
        clock=lambda: between,
        pinned_clock=mode == "demo",
    )
    with TestClient(app) as client:
        ready = client.get("/readyz")
        future_boolean = client.post(
            "/v1/url-verdict", json={"url": "https://future-only.test/a"}
        )
        future_enum = client.post(
            "/v1/url-reputation", json={"url": "https://future-only.test/a"}
        )
        hit_boolean = client.post(
            "/v1/url-verdict", json={"url": "https://mixed.test/pay"}
        )
        hit_enum = client.post(
            "/v1/url-reputation", json={"url": "https://mixed.test/pay"}
        )

    assert ready.status_code == 503
    body = ready.json()
    assert body["mode"] == mode
    assert body["reasons"] == ["required_evidence_future"]
    assert {
        source["source_id"]: source["status"] for source in body["sources"]
    } == {"cert": "fresh", "phishtank": "future"}
    assert {
        source["source_id"]: source["age_seconds"] for source in body["sources"]
    } == {"cert": 300, "phishtank": -300}
    assert "mixed.test" not in ready.text
    assert "future-only.test" not in ready.text
    assert "https://" not in ready.text

    # The future exact entry cannot match at this instant.
    assert future_boolean.status_code == 409
    assert "safe" not in future_boolean.json()
    assert "required_evidence_stale_or_missing" in future_boolean.json()[
        "reason_codes"
    ]
    assert "fresh_abuse_match" not in future_boolean.json()["reason_codes"]
    assert future_enum.status_code == 200
    future_body = future_enum.json()
    assert future_body["verdict"] == "Unknown"
    assert future_body["detections"] == 0

    # A fresh adverse hit from another required source still wins.
    assert hit_boolean.status_code == 200
    assert hit_boolean.json() == {"safe": False}
    assert hit_enum.status_code == 200
    hit_body = hit_enum.json()
    assert hit_body["verdict"] == "Malicious"
    assert hit_body["detections"] == 1


# ---------------------------------------------------------------------------
# Model boundary at the HTTP adapter
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "score",
    [
        -0.1,
        -1.0,
        1.1,
        2.0,
        float("nan"),
        float("inf"),
        float("-inf"),
        True,
        False,
        "0.5",
        None,
    ],
)
def test_invalid_model_scores_never_produce_a_favorable_verdict(
    demo_state: Path, score: object
) -> None:
    app = make_app(
        demo_state,
        policy=THRESHOLD_POLICY,
        model=FixedModel(score),
    )
    with TestClient(app) as client:
        boolean = client.post("/v1/url-verdict", json={"url": CLEAN_URL})
        enum = client.post("/v1/url-reputation", json={"url": CLEAN_URL})

    assert boolean.status_code == 409
    assert "safe" not in boolean.json()
    assert enum.status_code == 200
    body = enum.json()
    assert body["verdict"] == "Unknown"
    assert body["verdict"] not in {"Safe", "Suspicious"}
    assert body["detections"] == 0
    assert type(body["detections"]) is int


def test_model_exception_never_produces_a_favorable_verdict(
    demo_state: Path,
) -> None:
    app = make_app(
        demo_state,
        policy=THRESHOLD_POLICY,
        model=RaisingModel(0.0),
    )
    with TestClient(app) as client:
        boolean = client.post("/v1/url-verdict", json={"url": CLEAN_URL})
        enum = client.post("/v1/url-reputation", json={"url": CLEAN_URL})

    assert boolean.status_code == 409
    assert "safe" not in boolean.json()
    assert enum.status_code == 200
    body = enum.json()
    assert body["verdict"] == "Unknown"
    assert body["summary"] == (
        "No fresh match and the released model is unavailable for this input."
    )
    assert body["detections"] == 0


def test_model_cannot_override_a_fresh_malicious_hit_at_the_adapter(
    demo_state: Path,
) -> None:
    app = make_app(
        demo_state,
        policy=THRESHOLD_POLICY,
        model=FixedModel(0.0),
    )
    with TestClient(app) as client:
        boolean = client.post("/v1/url-verdict", json={"url": CHECKOUT_URL})
        enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert boolean.status_code == 200
    assert boolean.json() == {"safe": False}
    assert enum.status_code == 200
    assert enum.json()["verdict"] == "Malicious"
    assert enum.json()["detections"] == 1


def test_model_without_a_release_identity_is_rejected(demo_state: Path) -> None:
    with pytest.raises(ValueError, match="missing_model_id"):
        make_app(
            demo_state,
            policy=THRESHOLD_POLICY,
            model=MissingIdentityModel(0.0),
        )


def test_model_with_a_mismatched_artifact_identity_is_rejected(
    demo_state: Path,
) -> None:
    with pytest.raises(ValueError, match="artifact_identity_mismatch"):
        make_app(
            demo_state,
            policy=THRESHOLD_POLICY,
            model=MismatchedIdentityModel(0.0),
        )


def test_model_without_a_release_manifest_is_rejected(demo_state: Path) -> None:
    with pytest.raises(ValueError, match="missing_release_manifest"):
        make_app(
            demo_state,
            policy=THRESHOLD_POLICY,
            model=NoManifestModel(0.0),
        )


def test_model_without_frozen_thresholds_is_rejected(demo_state: Path) -> None:
    with pytest.raises(ValueError, match="missing_frozen_thresholds"):
        make_app(
            demo_state,
            policy=DEFAULT_POLICY,
            model=FixedModel(0.0),
        )


# ---------------------------------------------------------------------------
# Bounded ingress body
# ---------------------------------------------------------------------------


def _asgi_request(
    app: object,
    *,
    path: str,
    headers: list[tuple[bytes, bytes]],
    body_chunks: list[bytes],
) -> tuple[int, bytes]:
    """Call the ASGI app directly so an invalid or absent Content-Length is testable."""

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "root_path": "",
        "headers": headers,
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }
    messages = [
        {
            "type": "http.request",
            "body": chunk,
            "more_body": index < len(body_chunks) - 1,
        }
        for index, chunk in enumerate(body_chunks)
    ]
    sent: list[dict[str, object]] = []

    async def receive() -> dict[str, object]:
        if messages:
            return messages.pop(0)
        return {"type": "http.disconnect"}

    async def send(message: dict[str, object]) -> None:
        sent.append(message)

    asyncio.run(app(scope, receive, send))  # type: ignore[operator]
    start = next(item for item in sent if item["type"] == "http.response.start")
    body = b"".join(
        item.get("body", b"")  # type: ignore[arg-type]
        for item in sent
        if item["type"] == "http.response.body"
    )
    return int(start["status"]), body  # type: ignore[arg-type]


def _headers_with_length(length: bytes) -> list[tuple[bytes, bytes]]:
    return [
        (b"content-type", b"application/json"),
        (b"content-length", length),
    ]


def test_oversize_json_body_is_a_sanitized_413(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    marker = "sekret-marker"
    body = json.dumps(
        {"url": "https://checkout.test/" + "a" * (MAX_REQUEST_BODY_BYTES + 1000) + marker}
    ).encode("utf-8")
    assert len(body) > MAX_REQUEST_BODY_BYTES

    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        verdict = client.post(
            "/v1/url-verdict",
            content=body,
            headers={"Content-Type": "application/json"},
        )
        reputation = client.post(
            "/v1/url-reputation",
            content=body,
            headers={"Content-Type": "application/json"},
        )

    for response in (verdict, reputation):
        assert response.status_code == 413
        payload = response.json()
        assert payload["error"] == "request_too_large"
        assert payload["reason_codes"] == ["body_too_large"]
        assert marker not in response.text
        assert "checkout.test" not in response.text
        assert "safe" not in payload

    assert marker not in caplog.text
    assert "checkout.test" not in caplog.text


def test_normal_body_still_works_after_the_ingress_limit(client: TestClient) -> None:
    response = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert response.status_code == 200
    assert response.json()["verdict"] == "Malicious"


@pytest.mark.parametrize("declared", [b"not-a-number", b"-1", b"1e3", b""])
def test_invalid_content_length_is_a_sanitized_400(
    client: TestClient, declared: bytes
) -> None:
    body = json.dumps({"url": CHECKOUT_URL}).encode("utf-8")
    status, raw = _asgi_request(
        client.app,
        path="/v1/url-verdict",
        headers=_headers_with_length(declared),
        body_chunks=[body],
    )

    payload = json.loads(raw)
    assert status == 400
    assert payload == {
        "error": "invalid_request",
        "reason_codes": ["invalid_content_length"],
    }
    assert b"checkout.test" not in raw
    assert b"sekret" not in raw


def test_conflicting_content_length_is_a_sanitized_400(client: TestClient) -> None:
    body = json.dumps({"url": CHECKOUT_URL}).encode("utf-8")
    status, raw = _asgi_request(
        client.app,
        path="/v1/url-reputation",
        headers=[
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"content-length", str(len(body) + 1).encode("ascii")),
        ],
        body_chunks=[body],
    )

    assert status == 400
    assert json.loads(raw) == {
        "error": "invalid_request",
        "reason_codes": ["invalid_content_length"],
    }


def test_declared_oversize_content_length_is_rejected_without_a_body(
    client: TestClient,
) -> None:
    status, raw = _asgi_request(
        client.app,
        path="/v1/url-verdict",
        headers=_headers_with_length(str(MAX_REQUEST_BODY_BYTES + 1).encode("ascii")),
        body_chunks=[b""],
    )

    assert status == 413
    assert json.loads(raw) == {
        "error": "request_too_large",
        "reason_codes": ["body_too_large"],
    }


def test_chunked_body_over_the_limit_is_a_sanitized_413(
    client: TestClient,
) -> None:
    marker = b"sekret-chunk-marker"
    chunks = [b'{"url": "https://checkout.test/', b"a" * MAX_REQUEST_BODY_BYTES, marker, b'"}']
    status, raw = _asgi_request(
        client.app,
        path="/v1/url-reputation",
        headers=[(b"content-type", b"application/json")],
        body_chunks=chunks,
    )

    assert status == 413
    payload = json.loads(raw)
    assert payload == {
        "error": "request_too_large",
        "reason_codes": ["body_too_large"],
    }
    assert marker not in raw
    assert b"checkout.test" not in raw


# ---------------------------------------------------------------------------
# No outbound networking in the request path
# ---------------------------------------------------------------------------


def test_decision_succeeds_with_outbound_networking_disabled(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def deny(*args: object, **kwargs: object) -> None:
        raise AssertionError("outbound network access attempted in request path")

    monkeypatch.setattr(socket, "create_connection", deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)
    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", deny)
    monkeypatch.setattr(urllib.request, "urlopen", deny)

    boolean = client.post("/v1/url-verdict", json={"url": CHECKOUT_URL})
    enum = client.post("/v1/url-reputation", json={"url": CHECKOUT_URL})

    assert boolean.status_code == 200
    assert boolean.json() == {"safe": False}
    assert enum.status_code == 200
    assert enum.json()["verdict"] == "Malicious"
