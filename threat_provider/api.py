"""FastAPI HTTP surface for the URL reputation Provider.

The adapters here are deliberately thin: validate one strict JSON request,
parse the URL with the shared parser, open exactly one pinned snapshot for the
decision and project the pure :func:`threat_provider.policy.decide` result onto
the two wire contracts.  Classification performs no outbound network access,
starts no refresh and never persists a submitted URL.

Operating modes
---------------
``THREAT_PROVIDER_MODE`` is read once at the Uvicorn entry point and is fixed for
the lifetime of the application object:

``production`` (default)
    Operational evidence only.  A pinned ``THREAT_PROVIDER_AS_OF`` clock or a
    synthetic generation is a configuration error: readiness and inference both
    answer 503 instead of freezing freshness or serving fixture answers.

``demo`` / ``replay``
    Explicit local review paths.  They require a pinned clock and a synthetic
    generation; a non-synthetic generation is rejected.  ``demo`` serves the
    documented fixture review.  ``replay`` uses the same safety constraints for
    local counterfactual replay and is not an operational mode.

``THREAT_PROVIDER_STATE_DIR`` has no default.  Without it, ``/healthz`` still
answers 200 while ``/readyz`` and both verdict routes answer 503 ``no_store``.

Ingress limit
-------------
Every request body is bounded by :data:`MAX_REQUEST_BODY_BYTES` (8 KiB by
default) before JSON decoding, including a chunked body without
``Content-Length``.  The per-URL 4 KiB limit still applies inside the parsed
body.  An invalid ``Content-Length`` is a sanitized 400 and an oversize body is
a sanitized 413.  A reverse proxy in front of the service should enforce a
compatible or smaller limit.

Error bodies are fixed templates carrying only small stable reason codes.  The
framework's default validation handler is replaced because it can echo input
values, and URLs may contain invoice or payment secrets.
"""

from __future__ import annotations

import dataclasses
import os
from datetime import datetime, timezone
from typing import Callable, Protocol

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from . import __version__
from .feeds import ensure_aware_utc, parse_iso8601_utc
from .health import ReadinessReport, SourceHealth
from .model import validate_release_configuration
from .policy import (
    DEFAULT_POLICY,
    Decision,
    ModelScorer,
    Policy,
    decide,
)
from .store import GenerationStore, Snapshot, SnapshotError
from .urls import DEFAULT_MAX_BYTES, ParsedURL, URLInputError, parse_url

MODE_ENV = "THREAT_PROVIDER_MODE"
STATE_DIR_ENV = "THREAT_PROVIDER_STATE_DIR"
AS_OF_ENV = "THREAT_PROVIDER_AS_OF"

MODE_PRODUCTION = "production"
MODE_DEMO = "demo"
MODE_REPLAY = "replay"
MODES = (MODE_PRODUCTION, MODE_DEMO, MODE_REPLAY)
DEFAULT_MODE = MODE_PRODUCTION

REASON_NO_STORE = "no_store"
REASON_INVALID_MODE = "invalid_mode"
REASON_MISCONFIGURED_PINNED_CLOCK = "misconfigured_pinned_clock"
REASON_MODE_REQUIRES_PINNED_CLOCK = "mode_requires_pinned_clock"
REASON_SYNTHETIC_EVIDENCE_FORBIDDEN = "synthetic_evidence_forbidden"
REASON_DEMO_MODE_REQUIRES_SYNTHETIC = "demo_mode_requires_synthetic"
REASON_REQUEST_TOO_LARGE = "request_too_large"
REASON_BODY_TOO_LARGE = "body_too_large"
REASON_INVALID_CONTENT_LENGTH = "invalid_content_length"

WIRE_DETECTIONS_CAP = 1000
MAX_URL_BYTES = DEFAULT_MAX_BYTES

#: Maximum decoded request body accepted at the application ingress.  This is
#: deliberately much larger than one valid URL request and much smaller than a
#: feed payload.  Chunked bodies are counted while they are read.
MAX_REQUEST_BODY_BYTES = 8 * 1024


class SnapshotStore(Protocol):
    """The readiness and per-request snapshot surface used by the adapter."""

    def readiness(self) -> ReadinessReport: ...

    def open_snapshot(self) -> Snapshot | None: ...


class URLRequest(BaseModel):
    """Strict request body: exactly one required string ``url`` field."""

    model_config = ConfigDict(extra="forbid", strict=True)

    url: str


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _dedupe(values: object) -> list[str]:
    result: list[str] = []
    for value in values:  # type: ignore[union-attr]
        if value not in result:
            result.append(value)
    return result


def _configuration_reasons(mode: str, pinned_clock: bool) -> tuple[str, ...]:
    """Return mode/clock misconfiguration reasons fixed at app creation."""

    if mode not in MODES:
        return (REASON_INVALID_MODE,)
    if mode == MODE_PRODUCTION:
        return (REASON_MISCONFIGURED_PINNED_CLOCK,) if pinned_clock else ()
    if not pinned_clock:
        return (REASON_MODE_REQUIRES_PINNED_CLOCK,)
    return ()


def _snapshot_mode_reason(mode: str, synthetic: bool) -> str | None:
    """Return a mode/snapshot conflict, or ``None`` when they agree."""

    if mode == MODE_PRODUCTION and synthetic:
        return REASON_SYNTHETIC_EVIDENCE_FORBIDDEN
    if mode in (MODE_DEMO, MODE_REPLAY) and not synthetic:
        return REASON_DEMO_MODE_REQUIRES_SYNTHETIC
    return None


def _readiness_payload(
    report: ReadinessReport,
    policy_id: str | None,
    *,
    mode: str,
    synthetic: bool | None,
    pinned_clock: bool,
    extra_reasons: tuple[str, ...] = (),
) -> tuple[bool, dict[str, object]]:
    reasons = _dedupe([*extra_reasons, *report.reasons])

    if report.snapshot_id is None and "no_generation" not in reasons:
        reasons.append("no_generation")

    effective_policy = policy_id if policy_id is not None else report.policy_id
    if effective_policy is None and "no_policy" not in reasons:
        reasons.append("no_policy")

    required = [source for source in report.sources if source.required]
    if report.snapshot_id is not None:
        if not required:
            if "no_required_sources" not in reasons:
                reasons.append("no_required_sources")
        else:
            # A required source checked after the decision instant is a clock
            # or provenance violation.  Surface the distinct reason even when
            # another required source is fresh, and never call it usable.
            if any(source.status == "future" for source in required):
                if "required_evidence_future" not in reasons:
                    reasons.append("required_evidence_future")
            if not any(source.status == "fresh" for source in required):
                if "no_usable_required_source" not in reasons:
                    reasons.append("no_usable_required_source")

    ready = len(reasons) == 0
    degraded = any(source.status != "fresh" for source in required)

    body: dict[str, object] = {
        "status": "ready" if ready else "not_ready",
        "mode": mode,
        "synthetic": synthetic,
        "pinned_clock": pinned_clock,
        "snapshot_id": report.snapshot_id,
        "policy_id": effective_policy,
        "degraded": degraded,
        "sources": [
            {
                "source_id": source.source_id,
                "status": source.status,
                "required": source.required,
                "age_seconds": source.age_seconds,
            }
            for source in report.sources
        ],
        "reasons": reasons,
    }
    return ready, body


def _error(status_code: int, error: str, reason_codes: list[str]) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": error, "reason_codes": _dedupe(reason_codes)},
    )


def _validation_reason(exc: RequestValidationError) -> str:
    kinds: set[str] = set()
    for item in exc.errors():
        if isinstance(item, dict):
            kind = item.get("type")
            if isinstance(kind, str):
                kinds.add(kind)
    if "json_invalid" in kinds:
        return "malformed_json"
    if "missing" in kinds:
        return "missing_url"
    if "extra_forbidden" in kinds:
        return "extra_field"
    if "string_type" in kinds:
        return "invalid_type"
    if "model_attributes_type" in kinds:
        return "invalid_body"
    return "invalid_request"


def _summary(decision: Decision) -> str:
    """Return a constant evidence-based template.  Never include a URL or key."""

    if decision.verdict == "Malicious":
        scopes = {match.scope for match in decision.matched_sources}
        if scopes == {"exact_url"}:
            return "A fresh verified abuse entry matches this exact URL."
        if scopes == {"domain"}:
            return "The URL host is covered by a fresh verified abuse domain entry."
        return "Fresh verified abuse entries match this URL and its host."

    if decision.verdict == "Safe":
        return (
            "A released model placed this URL below its frozen low threshold; "
            "no fresh abuse match was found."
        )
    if decision.verdict == "Suspicious":
        return (
            "A released model placed this URL at or above its frozen high "
            "threshold; this is not a confirmed abuse finding."
        )

    if "required_evidence_stale_or_missing" in decision.reason_codes:
        return "Required feed evidence is stale or missing, so no conclusive verdict is possible."
    if "ip_literal_outside_model_scope" in decision.reason_codes:
        return "No fresh match; IP-literal inputs are outside the validated model scope."
    if "input_outside_model_scope" in decision.reason_codes:
        return "No fresh match; the input is outside the validated model scope."
    if "model_unavailable" in decision.reason_codes:
        return "No fresh match and the released model is unavailable for this input."
    return "No fresh match and insufficient evidence for a conclusive verdict."


class BodyLimitMiddleware:
    """Bound the request body before FastAPI decodes it as JSON.

    The guard counts a chunked body as it arrives and rejects a conflicting or
    malformed ``Content-Length``.  Rejections use the same fixed error template
    as the routes, so no body, URL or credential is echoed or logged.
    """

    def __init__(self, app: object, *, max_bytes: int) -> None:
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
            raise TypeError("max_bytes must be an integer")
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self.app = app
        self.max_bytes = max_bytes

    @staticmethod
    async def _reject(
        scope: dict[str, object],
        receive: Callable[[], object],
        send: Callable[[dict[str, object]], object],
        status_code: int,
        error: str,
        reason: str,
    ) -> None:
        response = JSONResponse(
            status_code=status_code,
            content={"error": error, "reason_codes": [reason]},
        )
        await response(scope, receive, send)  # type: ignore[arg-type]

    async def __call__(
        self,
        scope: dict[str, object],
        receive: Callable[[], object],
        send: Callable[[dict[str, object]], object],
    ) -> None:
        if scope.get("type") != "http" or scope.get("method") not in {
            "POST",
            "PUT",
            "PATCH",
        }:
            await self.app(scope, receive, send)  # type: ignore[operator]
            return

        headers = scope.get("headers") or ()
        raw_lengths = [
            value
            for key, value in headers  # type: ignore[misc]
            if key.lower() == b"content-length"
        ]
        if raw_lengths:
            lengths: set[int] = set()
            for raw in raw_lengths:
                try:
                    text = raw.decode("ascii").strip()
                except (AttributeError, UnicodeDecodeError):
                    await self._reject(
                        scope,
                        receive,
                        send,
                        400,
                        "invalid_request",
                        REASON_INVALID_CONTENT_LENGTH,
                    )
                    return
                if not text.isdigit():
                    await self._reject(
                        scope,
                        receive,
                        send,
                        400,
                        "invalid_request",
                        REASON_INVALID_CONTENT_LENGTH,
                    )
                    return
                lengths.add(int(text))
            if len(lengths) != 1:
                await self._reject(
                    scope,
                    receive,
                    send,
                    400,
                    "invalid_request",
                    REASON_INVALID_CONTENT_LENGTH,
                )
                return
            if next(iter(lengths)) > self.max_bytes:
                await self._reject(
                    scope,
                    receive,
                    send,
                    413,
                    "request_too_large",
                    REASON_BODY_TOO_LARGE,
                )
                return

        parts: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if not isinstance(message, dict):
                await self._reject(
                    scope,
                    receive,
                    send,
                    400,
                    "invalid_request",
                    REASON_INVALID_CONTENT_LENGTH,
                )
                return
            if message.get("type") == "http.disconnect":
                return
            if message.get("type") != "http.request":
                continue
            chunk = message.get("body", b"")
            if not isinstance(chunk, bytes):
                chunk = bytes(chunk)
            total += len(chunk)
            if total > self.max_bytes:
                await self._reject(
                    scope,
                    receive,
                    send,
                    413,
                    "request_too_large",
                    REASON_BODY_TOO_LARGE,
                )
                return
            parts.append(chunk)
            if not message.get("more_body", False):
                break

        body = b"".join(parts)
        delivered = False

        async def replay_receive() -> dict[str, object]:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {
                    "type": "http.request",
                    "body": body,
                    "more_body": False,
                }
            return {"type": "http.disconnect"}

        await self.app(scope, replay_receive, send)  # type: ignore[operator]


def _store_from_environment(clock: Callable[[], datetime]) -> GenerationStore | None:
    """Use an explicitly configured state directory, if one exists.

    There is deliberately no fallback directory.  A service without this
    variable still starts and answers ``/healthz``, but readiness and inference
    report ``no_store``.
    """

    configured = os.environ.get(STATE_DIR_ENV)
    if not configured:
        return None
    return GenerationStore(configured, clock=clock)


def _entrypoint_mode() -> str:
    """Return the configured mode; an empty value means the production default.

    Unknown non-empty values are preserved so readiness and inference can fail
    closed with ``invalid_mode`` instead of crashing at import.
    """

    return os.environ.get(MODE_ENV) or DEFAULT_MODE


def _entrypoint_clock() -> Callable[[], datetime]:
    """Return wall-clock time, or a pinned local-review instant.

    A synthetic demo generation is frozen at its fixture clock and ages out
    under wall-clock time.  ``THREAT_PROVIDER_AS_OF`` pins the entry-point clock
    to that documented decision instant for local review and replay.  The
    entry point rejects this variable in production mode.
    """

    raw = os.environ.get(AS_OF_ENV)
    if not raw:
        return utc_now
    try:
        fixed = parse_iso8601_utc(raw, field_name=AS_OF_ENV)
    except ValueError as exc:
        raise RuntimeError(f"{AS_OF_ENV} is not an ISO-8601 UTC instant") from exc
    return lambda: fixed


def _invalid_clock() -> datetime:
    """A configured clock that cannot be parsed: report it, do not crash."""

    raise ValueError(f"{AS_OF_ENV} is not an ISO-8601 UTC instant")


def _build_entrypoint_app() -> FastAPI:
    """Build the module-level app from the explicit environment contract."""

    mode = _entrypoint_mode()
    pinned_clock = bool(os.environ.get(AS_OF_ENV))
    try:
        clock = _entrypoint_clock()
    except RuntimeError:
        clock = _invalid_clock
    store = _store_from_environment(clock)
    return create_app(
        store=store,
        mode=mode,
        clock=clock,
        pinned_clock=pinned_clock,
    )


def create_app(
    *,
    store: SnapshotStore | None = None,
    policy: Policy | None = DEFAULT_POLICY,
    policy_id: str | None = None,
    model: ModelScorer | None = None,
    mode: str = DEFAULT_MODE,
    clock: Callable[[], datetime] = utc_now,
    pinned_clock: bool | None = None,
    max_body_bytes: int = MAX_REQUEST_BODY_BYTES,
) -> FastAPI:
    """Build the application with explicit, replaceable dependencies.

    ``store=None`` means no generation is configured, unless
    ``THREAT_PROVIDER_STATE_DIR`` names a state directory.  There is no default
    state directory.  ``mode`` and ``pinned_clock`` are fixed for the lifetime
    of the returned app; later environment changes are ignored.

    ``pinned_clock=None`` infers a pinned clock when ``clock`` is not the
    module wall clock.  Pass it explicitly in tests and deployment code.
    ``policy_id`` is a compatibility keyword for the W01 contract tests; new
    code should pass a :class:`Policy`.
    """

    if not isinstance(mode, str):
        raise TypeError("mode must be a string")
    if not callable(clock):
        raise TypeError("clock must be callable")
    if store is None:
        store = _store_from_environment(clock)
    if clock is utc_now:
        # A GenerationStore carries its own injected clock.  When the caller
        # supplies only that store, keep readiness and decisions on the same
        # reproducible instant instead of silently reverting to wall time.
        store_clock = getattr(store, "clock", None)
        if callable(store_clock):
            clock = store_clock
    if pinned_clock is None:
        pinned_clock = clock is not utc_now
    if not isinstance(pinned_clock, bool):
        raise TypeError("pinned_clock must be a boolean")
    config_reasons = _configuration_reasons(mode, pinned_clock)

    if policy_id is not None:
        policy = (
            dataclasses.replace(policy, policy_id=policy_id)
            if policy is not None
            else Policy(policy_id=policy_id)
        )

    if model is not None:
        # Fail closed before serving: a released scorer needs an identified
        # artifact, frozen thresholds, a feature order and a validated scope.
        validate_release_configuration(
            model,
            low_threshold=policy.low_threshold if policy is not None else None,
            high_threshold=policy.high_threshold if policy is not None else None,
        )

    app = FastAPI(
        title="Telegraph URL Reputation Provider",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.add_middleware(BodyLimitMiddleware, max_bytes=max_body_bytes)
    app.state.store = store
    app.state.policy = policy
    app.state.model = model
    app.state.mode = mode
    app.state.pinned_clock = pinned_clock
    app.state.clock = clock
    app.state.policy_id = policy.policy_id if policy is not None else None
    app.state.config_reasons = config_reasons

    def readiness_at() -> tuple[bool, dict[str, object]]:
        if store is None:
            report = ReadinessReport(reasons=(REASON_NO_STORE,))
            ready, body = _readiness_payload(
                report,
                None,
                mode=mode,
                synthetic=None,
                pinned_clock=pinned_clock,
                extra_reasons=config_reasons,
            )
            return ready, body

        try:
            at = ensure_aware_utc(clock(), field_name="clock")
        except (TypeError, ValueError):
            ready, body = _readiness_payload(
                ReadinessReport(reasons=("clock_invalid",)),
                policy.policy_id if policy is not None else None,
                mode=mode,
                synthetic=None,
                pinned_clock=pinned_clock,
                extra_reasons=config_reasons,
            )
            return ready, body

        if callable(getattr(store, "open_snapshot", None)):
            snapshot: Snapshot | None
            try:
                snapshot = store.open_snapshot()  # type: ignore[attr-defined]
            except SnapshotError:
                ready, body = _readiness_payload(
                    ReadinessReport(reasons=("invalid_generation",)),
                    policy.policy_id if policy is not None else None,
                    mode=mode,
                    synthetic=None,
                    pinned_clock=pinned_clock,
                    extra_reasons=config_reasons,
                )
                return ready, body
            if snapshot is None:
                ready, body = _readiness_payload(
                    ReadinessReport(reasons=("no_generation",)),
                    policy.policy_id if policy is not None else None,
                    mode=mode,
                    synthetic=None,
                    pinned_clock=pinned_clock,
                    extra_reasons=config_reasons,
                )
                return ready, body
            try:
                synthetic = snapshot.synthetic
                sources = snapshot.source_health(at)
                snapshot_id = snapshot.snapshot_id
            finally:
                snapshot.close()
            snapshot_guard = _snapshot_mode_reason(mode, synthetic)
            extra_reasons = (
                (*config_reasons, snapshot_guard)
                if snapshot_guard is not None
                else config_reasons
            )
            report = ReadinessReport(
                snapshot_id=snapshot_id,
                sources=sources,
            )
            ready, body = _readiness_payload(
                report,
                policy.policy_id if policy is not None else None,
                mode=mode,
                synthetic=synthetic,
                pinned_clock=pinned_clock,
                extra_reasons=extra_reasons,
            )
            return ready, body

        # A W01-style fake store exposes only readiness().  Its report carries
        # the policy identity it was constructed with; an explicit policy_id
        # keyword still wins for compatibility with the W01 contract tests.
        report = store.readiness()
        ready, body = _readiness_payload(
            report,
            policy_id,
            mode=mode,
            synthetic=None,
            pinned_clock=pinned_clock,
            extra_reasons=config_reasons,
        )
        return ready, body

    def decision_for(parsed: ParsedURL) -> tuple[Decision | None, JSONResponse | None]:
        if policy is None:
            return None, _error(503, "service_unavailable", ["no_policy"])
        if store is None:
            return None, _error(
                503,
                "service_unavailable",
                [*config_reasons, REASON_NO_STORE],
            )
        if config_reasons:
            return None, _error(
                503, "service_unavailable", list(config_reasons)
            )
        opener = getattr(store, "open_snapshot", None)
        if not callable(opener):
            return None, _error(
                503,
                "service_unavailable",
                [*config_reasons, REASON_NO_STORE],
            )
        try:
            at = ensure_aware_utc(clock(), field_name="clock")
        except (TypeError, ValueError):
            return None, _error(503, "service_unavailable", ["clock_invalid"])
        try:
            snapshot = opener()
        except SnapshotError:
            return None, _error(503, "service_unavailable", ["invalid_generation"])
        if snapshot is None:
            return None, _error(503, "service_unavailable", ["no_generation"])
        snapshot_guard = _snapshot_mode_reason(mode, snapshot.synthetic)
        if snapshot_guard is not None:
            snapshot.close()
            return None, _error(503, "service_unavailable", [snapshot_guard])
        try:
            try:
                decision = decide(
                    parsed=parsed,
                    snapshot=snapshot,
                    policy=policy,
                    at=at,
                    model=model,
                )
            except SnapshotError:
                return None, _error(
                    503, "service_unavailable", ["invalid_generation"]
                )
        finally:
            snapshot.close()
        return decision, None

    @app.exception_handler(RequestValidationError)
    async def request_validation_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return _error(422, "invalid_request", [_validation_reason(exc)])

    @app.exception_handler(URLInputError)
    async def url_input_handler(request: Request, exc: URLInputError) -> JSONResponse:
        return _error(422, "invalid_request", [exc.reason])

    @app.exception_handler(Exception)
    async def unhandled_handler(request: Request, exc: Exception) -> JSONResponse:
        return _error(500, "internal_error", ["internal_error"])

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> JSONResponse:
        ready, body = readiness_at()
        return JSONResponse(status_code=200 if ready else 503, content=body)

    @app.post("/v1/url-verdict")
    def url_verdict(request: URLRequest) -> JSONResponse:
        parsed = parse_url(request.url, max_bytes=MAX_URL_BYTES)
        decision, error = decision_for(parsed)
        if error is not None:
            return error
        assert decision is not None
        if decision.verdict == "Safe":
            return JSONResponse(status_code=200, content={"safe": True})
        if decision.verdict == "Malicious":
            return JSONResponse(status_code=200, content={"safe": False})
        return _error(409, "inconclusive", list(decision.reason_codes))

    @app.post("/v1/url-reputation")
    def url_reputation(request: URLRequest) -> JSONResponse:
        parsed = parse_url(request.url, max_bytes=MAX_URL_BYTES)
        decision, error = decision_for(parsed)
        if error is not None:
            return error
        assert decision is not None
        return JSONResponse(
            status_code=200,
            content={
                "url": parsed.url,
                "verdict": decision.verdict,
                "detections": min(int(decision.detections), WIRE_DETECTIONS_CAP),
                "summary": _summary(decision),
            },
        )

    return app


# Uvicorn entry point.  Nothing is served by default: choose the mode, state
# directory and (for demo/replay only) the fixture clock explicitly.
#
#   $env:THREAT_PROVIDER_MODE = "demo"
#   $env:THREAT_PROVIDER_STATE_DIR = ".local/demo"
#   $env:THREAT_PROVIDER_AS_OF = "2026-11-21T12:00:00Z"   # fixture clock
#   python -m uvicorn threat_provider.api:app
#
# Production leaves MODE unset (or sets "production") and AS_OF unset, and
# points STATE_DIR at a non-synthetic operational generation.  Misconfiguration
# keeps the process alive: /healthz stays 200 while /readyz and inference 503.
app = _build_entrypoint_app()
