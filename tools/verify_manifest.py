"""Verify a Telegraph miner manifest and its declared HTTP mapping.

The verifier is deliberately conservative and offline-friendly:

* It checks the manifest against the documented closed schema and reports
  every problem with a stable path (for example ``endpoints.0.intents``).
* It loads the captured child-intent contracts from ``fixtures/protocol`` so
  that response types, enum spellings and numeric ranges are checked against
  the live capture rather than guessed from the manifest.
* It derives each outbound request from the manifest, not from the fixture:
  the URL uses the endpoint's ``external_path`` (``path`` remains the logical
  endpoint named by ``intent_mapping``), the HTTP method is the endpoint's
  declared ``method``, and the body is built from
  ``intent_mapping.<INTENT>.input`` using the fixture's canonical intent input.
  The fixture supplies the canonical input and expected output only.
* It supports the identity input mapping (``{from: url}``) and a constant
  (``{from: const, value: ...}``).  Any other transform, a ``vars`` block, a
  time source or an input ``how`` hint fails with the stable error
  ``unsupported_mapping``; it is never skipped to a pass.
* It rejects a declared endpoint that is missing, a mapped parameter the
  endpoint does not declare, a mapped value of the wrong declared type and a
  body that omits a required parameter.
* It resolves every ``intent_mapping`` output path against the actual JSON.
* It distinguishes a missing path, a null value, a wrong type, a value
  outside the captured enum or range, an expected-value mismatch and an HTTP
  error.  A Boolean ``false`` and a detection count of ``0`` are valid values.
* It treats 422 (malformed input), 409 (valid but inconclusive Boolean) and
  503 (no evidence infrastructure) as expected failure branches.  A branch
  that the server does not expose is reported as ``not_exercised``, never as
  a pass.
* Fixtures marked ``requires: model_injection`` describe a released-model
  outcome that the feed-only baseline cannot produce.  The default
  ``baseline`` profile does not send them; it reports ``not_exercised`` with
  ``skip_reason: model_not_injected`` and never counts them as passes.  The
  ``--include-model-only`` option sends them to a server that has a model
  injected (for example the in-process W04 fixture app).
* The 503 branch is only sent to an explicit ``--no-evidence-base-url``
  server.  Without that option the branch is ``not_exercised``; the verifier
  never fabricates a 503 by changing policy or state on the main base.

A pass proves the local HTTP mapping only.  It does not prove that a
Telegraph node can reach the base URL, that the id or slug is registered, or
that the public deployment works.  A loopback base is not node-reachable.

Profiles and exit codes
-----------------------
The default ``baseline`` profile exits 0 with summary status
``baseline_pass`` when every executed check and branch passed and only
model-only success fixtures were skipped.  ``--include-model-only`` selects
the ``full`` profile and requires those fixtures to pass as well.

* 0 = pass (full profile) or baseline_pass (only model-only fixtures skipped)
* 1 = a check failed, or the manifest/arguments are invalid
* 2 = incomplete: connection error, absent route, missing fixture or an
      unexercised branch (for example a 503 branch without
      ``--no-evidence-base-url``)
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import yaml

from threat_provider.intents import IntentCapture, ResponseField, load_capture

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FIXTURES_DIR = REPO_ROOT / "fixtures" / "protocol" / "responses"
DEFAULT_PROTOCOL_DIR = REPO_ROOT / "fixtures" / "protocol"
DEFAULT_TIMEOUT_SECONDS = 5.0

TOP_LEVEL_ALLOWED = frozenset(
    {
        "version",
        "kind",
        "id",
        "slug",
        "protocol",
        "name",
        "description",
        "base_url",
        "input_schema",
        "output_schema",
        "intent_mapping",
        "polling",
        "cache_ttl_sec",
        "rate_limit_per_sec",
        "circuit_threshold",
        "circuit_cooldown_seconds",
        "docs",
        "limitations",
        "errors",
        "auth",
        "endpoints",
        "semantics",
        "on_chain",
    }
)
TOP_LEVEL_REQUIRED = ("version", "kind", "id", "slug", "name", "base_url")
ENDPOINT_ALLOWED = frozenset(
    {
        "path",
        "external_path",
        "method",
        "description",
        "intents",
        "params",
        "endpoint_base_url",
        "content_type",
        "multipart_fields",
        "param_map",
    }
)
ENDPOINT_REQUIRED = ("path", "external_path", "method", "description", "intents")
METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
PARAM_GROUPS = frozenset({"body", "query", "path", "header", "multipart"})
PARAM_TYPES = frozenset({"string", "integer", "number", "boolean", "array", "object"})
PARAM_ALLOWED = frozenset({"name", "type", "intents", "description", "accepted_fields"})
SIGNAL_MAPPING_ALLOWED = frozenset({"confidence_field", "label_field", "reason_field"})
SLUG_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
BRANCH_MEANINGS = {
    422: "malformed or unsupported input",
    409: "valid but inconclusive Boolean",
    503: "no evidence infrastructure",
}
BRANCH_NAMES = {422: "invalid_input", 409: "inconclusive", 503: "no_evidence"}
MODEL_INJECTION_REQUIREMENT = "model_injection"
FIXTURE_REQUIRED = (
    "fixture_id",
    "intent",
    "endpoint",
    "method",
    "request",
    "expected_http_status",
    "note",
)

_MISSING = object()

UNSUPPORTED_MAPPING = "unsupported_mapping"
UNKNOWN_ENDPOINT = "unknown_endpoint"
UNKNOWN_PARAM = "unknown_param"
MISSING_REQUIRED_PARAM = "missing_required_param"
INVALID_PARAM_TYPE = "invalid_param_type"
METHOD_NOT_ALLOWED = "method_not_allowed"
EXTERNAL_PATH_NOT_SERVED = "external_path_not_served"
INPUT_SPEC_ALLOWED = frozenset(
    {"from", "value", "add_hours_from", "default_hours", "time_format", "how"}
)
UNSUPPORTED_INPUT_KEYS = frozenset(
    {"add_hours_from", "default_hours", "time_format", "how"}
)
TIME_SOURCES = frozenset({"now", "today", "tomorrow"})
OUTPUT_TRANSFORM_KEYS = frozenset({"formula", "unit", "reduce"})


class VerificationError(RuntimeError):
    """The verifier cannot continue with the requested evidence."""


class RequestBuildError(RuntimeError):
    """The manifest does not express an outbound request this tool can build.

    ``code`` is stable so that callers and tests can distinguish an unsupported
    transform from an absent route or a wrong response.
    """

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class Issue:
    path: str
    message: str

    def as_dict(self) -> dict[str, str]:
        return {"path": self.path, "message": self.message}


@dataclass(frozen=True)
class Resolution:
    status: str  # "present", "missing" or "null"
    value: Any = None
    detail: str = ""


@dataclass(frozen=True)
class OutboundRequest:
    """The request derived from the manifest, not from the fixture."""

    logical_endpoint: str
    external_path: str
    method: str
    body: Mapping[str, Any]
    query: Mapping[str, Any]


def _add(issues: list[Issue], path: str, message: str) -> None:
    issues.append(Issue(path, message))


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _is_int(value: Any) -> bool:
    return type(value) is int


def _is_number(value: Any) -> bool:
    return type(value) in (int, float)


def _valid_http_url(value: Any) -> bool:
    if not _is_nonempty_str(value):
        return False
    parsed = urlsplit(value)
    return (
        parsed.scheme in {"http", "https"}
        and bool(parsed.netloc)
        and parsed.username is None
        and parsed.password is None
    )


def validate_manifest_schema(data: Any) -> tuple[list[Issue], list[Issue]]:
    """Validate the documented closed schema.  Return (errors, warnings)."""

    issues: list[Issue] = []
    warnings: list[Issue] = []

    if not isinstance(data, Mapping):
        return [Issue("", "manifest root must be a YAML mapping")], warnings

    for key in data:
        if key not in TOP_LEVEL_ALLOWED:
            _add(issues, str(key), f"additional property {key!r} is not allowed")
    for key in TOP_LEVEL_REQUIRED:
        if key not in data:
            _add(issues, key, "missing required field")

    if "version" in data and data["version"] != "1":
        _add(issues, "version", 'must be the string "1"')
    if "kind" in data and data["kind"] not in {"miner", "validator", "subnet"}:
        _add(issues, "kind", "must be one of 'miner', 'validator' or 'subnet'")
    if "id" in data and (not _is_int(data["id"]) or data["id"] < 0):
        _add(issues, "id", "must be a non-negative integer")
    if "slug" in data:
        slug = data["slug"]
        if not isinstance(slug, str):
            _add(issues, "slug", "must be a string")
        elif SLUG_RE.fullmatch(slug) is None:
            _add(issues, "slug", "must be kebab-case matching ^[a-z0-9]+(-[a-z0-9]+)*$")
    if "name" in data and not _is_nonempty_str(data["name"]):
        _add(issues, "name", "must be a non-empty string")
    if "description" in data and not _is_nonempty_str(data["description"]):
        _add(issues, "description", "must be a non-empty string when present")
    if "base_url" in data and not _valid_http_url(data["base_url"]):
        _add(issues, "base_url", "must start with http:// or https:// and include a host")
    if "protocol" in data and data["protocol"] not in {"bittensor", "generic"}:
        _add(issues, "protocol", "must be 'bittensor' or 'generic'")

    supported_intents: set[str] | None = None
    if "semantics" not in data:
        _add(issues, "semantics", "missing required block")
    elif not isinstance(data["semantics"], Mapping):
        _add(issues, "semantics", "must be a mapping")
    else:
        semantics = data["semantics"]
        for key in semantics:
            if key not in {"signal_mapping", "supported_intents"}:
                _add(issues, f"semantics.{key}", "additional property is not allowed")
        raw_supported = semantics.get("supported_intents")
        if not isinstance(raw_supported, list) or not raw_supported:
            _add(issues, "semantics.supported_intents", "must be a non-empty list")
        else:
            supported_intents = set()
            for index, intent in enumerate(raw_supported):
                path = f"semantics.supported_intents.{index}"
                if not _is_nonempty_str(intent):
                    _add(issues, path, "must be a non-empty intent name")
                else:
                    supported_intents.add(intent)
        signal = semantics.get("signal_mapping")
        if signal is not None:
            if not isinstance(signal, Mapping):
                _add(issues, "semantics.signal_mapping", "must be a mapping")
            else:
                for key in signal:
                    if key not in SIGNAL_MAPPING_ALLOWED:
                        _add(
                            issues,
                            f"semantics.signal_mapping.{key}",
                            "additional property is not allowed",
                        )
                for key, value in signal.items():
                    if key in SIGNAL_MAPPING_ALLOWED and not _is_nonempty_str(value):
                        _add(
                            issues,
                            f"semantics.signal_mapping.{key}",
                            "must be a non-empty string",
                        )

    endpoints = data.get("endpoints")
    declared_endpoints: dict[str, Mapping[str, Any]] = {}
    if not isinstance(endpoints, list) or not endpoints:
        _add(issues, "endpoints", "must be a non-empty list")
    else:
        for index, endpoint in enumerate(endpoints):
            endpoint_issues, declared = _validate_endpoint(
                endpoint, index, supported_intents, warnings
            )
            issues.extend(endpoint_issues)
            if declared is not None:
                path, endpoint_object = declared
                if path in declared_endpoints:
                    _add(issues, f"endpoints.{index}.path", f"duplicate endpoint path {path!r}")
                else:
                    declared_endpoints[path] = endpoint_object
        if not any(
            isinstance(endpoint, Mapping) and endpoint.get("intents") for endpoint in endpoints
        ):
            _add(issues, "endpoints", "no endpoint declares any intents")

    intent_mapping = data.get("intent_mapping")
    if intent_mapping is not None:
        if not isinstance(intent_mapping, Mapping):
            _add(issues, "intent_mapping", "must be a mapping")
        else:
            for intent, entry in intent_mapping.items():
                issues.extend(
                    _validate_intent_mapping(
                        intent, entry, declared_endpoints, supported_intents
                    )
                )

    for key in (
        "cache_ttl_sec",
        "rate_limit_per_sec",
        "circuit_threshold",
        "circuit_cooldown_seconds",
    ):
        if key in data and (not _is_int(data[key]) or data[key] < 0):
            _add(issues, key, "must be a non-negative integer")

    for key in ("input_schema", "output_schema"):
        if key in data and not isinstance(data[key], (Mapping, bool)):
            _add(issues, key, "must be a JSON Schema object or boolean")

    if "docs" in data:
        issues.extend(_validate_docs(data["docs"]))
    if "limitations" in data:
        issues.extend(_validate_limitations(data["limitations"]))
    if "errors" in data:
        issues.extend(_validate_errors(data["errors"]))
    if "auth" in data:
        issues.extend(_validate_auth(data["auth"]))
    if "polling" in data:
        issues.extend(_validate_polling(data["polling"], data.get("kind")))
    if "on_chain" in data:
        issues.extend(_validate_on_chain(data["on_chain"]))

    return issues, warnings


def _validate_endpoint(
    endpoint: Any,
    index: int,
    supported_intents: set[str] | None,
    warnings: list[Issue],
) -> tuple[list[Issue], tuple[str, Mapping[str, Any]] | None]:
    issues: list[Issue] = []
    base = f"endpoints.{index}"
    if not isinstance(endpoint, Mapping):
        return [Issue(base, "must be a mapping")], None

    for key in endpoint:
        if key not in ENDPOINT_ALLOWED:
            _add(issues, f"{base}.{key}", "additional property is not allowed")
    for key in ENDPOINT_REQUIRED:
        if key not in endpoint:
            _add(issues, f"{base}.{key}", "missing required field")

    path = endpoint.get("path")
    if "path" in endpoint and (not _is_nonempty_str(path) or not path.startswith("/")):
        _add(issues, f"{base}.path", "must be a non-empty path starting with '/'")
    external_path = endpoint.get("external_path")
    if "external_path" in endpoint and (
        not _is_nonempty_str(external_path) or not external_path.startswith("/")
    ):
        _add(issues, f"{base}.external_path", "must be a non-empty path starting with '/'")
    method = endpoint.get("method")
    if "method" in endpoint and method not in METHODS:
        _add(issues, f"{base}.method", "must be one of GET, POST, PUT, PATCH or DELETE")
    if "description" in endpoint and not _is_nonempty_str(endpoint["description"]):
        _add(issues, f"{base}.description", "must be a non-empty string")

    endpoint_intents: list[str] = []
    raw_intents = endpoint.get("intents")
    if "intents" in endpoint:
        if not isinstance(raw_intents, list) or not raw_intents:
            _add(issues, f"{base}.intents", "must be a non-empty list")
        else:
            for intent_index, intent in enumerate(raw_intents):
                intent_path = f"{base}.intents.{intent_index}"
                if not _is_nonempty_str(intent):
                    _add(issues, intent_path, "must be a non-empty intent name")
                    continue
                endpoint_intents.append(intent)
                if supported_intents is not None and intent not in supported_intents:
                    _add(
                        issues,
                        intent_path,
                        f"intent {intent!r} is not listed in semantics.supported_intents",
                    )

    if "params" in endpoint:
        issues.extend(
            _validate_params(endpoint["params"], f"{base}.params", endpoint_intents, warnings)
        )
    elif "intents" in endpoint:
        warnings.append(
            Issue(
                f"{base}.params",
                "endpoint declares no params; the request builder has to guess field names",
            )
        )

    if "content_type" in endpoint and not _is_nonempty_str(endpoint["content_type"]):
        _add(issues, f"{base}.content_type", "must be a non-empty string")
    if "multipart_fields" in endpoint:
        fields = endpoint["multipart_fields"]
        if not isinstance(fields, list) or not all(_is_nonempty_str(item) for item in fields):
            _add(issues, f"{base}.multipart_fields", "must be a list of non-empty strings")
    if "param_map" in endpoint:
        param_map = endpoint["param_map"]
        if not isinstance(param_map, Mapping) or not all(
            isinstance(key, str) and _is_nonempty_str(value) for key, value in param_map.items()
        ):
            _add(issues, f"{base}.param_map", "must map parameter names to non-empty strings")
    if "endpoint_base_url" in endpoint and not _valid_http_url(endpoint["endpoint_base_url"]):
        _add(issues, f"{base}.endpoint_base_url", "must be an absolute http(s) URL")

    if _is_nonempty_str(path) and path.startswith("/"):
        return issues, (path, endpoint)
    return issues, None


def _validate_params(
    params: Any,
    base: str,
    endpoint_intents: list[str],
    warnings: list[Issue],
) -> list[Issue]:
    issues: list[Issue] = []
    if not isinstance(params, Mapping):
        return [Issue(base, "must be a mapping")]
    for group, group_value in params.items():
        group_path = f"{base}.{group}"
        if group not in PARAM_GROUPS:
            _add(
                issues,
                group_path,
                "unknown parameter location; expected body, query, path, header or multipart",
            )
            continue
        if not isinstance(group_value, Mapping):
            _add(issues, group_path, "must be a mapping with required and/or optional lists")
            continue
        for key in group_value:
            if key not in {"required", "optional"}:
                _add(issues, f"{group_path}.{key}", "additional property is not allowed")
        for section in ("required", "optional"):
            items = group_value.get(section)
            if items is None:
                continue
            section_path = f"{group_path}.{section}"
            if not isinstance(items, list):
                _add(issues, section_path, "must be a list")
                continue
            for index, param in enumerate(items):
                issues.extend(
                    _validate_param(
                        param, f"{section_path}.{index}", endpoint_intents, warnings
                    )
                )
    return issues


def _validate_param(
    param: Any,
    base: str,
    endpoint_intents: list[str],
    warnings: list[Issue],
) -> list[Issue]:
    issues: list[Issue] = []
    if not isinstance(param, Mapping):
        return [Issue(base, "must be a mapping")]
    for key in param:
        if key not in PARAM_ALLOWED:
            _add(issues, f"{base}.{key}", "additional property is not allowed")
    for key in ("name", "type", "intents"):
        if key not in param:
            _add(issues, f"{base}.{key}", "missing required field")

    if "name" in param and not _is_nonempty_str(param["name"]):
        _add(issues, f"{base}.name", "must be a non-empty string")
    if "type" in param and param["type"] not in PARAM_TYPES:
        _add(
            issues,
            f"{base}.type",
            "must be one of string, integer, number, boolean, array or object",
        )
    if "intents" in param:
        intents = param["intents"]
        if not isinstance(intents, list) or not intents:
            _add(issues, f"{base}.intents", "must be a non-empty list")
        else:
            for index, intent in enumerate(intents):
                intent_path = f"{base}.intents.{index}"
                if not _is_nonempty_str(intent):
                    _add(issues, intent_path, "must be a non-empty intent name or '*'")
                elif (
                    intent != "*"
                    and endpoint_intents
                    and intent not in endpoint_intents
                ):
                    _add(
                        issues,
                        intent_path,
                        f"intent {intent!r} is not declared on the endpoint",
                    )
    if "description" not in param:
        warnings.append(
            Issue(
                f"{base}.description",
                "parameter has no description; the request builder gets less guidance",
            )
        )
    elif not _is_nonempty_str(param["description"]):
        _add(issues, f"{base}.description", "must be a non-empty string")

    accepted = param.get("accepted_fields")
    if accepted is not None:
        if not isinstance(accepted, list):
            _add(issues, f"{base}.accepted_fields", "must be a list")
        else:
            for index, field in enumerate(accepted):
                field_path = f"{base}.accepted_fields.{index}"
                if not isinstance(field, Mapping):
                    _add(issues, field_path, "must be a mapping")
                    continue
                for key in field:
                    if key not in {"value", "intents", "description"}:
                        _add(issues, f"{field_path}.{key}", "additional property is not allowed")
                if "value" not in field:
                    _add(issues, f"{field_path}.value", "missing required field")
                field_intents = field.get("intents")
                if not isinstance(field_intents, list) or not field_intents:
                    _add(issues, f"{field_path}.intents", "must be a non-empty list")
                if "description" in field and not _is_nonempty_str(field["description"]):
                    _add(issues, f"{field_path}.description", "must be a non-empty string")
    return issues


def _validate_intent_mapping(
    intent: Any,
    entry: Any,
    declared_endpoints: Mapping[str, Mapping[str, Any]],
    supported_intents: set[str] | None,
) -> list[Issue]:
    issues: list[Issue] = []
    base = f"intent_mapping.{intent}"
    if not _is_nonempty_str(intent):
        _add(issues, base, "intent name must be a non-empty string")
    elif supported_intents is not None and intent not in supported_intents:
        _add(issues, base, f"intent {intent!r} is not listed in semantics.supported_intents")
    if not isinstance(entry, Mapping):
        return issues + [Issue(base, "must be a mapping")]

    for key in entry:
        if key not in {"endpoint", "vars", "input", "output"}:
            _add(issues, f"{base}.{key}", "additional property is not allowed")

    endpoint: Mapping[str, Any] | None = None
    endpoint_path = entry.get("endpoint")
    if "endpoint" not in entry:
        _add(issues, f"{base}.endpoint", "missing required field")
    elif not _is_nonempty_str(endpoint_path):
        _add(issues, f"{base}.endpoint", "must be a non-empty endpoint path")
    elif endpoint_path not in declared_endpoints:
        _add(
            issues,
            f"{base}.endpoint",
            f"does not reference a declared endpoint path ({endpoint_path!r})",
        )
    else:
        endpoint = declared_endpoints[endpoint_path]
        endpoint_intents = endpoint.get("intents")
        if isinstance(endpoint_intents, list) and intent not in endpoint_intents:
            _add(
                issues,
                f"{base}.endpoint",
                f"declared endpoint does not serve intent {intent!r}",
            )

    vars_block = entry.get("vars")
    if vars_block is not None:
        if not isinstance(vars_block, Mapping):
            _add(issues, f"{base}.vars", "must be a mapping")
        else:
            for name, description in vars_block.items():
                if not _is_nonempty_str(name):
                    _add(issues, f"{base}.vars", "variable names must be non-empty strings")
                if not _is_nonempty_str(description):
                    _add(issues, f"{base}.vars.{name}", "must be a non-empty description")

    input_block = entry.get("input")
    if input_block is not None:
        if not isinstance(input_block, Mapping):
            _add(issues, f"{base}.input", "must be a mapping")
        else:
            param_names = _endpoint_param_names(endpoint) if endpoint is not None else None
            for name, spec in input_block.items():
                input_path = f"{base}.input.{name}"
                if param_names is not None and name not in param_names:
                    _add(issues, input_path, "does not name a declared endpoint parameter")
                issues.extend(_validate_input_spec(spec, input_path))

    output = entry.get("output")
    if output is None:
        _add(issues, f"{base}.output", "missing required field")
    elif not isinstance(output, Mapping) or not output:
        _add(issues, f"{base}.output", "must map at least one response field")
    else:
        for field, spec in output.items():
            output_path = f"{base}.output.{field}"
            if not _is_nonempty_str(field):
                _add(issues, output_path, "response field name must be a non-empty string")
            if not isinstance(spec, Mapping):
                _add(issues, output_path, "must be a mapping")
                continue
            for key in spec:
                if key not in {"path", "unit", "reduce", "formula", "how"}:
                    _add(issues, f"{output_path}.{key}", "additional property is not allowed")
            path = spec.get("path")
            if not _is_nonempty_str(path):
                _add(issues, f"{output_path}.path", "must be a non-empty dot path")
            elif any(token == "" for token in path.split(".")):
                _add(issues, f"{output_path}.path", "dot path contains an empty segment")
            reduce_value = spec.get("reduce")
            if reduce_value is not None and reduce_value not in {
                "max",
                "min",
                "first",
                "last",
                "sum",
                "mean",
            }:
                _add(
                    issues,
                    f"{output_path}.reduce",
                    "must be one of max, min, first, last, sum or mean",
                )
            for key in ("unit", "formula", "how"):
                if key in spec and not _is_nonempty_str(spec[key]):
                    _add(issues, f"{output_path}.{key}", "must be a non-empty string")
    return issues


def _endpoint_param_names(endpoint: Mapping[str, Any]) -> set[str]:
    names: set[str] = set()
    params = endpoint.get("params")
    if not isinstance(params, Mapping):
        return names
    for group in params.values():
        if not isinstance(group, Mapping):
            continue
        for section in ("required", "optional"):
            items = group.get(section)
            if not isinstance(items, list):
                continue
            for param in items:
                if isinstance(param, Mapping) and _is_nonempty_str(param.get("name")):
                    names.add(param["name"])
    return names


def _validate_input_spec(spec: Any, base: str) -> list[Issue]:
    issues: list[Issue] = []
    if not isinstance(spec, Mapping):
        return [Issue(base, "must be a mapping")]
    for key in spec:
        if key not in {"from", "value", "add_hours_from", "default_hours", "time_format", "how"}:
            _add(issues, f"{base}.{key}", "additional property is not allowed")
    source = spec.get("from", _MISSING)
    if source is _MISSING:
        _add(issues, f"{base}.from", "missing required field")
    elif isinstance(source, str):
        if not _is_nonempty_str(source):
            _add(issues, f"{base}.from", "must be a non-empty string or list of strings")
        elif source == "const" and "value" not in spec:
            _add(issues, f"{base}.value", "is required when from is 'const'")
    elif isinstance(source, list) and source:
        for index, item in enumerate(source):
            if not _is_nonempty_str(item):
                _add(issues, f"{base}.from.{index}", "must be a non-empty string")
    else:
        _add(issues, f"{base}.from", "must be a non-empty string or list of strings")
    if "time_format" in spec and spec["time_format"] not in {"rfc3339", "date"}:
        _add(issues, f"{base}.time_format", "must be 'rfc3339' or 'date'")
    if "default_hours" in spec and not _is_number(spec["default_hours"]):
        _add(issues, f"{base}.default_hours", "must be a number")
    if "add_hours_from" in spec and not _is_nonempty_str(spec["add_hours_from"]):
        _add(issues, f"{base}.add_hours_from", "must be a non-empty string")
    if "how" in spec and not _is_nonempty_str(spec["how"]):
        _add(issues, f"{base}.how", "must be a non-empty string")
    return issues


def _validate_docs(docs: Any) -> list[Issue]:
    issues: list[Issue] = []
    if not isinstance(docs, Mapping):
        return [Issue("docs", "must be a mapping")]
    allowed = {"website", "documentation", "repository", "twitter", "discord"}
    for key in docs:
        if key not in allowed:
            _add(issues, f"docs.{key}", "additional property is not allowed")
    for key, value in docs.items():
        if key in allowed and not _is_nonempty_str(value):
            _add(issues, f"docs.{key}", "must be a non-empty string")
    return issues


def _validate_limitations(items: Any) -> list[Issue]:
    issues: list[Issue] = []
    if not isinstance(items, list):
        return [Issue("limitations", "must be a list")]
    allowed = {
        "code",
        "message",
        "param",
        "property",
        "value_bytes",
        "value_num",
        "operator",
        "window_seconds",
    }
    for index, item in enumerate(items):
        base = f"limitations.{index}"
        if not isinstance(item, Mapping):
            _add(issues, base, "must be a mapping")
            continue
        for key in item:
            if key not in allowed:
                _add(issues, f"{base}.{key}", "additional property is not allowed")
        if not _is_nonempty_str(item.get("code")):
            _add(issues, f"{base}.code", "must be a non-empty string")
        if not _is_nonempty_str(item.get("message")):
            _add(issues, f"{base}.message", "must be a non-empty string")
        if "property" in item and item["property"] not in {
            "size_bytes",
            "value",
            "length",
            "count",
            "rate",
        }:
            _add(
                issues,
                f"{base}.property",
                "must be size_bytes, value, length, count or rate",
            )
        if "operator" in item and item["operator"] not in {"lte", "lt", "gte", "gt", "eq"}:
            _add(issues, f"{base}.operator", "must be lte, lt, gte, gt or eq")
        if "value_bytes" in item and not _is_int(item["value_bytes"]):
            _add(issues, f"{base}.value_bytes", "must be an integer")
        if "value_num" in item and not _is_number(item["value_num"]):
            _add(issues, f"{base}.value_num", "must be a number")
        if "window_seconds" in item and (
            not _is_int(item["window_seconds"]) or item["window_seconds"] < 0
        ):
            _add(issues, f"{base}.window_seconds", "must be a non-negative integer")
    return issues


def _validate_errors(errors: Any) -> list[Issue]:
    issues: list[Issue] = []
    if not isinstance(errors, Mapping):
        return [Issue("errors", "must be a mapping")]
    allowed = {"message_path", "code_path", "status_path", "success_values"}
    for key in errors:
        if key not in allowed:
            _add(issues, f"errors.{key}", "additional property is not allowed")
    for key in ("message_path", "code_path", "status_path"):
        if key in errors and not _is_nonempty_str(errors[key]):
            _add(issues, f"errors.{key}", "must be a non-empty string")
    success_values = errors.get("success_values")
    if success_values is not None and (
        not isinstance(success_values, list)
        or not all(isinstance(value, str) for value in success_values)
    ):
        _add(issues, "errors.success_values", "must be a list of strings")
    return issues


def _validate_auth(auth: Any) -> list[Issue]:
    issues: list[Issue] = []
    if not isinstance(auth, Mapping):
        return [Issue("auth", "must be a mapping")]
    allowed = {"type", "env_var", "header_name", "value_prefix", "inject"}
    for key in auth:
        if key not in allowed:
            _add(issues, f"auth.{key}", "additional property is not allowed")
    if "type" not in auth:
        _add(issues, "auth.type", "missing required field")
    elif auth["type"] not in {"bearer", "header", "none"}:
        _add(issues, "auth.type", "must be bearer, header or none")
    for key in ("env_var", "header_name", "value_prefix"):
        if key in auth and not _is_nonempty_str(auth[key]):
            _add(issues, f"auth.{key}", "must be a non-empty string")
    inject = auth.get("inject")
    if inject is not None:
        if not isinstance(inject, list):
            _add(issues, "auth.inject", "must be a list")
        else:
            for index, item in enumerate(inject):
                base = f"auth.inject.{index}"
                if not isinstance(item, Mapping):
                    _add(issues, base, "must be a mapping")
                    continue
                for key in item:
                    if key not in {"in", "name", "secret", "env_var", "value_prefix"}:
                        _add(issues, f"{base}.{key}", "additional property is not allowed")
                if item.get("in") not in {"header", "query", "body", "multipart"}:
                    _add(issues, f"{base}.in", "must be header, query, body or multipart")
                if not _is_nonempty_str(item.get("name")):
                    _add(issues, f"{base}.name", "must be a non-empty string")
    return issues


def _validate_polling(polling: Any, kind: Any) -> list[Issue]:
    issues: list[Issue] = []
    if not isinstance(polling, Mapping):
        return [Issue("polling", "must be a mapping")]
    for key in polling:
        if key != "interval_seconds":
            _add(issues, f"polling.{key}", "additional property is not allowed")
    interval = polling.get("interval_seconds")
    if kind == "validator" and (not _is_int(interval) or interval <= 0):
        _add(
            issues,
            "polling.interval_seconds",
            "is required for kind 'validator' and must be a positive integer",
        )
    elif interval is not None and (not _is_int(interval) or interval <= 0):
        _add(issues, "polling.interval_seconds", "must be a positive integer")
    return issues


def _validate_on_chain(on_chain: Any) -> list[Issue]:
    issues: list[Issue] = []
    if not isinstance(on_chain, Mapping):
        return [Issue("on_chain", "must be a mapping")]
    for key in on_chain:
        if key not in {"transform", "min_price_usdc", "fields", "request"}:
            _add(issues, f"on_chain.{key}", "additional property is not allowed")
    if on_chain.get("transform") not in {"direct", "llm"}:
        _add(issues, "on_chain.transform", "must be 'direct' or 'llm'")
    if "min_price_usdc" in on_chain and not _is_number(on_chain["min_price_usdc"]):
        _add(issues, "on_chain.min_price_usdc", "must be a number")
    if "fields" in on_chain and not isinstance(on_chain["fields"], Mapping):
        _add(issues, "on_chain.fields", "must be a mapping")
    if "request" in on_chain and not isinstance(on_chain["request"], list):
        _add(issues, "on_chain.request", "must be a list")
    return issues


def validate_mapping_coverage(
    data: Any, captures: Mapping[str, IntentCapture]
) -> list[Issue]:
    """Check that each mapped intent covers exactly its captured response fields."""

    issues: list[Issue] = []
    if not isinstance(data, Mapping):
        return issues
    intent_mapping = data.get("intent_mapping")
    if not isinstance(intent_mapping, Mapping) or not intent_mapping:
        return [Issue("intent_mapping", "verification requires at least one intent mapping")]

    all_mapped: set[str] = set()
    for intent, entry in intent_mapping.items():
        capture = captures.get(intent)
        if capture is None:
            _add(
                issues,
                f"intent_mapping.{intent}",
                f"no protocol capture is available for intent {intent!r}",
            )
            continue
        output = entry.get("output") if isinstance(entry, Mapping) else None
        if not isinstance(output, Mapping):
            continue
        captured_fields = [field.name for field in capture.response_fields]
        captured_set = set(captured_fields)
        all_mapped.update(str(field) for field in output)
        for field in captured_fields:
            if field not in output:
                _add(
                    issues,
                    f"intent_mapping.{intent}.output",
                    f"captured response field {field!r} is not mapped",
                )
        for field in output:
            if field not in captured_set:
                _add(
                    issues,
                    f"intent_mapping.{intent}.output.{field}",
                    f"{field!r} is not a captured response field",
                )

    semantics = data.get("semantics")
    if isinstance(semantics, Mapping) and isinstance(semantics.get("signal_mapping"), Mapping):
        label = semantics["signal_mapping"].get("label_field")
        if _is_nonempty_str(label) and label not in all_mapped:
            _add(
                issues,
                "semantics.signal_mapping.label_field",
                f"label field {label!r} is not mapped by any intent_mapping output",
            )
    return issues


def load_captures(protocol_dir: Path) -> dict[str, IntentCapture]:
    """Load the W01 child-intent captures used for type, enum and range checks."""

    if not protocol_dir.is_dir():
        raise VerificationError(f"protocol capture directory not found: {protocol_dir}")
    captures: dict[str, IntentCapture] = {}
    for path in sorted(protocol_dir.glob("*.json")):
        try:
            capture = load_capture(path)
        except Exception as exc:  # noqa: BLE001 - report the capture, do not guess
            raise VerificationError(
                f"could not load protocol capture {path.name}: {exc}"
            ) from exc
        captures[capture.intent_id] = capture
    if not captures:
        raise VerificationError(f"no protocol captures found in {protocol_dir}")
    return captures


def load_fixtures(
    fixtures_dir: Path,
) -> tuple[list[dict[str, Any]], list[Issue], list[Issue]]:
    """Load and lightly validate every synthetic response fixture."""

    fixtures: list[dict[str, Any]] = []
    issues: list[Issue] = []
    warnings: list[Issue] = []
    if not fixtures_dir.is_dir():
        return [], [Issue("fixtures", f"fixtures directory not found: {fixtures_dir}")], warnings
    files = sorted(fixtures_dir.rglob("*.json"))
    if not files:
        return [], [Issue("fixtures", f"no JSON fixtures found in {fixtures_dir}")], warnings

    seen: set[str] = set()
    for path in files:
        label = path.relative_to(fixtures_dir).as_posix()
        fixture_path = f"fixtures.{label}"
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            _add(issues, fixture_path, f"could not read JSON: {exc}")
            continue
        if not isinstance(raw, Mapping):
            _add(issues, fixture_path, "fixture must be a JSON object")
            continue
        fixture = dict(raw)
        fixture["source"] = label

        for key in FIXTURE_REQUIRED:
            if key not in fixture:
                _add(issues, f"{fixture_path}.{key}", "missing required field")
        fixture_id = fixture.get("fixture_id")
        if not _is_nonempty_str(fixture_id):
            _add(issues, f"{fixture_path}.fixture_id", "must be a non-empty string")
        elif fixture_id in seen:
            _add(issues, f"{fixture_path}.fixture_id", f"duplicate fixture_id {fixture_id!r}")
        else:
            seen.add(fixture_id)
        if not _is_nonempty_str(fixture.get("intent")):
            _add(issues, f"{fixture_path}.intent", "must be a non-empty intent name")
        endpoint = fixture.get("endpoint")
        if not _is_nonempty_str(endpoint) or not endpoint.startswith("/"):
            _add(issues, f"{fixture_path}.endpoint", "must be a path starting with '/'")
        if fixture.get("method") not in METHODS:
            _add(
                issues,
                f"{fixture_path}.method",
                "must be one of GET, POST, PUT, PATCH or DELETE",
            )
        if not isinstance(fixture.get("request"), Mapping):
            _add(issues, f"{fixture_path}.request", "must be a JSON object")
        status = fixture.get("expected_http_status")
        if not _is_int(status) or not 100 <= status <= 599:
            _add(issues, f"{fixture_path}.expected_http_status", "must be an HTTP status integer")
        note = fixture.get("note")
        if not _is_nonempty_str(note):
            _add(issues, f"{fixture_path}.note", "must be a non-empty string")
        elif "synthetic" not in note.lower():
            warnings.append(
                Issue(
                    f"{fixture_path}.note",
                    "note does not state that the fixture is synthetic",
                )
            )
        response = fixture.get("response")
        if response is not None and not isinstance(response, Mapping):
            _add(issues, f"{fixture_path}.response", "must be a JSON object")
        if status == 200 and not isinstance(response, Mapping):
            _add(issues, f"{fixture_path}.response", "a success fixture needs a response object")
        requires = fixture.get("requires")
        if requires is not None:
            if requires != MODEL_INJECTION_REQUIREMENT:
                _add(
                    issues,
                    f"{fixture_path}.requires",
                    f"must be {MODEL_INJECTION_REQUIREMENT!r} when present",
                )
            if status != 200:
                _add(
                    issues,
                    f"{fixture_path}.requires",
                    "model_injection is only meaningful on an HTTP 200 fixture",
                )
        if status in BRANCH_MEANINGS:
            expected_branch = fixture.get("expected_branch")
            if expected_branch is not None and expected_branch != BRANCH_NAMES[status]:
                _add(
                    issues,
                    f"{fixture_path}.expected_branch",
                    f"must be {BRANCH_NAMES[status]!r} for HTTP {status}",
                )
        fixtures.append(fixture)
    return fixtures, issues, warnings


def resolve_path(document: Any, path: str) -> Resolution:
    """Resolve a dot path, distinguishing missing, null and present values."""

    if not isinstance(path, str) or path == "":
        return Resolution("missing", detail="empty path")
    current = document
    tokens = path.split(".")
    for index, token in enumerate(tokens):
        prefix = ".".join(tokens[:index]) or path
        if current is None:
            return Resolution("null", detail=f"{prefix} is null")
        if isinstance(current, Mapping):
            if token not in current:
                return Resolution("missing", detail=f"{prefix} is missing")
            current = current[token]
        elif isinstance(current, list):
            if not token.isdigit():
                return Resolution("missing", detail=f"{prefix} is not an array index")
            item_index = int(token)
            if item_index >= len(current):
                return Resolution("missing", detail=f"{prefix} index is out of range")
            current = current[item_index]
        else:
            return Resolution("missing", detail=f"{prefix} is not an object")
    if current is None:
        return Resolution("null", detail=f"{path} is null")
    return Resolution("present", value=current)


def classify_value(value: Any, field: ResponseField) -> tuple[str, str]:
    """Check an actual value against the captured response field contract."""

    field_type = field.type
    if field_type in {"bool", "boolean"}:
        if type(value) is not bool:
            return "wrong_type", f"expected a JSON boolean, got {type(value).__name__}"
    elif field_type == "string":
        if not isinstance(value, str):
            return "wrong_type", f"expected a string, got {type(value).__name__}"
    elif field_type == "enum":
        if not isinstance(value, str):
            return "wrong_type", f"expected an enum string, got {type(value).__name__}"
        if value not in field.allowed:
            return "out_of_enum", f"{value!r} is not one of {field.allowed!r}"
    elif field_type in {"number", "integer"}:
        if type(value) is bool or not isinstance(value, (int, float)):
            return "wrong_type", f"expected a number, got {type(value).__name__}"
        if field_type == "integer" and type(value) is not int:
            return "wrong_type", f"expected an integer, got {type(value).__name__}"
        if field.decimals == 0 and type(value) is not int:
            return "wrong_type", "the captured contract requires a zero-decimal number"
        if field.minimum is not None and value < field.minimum:
            return "out_of_range", f"{value!r} is below the captured minimum {field.minimum!r}"
        if field.maximum is not None and value > field.maximum:
            return "out_of_range", f"{value!r} is above the captured maximum {field.maximum!r}"
    elif field_type == "array":
        if not isinstance(value, list):
            return "wrong_type", f"expected an array, got {type(value).__name__}"
    elif field_type == "object":
        if not isinstance(value, Mapping):
            return "wrong_type", f"expected an object, got {type(value).__name__}"
    else:
        return "wrong_type", f"unknown captured response type {field_type!r}"
    return "pass", ""


def values_equal(actual: Any, expected: Any) -> bool:
    """Type-aware equality so that False and 0 are not conflated."""

    if type(actual) is bool or type(expected) is bool:
        return type(actual) is type(expected) and actual == expected
    return actual == expected


def _field_spec(capture: IntentCapture, name: str) -> ResponseField | None:
    return next((field for field in capture.response_fields if field.name == name), None)


def _matches_param_type(value: Any, param_type: Any) -> bool:
    if param_type == "string":
        return isinstance(value, str)
    if param_type == "integer":
        return type(value) is int
    if param_type == "number":
        return type(value) in (int, float)
    if param_type == "boolean":
        return type(value) is bool
    if param_type == "array":
        return isinstance(value, list)
    if param_type == "object":
        return isinstance(value, Mapping)
    return True


def _declared_param_locations(
    endpoint: Mapping[str, Any], intent: str
) -> tuple[dict[str, tuple[str, Mapping[str, Any]]], set[str]]:
    """Map each declared param to its location and collect required names.

    A required parameter only applies when its ``intents`` list names ``*`` or
    this intent.  An ambiguous duplicate name is unsupported rather than
    silently resolved to one location.
    """

    locations: dict[str, tuple[str, Mapping[str, Any]]] = {}
    required: set[str] = set()
    params = endpoint.get("params")
    if params is None:
        return locations, required
    if not isinstance(params, Mapping):
        raise RequestBuildError(
            UNSUPPORTED_MAPPING, "endpoint params is not a mapping"
        )
    for group, sections in params.items():
        if group not in PARAM_GROUPS:
            raise RequestBuildError(
                UNSUPPORTED_MAPPING,
                f"endpoint declares param location {group!r}; the verifier supports "
                "body and query only",
            )
        if not isinstance(sections, Mapping):
            raise RequestBuildError(
                UNSUPPORTED_MAPPING,
                f"endpoint params.{group} is not a mapping",
            )
        for section in ("required", "optional"):
            items = sections.get(section)
            if items is None:
                continue
            if not isinstance(items, list):
                raise RequestBuildError(
                    UNSUPPORTED_MAPPING,
                    f"endpoint params.{group}.{section} is not a list",
                )
            for param in items:
                if not isinstance(param, Mapping) or not _is_nonempty_str(
                    param.get("name")
                ):
                    raise RequestBuildError(
                        UNSUPPORTED_MAPPING,
                        f"endpoint params.{group}.{section} has an invalid parameter",
                    )
                name = str(param["name"])
                if name in locations:
                    raise RequestBuildError(
                        UNSUPPORTED_MAPPING,
                        f"endpoint declares parameter {name!r} in more than one place",
                    )
                locations[name] = (str(group), param)
                if section == "required":
                    intents = param.get("intents")
                    applies = (
                        not isinstance(intents, list)
                        or not intents
                        or "*" in intents
                        or intent in intents
                    )
                    if applies:
                        required.add(name)
    return locations, required


def build_outbound_request(
    fixture: Mapping[str, Any],
    mapping_entry: Mapping[str, Any],
    endpoint: Mapping[str, Any] | None,
    intent: str,
) -> OutboundRequest:
    """Build the request Telegraph would send from the manifest declaration.

    The fixture supplies canonical intent input values (for example
    ``request.url``).  The endpoint supplies the logical path, the outbound
    ``external_path`` and the method.  This function deliberately supports only
    direct input copies and constants; anything the verifier cannot prove is
    rejected instead of producing a green result.
    """

    if not isinstance(endpoint, Mapping):
        raise RequestBuildError(
            UNKNOWN_ENDPOINT,
            "intent_mapping endpoint does not resolve to a declared endpoint",
        )
    logical_endpoint = endpoint.get("path")
    external_path = endpoint.get("external_path")
    method = endpoint.get("method")
    if (
        not _is_nonempty_str(logical_endpoint)
        or not _is_nonempty_str(external_path)
        or method not in METHODS
    ):
        raise RequestBuildError(
            UNKNOWN_ENDPOINT,
            "the declared endpoint is missing path, external_path or a valid method",
        )

    vars_block = mapping_entry.get("vars")
    if vars_block:
        raise RequestBuildError(
            UNSUPPORTED_MAPPING,
            "intent_mapping vars require request extraction; the verifier cannot "
            "reproduce them",
        )

    input_block = mapping_entry.get("input")
    if not isinstance(input_block, Mapping) or not input_block:
        raise RequestBuildError(
            UNSUPPORTED_MAPPING,
            "intent_mapping input is missing; the verifier cannot derive the "
            "outbound request",
        )

    canonical_input = fixture.get("request")
    if not isinstance(canonical_input, Mapping):
        raise RequestBuildError(
            UNSUPPORTED_MAPPING, "the fixture has no canonical JSON request object"
        )

    if endpoint.get("multipart_fields"):
        raise RequestBuildError(
            UNSUPPORTED_MAPPING,
            "multipart endpoints are not supported by this verifier",
        )
    content_type = endpoint.get("content_type")
    if content_type is not None:
        media_type = str(content_type).split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            raise RequestBuildError(
                UNSUPPORTED_MAPPING,
                f"content_type {content_type!r} is not supported by this verifier",
            )

    param_map = endpoint.get("param_map")
    if param_map is None:
        param_map = {}
    elif not isinstance(param_map, Mapping):
        raise RequestBuildError(
            UNSUPPORTED_MAPPING, "endpoint param_map is not a mapping"
        )

    locations, required = _declared_param_locations(endpoint, intent)
    body: dict[str, Any] = {}
    query: dict[str, Any] = {}
    mapped_names: set[str] = set()

    for param_name, spec in input_block.items():
        if not _is_nonempty_str(param_name):
            raise RequestBuildError(
                UNSUPPORTED_MAPPING, "intent_mapping input has an invalid param name"
            )
        if not isinstance(spec, Mapping):
            raise RequestBuildError(
                UNSUPPORTED_MAPPING,
                f"intent_mapping input {param_name!r} is not a mapping",
            )
        for key in spec:
            if key not in INPUT_SPEC_ALLOWED:
                raise RequestBuildError(
                    UNSUPPORTED_MAPPING,
                    f"intent_mapping input {param_name!r} uses unsupported key {key!r}",
                )
        if any(key in spec for key in UNSUPPORTED_INPUT_KEYS):
            raise RequestBuildError(
                UNSUPPORTED_MAPPING,
                f"intent_mapping input {param_name!r} uses a time or transform hint "
                "the verifier cannot reproduce",
            )
        source = spec.get("from", _MISSING)
        if source is _MISSING:
            raise RequestBuildError(
                UNSUPPORTED_MAPPING,
                f"intent_mapping input {param_name!r} has no 'from' source",
            )
        if source == "const":
            if "value" not in spec:
                raise RequestBuildError(
                    UNSUPPORTED_MAPPING,
                    f"intent_mapping input {param_name!r} uses const without a value",
                )
            value = spec["value"]
        else:
            if "value" in spec:
                raise RequestBuildError(
                    UNSUPPORTED_MAPPING,
                    f"intent_mapping input {param_name!r} has 'value' without const",
                )
            if isinstance(source, list):
                raise RequestBuildError(
                    UNSUPPORTED_MAPPING,
                    f"intent_mapping input {param_name!r} reads several sources; the "
                    "verifier supports one direct source",
                )
            if not _is_nonempty_str(source) or source in TIME_SOURCES:
                raise RequestBuildError(
                    UNSUPPORTED_MAPPING,
                    f"intent_mapping input {param_name!r} uses unsupported source "
                    f"{source!r}",
                )
            if source not in canonical_input:
                raise RequestBuildError(
                    UNSUPPORTED_MAPPING,
                    f"intent_mapping input {param_name!r} reads {source!r}, which the "
                    "canonical fixture input does not provide",
                )
            value = canonical_input[source]

        declared = locations.get(str(param_name))
        if declared is None:
            raise RequestBuildError(
                UNKNOWN_PARAM,
                f"intent_mapping input {param_name!r} is not a declared endpoint "
                "parameter",
            )
        group, param = declared
        if not _matches_param_type(value, param.get("type")):
            raise RequestBuildError(
                INVALID_PARAM_TYPE,
                f"intent_mapping input {param_name!r} has value {value!r} that does "
                f"not match declared type {param.get('type')!r}",
            )
        if group == "body":
            body[str(param_name)] = value
        elif group == "query":
            upstream_name = param_map.get(param_name, param_name)
            if not _is_nonempty_str(upstream_name):
                raise RequestBuildError(
                    UNSUPPORTED_MAPPING,
                    f"param_map has no usable upstream name for {param_name!r}",
                )
            query[str(upstream_name)] = value
        else:
            raise RequestBuildError(
                UNSUPPORTED_MAPPING,
                f"intent_mapping input {param_name!r} is declared in {group!r}; the "
                "verifier supports body and query parameters only",
            )
        mapped_names.add(str(param_name))

    missing = sorted(required - mapped_names)
    if missing:
        raise RequestBuildError(
            MISSING_REQUIRED_PARAM,
            "the mapped request omits required endpoint parameter(s): "
            + ", ".join(missing),
        )

    return OutboundRequest(
        logical_endpoint=str(logical_endpoint),
        external_path=str(external_path),
        method=str(method).upper(),
        body=body,
        query=query,
    )


def check_output_mapping_subset(mapping_entry: Mapping[str, Any]) -> None:
    """Reject output transforms the verifier cannot compute.

    The verifier compares a resolved response value with the fixture's expected
    value.  It cannot reproduce a numeric formula, a unit conversion or a series
    reduction, so accepting those specifications would be a false assurance.
    """

    output = mapping_entry.get("output")
    if not isinstance(output, Mapping):
        return
    for field_name, spec in output.items():
        if not isinstance(spec, Mapping):
            continue
        for key in OUTPUT_TRANSFORM_KEYS:
            if key in spec and spec[key] is not None:
                raise RequestBuildError(
                    UNSUPPORTED_MAPPING,
                    f"intent_mapping output {field_name!r} uses unsupported "
                    f"transform {key!r}; the verifier cannot compute it",
                )


def _endpoint_url(base_url: str, endpoint: str) -> str:
    return base_url.rstrip("/") + endpoint


def _logical_route_status(
    base_url: str,
    outbound: OutboundRequest,
    timeout: float,
) -> int | None:
    """Probe the logical path only when it differs from the outbound path.

    A served logical path plus an absent ``external_path`` is a wrong-route
    manifest, not a missing deployment.  When both paths are the same (the
    current candidates) or neither is served, the result stays ambiguous and
    the caller reports the check as incomplete rather than a pass.
    """

    if outbound.logical_endpoint == outbound.external_path:
        return None
    try:
        response = _send(
            _endpoint_url(base_url, outbound.logical_endpoint),
            outbound.method,
            outbound.body,
            timeout,
            query=outbound.query,
        )
    except httpx.HTTPError:
        return None
    if response.status_code == 404:
        return None
    return response.status_code


def _send(
    url: str,
    method: str,
    request_body: Mapping[str, Any],
    timeout: float,
    *,
    query: Mapping[str, Any] | None = None,
) -> httpx.Response:
    method = method.upper()
    kwargs = {
        "timeout": timeout,
        "follow_redirects": False,
        "trust_env": False,
    }
    query_params = dict(query or {})
    if method in {"GET", "DELETE"}:
        sent_params = {**query_params, **dict(request_body)}
        return httpx.request(method, url, params=sent_params, **kwargs)
    return httpx.request(
        method,
        url,
        params=query_params or None,
        json=dict(request_body),
        **kwargs,
    )


def run_success_fixture(
    fixture: Mapping[str, Any],
    mapping_entry: Mapping[str, Any],
    capture: IntentCapture,
    base_url: str,
    timeout: float,
    *,
    endpoint: Mapping[str, Any] | None = None,
    declared_base: str | None = None,
    base_origin: str = "base_url",
) -> dict[str, Any]:
    """Derive the manifest request, send one success fixture and check outputs."""

    declared_endpoint = endpoint if isinstance(endpoint, Mapping) else {}
    check: dict[str, Any] = {
        "fixture_id": fixture.get("fixture_id"),
        "source": fixture.get("source"),
        "kind": "success",
        "intent": fixture.get("intent"),
        "endpoint": declared_endpoint.get("path") or fixture.get("endpoint"),
        "external_endpoint": declared_endpoint.get("external_path"),
        "method": str(declared_endpoint.get("method", "")).upper(),
        "request": None,
        "query": None,
        "declared_base": declared_base,
        "effective_base": base_url,
        "base_origin": base_origin,
        "public_base_verified": False,
        "expected_http_status": fixture.get("expected_http_status"),
        "actual_http_status": None,
        "status": "fail",
        "detail": "",
        "fields": [],
    }
    try:
        outbound = build_outbound_request(
            fixture, mapping_entry, endpoint, str(fixture.get("intent"))
        )
        check_output_mapping_subset(mapping_entry)
    except RequestBuildError as exc:
        check["status"] = "fail"
        check["error_code"] = exc.code
        check["detail"] = f"{exc.code}: {exc.detail}"
        return check

    check.update(
        {
            "endpoint": outbound.logical_endpoint,
            "external_endpoint": outbound.external_path,
            "method": outbound.method,
            "request": sanitize_request(outbound.body),
            "query": (
                sanitize_request(outbound.query) if outbound.query else None
            ),
        }
    )
    url = _endpoint_url(base_url, outbound.external_path)
    try:
        response = _send(
            url,
            outbound.method,
            outbound.body,
            timeout,
            query=outbound.query,
        )
    except httpx.HTTPError as exc:
        check["status"] = "error"
        check["detail"] = f"request failed: {type(exc).__name__}"
        return check

    check["actual_http_status"] = response.status_code
    if response.status_code == 405 and fixture["expected_http_status"] != 405:
        check["status"] = "fail"
        check["error_code"] = METHOD_NOT_ALLOWED
        check["detail"] = (
            f"{METHOD_NOT_ALLOWED}: the endpoint declares method {outbound.method}, "
            "but the server rejected it with HTTP 405"
        )
        return check
    if response.status_code == 404 and fixture["expected_http_status"] == 200:
        logical_status = _logical_route_status(base_url, outbound, timeout)
        if logical_status is not None:
            check["status"] = "fail"
            check["error_code"] = EXTERNAL_PATH_NOT_SERVED
            check["detail"] = (
                f"{EXTERNAL_PATH_NOT_SERVED}: declared external_path "
                f"{outbound.external_path!r} returned HTTP 404 while the logical "
                f"path {outbound.logical_endpoint!r} answered HTTP {logical_status}; "
                "Telegraph would call the wrong route"
            )
            return check
        check["status"] = "not_exercised"
        check["detail"] = (
            f"route is absent at declared external_path {outbound.external_path!r} "
            "(HTTP 404); the success check was not exercised"
        )
        return check
    if response.status_code != fixture["expected_http_status"]:
        check["detail"] = (
            f"expected HTTP {fixture['expected_http_status']}, got {response.status_code}"
        )
        return check
    try:
        body = response.json()
    except ValueError:
        check["detail"] = "response body is not valid JSON"
        return check
    if not isinstance(body, Mapping):
        check["detail"] = "response body is not a JSON object"
        return check

    output = mapping_entry.get("output")
    if not isinstance(output, Mapping):
        check["detail"] = "intent_mapping output is missing"
        return check
    expected_response = fixture.get("response")
    if not isinstance(expected_response, Mapping):
        check["detail"] = "fixture response is missing"
        return check

    all_passed = True
    for field_name, spec in output.items():
        if not isinstance(spec, Mapping):
            continue
        path = spec.get("path")
        field_check: dict[str, Any] = {
            "field": field_name,
            "path": path,
            "status": "fail",
            "detail": "",
            "expected": expected_response.get(field_name, "<not recorded>"),
            "actual": "<not resolved>",
        }
        field_spec = _field_spec(capture, field_name)
        if field_spec is None:
            field_check["status"] = "unmapped_field"
            field_check["detail"] = "no captured response field with this name"
            all_passed = False
            check["fields"].append(field_check)
            continue
        field_check["captured_type"] = field_spec.type
        if not isinstance(path, str):
            field_check["status"] = "missing"
            field_check["detail"] = "mapping path is not a string"
            all_passed = False
            check["fields"].append(field_check)
            continue

        resolution = resolve_path(body, path)
        if resolution.status != "present":
            field_check["status"] = resolution.status
            field_check["detail"] = resolution.detail
            all_passed = False
            check["fields"].append(field_check)
            continue
        field_check["actual"] = resolution.value
        status, detail = classify_value(resolution.value, field_spec)
        if status != "pass":
            field_check["status"] = status
            field_check["detail"] = detail
            all_passed = False
        elif field_name not in expected_response:
            field_check["status"] = "fixture_missing_expected"
            field_check["detail"] = "fixture does not record an expected value for this field"
            all_passed = False
        elif not values_equal(resolution.value, expected_response[field_name]):
            field_check["status"] = "value_mismatch"
            field_check["detail"] = (
                f"expected {expected_response[field_name]!r}, got {resolution.value!r}"
            )
            all_passed = False
        else:
            field_check["status"] = "pass"
        check["fields"].append(field_check)

    if all_passed:
        check["status"] = "pass"
    else:
        check["detail"] = "one or more mapped output fields failed"
    return check


def run_branch_fixture(
    fixture: Mapping[str, Any],
    mapping_entry: Mapping[str, Any],
    base_url: str,
    timeout: float,
    *,
    endpoint: Mapping[str, Any] | None = None,
    declared_base: str | None = None,
    base_origin: str = "base_url",
) -> dict[str, Any]:
    """Derive the manifest request, check one failure branch and reject fakes."""

    declared_endpoint = endpoint if isinstance(endpoint, Mapping) else {}
    check: dict[str, Any] = {
        "fixture_id": fixture.get("fixture_id"),
        "source": fixture.get("source"),
        "kind": "expected_failure",
        "intent": fixture.get("intent"),
        "endpoint": declared_endpoint.get("path") or fixture.get("endpoint"),
        "external_endpoint": declared_endpoint.get("external_path"),
        "method": str(declared_endpoint.get("method", "")).upper(),
        "request": None,
        "query": None,
        "declared_base": declared_base,
        "effective_base": base_url,
        "base_origin": base_origin,
        "public_base_verified": False,
        "expected_http_status": fixture.get("expected_http_status"),
        "actual_http_status": None,
        "status": "fail",
        "detail": "",
    }
    try:
        outbound = build_outbound_request(
            fixture, mapping_entry, endpoint, str(fixture.get("intent"))
        )
        check_output_mapping_subset(mapping_entry)
    except RequestBuildError as exc:
        check["status"] = "fail"
        check["error_code"] = exc.code
        check["detail"] = f"{exc.code}: {exc.detail}"
        return check

    check.update(
        {
            "endpoint": outbound.logical_endpoint,
            "external_endpoint": outbound.external_path,
            "method": outbound.method,
            "request": sanitize_request(outbound.body),
            "query": (
                sanitize_request(outbound.query) if outbound.query else None
            ),
        }
    )
    url = _endpoint_url(base_url, outbound.external_path)
    try:
        response = _send(
            url,
            outbound.method,
            outbound.body,
            timeout,
            query=outbound.query,
        )
    except httpx.HTTPError as exc:
        check["status"] = "error"
        check["detail"] = f"request failed: {type(exc).__name__}"
        return check

    check["actual_http_status"] = response.status_code
    expected_status = fixture["expected_http_status"]
    if response.status_code == 405 and expected_status != 405:
        check["status"] = "fail"
        check["error_code"] = METHOD_NOT_ALLOWED
        check["detail"] = (
            f"{METHOD_NOT_ALLOWED}: the endpoint declares method {outbound.method}, "
            "but the server rejected it with HTTP 405"
        )
        return check
    if response.status_code == 404 and expected_status != 404:
        logical_status = _logical_route_status(base_url, outbound, timeout)
        if logical_status is not None:
            check["status"] = "fail"
            check["error_code"] = EXTERNAL_PATH_NOT_SERVED
            check["detail"] = (
                f"{EXTERNAL_PATH_NOT_SERVED}: declared external_path "
                f"{outbound.external_path!r} returned HTTP 404 while the logical "
                f"path {outbound.logical_endpoint!r} answered HTTP {logical_status}; "
                "Telegraph would call the wrong route"
            )
            return check
        check["status"] = "not_exercised"
        check["detail"] = (
            f"route is absent at declared external_path {outbound.external_path!r} "
            "(HTTP 404); the branch was not exercised"
        )
        return check
    if response.status_code != expected_status:
        try:
            wrong_status_body = response.json()
        except ValueError:
            wrong_status_body = None
        output = mapping_entry.get("output")
        mapped_fields = set(output) if isinstance(output, Mapping) else set()
        fabricated_on_wrong_status = sorted(
            field
            for field in mapped_fields
            if isinstance(wrong_status_body, Mapping) and field in wrong_status_body
        )
        check["status"] = "fail"
        if fabricated_on_wrong_status:
            check["detail"] = (
                f"expected HTTP {expected_status}, got {response.status_code}; "
                "response contains fabricated mapped success field(s): "
                + ", ".join(fabricated_on_wrong_status)
            )
            check["fabricated_fields"] = fabricated_on_wrong_status
        else:
            check["detail"] = f"expected HTTP {expected_status}, got {response.status_code}"
        return check

    try:
        body = response.json()
    except ValueError:
        body = None
    output = mapping_entry.get("output")
    mapped_fields = set(output) if isinstance(output, Mapping) else set()
    fabricated: list[str] = []
    if isinstance(body, Mapping):
        fabricated = sorted(field for field in mapped_fields if field in body)
    if fabricated:
        check["status"] = "fail"
        check["detail"] = (
            "expected failure branch but the response contains fabricated mapped "
            "success field(s): " + ", ".join(fabricated)
        )
        check["fabricated_fields"] = fabricated
        return check
    check["status"] = "pass"
    check["detail"] = "expected failure status with no fabricated success fields"
    return check


def sanitize_request(request: Any) -> Any:
    """Keep synthetic .test values and redact anything that might be secret."""

    if not isinstance(request, Mapping):
        return {"redacted": "request is not a JSON object"}
    sanitized: dict[str, Any] = {}
    for key, value in request.items():
        sanitized[str(key)] = sanitize_request_value(value) if isinstance(value, str) else "<non-string>"
    return sanitized


def sanitize_request_value(value: str) -> str:
    if value.startswith(("http://", "https://")):
        try:
            host = urlsplit(value).hostname or ""
        except ValueError:
            host = ""
        if host == "test" or host.endswith(".test"):
            return value
        return "<redacted-non-test-url>"
    host_part = value.split("/", 1)[0].split(":", 1)[0].lower()
    if host_part == "test" or host_part.endswith(".test"):
        return value
    return "<redacted-non-test-input>"


def _normalized_base(value: str) -> str:
    return value.rstrip("/")


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    candidate = host.strip("[]").lower()
    if candidate == "localhost" or candidate.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def describe_base(declared: str, effective: str) -> dict[str, Any]:
    info: dict[str, Any] = {
        "declared": declared,
        "effective": effective,
        "overridden": _normalized_base(declared) != _normalized_base(effective),
        "loopback": False,
        "local_test_facility": False,
        "node_reachable": False,
        "public_base_verified": False,
        "invalid": False,
        "note": "",
    }
    parsed = urlsplit(effective)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        info["invalid"] = True
        info["note"] = "the effective base URL must be an absolute http(s) URL"
        return info
    if parsed.username is not None or parsed.password is not None:
        info["invalid"] = True
        info["note"] = "the effective base URL must not include credentials"
        return info
    info["loopback"] = _is_loopback_host(parsed.hostname)
    info["local_test_facility"] = bool(info["overridden"] or info["loopback"])
    # A loopback base is provably node-unreachable.  A public base's
    # reachability is unverified, so it is reported as null, not true.
    info["node_reachable"] = False if info["loopback"] else None
    if info["overridden"]:
        info["note"] = (
            "The declared base_url was overridden. This is a local test facility; "
            "the public base was not verified."
        )
    elif info["loopback"]:
        info["note"] = (
            "The declared base_url is loopback. A Telegraph node cannot reach it; "
            "the public base remains unresolved."
        )
    else:
        info["note"] = (
            "A local pass verifies the local HTTP mapping only. Registration, "
            "node reachability and the public deployment remain unverified."
        )
    return info


def describe_no_evidence_base(url: str) -> dict[str, Any]:
    """Describe the explicit base used only for the HTTP 503 branch.

    The no-evidence base must be a separate serve with no readable evidence
    generation.  The verifier never constructs a 503 by changing state on the
    main base.
    """

    info: dict[str, Any] = {
        "effective": _normalized_base(url),
        "loopback": False,
        "local_test_facility": False,
        "invalid": False,
        "purpose": "HTTP 503 no-evidence branch only",
        "note": "",
    }
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        info["invalid"] = True
        info["note"] = "the no-evidence base must be an absolute http(s) URL"
        return info
    if parsed.username is not None or parsed.password is not None:
        info["invalid"] = True
        info["note"] = "the no-evidence base must not include credentials"
        return info
    info["loopback"] = _is_loopback_host(parsed.hostname)
    info["local_test_facility"] = bool(info["loopback"])
    info["note"] = (
        "Explicit no-evidence test facility. The 503 fixtures are sent only to "
        "this base; the manifest base is not modified."
    )
    return info


def _effective_endpoint_base(
    endpoint: Mapping[str, Any], declared_base: str, override: str | None
) -> tuple[str, str]:
    """Return (base to call, which declaration supplied it).

    ``--base-url`` always wins so a local run cannot silently call a public
    endpoint.  Otherwise an endpoint-level ``endpoint_base_url`` overrides the
    top-level base exactly as the manifest reference describes.
    """

    if override:
        return _normalized_base(override), "base_url_override"
    endpoint_base = endpoint.get("endpoint_base_url")
    if _is_nonempty_str(endpoint_base):
        return _normalized_base(str(endpoint_base)), "endpoint_base_url"
    return _normalized_base(declared_base), "base_url"


def _display_path(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO_ROOT).as_posix()
    except (OSError, ValueError):
        return path.name if path.is_absolute() else path.as_posix()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _summary(
    status: str,
    exit_code: int,
    checks: list[dict[str, Any]],
    branches: Mapping[str, Mapping[str, Any]],
    incomplete_reasons: list[str],
    *,
    model_profile: str = "baseline",
    model_fixtures: list[str] | None = None,
) -> dict[str, Any]:
    skipped_model = [
        str(check.get("fixture_id"))
        for check in checks
        if check.get("skip_reason") == "model_not_injected"
    ]
    success_passed = sum(1 for check in checks if check["status"] == "pass")
    success_failed = sum(1 for check in checks if check["status"] == "fail")
    success_incomplete = sum(
        1
        for check in checks
        if check["status"] in {"error", "not_exercised"}
        and check.get("skip_reason") != "model_not_injected"
    )
    branch_passed = sum(1 for branch in branches.values() if branch["status"] == "pass")
    branch_failed = sum(1 for branch in branches.values() if branch["status"] == "fail")
    branch_not_exercised = sum(
        1 for branch in branches.values() if branch["status"] in {"not_exercised", "incomplete"}
    )
    branch_not_applicable = sum(
        1 for branch in branches.values() if branch["status"] == "not_applicable"
    )
    if skipped_model:
        model_status = "not_exercised"
    elif model_fixtures and model_profile == "full":
        model_status = "exercised"
    elif model_fixtures:
        model_status = "not_exercised"
    else:
        model_status = "not_applicable"
    return {
        "status": status,
        "exit_code": exit_code,
        "profile": model_profile,
        "success_checks": {
            "passed": success_passed,
            "failed": success_failed,
            "incomplete": success_incomplete,
            "model_skipped": len(skipped_model),
        },
        "model_injection": {
            "status": model_status,
            "fixtures": skipped_model if skipped_model else list(model_fixtures or []),
            "reason": (
                "model_not_injected: the feed-only baseline cannot emit Safe or "
                "Suspicious; these fixtures are not counted as passes"
                if skipped_model
                else (
                    "the full profile sent the model-only fixtures to the server"
                    if model_fixtures and model_profile == "full"
                    else "no model-only success fixture applies to this manifest"
                )
            ),
        },
        "branch_checks": {
            "passed": branch_passed,
            "failed": branch_failed,
            "not_exercised": branch_not_exercised,
            "not_applicable": branch_not_applicable,
        },
        "incomplete_reasons": incomplete_reasons,
    }


def run_verification(
    manifest_path: Path,
    base_url_override: str | None,
    fixtures_dir: Path,
    protocol_dir: Path,
    timeout: float,
    *,
    include_model_only: bool = False,
    no_evidence_base_url: str | None = None,
) -> tuple[dict[str, Any], int]:
    """Run the full verification and return (sanitized result, exit code)."""

    model_profile = "full" if include_model_only else "baseline"
    result: dict[str, Any] = {
        "tool": "tools.verify_manifest",
        "generated_at": _utc_now(),
        "verification_scope": "local-http-mapping-only",
        "evidence_mode": "synthetic-fixtures",
        "profile": {
            "name": model_profile,
            "model_injection": (
                "requested" if include_model_only else "not_injected"
            ),
            "description": (
                "The full profile sends model-only success fixtures; the server "
                "must supply a released model decision."
                if include_model_only
                else "The baseline profile skips model-only success fixtures and "
                "reports them not_exercised (model_not_injected). They are never "
                "counted as passes."
            ),
        },
        "manifest": None,
        "base_url": None,
        "no_evidence_base_url": None,
        "schema": {"status": "not_run", "errors": []},
        "fixtures": {"dir": _display_path(fixtures_dir), "count": 0, "errors": []},
        "warnings": [],
        "checks": [],
        "branches": {},
        "summary": {},
        "notes": [
            "A local pass proves the local HTTP mapping only.",
            "A Telegraph node cannot reach a loopback base_url.",
            "The pinned public base, id/slug registration and node mapping remain unverified.",
            "Outbound requests use the endpoint's declared external_path and method; path is the logical intent_mapping reference.",
            "The request body is built from intent_mapping input; unsupported transforms fail and are never skipped to a pass.",
            "The verifier sends only to the manifest base_url and the explicit no-evidence base; it never visits the submitted URL.",
            "The baseline profile never treats a model-only fixture as a pass.",
        ],
    }

    no_evidence_info: dict[str, Any] | None = None
    if no_evidence_base_url is not None:
        no_evidence_info = describe_no_evidence_base(no_evidence_base_url)
        result["no_evidence_base_url"] = no_evidence_info
        if no_evidence_info["invalid"]:
            result["summary"] = _summary(
                "fail",
                1,
                [],
                {},
                ["the no-evidence base URL is invalid"],
                model_profile=model_profile,
            )
            return result, 1

    try:
        raw_manifest = manifest_path.read_bytes()
    except OSError as exc:
        result["schema"] = {
            "status": "fail",
            "errors": [Issue("manifest", f"could not read manifest: {exc}").as_dict()],
        }
        result["summary"] = _summary(
            "fail",
            1,
            [],
            {},
            [f"could not read manifest: {exc}"],
            model_profile=model_profile,
        )
        return result, 1

    digest = hashlib.sha256(raw_manifest).hexdigest()
    result["manifest"] = {
        "path": _display_path(manifest_path),
        "sha256": digest,
        "bytes": len(raw_manifest),
    }

    try:
        data = yaml.safe_load(raw_manifest)
    except yaml.YAMLError as exc:
        result["schema"] = {
            "status": "fail",
            "errors": [Issue("manifest", f"invalid YAML: {exc}").as_dict()],
        }
        result["summary"] = _summary(
            "fail",
            1,
            [],
            {},
            ["the manifest is not valid YAML"],
            model_profile=model_profile,
        )
        return result, 1

    schema_issues, schema_warnings = validate_manifest_schema(data)
    result["warnings"].extend(issue.as_dict() for issue in schema_warnings)

    captures: dict[str, IntentCapture] = {}
    try:
        captures = load_captures(protocol_dir)
    except VerificationError as exc:
        _add(schema_issues, "protocol_captures", str(exc))
    if isinstance(data, Mapping):
        schema_issues.extend(validate_mapping_coverage(data, captures))

    result["schema"] = {
        "status": "pass" if not schema_issues else "fail",
        "errors": [issue.as_dict() for issue in schema_issues],
    }
    if schema_issues:
        result["summary"] = _summary(
            "fail",
            1,
            [],
            {},
            ["the manifest does not pass the documented schema"],
            model_profile=model_profile,
        )
        return result, 1

    if not isinstance(data, Mapping):  # defensive; schema already rejects this
        result["summary"] = _summary(
            "fail",
            1,
            [],
            {},
            ["manifest root is not a mapping"],
            model_profile=model_profile,
        )
        return result, 1

    declared_base = str(data["base_url"])
    effective_base = base_url_override if base_url_override else declared_base
    base_info = describe_base(declared_base, effective_base)
    result["base_url"] = base_info
    if base_info["invalid"]:
        result["summary"] = _summary(
            "fail",
            1,
            [],
            {},
            ["the effective base URL is invalid"],
            model_profile=model_profile,
        )
        return result, 1

    fixtures, fixture_issues, fixture_warnings = load_fixtures(fixtures_dir)
    result["fixtures"]["count"] = len(fixtures)
    result["fixtures"]["errors"] = [issue.as_dict() for issue in fixture_issues]
    result["warnings"].extend(issue.as_dict() for issue in fixture_warnings)
    if fixture_issues:
        result["summary"] = _summary(
            "fail",
            1,
            [],
            {},
            ["one or more response fixtures are invalid"],
            model_profile=model_profile,
        )
        return result, 1

    endpoints = data.get("endpoints")
    intent_mapping = data.get("intent_mapping")
    if not isinstance(endpoints, list) or not isinstance(intent_mapping, Mapping):
        result["summary"] = _summary(
            "fail",
            1,
            [],
            {},
            ["the manifest has no usable endpoints or intent mapping"],
            model_profile=model_profile,
        )
        return result, 1
    endpoint_by_path = {
        endpoint["path"]: endpoint
        for endpoint in endpoints
        if isinstance(endpoint, Mapping) and _is_nonempty_str(endpoint.get("path"))
    }

    applicable_success: list[dict[str, Any]] = []
    success_by_intent: dict[str, list[dict[str, Any]]] = {}
    applicable_branches: dict[int, list[dict[str, Any]]] = {}
    all_branches: dict[int, list[dict[str, Any]]] = {}
    not_applicable_branches: dict[int, list[str]] = {}

    for fixture in fixtures:
        status = fixture["expected_http_status"]
        if status in BRANCH_MEANINGS:
            all_branches.setdefault(status, []).append(fixture)
        intent = fixture["intent"]
        entry = intent_mapping.get(intent)
        if not isinstance(entry, Mapping):
            if status in BRANCH_MEANINGS:
                not_applicable_branches.setdefault(status, []).append(
                    str(fixture["fixture_id"])
                )
            continue
        endpoint_path = entry.get("endpoint")
        endpoint = endpoint_by_path.get(endpoint_path)
        if endpoint is None:
            if status in BRANCH_MEANINGS:
                not_applicable_branches.setdefault(status, []).append(
                    str(fixture["fixture_id"])
                )
            continue
        # The fixture's ``endpoint`` and ``method`` are documentation only.  The
        # outbound call is derived from this manifest endpoint, so a stale or
        # wrong fixture declaration cannot make a wrong manifest look green.
        if status == 200:
            applicable_success.append(fixture)
            success_by_intent.setdefault(intent, []).append(fixture)
        elif status in BRANCH_MEANINGS:
            applicable_branches.setdefault(status, []).append(fixture)

    incomplete_reasons: list[str] = []
    model_fixtures = [
        str(fixture["fixture_id"])
        for fixture in applicable_success
        if fixture.get("requires") == MODEL_INJECTION_REQUIREMENT
    ]
    for intent in intent_mapping:
        if not success_by_intent.get(intent):
            incomplete_reasons.append(
                f"fixtures.{intent}: no HTTP 200 response fixture is available"
            )

    for fixture in applicable_success:
        intent = fixture["intent"]
        if (
            fixture.get("requires") == MODEL_INJECTION_REQUIREMENT
            and not include_model_only
        ):
            entry = intent_mapping[intent]
            endpoint = endpoint_by_path[entry["endpoint"]]
            declared_endpoint_base = str(data["base_url"])
            effective_endpoint_base, base_origin = _effective_endpoint_base(
                endpoint,
                declared_endpoint_base,
                base_url_override,
            )
            skipped_check: dict[str, Any] = {
                "fixture_id": fixture.get("fixture_id"),
                "source": fixture.get("source"),
                "kind": "success",
                "intent": intent,
                "endpoint": endpoint.get("path"),
                "external_endpoint": endpoint.get("external_path"),
                "method": str(endpoint.get("method", "")).upper(),
                "request": None,
                "query": None,
                "declared_base": declared_endpoint_base,
                "effective_base": effective_endpoint_base,
                "base_origin": base_origin,
                "public_base_verified": False,
                "expected_http_status": 200,
                "actual_http_status": None,
                "status": "not_exercised",
                "skip_reason": "model_not_injected",
                "detail": (
                    "the feed-only baseline cannot emit Safe or Suspicious; this "
                    "fixture requires an injected released model decision and was "
                    "not sent. It is not counted as a pass."
                ),
                "fields": [],
            }
            # A model-only skip must not hide an unsupported mapping.  Build the
            # request even though it is not sent; an unsupported transform is a
            # manifest failure rather than a clean skip.
            try:
                build_outbound_request(
                    fixture, entry, endpoint, str(fixture.get("intent"))
                )
                check_output_mapping_subset(entry)
            except RequestBuildError as exc:
                skipped_check["status"] = "fail"
                skipped_check["error_code"] = exc.code
                skipped_check["detail"] = f"{exc.code}: {exc.detail}"
                skipped_check.pop("skip_reason", None)
            result["checks"].append(skipped_check)
            continue
        entry = intent_mapping[intent]
        capture = captures[intent]
        endpoint = endpoint_by_path[entry["endpoint"]]
        declared_endpoint_base = str(data["base_url"])
        effective_endpoint_base, base_origin = _effective_endpoint_base(
            endpoint,
            declared_endpoint_base,
            base_url_override,
        )
        result["checks"].append(
            run_success_fixture(
                fixture,
                entry,
                capture,
                effective_endpoint_base,
                timeout,
                endpoint=endpoint,
                declared_base=declared_endpoint_base,
                base_origin=base_origin,
            )
        )

    for check in result["checks"]:
        if (
            check["status"] in {"not_exercised", "error"}
            and check.get("skip_reason") != "model_not_injected"
        ):
            incomplete_reasons.append(
                f"fixture {check['fixture_id']}: {check['detail']}"
            )

    for status, meaning in BRANCH_MEANINGS.items():
        branch_key = str(status)
        all_for_status = all_branches.get(status, [])
        applicable = applicable_branches.get(status, [])
        not_applicable = not_applicable_branches.get(status, [])
        if not all_for_status:
            result["branches"][branch_key] = {
                "status": "not_exercised",
                "meaning": meaning,
                "checks": [],
                "not_applicable_fixtures": not_applicable,
                "detail": "no fixture is declared for this branch",
            }
            incomplete_reasons.append(f"branch {status} has no response fixture")
            continue
        if not applicable:
            result["branches"][branch_key] = {
                "status": "not_applicable",
                "meaning": meaning,
                "checks": [],
                "not_applicable_fixtures": not_applicable,
                "detail": (
                    "fixtures exist for this branch, but none belongs to an intent and "
                    "endpoint mapped by this manifest"
                ),
            }
            continue

        if status == 503 and no_evidence_info is None:
            result["branches"][branch_key] = {
                "status": "not_exercised",
                "meaning": meaning,
                "checks": [],
                "not_applicable_fixtures": not_applicable,
                "detail": (
                    "requires --no-evidence-base-url pointing at a server with no "
                    "readable evidence generation; the verifier does not fabricate a "
                    "503 on the main base"
                ),
            }
            incomplete_reasons.append(
                "branch 503 requires an explicit --no-evidence-base-url"
            )
            continue

        branch_checks: list[dict[str, Any]] = []
        branch_base = ""
        for fixture in applicable:
            intent = fixture["intent"]
            endpoint = endpoint_by_path[intent_mapping[intent]["endpoint"]]
            if status == 503 and no_evidence_info is not None:
                fixture_base = str(no_evidence_info["effective"])
                base_origin = "no_evidence_base_url"
            else:
                fixture_base, base_origin = _effective_endpoint_base(
                    endpoint,
                    str(data["base_url"]),
                    base_url_override,
                )
            if not branch_base:
                branch_base = fixture_base
            check = run_branch_fixture(
                fixture,
                intent_mapping[intent],
                fixture_base,
                timeout,
                endpoint=endpoint,
                declared_base=str(data["base_url"]),
                base_origin=base_origin,
            )
            check["base_url"] = fixture_base
            branch_checks.append(check)
        if any(check["status"] == "fail" for check in branch_checks):
            branch_status = "fail"
        elif any(check["status"] == "error" for check in branch_checks):
            branch_status = "incomplete"
        elif any(check["status"] == "not_exercised" for check in branch_checks):
            branch_status = "not_exercised"
        else:
            branch_status = "pass"
        result["branches"][branch_key] = {
            "status": branch_status,
            "meaning": meaning,
            "checks": branch_checks,
            "not_applicable_fixtures": not_applicable,
            "base_url": branch_base,
            "detail": "",
        }
        if branch_status == "not_exercised":
            incomplete_reasons.append(f"branch {status} was not exercised by the server")
        elif branch_status == "incomplete":
            incomplete_reasons.append(
                f"branch {status} could not be reached because the request failed"
            )

    checks = result["checks"]
    branches = result["branches"]
    failed = any(check["status"] == "fail" for check in checks) or any(
        branch["status"] == "fail" for branch in branches.values()
    )
    skipped_model = any(
        check.get("skip_reason") == "model_not_injected" for check in checks
    )
    incomplete = (
        any(
            check["status"] in {"error", "not_exercised"}
            and check.get("skip_reason") != "model_not_injected"
            for check in checks
        )
        or any(
            branch["status"] in {"incomplete", "not_exercised"}
            for branch in branches.values()
        )
        or bool(incomplete_reasons)
    )
    if failed:
        overall_status, exit_code = "fail", 1
    elif incomplete:
        overall_status, exit_code = "incomplete", 2
    elif skipped_model and not include_model_only:
        # Honestly distinguished from a full pass: every executed check passed,
        # but released-model outcomes were not exercised.
        overall_status, exit_code = "baseline_pass", 0
    else:
        overall_status, exit_code = "pass", 0
    result["summary"] = _summary(
        overall_status,
        exit_code,
        checks,
        branches,
        incomplete_reasons,
        model_profile=model_profile,
        model_fixtures=model_fixtures,
    )
    return result, exit_code


def _print_summary(result: Mapping[str, Any], exit_code: int) -> None:
    manifest = result.get("manifest") or {}
    print(f"manifest: {manifest.get('path', '<unknown>')}")
    print(f"manifest_sha256: {manifest.get('sha256', '<unknown>')}")
    profile = result.get("profile") or {}
    print(
        f"profile: {profile.get('name')} "
        f"(model_injection={profile.get('model_injection')})"
    )
    base = result.get("base_url") or {}
    print(
        "base_url: "
        f"declared={base.get('declared')} effective={base.get('effective')} "
        f"overridden={base.get('overridden')} loopback={base.get('loopback')}"
    )
    if base.get("note"):
        print(f"base_url_note: {base['note']}")
    print(
        "routing: outbound=endpoint.external_path method=endpoint.method "
        "body=intent_mapping.input"
    )
    no_evidence = result.get("no_evidence_base_url") or {}
    if no_evidence:
        print(
            "no_evidence_base_url: "
            f"effective={no_evidence.get('effective')} "
            f"loopback={no_evidence.get('loopback')}"
        )
    schema = result.get("schema") or {}
    print(f"schema: {schema.get('status')}")
    for issue in schema.get("errors", []):
        print(f"  schema_error {issue['path']}: {issue['message']}")
    for check in result.get("checks", []):
        if check.get("skip_reason") == "model_not_injected":
            print(
                f"check {check.get('fixture_id')}: not_exercised "
                f"(model_not_injected; not counted as a pass)"
            )
            continue
        print(
            f"check {check.get('fixture_id')}: {check.get('status')} "
            f"(HTTP {check.get('actual_http_status')}) "
            f"external_path={check.get('external_endpoint')} "
            f"method={check.get('method')}"
        )
        if check.get("status") != "pass" and check.get("detail"):
            print(f"  detail: {check['detail']}")
        for field in check.get("fields", []):
            if field.get("status") != "pass":
                print(
                    f"  field {field.get('field')} path={field.get('path')} "
                    f"status={field.get('status')} {field.get('detail', '')}"
                )
    for status, branch in (result.get("branches") or {}).items():
        print(
            f"branch {status}: {branch.get('status')} ({branch.get('meaning')})"
            + (f" base={branch['base_url']}" if branch.get("base_url") else "")
        )
        if branch.get("detail"):
            print(f"  {branch['detail']}")
        for check in branch.get("checks", []):
            if check.get("status") != "pass":
                print(
                    f"  branch_check {check.get('fixture_id')}: {check.get('status')} "
                    f"{check.get('detail', '')}"
                )
    summary = result.get("summary") or {}
    model = summary.get("model_injection") or {}
    print(
        f"model_injection: {model.get('status')} "
        f"fixtures={model.get('fixtures', [])}"
    )
    print(f"verification: {summary.get('status')} (exit {exit_code})")
    for reason in summary.get("incomplete_reasons", []):
        print(f"  incomplete: {reason}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate a Telegraph miner manifest and its local HTTP mapping. "
            "The outbound call uses each declared endpoint's external_path, method "
            "and intent_mapping input; the fixture supplies canonical input and "
            "expected output. A pass proves the local mapping only; a loopback base "
            "is not node-reachable."
        ),
        epilog=(
            "Profiles: the default baseline profile does not send fixtures marked "
            "requires=model_injection; it reports them not_exercised "
            "(model_not_injected) and never counts them as passes. With "
            "--include-model-only the full profile sends them and requires them to "
            "pass. The HTTP 503 branch is sent only to --no-evidence-base-url; "
            "without that option it is not_exercised. Exit codes: 0 = pass or "
            "baseline_pass (every executed check and branch passed; only model-only "
            "fixtures skipped); 1 = failed check or invalid input; 2 = incomplete "
            "(connection error, absent route, missing fixture or unexercised branch)."
        ),
    )
    parser.add_argument("--manifest", required=True, help="path to the miner YAML")
    parser.add_argument(
        "--base-url",
        default=None,
        help=(
            "explicit local base URL; replaces the base host only, never the "
            "declared external_path or method"
        ),
    )
    parser.add_argument(
        "--no-evidence-base-url",
        default=None,
        help=(
            "separate base serving no readable evidence generation; only the HTTP "
            "503 fixtures are sent there. Without it the 503 branch is "
            "not_exercised and the run is incomplete (exit 2)."
        ),
    )
    parser.add_argument(
        "--include-model-only",
        action="store_true",
        help=(
            "send fixtures marked requires=model_injection instead of reporting "
            "them not_exercised (model_not_injected). Use only against a server "
            "with an injected released model, such as the in-process W04 fixture "
            "app. The default baseline profile never counts them as passes."
        ),
    )
    parser.add_argument(
        "--fixtures-dir",
        default=str(DEFAULT_FIXTURES_DIR),
        help="directory containing synthetic response fixtures",
    )
    parser.add_argument(
        "--protocol-dir",
        default=str(DEFAULT_PROTOCOL_DIR),
        help="directory containing the W01 child-intent captures",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help="bounded HTTP timeout in seconds (default 5)",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="write the sanitized JSON result to this path",
    )
    args = parser.parse_args(argv)

    result, exit_code = run_verification(
        manifest_path=Path(args.manifest),
        base_url_override=args.base_url,
        fixtures_dir=Path(args.fixtures_dir),
        protocol_dir=Path(args.protocol_dir),
        timeout=args.timeout,
        include_model_only=args.include_model_only,
        no_evidence_base_url=args.no_evidence_base_url,
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(result, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    _print_summary(result, exit_code)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
