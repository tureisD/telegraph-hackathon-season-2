"""Typed projections of the Telegraph child intent contracts.

The live devnode response is authoritative.  These projections keep only the
public contract metadata needed to build and verify wire adapters: request
parameters, response fields, format versions, lifecycle, retrieval time and
source URL.  Miner listings, addresses and evaluation payloads are excluded.

Verification here is deliberately strict.  A drift in a required key, a native
type, an enum spelling or a size limit must fail loudly so that the fixture,
adapter and manifest are updated together.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

BOOLEAN_INTENT = "URL_SCAN_VERDICT"
ENUM_INTENT = "URL_SAFE_GENERAL"

ENUM_VERDICTS = ("Safe", "Suspicious", "Malicious", "Unknown")
BOOLEAN_FIELD = "safe"
ENUM_FIELDS = ("url", "verdict", "detections", "summary")

CAPTURE_MODES = ("live", "provisional")


class ContractError(ValueError):
    """A captured contract projection is missing or contradicts a public field."""


@dataclass(frozen=True)
class RequestParam:
    name: str
    type: str
    required: bool
    max_bytes: int | None


@dataclass(frozen=True)
class ResponseField:
    name: str
    type: str
    allowed: tuple[str, ...] = ()
    minimum: float | None = None
    maximum: float | None = None
    decimals: int | None = None
    scored: bool = False
    off_chain: bool = False


@dataclass(frozen=True)
class IntentCapture:
    intent_id: str
    source_url: str
    retrieved_at: str
    capture_mode: str
    lifecycle_state: str
    lifecycle_since: str
    contract_version: int
    request_schema_version: int
    request_served_by: str
    request_params: tuple[RequestParam, ...]
    response_format_version: int
    response_served_by: str
    response_fields: tuple[ResponseField, ...]
    onchain_format_version: int
    onchain_ready: bool
    onchain_url_max_bytes: int | None
    request_max_bytes: int | None


def _require_mapping(value: Any, path: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ContractError(f"{path}: expected a JSON object")
    return value


def _require_str(mapping: Mapping[str, Any], key: str, path: str) -> str:
    if key not in mapping:
        raise ContractError(f"{path}.{key}: missing")
    value = mapping[key]
    if not isinstance(value, str) or value == "":
        raise ContractError(f"{path}.{key}: expected a non-empty string")
    return value


def _require_int(mapping: Mapping[str, Any], key: str, path: str) -> int:
    if key not in mapping:
        raise ContractError(f"{path}.{key}: missing")
    value = mapping[key]
    # bool is a subclass of int; JSON true is not a valid integer field here.
    if type(value) is not int:
        raise ContractError(f"{path}.{key}: expected an integer")
    return value


def _require_bool(mapping: Mapping[str, Any], key: str, path: str) -> bool:
    if key not in mapping:
        raise ContractError(f"{path}.{key}: missing")
    value = mapping[key]
    if type(value) is not bool:
        raise ContractError(f"{path}.{key}: expected a JSON boolean")
    return value


def _optional_bool(mapping: Mapping[str, Any], key: str, path: str, default: bool) -> bool:
    if key not in mapping:
        return default
    value = mapping[key]
    if type(value) is not bool:
        raise ContractError(f"{path}.{key}: expected a JSON boolean")
    return value


def _optional_int_or_none(mapping: Mapping[str, Any], key: str, path: str) -> int | None:
    if key not in mapping or mapping[key] is None:
        return None
    value = mapping[key]
    if type(value) is not int or value <= 0:
        raise ContractError(f"{path}.{key}: expected a positive integer or null")
    return value


def _parse_range(value: Any, path: str) -> tuple[float | None, float | None]:
    if value is None:
        return None, None
    if not isinstance(value, (list, tuple)) or len(value) != 2:
        raise ContractError(f"{path}: expected a two-element range")
    low, high = value
    for item in (low, high):
        if type(item) not in (int, float):
            raise ContractError(f"{path}: range bounds must be numbers")
    if low > high:
        raise ContractError(f"{path}: range lower bound exceeds upper bound")
    return low, high


def _parse_request_param(raw: Any, path: str) -> RequestParam:
    obj = _require_mapping(raw, path)
    return RequestParam(
        name=_require_str(obj, "name", path),
        type=_require_str(obj, "type", path),
        required=_require_bool(obj, "required", path),
        max_bytes=_optional_int_or_none(obj, "max_bytes", path),
    )


def _parse_response_field(raw: Any, path: str, *, require_scored: bool = False) -> ResponseField:
    obj = _require_mapping(raw, path)
    allowed_raw = obj.get("allowed", ())
    if not isinstance(allowed_raw, (list, tuple)) or not all(
        isinstance(item, str) for item in allowed_raw
    ):
        raise ContractError(f"{path}.allowed: expected a list of strings")
    minimum, maximum = _parse_range(obj.get("range"), f"{path}.range")
    decimals = obj.get("decimals")
    if decimals is not None and type(decimals) is not int:
        raise ContractError(f"{path}.decimals: expected an integer")
    scored = _optional_bool(obj, "scored", path, require_scored)
    return ResponseField(
        name=_require_str(obj, "name", path),
        type=_require_str(obj, "type", path),
        allowed=tuple(allowed_raw),
        minimum=minimum,
        maximum=maximum,
        decimals=decimals,
        scored=scored,
        off_chain=_optional_bool(obj, "off_chain", path, False),
    )


def parse_capture(data: Mapping[str, Any]) -> IntentCapture:
    """Parse our projection of a child-intent capture."""

    lifecycle = _require_mapping(data.get("lifecycle"), "lifecycle")
    request = _require_mapping(data.get("request"), "request")
    response = _require_mapping(data.get("response"), "response")
    onchain = _require_mapping(data.get("onchain"), "onchain")

    raw_params = request.get("params")
    if not isinstance(raw_params, (list, tuple)):
        raise ContractError("request.params: expected a list")
    raw_fields = response.get("fields")
    if not isinstance(raw_fields, (list, tuple)):
        raise ContractError("response.fields: expected a list")

    onchain_request = onchain.get("request")
    if not isinstance(onchain_request, (list, tuple)):
        raise ContractError("onchain.request: expected a list")
    onchain_response = onchain.get("response")
    if not isinstance(onchain_response, (list, tuple)):
        raise ContractError("onchain.response: expected a list")

    onchain_url_max_bytes: int | None = None
    for index, raw_param in enumerate(onchain_request):
        obj = _require_mapping(raw_param, f"onchain.request[{index}]")
        if obj.get("name") == "url":
            onchain_url_max_bytes = _optional_int_or_none(
                obj, "max_bytes", f"onchain.request[{index}]"
            )

    request_max_bytes: int | None = None
    for index, raw_param in enumerate(raw_params):
        obj = _require_mapping(raw_param, f"request.params[{index}]")
        if obj.get("name") == "url":
            request_max_bytes = _optional_int_or_none(
                obj, "max_bytes", f"request.params[{index}]"
            )

    capture_mode = _require_str(data, "capture_mode", "")
    if capture_mode not in CAPTURE_MODES:
        raise ContractError(f"capture_mode: expected one of {CAPTURE_MODES!r}")

    return IntentCapture(
        intent_id=_require_str(data, "intent_id", ""),
        source_url=_require_str(data, "source_url", ""),
        retrieved_at=_require_str(data, "retrieved_at", ""),
        capture_mode=capture_mode,
        lifecycle_state=_require_str(lifecycle, "state", "lifecycle"),
        lifecycle_since=_require_str(lifecycle, "since", "lifecycle"),
        contract_version=_require_int(data, "contract_version", ""),
        request_schema_version=_require_int(request, "schema_version", "request"),
        request_served_by=_require_str(request, "served_by", "request"),
        request_params=tuple(
            _parse_request_param(raw, f"request.params[{index}]")
            for index, raw in enumerate(raw_params)
        ),
        response_format_version=_require_int(response, "format_version", "response"),
        response_served_by=_require_str(response, "served_by", "response"),
        response_fields=tuple(
            _parse_response_field(raw, f"response.fields[{index}]")
            for index, raw in enumerate(raw_fields)
        ),
        onchain_format_version=_require_int(onchain, "format_version", "onchain"),
        onchain_ready=_require_bool(onchain, "ready", "onchain"),
        onchain_url_max_bytes=onchain_url_max_bytes,
        request_max_bytes=request_max_bytes,
    )


def load_capture(path: str | Path) -> IntentCapture:
    with Path(path).open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    return parse_capture(_require_mapping(data, str(path)))


def _single_field(capture: IntentCapture, name: str) -> ResponseField:
    matches = [field for field in capture.response_fields if field.name == name]
    if len(matches) != 1:
        raise ContractError(
            f"{capture.intent_id}: expected exactly one response field {name!r}, "
            f"found {len(matches)}"
        )
    return matches[0]


def _single_url_param(capture: IntentCapture) -> RequestParam:
    matches = [param for param in capture.request_params if param.name == "url"]
    if len(matches) != 1:
        raise ContractError(
            f"{capture.intent_id}: expected exactly one request parameter 'url', "
            f"found {len(matches)}"
        )
    return matches[0]


def verify_boolean_intent(capture: IntentCapture, *, require_live: bool = False) -> None:
    """Verify the URL_SCAN_VERDICT projection used by the Boolean adapter."""

    if capture.intent_id != BOOLEAN_INTENT:
        raise ContractError(f"expected intent {BOOLEAN_INTENT!r}, got {capture.intent_id!r}")
    if require_live and capture.capture_mode != "live":
        raise ContractError("Boolean contract requires a live capture")
    if capture.lifecycle_state != "active":
        raise ContractError(f"intent lifecycle is {capture.lifecycle_state!r}, not 'active'")

    url = _single_url_param(capture)
    if url.type != "string" or url.required is not True:
        raise ContractError("request parameter 'url' must be a required string")

    if tuple(field.name for field in capture.response_fields) != (BOOLEAN_FIELD,):
        raise ContractError(
            f"Boolean response fields must be exactly ({BOOLEAN_FIELD!r},), "
            f"got {tuple(field.name for field in capture.response_fields)!r}"
        )
    safe = _single_field(capture, BOOLEAN_FIELD)
    if safe.type != "bool":
        raise ContractError(f"response field 'safe' must have type 'bool', got {safe.type!r}")
    if safe.allowed:
        raise ContractError("Boolean response field 'safe' must not declare enum values")

    if capture.onchain_ready is not True:
        raise ContractError("on-chain contract for URL_SCAN_VERDICT is not ready")


def verify_enum_intent(capture: IntentCapture, *, require_live: bool = False) -> None:
    """Verify the URL_SAFE_GENERAL projection used by the enum adapter."""

    if capture.intent_id != ENUM_INTENT:
        raise ContractError(f"expected intent {ENUM_INTENT!r}, got {capture.intent_id!r}")
    if require_live and capture.capture_mode != "live":
        raise ContractError("enum contract requires a live capture")
    if capture.lifecycle_state != "active":
        raise ContractError(f"intent lifecycle is {capture.lifecycle_state!r}, not 'active'")

    url = _single_url_param(capture)
    if url.type != "string" or url.required is not True:
        raise ContractError("request parameter 'url' must be a required string")
    if url.max_bytes is None or url.max_bytes <= 0:
        raise ContractError("enum request must declare the protocol 'url' byte limit")

    if tuple(field.name for field in capture.response_fields) != ENUM_FIELDS:
        raise ContractError(
            f"enum response fields must be exactly {ENUM_FIELDS!r}, "
            f"got {tuple(field.name for field in capture.response_fields)!r}"
        )

    verdict = _single_field(capture, "verdict")
    if verdict.type != "enum":
        raise ContractError(f"response field 'verdict' must be an enum, got {verdict.type!r}")
    if verdict.allowed != ENUM_VERDICTS:
        raise ContractError(
            f"verdict enum must be exactly {ENUM_VERDICTS!r}, got {verdict.allowed!r}"
        )

    detections = _single_field(capture, "detections")
    if detections.type != "number":
        raise ContractError(
            f"response field 'detections' must be a number, got {detections.type!r}"
        )
    if detections.decimals != 0:
        raise ContractError("response field 'detections' must have zero decimals")
    if detections.minimum != 0 or detections.maximum != 1000:
        raise ContractError("response field 'detections' must be bounded by [0, 1000]")

    url_field = _single_field(capture, "url")
    if url_field.type != "string" or url_field.off_chain is not True:
        raise ContractError("response field 'url' must be an off-chain string")

    summary = _single_field(capture, "summary")
    if summary.type != "string" or summary.off_chain is not True:
        raise ContractError("response field 'summary' must be an off-chain string")

    if capture.onchain_ready is not True:
        raise ContractError("on-chain contract for URL_SAFE_GENERAL is not ready")


def verify_capture(capture: IntentCapture, *, require_live: bool = False) -> None:
    if capture.intent_id == BOOLEAN_INTENT:
        verify_boolean_intent(capture, require_live=require_live)
    elif capture.intent_id == ENUM_INTENT:
        verify_enum_intent(capture, require_live=require_live)
    else:
        raise ContractError(f"unsupported intent {capture.intent_id!r}")
