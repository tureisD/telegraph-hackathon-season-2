"""Versioned local logistic model artifact and deterministic URL feature scorer.

The artifact is a hand-authored, checksum-sealed JSON document.  Loading it is
an all-or-nothing local operation: missing fields, wrong types, non-finite
numbers, duplicate or unknown feature names, invalid transforms/scope and a
checksum mismatch raise :class:`ModelArtifactError` instead of producing a
partially usable scorer.  A caller that cannot load the artifact must report
the model as unavailable; it must never fall back to a guessed score.

Feature extraction is pure and local.  It reads only the already parsed
:class:`threat_provider.urls.ParsedURL`; it never resolves DNS, fetches a page
or reads the network.  Ordering, transforms and the stable sigmoid are fixed
so the same artifact and input always produce the same score.

The artifact carries no decision thresholds.  ``0 <= low < high <= 1`` is a
caller-owned, separately frozen policy configuration; the model only supplies
a probability-like score.  The shipped ``fixtures/evaluation/model-toy.json``
is synthetic and was not fitted on any evaluation manifest.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

from .urls import ParsedURL

#: Supported artifact schema.  A version bump is required when the meaning or
#: required shape of a field changes.
ARTIFACT_SCHEMA_VERSION = "w05-linear-model/1"

#: Feature semantics version.  It names the definitions in
#: :func:`extract_features`, not the coefficients.
FEATURE_SCHEMA_VERSION = "url-features/1"

SUPPORTED_TRANSFORMS: tuple[str, ...] = ("identity", "log1p")

#: Every feature the scorer can compute.  An artifact may select a subset, in
#: its own stable order, but it may not invent a name.
FEATURE_NAMES: tuple[str, ...] = (
    "url_bytes",
    "hostname_bytes",
    "hostname_labels",
    "max_label_bytes",
    "path_depth",
    "path_bytes",
    "query_param_count",
    "has_query",
    "has_fragment",
    "punycode_label_count",
    "non_ascii_path",
    "brand_token_count",
    "hyphen_count_hostname",
    "digit_count_hostname",
    "shared_host_suffix",
)

_ALLOWED_ARTIFACT_FIELDS = frozenset(
    {
        "schema_version",
        "artifact_id",
        "feature_schema_version",
        "feature_order",
        "coefficients",
        "intercept",
        "transforms",
        "parameters",
        "scope",
        "checksum",
    }
)
_REQUIRED_ARTIFACT_FIELDS = (
    "schema_version",
    "artifact_id",
    "feature_order",
    "coefficients",
    "intercept",
    "scope",
    "checksum",
)
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_CHECKSUM_PREFIX = "sha256:"


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class ModelError(ValueError):
    """Base class for unusable model artifacts and out-of-scope scoring."""


class ModelArtifactError(ModelError):
    """The artifact is missing, corrupt, inconsistent or fails its checksum.

    ``reason`` is a stable machine-readable code.  The message never contains
    a submitted URL.
    """

    def __init__(
        self,
        reason: str,
        message: str,
        *,
        field: str | None = None,
    ) -> None:
        self.reason = reason
        self.field = field
        self.detail = message
        field_text = f" field {field!r}" if field is not None else ""
        super().__init__(f"{reason}{field_text}: {message}")


class ModelScopeError(ModelError):
    """A caller tried to score an input outside the artifact's declared scope."""

    def __init__(self, reason: str, message: str) -> None:
        self.reason = reason
        super().__init__(f"{reason}: {message}")


# ---------------------------------------------------------------------------
# Typed artifact values
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Transform:
    """One deterministic feature transform."""

    kind: str = "identity"

    def __post_init__(self) -> None:
        if self.kind not in SUPPORTED_TRANSFORMS:
            raise ValueError(
                f"unsupported transform {self.kind!r}; "
                f"expected one of {', '.join(SUPPORTED_TRANSFORMS)}"
            )

    def apply(self, value: float) -> float:
        if self.kind == "identity":
            return value
        if self.kind == "log1p":
            if value < 0:
                raise ModelError("log1p requires a non-negative feature value")
            return math.log1p(value)
        raise AssertionError("unreachable transform")


@dataclass(frozen=True)
class ModelScope:
    """Inputs the artifact declares it was validated for."""

    max_url_bytes: int
    allowed_schemes: tuple[str, ...]
    max_hostname_bytes: int | None = None

    def accepts(self, parsed: ParsedURL) -> bool:
        # IP literals are always outside scope, independent of artifact fields.
        if parsed.is_ip_literal:
            return False
        if parsed.scheme not in self.allowed_schemes:
            return False
        try:
            url_bytes = len(parsed.url.encode("utf-8"))
            hostname_bytes = len(parsed.hostname.encode("utf-8"))
        except UnicodeEncodeError:
            return False
        if url_bytes > self.max_url_bytes:
            return False
        if (
            self.max_hostname_bytes is not None
            and hostname_bytes > self.max_hostname_bytes
        ):
            return False
        return True


@dataclass(frozen=True)
class FeatureParameters:
    """Fixed dictionaries and category indicators used by feature extraction."""

    brand_tokens: tuple[str, ...] = ()
    shared_host_suffixes: tuple[str, ...] = ()


@dataclass(frozen=True)
class LogisticArtifact:
    """A validated, immutable logistic model artifact."""

    artifact_id: str
    schema_version: str
    feature_schema_version: str | None
    feature_order: tuple[str, ...]
    coefficients: tuple[float, ...]
    intercept: float
    transforms: Mapping[str, Transform]
    scope: ModelScope
    parameters: FeatureParameters
    checksum: str
    canonical_sha256: str


# ---------------------------------------------------------------------------
# Canonical bytes and checksum
# ---------------------------------------------------------------------------


def canonical_artifact_bytes(payload: Mapping[str, Any]) -> bytes:
    """Canonical JSON bytes of the artifact, excluding the checksum field.

    Submitting the same logical artifact as a file or a dict therefore yields
    the same digest.  Unknown top-level fields are included; the loader rejects
    them, but canonicalization itself does not silently drop data.
    """

    body = {key: value for key, value in payload.items() if key != "checksum"}
    return json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def artifact_checksum(payload: Mapping[str, Any]) -> str:
    """Return the ``sha256:<hex>`` checksum of the canonical artifact bytes."""

    try:
        encoded = canonical_artifact_bytes(payload)
    except (TypeError, ValueError) as exc:
        raise ModelArtifactError(
            "artifact_not_canonical",
            f"artifact cannot be represented as canonical JSON: {exc}",
        ) from None
    return _CHECKSUM_PREFIX + hashlib.sha256(encoded).hexdigest()


def seal_artifact(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copy of ``payload`` with a freshly computed checksum.

    This is a convenience for artifact authors and tests.  It does not validate
    the payload; :func:`load_model_artifact` always does.
    """

    body = dict(payload)
    body.pop("checksum", None)
    body["checksum"] = artifact_checksum(body)
    return body


def _canonical_digest(payload: Mapping[str, Any]) -> str:
    encoded = canonical_artifact_bytes(payload)
    return hashlib.sha256(encoded).hexdigest()


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _require_mapping(value: Any, *, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ModelArtifactError(
            "wrong_type", f"expected an object, got {type(value).__name__}", field=field
        )
    return value


def _require_string(value: Any, *, field: str) -> str:
    if not isinstance(value, str):
        raise ModelArtifactError(
            "wrong_type", f"expected str, got {type(value).__name__}", field=field
        )
    if not value.strip():
        raise ModelArtifactError("blank_field", "value is blank", field=field)
    return value


def _require_finite_number(value: Any, *, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ModelArtifactError(
            "wrong_type",
            f"expected a number, got {type(value).__name__}",
            field=field,
        )
    number = float(value)
    if not math.isfinite(number):
        raise ModelArtifactError(
            "non_finite", "number must be finite", field=field
        )
    return number


def _require_positive_int(value: Any, *, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ModelArtifactError(
            "wrong_type", f"expected an integer, got {type(value).__name__}", field=field
        )
    if value <= 0:
        raise ModelArtifactError("invalid_scope", "value must be positive", field=field)
    return value


def _require_string_sequence(value: Any, *, field: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise ModelArtifactError(
            "wrong_type", "expected an array of strings", field=field
        )
    result: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise ModelArtifactError(
                "wrong_type",
                f"item {index} must be a string, got {type(item).__name__}",
                field=field,
            )
        if not item.strip():
            raise ModelArtifactError(
                "blank_field", f"item {index} is blank", field=field
            )
        result.append(item)
    return tuple(result)


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def _read_payload(source: str | Path | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(source, Mapping):
        return dict(source)
    if not isinstance(source, (str, Path)):
        raise ModelArtifactError(
            "wrong_source",
            "expected a filesystem path or an artifact object, "
            f"got {type(source).__name__}",
        )
    path = Path(source)
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        raise ModelArtifactError(
            "artifact_missing", f"model artifact not found: {path}"
        ) from None
    except OSError as exc:
        raise ModelArtifactError(
            "artifact_unreadable", f"model artifact could not be read: {exc}"
        ) from None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ModelArtifactError(
            "artifact_invalid_encoding", "model artifact is not valid UTF-8"
        ) from None
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ModelArtifactError(
            "artifact_invalid_json",
            f"model artifact is not valid JSON: {exc.msg} at column {exc.colno}",
        ) from None
    if not isinstance(payload, dict):
        raise ModelArtifactError(
            "artifact_not_object",
            f"artifact root must be an object, got {type(payload).__name__}",
        )
    return payload


def _validate_scope(value: Any) -> ModelScope:
    scope = _require_mapping(value, field="scope")
    unknown = set(scope) - {"max_url_bytes", "allowed_schemes", "max_hostname_bytes"}
    if unknown:
        raise ModelArtifactError(
            "unknown_field",
            "unknown scope field(s): "
            + ", ".join(sorted(str(item) for item in unknown)),
            field="scope",
        )
    if "max_url_bytes" not in scope:
        raise ModelArtifactError(
            "missing_field", "scope.max_url_bytes is required", field="scope.max_url_bytes"
        )
    if "allowed_schemes" not in scope:
        raise ModelArtifactError(
            "missing_field", "scope.allowed_schemes is required", field="scope.allowed_schemes"
        )
    max_url_bytes = _require_positive_int(
        scope["max_url_bytes"], field="scope.max_url_bytes"
    )
    schemes = _require_string_sequence(
        scope["allowed_schemes"], field="scope.allowed_schemes"
    )
    if not schemes:
        raise ModelArtifactError(
            "invalid_scope", "at least one allowed scheme is required", field="scope"
        )
    normalized_schemes: list[str] = []
    for scheme in schemes:
        lowered = scheme.lower()
        if lowered not in _ALLOWED_SCHEMES:
            raise ModelArtifactError(
                "invalid_scope",
                f"unsupported scheme {scheme!r}; expected http and/or https",
                field="scope.allowed_schemes",
            )
        if lowered not in normalized_schemes:
            normalized_schemes.append(lowered)
    max_hostname_bytes: int | None = None
    if "max_hostname_bytes" in scope and scope["max_hostname_bytes"] is not None:
        max_hostname_bytes = _require_positive_int(
            scope["max_hostname_bytes"], field="scope.max_hostname_bytes"
        )
    return ModelScope(
        max_url_bytes=max_url_bytes,
        allowed_schemes=tuple(normalized_schemes),
        max_hostname_bytes=max_hostname_bytes,
    )


def _validate_parameters(value: Any) -> FeatureParameters:
    parameters = _require_mapping(value, field="parameters")
    unknown = set(parameters) - {"brand_tokens", "shared_host_suffixes"}
    if unknown:
        raise ModelArtifactError(
            "unknown_field",
            "unknown parameters field(s): "
            + ", ".join(sorted(str(item) for item in unknown)),
            field="parameters",
        )
    brand_tokens: tuple[str, ...] = ()
    if "brand_tokens" in parameters:
        raw_tokens = _require_string_sequence(
            parameters["brand_tokens"], field="parameters.brand_tokens"
        )
        normalized: list[str] = []
        for token in raw_tokens:
            lowered = token.lower()
            if lowered not in normalized:
                normalized.append(lowered)
        brand_tokens = tuple(normalized)
    suffixes: tuple[str, ...] = ()
    if "shared_host_suffixes" in parameters:
        raw_suffixes = _require_string_sequence(
            parameters["shared_host_suffixes"], field="parameters.shared_host_suffixes"
        )
        normalized_suffixes: list[str] = []
        for suffix in raw_suffixes:
            lowered = suffix.lower().strip(".")
            if not lowered or "." not in lowered:
                raise ModelArtifactError(
                    "invalid_parameters",
                    f"shared host suffix {suffix!r} must contain a dot",
                    field="parameters.shared_host_suffixes",
                )
            if lowered not in normalized_suffixes:
                normalized_suffixes.append(lowered)
        suffixes = tuple(normalized_suffixes)
    return FeatureParameters(
        brand_tokens=brand_tokens,
        shared_host_suffixes=suffixes,
    )


def _validate_transforms(
    value: Any,
    *,
    feature_order: tuple[str, ...],
) -> dict[str, Transform]:
    transforms_raw = _require_mapping(value, field="transforms")
    unknown = set(transforms_raw) - set(feature_order)
    if unknown:
        raise ModelArtifactError(
            "unknown_field",
            "transform names are not in feature_order: "
            + ", ".join(sorted(str(item) for item in unknown)),
            field="transforms",
        )
    transforms: dict[str, Transform] = {}
    for name, spec in transforms_raw.items():
        spec_mapping = _require_mapping(spec, field=f"transforms.{name}")
        unknown_spec = set(spec_mapping) - {"kind"}
        if unknown_spec:
            raise ModelArtifactError(
                "unknown_field",
                "unknown transform setting(s): "
                + ", ".join(sorted(str(item) for item in unknown_spec)),
                field=f"transforms.{name}",
            )
        if "kind" not in spec_mapping:
            raise ModelArtifactError(
                "missing_field",
                "transform kind is required",
                field=f"transforms.{name}.kind",
            )
        kind = _require_string(spec_mapping["kind"], field=f"transforms.{name}.kind")
        if kind not in SUPPORTED_TRANSFORMS:
            raise ModelArtifactError(
                "unsupported_transform",
                f"unsupported transform {kind!r}; "
                f"expected one of {', '.join(SUPPORTED_TRANSFORMS)}",
                field=f"transforms.{name}.kind",
            )
        transforms[name] = Transform(kind=kind)
    return transforms


def validate_artifact(payload: Mapping[str, Any]) -> LogisticArtifact:
    """Validate one parsed artifact object and return its typed form."""

    unknown = set(payload) - _ALLOWED_ARTIFACT_FIELDS
    if unknown:
        raise ModelArtifactError(
            "unknown_field",
            "unknown artifact field(s): "
            + ", ".join(sorted(str(item) for item in unknown)),
        )
    for field in _REQUIRED_ARTIFACT_FIELDS:
        if field not in payload:
            raise ModelArtifactError(
                "missing_field", "required field is missing", field=field
            )

    schema_version = _require_string(payload["schema_version"], field="schema_version")
    if schema_version != ARTIFACT_SCHEMA_VERSION:
        raise ModelArtifactError(
            "unsupported_schema_version",
            f"expected {ARTIFACT_SCHEMA_VERSION!r}, got {schema_version!r}",
            field="schema_version",
        )

    artifact_id = _require_string(payload["artifact_id"], field="artifact_id")

    feature_schema_version: str | None = None
    if "feature_schema_version" in payload and payload["feature_schema_version"] is not None:
        feature_schema_version = _require_string(
            payload["feature_schema_version"], field="feature_schema_version"
        )
        if feature_schema_version != FEATURE_SCHEMA_VERSION:
            raise ModelArtifactError(
                "unsupported_feature_schema",
                f"expected {FEATURE_SCHEMA_VERSION!r}, got {feature_schema_version!r}",
                field="feature_schema_version",
            )

    raw_features = payload["feature_order"]
    if isinstance(raw_features, (str, bytes)) or not isinstance(
        raw_features, (list, tuple)
    ):
        raise ModelArtifactError(
            "wrong_type", "expected an array of feature names", field="feature_order"
        )
    feature_order: list[str] = []
    for index, name in enumerate(raw_features):
        if not isinstance(name, str):
            raise ModelArtifactError(
                "wrong_type",
                f"feature {index} must be a string",
                field="feature_order",
            )
        if not name.strip():
            raise ModelArtifactError(
                "blank_field", f"feature {index} is blank", field="feature_order"
            )
        if name in feature_order:
            raise ModelArtifactError(
                "duplicate_feature",
                f"feature {name!r} appears more than once",
                field="feature_order",
            )
        if name not in FEATURE_NAMES:
            raise ModelArtifactError(
                "unknown_feature",
                f"feature {name!r} is not implemented by {FEATURE_SCHEMA_VERSION}",
                field="feature_order",
            )
        feature_order.append(name)
    if not feature_order:
        raise ModelArtifactError(
            "missing_feature", "at least one feature is required", field="feature_order"
        )

    raw_coefficients = payload["coefficients"]
    if isinstance(raw_coefficients, (str, bytes)) or not isinstance(
        raw_coefficients, (list, tuple)
    ):
        raise ModelArtifactError(
            "wrong_type", "expected an array of numbers", field="coefficients"
        )
    coefficients = tuple(
        _require_finite_number(value, field=f"coefficients[{index}]")
        for index, value in enumerate(raw_coefficients)
    )
    if len(coefficients) != len(feature_order):
        raise ModelArtifactError(
            "coefficient_length_mismatch",
            f"{len(coefficients)} coefficient(s) for {len(feature_order)} feature(s)",
            field="coefficients",
        )

    intercept = _require_finite_number(payload["intercept"], field="intercept")

    scope = _validate_scope(payload["scope"])

    parameters = FeatureParameters()
    if "parameters" in payload:
        parameters = _validate_parameters(payload["parameters"])

    transforms: dict[str, Transform] = {}
    if "transforms" in payload:
        transforms = _validate_transforms(
            payload["transforms"], feature_order=tuple(feature_order)
        )

    raw_checksum = _require_string(payload["checksum"], field="checksum")
    normalized_checksum = raw_checksum.lower()
    if not normalized_checksum.startswith(_CHECKSUM_PREFIX):
        raise ModelArtifactError(
            "invalid_checksum",
            "checksum must start with 'sha256:'",
            field="checksum",
        )
    hex_digest = normalized_checksum[len(_CHECKSUM_PREFIX) :]
    if len(hex_digest) != 64 or any(
        character not in "0123456789abcdef" for character in hex_digest
    ):
        raise ModelArtifactError(
            "invalid_checksum",
            "checksum must be 64 hexadecimal characters after 'sha256:'",
            field="checksum",
        )

    expected_checksum = artifact_checksum(payload)
    if not hmac.compare_digest(expected_checksum, normalized_checksum):
        raise ModelArtifactError(
            "checksum_mismatch",
            "artifact checksum does not match its canonical bytes; "
            "refusing to score with a modified artifact",
            field="checksum",
        )

    return LogisticArtifact(
        artifact_id=artifact_id,
        schema_version=schema_version,
        feature_schema_version=feature_schema_version,
        feature_order=tuple(feature_order),
        coefficients=coefficients,
        intercept=intercept,
        transforms=transforms,
        scope=scope,
        parameters=parameters,
        checksum=normalized_checksum,
        canonical_sha256=_canonical_digest(payload),
    )


def load_model_artifact(
    source: str | Path | Mapping[str, Any],
) -> LogisticArtifact:
    """Load and fully validate a local JSON artifact or an already parsed dict.

    Raises :class:`ModelArtifactError` for every unusable artifact.  There is no
    partial/scoring fallback.
    """

    payload = _read_payload(source)
    return validate_artifact(payload)


# ---------------------------------------------------------------------------
# Deterministic local features
# ---------------------------------------------------------------------------


def extract_features(
    parsed: ParsedURL,
    parameters: FeatureParameters | None = None,
) -> dict[str, float]:
    """Compute the fixed ``url-features/1`` values for one parsed URL.

    The function is pure, deterministic and local.  It uses only the serialized
    URL and normalized hostname already produced by
    :func:`threat_provider.urls.parse_url`.
    """

    if not isinstance(parsed, ParsedURL):
        raise TypeError("parsed must be a ParsedURL")
    params = parameters or FeatureParameters()
    try:
        parts = urlsplit(parsed.url)
    except ValueError:
        raise ModelScopeError(
            "unserializable_url", "serialized URL could not be split for features"
        ) from None
    path = parts.path
    query = parts.query
    fragment = parts.fragment
    hostname = parsed.hostname
    labels = hostname.split(".") if hostname else []

    try:
        url_bytes = len(parsed.url.encode("utf-8"))
        hostname_bytes = len(hostname.encode("utf-8"))
        path_bytes = len(path.encode("utf-8"))
        label_bytes = [len(label.encode("utf-8")) for label in labels]
    except UnicodeEncodeError:
        raise ModelScopeError(
            "unencodable_input", "URL text is not encodable as UTF-8"
        ) from None

    path_segments = [segment for segment in path.split("/") if segment]
    query_param_count = 0 if query == "" else query.count("&") + 1
    brand_token_count = sum(1 for token in params.brand_tokens if token in hostname)
    shared_host_suffix = 1.0 if any(
        hostname == suffix or hostname.endswith("." + suffix)
        for suffix in params.shared_host_suffixes
    ) else 0.0

    return {
        "url_bytes": float(url_bytes),
        "hostname_bytes": float(hostname_bytes),
        "hostname_labels": float(len(labels)),
        "max_label_bytes": float(max(label_bytes) if label_bytes else 0),
        "path_depth": float(len(path_segments)),
        "path_bytes": float(path_bytes),
        "query_param_count": float(query_param_count),
        "has_query": 1.0 if query else 0.0,
        "has_fragment": 1.0 if fragment else 0.0,
        "punycode_label_count": float(
            sum(1 for label in labels if label.startswith("xn--"))
        ),
        "non_ascii_path": 1.0 if any(ord(character) > 127 for character in path) else 0.0,
        "brand_token_count": float(brand_token_count),
        "hyphen_count_hostname": float(hostname.count("-")),
        "digit_count_hostname": float(sum(1 for character in hostname if character.isdigit())),
        "shared_host_suffix": shared_host_suffix,
    }


def stable_sigmoid(value: float) -> float:
    """Numerically stable logistic function for any finite input."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ModelError("sigmoid input must be a number")
    number = float(value)
    if not math.isfinite(number):
        raise ModelError("sigmoid input must be finite")
    if number >= 0:
        return 1.0 / (1.0 + math.exp(-number))
    exponential = math.exp(number)
    return exponential / (1.0 + exponential)


# ---------------------------------------------------------------------------
# Release identity
# ---------------------------------------------------------------------------


class ModelReleaseError(ModelArtifactError):
    """A scorer is not identified well enough for serving or release evidence."""


def validate_release_configuration(
    model: object,
    *,
    low_threshold: float | None,
    high_threshold: float | None,
) -> str:
    """Fail closed unless ``model`` carries a complete release identity.

    A released scorer must expose a non-empty ``model_id``, both frozen
    thresholds, an explicit feature order and the validated input scope it was
    measured on.  :class:`LinearModelScorer.describe` supplies that manifest;
    simple test adapters must provide the same minimal shape.  The returned
    string is the validated model identity.
    """

    if not callable(getattr(model, "score", None)) or not callable(
        getattr(model, "accepts", None)
    ):
        raise ModelReleaseError(
            "invalid_scorer", "model must provide accepts() and score()"
        )
    if low_threshold is None or high_threshold is None:
        raise ModelReleaseError(
            "missing_frozen_thresholds",
            "a released model requires both frozen decision thresholds",
        )

    model_id = getattr(model, "model_id", None)
    if not isinstance(model_id, str) or not model_id.strip():
        raise ModelReleaseError(
            "missing_model_id", "a released model requires a non-empty model_id"
        )

    describe = getattr(model, "describe", None)
    if not callable(describe):
        raise ModelReleaseError(
            "missing_release_manifest",
            "a released model must describe its artifact, features and scope",
        )
    try:
        details = describe()
    except Exception:
        raise ModelReleaseError(
            "invalid_release_manifest", "model description could not be read"
        ) from None
    if not isinstance(details, Mapping):
        raise ModelReleaseError(
            "invalid_release_manifest", "model description must be an object"
        )

    artifact_id = details.get("artifact_id")
    if not isinstance(artifact_id, str) or artifact_id != model_id:
        raise ModelReleaseError(
            "artifact_identity_mismatch",
            "model_id does not match the described artifact identity",
        )

    feature_order = details.get("feature_order")
    if (
        isinstance(feature_order, (str, bytes))
        or not isinstance(feature_order, (list, tuple))
        or not feature_order
        or any(
            not isinstance(name, str) or not name.strip() for name in feature_order
        )
        or len(set(feature_order)) != len(feature_order)
    ):
        raise ModelReleaseError(
            "missing_feature_order",
            "a released model requires a non-empty, unique feature order",
        )

    scope = details.get("scope")
    if not isinstance(scope, Mapping) or not scope:
        raise ModelReleaseError(
            "missing_validated_scope",
            "a released model requires a described validated scope",
        )

    return model_id


class LinearModelScorer:
    """A :class:`threat_provider.policy.ModelScorer` backed by one artifact."""

    def __init__(self, artifact: LogisticArtifact) -> None:
        if not isinstance(artifact, LogisticArtifact):
            raise TypeError("artifact must be a LogisticArtifact")
        self.artifact = artifact

    @property
    def model_id(self) -> str:
        return self.artifact.artifact_id

    def accepts(self, parsed: ParsedURL) -> bool:
        if not isinstance(parsed, ParsedURL):
            raise TypeError("parsed must be a ParsedURL")
        return self.artifact.scope.accepts(parsed)

    def score(self, parsed: ParsedURL) -> float:
        """Apply transforms, dot product and the stable sigmoid.

        Scoring an input outside the declared scope raises
        :class:`ModelScopeError`; it never silently produces a value.
        """

        if not isinstance(parsed, ParsedURL):
            raise TypeError("parsed must be a ParsedURL")
        if not self.accepts(parsed):
            raise ModelScopeError(
                "input_outside_model_scope",
                "input is outside the artifact's validated scope",
            )
        features = extract_features(parsed, self.artifact.parameters)
        total = self.artifact.intercept
        for name, coefficient in zip(
            self.artifact.feature_order, self.artifact.coefficients
        ):
            value = features[name]
            transform = self.artifact.transforms.get(name, Transform())
            transformed = transform.apply(value)
            total += coefficient * transformed
        return stable_sigmoid(total)

    def describe(self) -> dict[str, object]:
        """Return JSON-safe artifact metadata; never includes a URL or path."""

        scope = self.artifact.scope
        return {
            "enabled": True,
            "model_id": self.artifact.artifact_id,
            "artifact_id": self.artifact.artifact_id,
            "schema_version": self.artifact.schema_version,
            "feature_schema_version": self.artifact.feature_schema_version,
            "feature_order": list(self.artifact.feature_order),
            "checksum": self.artifact.checksum,
            "canonical_sha256": self.artifact.canonical_sha256,
            "scope": {
                "max_url_bytes": scope.max_url_bytes,
                "max_hostname_bytes": scope.max_hostname_bytes,
                "allowed_schemes": list(scope.allowed_schemes),
                "rejects_ip_literals": True,
            },
            "feature_parameters": {
                "brand_tokens": list(self.artifact.parameters.brand_tokens),
                "shared_host_suffixes": list(
                    self.artifact.parameters.shared_host_suffixes
                ),
            },
        }
