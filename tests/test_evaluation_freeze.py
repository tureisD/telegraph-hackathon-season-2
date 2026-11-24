"""Focused tests for frozen predictions and same-case baseline comparison.

All cases use reserved ``.test`` URLs and temporary synthetic generations.  No
real label, reviewer record, operational snapshot or network request is used.
The freeze artifact is the only thing under test; this suite makes no quality
claim.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import socket
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from evaluation.freeze import (
    BASELINE_POLICY_ID,
    DECISION_MODE_HISTORICAL_REPLAY,
    DECISION_MODE_PROSPECTIVE,
    EVIDENCE_SYNTHETIC_FIXTURE,
    FREEZE_SCHEMA_VERSION,
    FreezeError,
    compare_frozen_artifacts,
    freeze_artifact_checksum,
    freeze_predictions,
    load_frozen_artifact,
    seal_freeze_artifact,
)
from threat_provider.store import GenerationStore
from threat_provider.urls import parse_url
from tools.freeze_predictions import main as freeze_main
from tools.sync_feeds import sync_from_fixtures

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_FEEDS = REPO_ROOT / "fixtures" / "feeds" / "demo"
EMPIRICAL_T2_FEEDS = REPO_ROOT / "fixtures" / "evaluation" / "empirical-feeds" / "t2"
MODEL_TOY = REPO_ROOT / "fixtures" / "evaluation" / "model-toy.json"

SNAPSHOT_T1 = "snap-20261121T120000Z-01d6f6e9d9"
SNAPSHOT_T2 = "snap-20261122T120000Z-dfa182dbca"
UNKNOWN_SNAPSHOT = "snap-20990101T000000Z-deadbeef00"
FIXED_NOW = "2026-11-22T00:00:00Z"
POLICY_ID = BASELINE_POLICY_ID

CASE_FIELDS = {
    "case_id",
    "canonical_url_sha256",
    "decision_at",
    "split",
    "snapshot_id",
    "snapshot_checksum",
    "snapshot_synthetic",
    "policy_id",
    "model_id",
    "verdict",
    "detections",
    "matched_scope",
    "reason_codes",
}

RAW_URLS = (
    "https://checkout.test/a",
    "https://merchant.test/pay",
    "https://merchant.test/invoice/9001",
)


# ---------------------------------------------------------------------------
# Fixture helpers
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def demo_state(tmp_path_factory: pytest.TempPathFactory) -> Path:
    state_dir = tmp_path_factory.mktemp("freeze-demo-state") / "state"
    summary = sync_from_fixtures(DEMO_FEEDS, state_dir)
    assert summary["snapshot_id"] == SNAPSHOT_T1
    return state_dir


@pytest.fixture(scope="module")
def two_generation_state(tmp_path_factory: pytest.TempPathFactory) -> Path:
    state_dir = tmp_path_factory.mktemp("freeze-two-generation-state") / "state"
    first = sync_from_fixtures(DEMO_FEEDS, state_dir)
    second = sync_from_fixtures(EMPIRICAL_T2_FEEDS, state_dir)
    assert first["snapshot_id"] == SNAPSHOT_T1
    assert second["snapshot_id"] == SNAPSHOT_T2
    return state_dir


def _row(
    case_id: str,
    url: str,
    *,
    decision_at: str = "2026-11-21T12:15:00Z",
    snapshot_id: str = SNAPSHOT_T1,
    policy_id: str = POLICY_ID,
    split: str | None = "blind",
    **extra: Any,
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "case_id": case_id,
        "url": url,
        "decision_at": decision_at,
        "snapshot_id": snapshot_id,
        "policy_id": policy_id,
    }
    if split is not None:
        row["split"] = split
    row.update(extra)
    return row


def _write_manifest(path: Path, rows: list[dict[str, Any]]) -> Path:
    path.write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
        encoding="utf-8",
    )
    return path


def _freeze(
    manifest: Path,
    state_dir: Path,
    *,
    model: bool = False,
    mode: str = "fixture",
    generated_at: str = FIXED_NOW,
    out: Path | None = None,
):
    kwargs: dict[str, Any] = {}
    if model:
        kwargs.update(
            model_artifact=MODEL_TOY,
            low_threshold=0.35,
            high_threshold=0.65,
        )
    artifact = freeze_predictions(
        manifest,
        state_dir=state_dir,
        mode=mode,
        generated_at=generated_at,
        **kwargs,
    )
    if out is not None:
        out.write_text(artifact.to_json(), encoding="utf-8")
    return artifact


def _write_artifact(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(
        json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return path


def _deep_payload(artifact) -> dict[str, Any]:
    return json.loads(json.dumps(artifact.payload, allow_nan=False))


def _file_hashes(root: Path) -> dict[str, str]:
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _assert_no_raw_urls(text: str) -> None:
    for url in RAW_URLS:
        assert url not in text


def _forbidden_network(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError("a frozen prediction path attempted network access")


# ---------------------------------------------------------------------------
# Freeze artifact content and immunity to label fields
# ---------------------------------------------------------------------------


def test_freeze_strips_labels_and_reviewer_fields_and_binds_pinned_context(
    tmp_path: Path, demo_state: Path
) -> None:
    manifest = _write_manifest(
        tmp_path / "freeze.jsonl",
        [
            _row(
                "freeze-danger",
                RAW_URLS[0],
                decision_at="2026-11-21T12:15:00Z",
                label="dangerous",
                expected_verdict="Malicious",
                label_time="2026-11-21T18:00:00Z",
                reviewer="REVIEWER-MARKER",
                provenance="PROVENANCE-MARKER",
                notes="NOTE-MARKER",
                campaign="CAMPAIGN-MARKER",
                group="checkout.test",
            ),
            _row(
                "freeze-benign",
                RAW_URLS[1],
                decision_at="2026-11-21T12:16:00Z",
                label="benign",
                expected_verdict="Unknown",
                label_time="2026-11-21T18:05:00Z",
                reviewer="REVIEWER-MARKER",
                provenance="PROVENANCE-MARKER",
            ),
        ],
    )
    manifest_before = manifest.read_bytes()
    state_before = _file_hashes(demo_state)

    artifact = _freeze(manifest, demo_state)
    text = artifact.to_json()

    assert artifact.schema_version == FREEZE_SCHEMA_VERSION
    assert artifact.evidence_mode == EVIDENCE_SYNTHETIC_FIXTURE
    assert artifact.fixture_only is True
    assert artifact.decision_mode == DECISION_MODE_PROSPECTIVE
    assert artifact.payload["decision_mode"] == DECISION_MODE_PROSPECTIVE
    assert artifact.payload["labels_included"] is False
    assert artifact.payload["label_claim"] == "none"
    assert artifact.manifest_sha256 == hashlib.sha256(manifest_before).hexdigest()
    assert artifact.artifact_checksum == freeze_artifact_checksum(artifact.payload)

    _assert_no_raw_urls(text)
    assert "https://" not in text
    assert "REVIEWER-MARKER" not in text
    assert "PROVENANCE-MARKER" not in text
    assert "NOTE-MARKER" not in text
    assert "CAMPAIGN-MARKER" not in text
    assert '"label_time"' not in text
    assert '"expected_verdict"' not in text
    assert '"reviewer"' not in text
    assert '"provenance"' not in text

    by_id = {case["case_id"]: case for case in artifact.payload["cases"]}
    assert set(by_id) == {"freeze-danger", "freeze-benign"}
    for case in by_id.values():
        assert set(case) == CASE_FIELDS
        assert case["snapshot_id"] == SNAPSHOT_T1
        assert case["snapshot_synthetic"] is True
        assert case["snapshot_checksum"] == artifact.payload["snapshots"][0]["checksum"]
        assert case["policy_id"] == POLICY_ID
        assert case["model_id"] is None
        assert isinstance(case["detections"], int)
        assert case["detections"] >= 0
    assert by_id["freeze-danger"]["verdict"] == "Malicious"
    assert by_id["freeze-danger"]["detections"] == 1
    assert by_id["freeze-danger"]["canonical_url_sha256"] == hashlib.sha256(
        parse_url(RAW_URLS[0]).url.encode("utf-8")
    ).hexdigest()
    assert by_id["freeze-benign"]["verdict"] == "Unknown"
    assert by_id["freeze-benign"]["detections"] == 0
    assert by_id["freeze-benign"]["canonical_url_sha256"] == hashlib.sha256(
        parse_url(RAW_URLS[1]).url.encode("utf-8")
    ).hexdigest()

    written = _write_artifact(tmp_path / "artifact.json", _deep_payload(artifact))
    verified = load_frozen_artifact(written)
    assert verified.artifact_checksum == artifact.artifact_checksum
    assert verified.verdict_counts == {"Safe": 0, "Suspicious": 0, "Malicious": 1, "Unknown": 1}

    assert manifest.read_bytes() == manifest_before
    assert _file_hashes(demo_state) == state_before


# ---------------------------------------------------------------------------
# Evidence mode: operational rejection and fixture-only labelling
# ---------------------------------------------------------------------------


def test_historical_replay_marker_is_deterministic_and_tamper_checked(
    tmp_path: Path, demo_state: Path
) -> None:
    manifest = _write_manifest(
        tmp_path / "replay.jsonl",
        [
            _row("replay-blind", RAW_URLS[0], split="blind"),
            _row("replay-train", RAW_URLS[1], split="train"),
        ],
    )
    artifact = freeze_predictions(
        manifest,
        state_dir=demo_state,
        mode="fixture",
        decision_mode=DECISION_MODE_HISTORICAL_REPLAY,
        generated_at=FIXED_NOW,
    )
    repeated = freeze_predictions(
        manifest,
        state_dir=demo_state,
        mode="fixture",
        decision_mode=DECISION_MODE_HISTORICAL_REPLAY,
        generated_at=FIXED_NOW,
    )

    assert artifact.decision_mode == DECISION_MODE_HISTORICAL_REPLAY
    assert artifact.payload["decision_mode"] == DECISION_MODE_HISTORICAL_REPLAY
    assert artifact.evidence_mode == EVIDENCE_SYNTHETIC_FIXTURE
    assert artifact.payload["labels_included"] is False
    assert artifact.payload["case_count"] == 2
    assert [case.split for case in artifact.cases] == ["blind", "train"]
    assert artifact.artifact_checksum == repeated.artifact_checksum
    assert artifact.to_json() == repeated.to_json()

    written = _write_artifact(tmp_path / "replay.json", _deep_payload(artifact))
    assert load_frozen_artifact(written).decision_mode == (
        DECISION_MODE_HISTORICAL_REPLAY
    )

    tampered_payload = _deep_payload(artifact)
    tampered_payload["decision_mode"] = DECISION_MODE_PROSPECTIVE
    tampered = _write_artifact(tmp_path / "replay-tampered.json", tampered_payload)
    with pytest.raises(FreezeError) as caught:
        load_frozen_artifact(tampered)
    assert caught.value.reason == "artifact_checksum_mismatch"

    invalid_payload = _deep_payload(artifact)
    invalid_payload["decision_mode"] = "invented_mode"
    invalid = _write_artifact(
        tmp_path / "replay-invalid.json", seal_freeze_artifact(invalid_payload)
    )
    with pytest.raises(FreezeError) as caught:
        load_frozen_artifact(invalid)
    assert caught.value.reason == "artifact_invalid_decision_mode"

    # Legacy readers and comparators cannot establish when a decision was made.
    legacy_payload = _deep_payload(artifact)
    legacy_payload.pop("decision_mode")
    legacy = _write_artifact(
        tmp_path / "replay-legacy.json", seal_freeze_artifact(legacy_payload)
    )
    legacy_artifact = load_frozen_artifact(legacy)
    assert legacy_artifact.decision_mode == "unrecorded"
    assert "decision_mode" not in legacy_artifact.payload
    with pytest.raises(FreezeError) as caught:
        compare_frozen_artifacts(artifact, legacy_artifact)
    assert caught.value.reason == "decision_mode_mismatch"


def test_cli_records_historical_replay_mode(
    tmp_path: Path,
    demo_state: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    manifest = _write_manifest(
        tmp_path / "replay-cli.jsonl",
        [_row("replay-cli-case", RAW_URLS[0], split="blind")],
    )
    out = tmp_path / "replay-cli.json"
    code = freeze_main(
        [
            "freeze",
            "--manifest",
            str(manifest),
            "--state-dir",
            str(demo_state),
            "--allow-synthetic-fixture",
            "--decision-mode",
            "historical_replay",
            "--generated-at",
            FIXED_NOW,
            "--out",
            str(out),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert "decision mode: historical_replay" in captured.out
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["decision_mode"] == DECISION_MODE_HISTORICAL_REPLAY
    assert data["labels_included"] is False
    assert data["case_count"] == 1
    assert data["cases"][0]["split"] == "blind"


def test_operational_mode_rejects_synthetic_snapshot(
    tmp_path: Path, demo_state: Path
) -> None:
    manifest = _write_manifest(
        tmp_path / "freeze.jsonl",
        [_row("operational-case", RAW_URLS[0])],
    )
    out = tmp_path / "artifact.json"

    with pytest.raises(FreezeError) as caught:
        _freeze(manifest, demo_state, mode="operational")
    assert caught.value.reason == "synthetic_snapshot_in_operational_mode"
    assert out.exists() is False

    code = freeze_main(
        [
            "freeze",
            "--manifest",
            str(manifest),
            "--state-dir",
            str(demo_state),
            "--out",
            str(out),
        ]
    )
    assert code == 2
    assert out.exists() is False


def test_fixture_flag_labels_artifact_and_rejects_an_operational_claim(
    tmp_path: Path, demo_state: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest = _write_manifest(
        tmp_path / "freeze.jsonl",
        [_row("fixture-case", RAW_URLS[0])],
    )
    out = tmp_path / "artifact.json"

    code = freeze_main(
        [
            "freeze",
            "--manifest",
            str(manifest),
            "--state-dir",
            str(demo_state),
            "--allow-synthetic-fixture",
            "--generated-at",
            FIXED_NOW,
            "--out",
            str(out),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert out.exists() is True
    assert "fixture-only" in captured.out
    assert "https://" not in captured.out + captured.err
    assert "fixture-case" not in captured.out + captured.err
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["schema_version"] == FREEZE_SCHEMA_VERSION
    assert data["evidence_mode"] == EVIDENCE_SYNTHETIC_FIXTURE
    assert data["fixture_only"] is True

    # A fixture artifact relabelled as operational must fail even when its
    # checksum is recomputed: the snapshots themselves are synthetic.
    payload = _deep_payload(load_frozen_artifact(out))
    payload["evidence_mode"] = "operational"
    payload["fixture_only"] = False
    claimed = _write_artifact(tmp_path / "claimed.json", seal_freeze_artifact(payload))
    with pytest.raises(FreezeError) as caught:
        load_frozen_artifact(claimed)
    assert caught.value.reason == "synthetic_operational_claim"

    verify_code = freeze_main(["verify", "--artifact", str(claimed)])
    verify_captured = capsys.readouterr()
    assert verify_code == 2
    assert "synthetic_operational_claim" in verify_captured.err
    assert "https://" not in verify_captured.err


# ---------------------------------------------------------------------------
# Verification: tamper, missing, corrupt, forbidden and non-finite data
# ---------------------------------------------------------------------------


def test_verify_rejects_tamper_missing_corrupt_and_forbidden_fields(
    tmp_path: Path, demo_state: Path
) -> None:
    manifest = _write_manifest(
        tmp_path / "freeze.jsonl",
        [_row("verify-case", RAW_URLS[0])],
    )
    artifact = _freeze(manifest, demo_state)
    base_payload = _deep_payload(artifact)

    good = _write_artifact(tmp_path / "good.json", base_payload)
    assert load_frozen_artifact(good).artifact_checksum == artifact.artifact_checksum

    tampered_payload = _deep_payload(artifact)
    tampered_payload["cases"][0]["verdict"] = "Safe"
    tampered = _write_artifact(tmp_path / "tampered.json", tampered_payload)
    with pytest.raises(FreezeError) as caught:
        load_frozen_artifact(tampered)
    assert caught.value.reason == "artifact_checksum_mismatch"

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not json", encoding="utf-8")
    with pytest.raises(FreezeError) as caught:
        load_frozen_artifact(corrupt)
    assert caught.value.reason == "artifact_invalid_json"

    with pytest.raises(FreezeError) as caught:
        load_frozen_artifact(tmp_path / "missing.json")
    assert caught.value.reason == "artifact_unreadable"

    forbidden_payload = _deep_payload(artifact)
    forbidden_payload["cases"][0]["url"] = RAW_URLS[0]
    forbidden = _write_artifact(
        tmp_path / "forbidden.json", seal_freeze_artifact(forbidden_payload)
    )
    with pytest.raises(FreezeError) as caught:
        load_frozen_artifact(forbidden)
    assert caught.value.reason == "artifact_unknown_field"

    label_payload = _deep_payload(artifact)
    label_payload["labels_included"] = True
    labels = _write_artifact(
        tmp_path / "labels.json", seal_freeze_artifact(label_payload)
    )
    with pytest.raises(FreezeError) as caught:
        load_frozen_artifact(labels)
    assert caught.value.reason == "artifact_label_data_present"

    future_payload = _deep_payload(artifact)
    future_payload["snapshots"][0]["created_at"] = "2026-11-21T13:00:00Z"
    future = _write_artifact(
        tmp_path / "future.json", seal_freeze_artifact(future_payload)
    )
    with pytest.raises(FreezeError) as caught:
        load_frozen_artifact(future)
    assert caught.value.reason == "artifact_future_snapshot"

    non_finite_payload = _deep_payload(artifact)
    non_finite_payload["policy"]["low_threshold"] = float("nan")
    non_finite = tmp_path / "non-finite.json"
    non_finite.write_text(
        json.dumps(non_finite_payload, allow_nan=True), encoding="utf-8"
    )
    with pytest.raises(FreezeError) as caught:
        load_frozen_artifact(non_finite)
    assert caught.value.reason == "artifact_invalid_json"


# ---------------------------------------------------------------------------
# Pinned snapshots: unknown id, no current-pointer fallback, no network
# ---------------------------------------------------------------------------


def test_unknown_snapshot_aborts_without_current_generation_fallback(
    tmp_path: Path, demo_state: Path
) -> None:
    manifest = _write_manifest(
        tmp_path / "unknown.jsonl",
        [_row("unknown-case", RAW_URLS[0], snapshot_id=UNKNOWN_SNAPSHOT)],
    )
    out = tmp_path / "unknown-artifact.json"

    with pytest.raises(FreezeError) as caught:
        _freeze(manifest, demo_state)
    assert caught.value.reason == "snapshot_not_found"

    code = freeze_main(
        [
            "freeze",
            "--manifest",
            str(manifest),
            "--state-dir",
            str(demo_state),
            "--allow-synthetic-fixture",
            "--out",
            str(out),
        ]
    )
    assert code == 2
    assert out.exists() is False


def test_old_pinned_generation_is_opened_by_id_not_current_pointer(
    tmp_path: Path, two_generation_state: Path
) -> None:
    store = GenerationStore(two_generation_state)
    current = store.open_snapshot()
    assert current is not None
    try:
        assert current.snapshot_id == SNAPSHOT_T2
    finally:
        current.close()

    manifest = _write_manifest(
        tmp_path / "old.jsonl",
        [
            _row(
                "old-generation-case",
                RAW_URLS[0],
                decision_at="2026-11-21T12:15:00Z",
                snapshot_id=SNAPSHOT_T1,
            )
        ],
    )
    artifact = _freeze(manifest, two_generation_state)
    assert [case.snapshot_id for case in artifact.cases] == [SNAPSHOT_T1]
    assert [snapshot.snapshot_id for snapshot in artifact.snapshots] == [SNAPSHOT_T1]
    assert artifact.cases[0].verdict == "Malicious"


def test_freeze_performs_no_network_access(
    tmp_path: Path, demo_state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = _write_manifest(
        tmp_path / "offline.jsonl",
        [_row("offline-case", RAW_URLS[1])],
    )
    monkeypatch.setattr(socket, "socket", _forbidden_network)
    monkeypatch.setattr(socket, "create_connection", _forbidden_network)
    monkeypatch.setattr(urllib.request, "urlopen", _forbidden_network)

    artifact = _freeze(manifest, demo_state)
    assert artifact.cases[0].verdict == "Unknown"


def test_pinned_generation_opens_when_current_pointer_is_absent(
    tmp_path: Path, demo_state: Path
) -> None:
    copied = tmp_path / "pointerless-state"
    shutil.copytree(demo_state, copied)
    (copied / "current.json").unlink()

    manifest = _write_manifest(
        tmp_path / "pointerless.jsonl",
        [
            _row(
                "pointerless-case",
                RAW_URLS[0],
                decision_at="2026-11-21T12:15:00Z",
                snapshot_id=SNAPSHOT_T1,
            )
        ],
    )
    artifact = _freeze(manifest, copied)
    assert [case.snapshot_id for case in artifact.cases] == [SNAPSHOT_T1]
    assert artifact.cases[0].verdict == "Malicious"


# ---------------------------------------------------------------------------
# Same-case comparison
# ---------------------------------------------------------------------------


def _comparison_manifest(tmp_path: Path) -> Path:
    return _write_manifest(
        tmp_path / "comparison.jsonl",
        [
            _row(
                "case-blind-hit",
                RAW_URLS[0],
                decision_at="2026-11-21T12:15:00Z",
                split="blind",
            ),
            _row(
                "case-blind-miss",
                RAW_URLS[1],
                decision_at="2026-11-21T12:16:00Z",
                split="blind",
            ),
            _row(
                "case-train-miss",
                RAW_URLS[2],
                decision_at="2026-11-21T12:17:00Z",
                split="train",
            ),
        ],
    )


def test_shipped_empirical_fixture_freezes_and_compares_on_all_ten_cases(
    two_generation_state: Path,
) -> None:
    """The existing labelled fixture can be frozen without reading its labels."""

    empirical = REPO_ROOT / "fixtures" / "evaluation" / "empirical.jsonl"
    candidate = _freeze(empirical, two_generation_state, model=True)
    baseline = _freeze(empirical, two_generation_state)

    assert len(candidate.cases) == len(baseline.cases) == 10
    assert candidate.verdict_counts == {
        "Safe": 2,
        "Suspicious": 0,
        "Malicious": 6,
        "Unknown": 2,
    }
    assert baseline.verdict_counts == {
        "Safe": 0,
        "Suspicious": 0,
        "Malicious": 6,
        "Unknown": 4,
    }

    comparison = compare_frozen_artifacts(candidate, baseline)
    assert comparison.primary_scope == "blind"
    assert comparison.case_count == 10
    assert len(comparison.matched_case_ids) == 10
    assert comparison.primary["verdict_transitions"] == [
        {
            "from_verdict": "Unknown",
            "to_verdict": "Safe",
            "count": 2,
            "case_ids": ["emp-t1-benign-unseen", "emp-t2-benign-clean"],
        }
    ]
    assert comparison.primary["abstentions"] == {
        "candidate": 2,
        "baseline": 4,
    }
    text = candidate.to_json() + comparison.to_json()
    _assert_no_raw_urls(text)
    assert "https://" not in text
    assert '"label_time"' not in text
    assert '"expected_verdict"' not in text
    assert '"reviewer"' not in text


def test_compare_uses_same_cases_and_reports_primary_scope(
    tmp_path: Path, demo_state: Path
) -> None:
    manifest = _comparison_manifest(tmp_path)
    candidate = _freeze(manifest, demo_state, model=True)
    baseline = _freeze(manifest, demo_state)

    assert candidate.policy_id == f"{POLICY_ID}+model"
    assert candidate.model_id == "synthetic-demo-logistic-1"
    assert baseline.policy_id == BASELINE_POLICY_ID
    assert baseline.model_id is None

    comparison = compare_frozen_artifacts(candidate, baseline)
    ids = ("case-blind-hit", "case-blind-miss", "case-train-miss")

    assert comparison.case_count == 3
    assert comparison.matched_case_ids == ids
    assert comparison.primary_scope == "blind"
    assert comparison.primary["case_count"] == 2
    assert tuple(comparison.primary["case_ids"]) == ids[:2]
    assert comparison.all_admitted["case_count"] == 3
    assert tuple(comparison.all_admitted["case_ids"]) == ids

    assert comparison.primary["verdict_counts"]["candidate"] == {
        "Safe": 1,
        "Suspicious": 0,
        "Malicious": 1,
        "Unknown": 0,
    }
    assert comparison.primary["verdict_counts"]["baseline"] == {
        "Safe": 0,
        "Suspicious": 0,
        "Malicious": 1,
        "Unknown": 1,
    }
    assert comparison.primary["abstentions"] == {
        "candidate": 0,
        "baseline": 1,
    }
    assert comparison.primary["buyer_action_counts"]["candidate"] == {
        "RELEASE": 1,
        "HOLD": 1,
        "REVIEW": 0,
    }
    assert comparison.primary["buyer_action_counts"]["baseline"] == {
        "RELEASE": 0,
        "HOLD": 1,
        "REVIEW": 1,
    }
    assert comparison.primary["verdict_transitions"] == [
        {
            "from_verdict": "Unknown",
            "to_verdict": "Safe",
            "count": 1,
            "case_ids": ["case-blind-miss"],
        }
    ]
    assert comparison.all_admitted["verdict_counts"]["candidate"] == {
        "Safe": 1,
        "Suspicious": 1,
        "Malicious": 1,
        "Unknown": 0,
    }
    assert comparison.all_admitted["verdict_counts"]["baseline"] == {
        "Safe": 0,
        "Suspicious": 0,
        "Malicious": 1,
        "Unknown": 2,
    }

    by_id = {case.case_id: case for case in comparison.cases}
    assert by_id["case-blind-miss"].candidate_action == "RELEASE"
    assert by_id["case-blind-miss"].baseline_action == "REVIEW"
    assert by_id["case-blind-hit"].candidate_action == "HOLD"
    assert by_id["case-train-miss"].candidate_verdict == "Suspicious"
    assert by_id["case-train-miss"].candidate_action == "REVIEW"

    payload = comparison.to_dict()
    text = comparison.to_json()
    assert payload["labels_included"] is False
    assert payload["label_claim"] == "none"
    assert payload["quality_claim"] == "none"
    assert payload["primary_scope"] == "blind"
    assert payload["baseline"]["feed_only"] is True
    assert "case-train-miss" in text
    _assert_no_raw_urls(text)


def test_compare_rejects_mismatched_missing_and_duplicate_case_sets(
    tmp_path: Path, demo_state: Path
) -> None:
    manifest = _comparison_manifest(tmp_path)
    candidate = _freeze(manifest, demo_state)

    one_case = _write_manifest(
        tmp_path / "one-case.jsonl",
        [
            _row(
                "case-blind-hit",
                RAW_URLS[0],
                decision_at="2026-11-21T12:15:00Z",
                split="blind",
            )
        ],
    )
    missing = _freeze(one_case, demo_state)
    with pytest.raises(FreezeError) as caught:
        compare_frozen_artifacts(candidate, missing)
    assert caught.value.reason == "case_set_mismatch"

    extra_case = _write_manifest(
        tmp_path / "extra-case.jsonl",
        [
            _row(
                "case-blind-hit",
                RAW_URLS[0],
                decision_at="2026-11-21T12:15:00Z",
                split="blind",
            ),
            _row(
                "case-blind-miss",
                RAW_URLS[1],
                decision_at="2026-11-21T12:16:00Z",
                split="blind",
            ),
            _row(
                "case-extra",
                "https://extra.test/pay",
                decision_at="2026-11-21T12:18:00Z",
                split="blind",
            ),
        ],
    )
    extra = _freeze(extra_case, demo_state)
    with pytest.raises(FreezeError) as caught:
        compare_frozen_artifacts(candidate, extra)
    assert caught.value.reason == "case_set_mismatch"

    duplicate_payload = _deep_payload(candidate)
    duplicate_payload["cases"].append(dict(duplicate_payload["cases"][0]))
    duplicate = _write_artifact(
        tmp_path / "duplicate.json", seal_freeze_artifact(duplicate_payload)
    )
    with pytest.raises(FreezeError) as caught:
        load_frozen_artifact(duplicate)
    assert caught.value.reason == "artifact_duplicate_case_id"


def test_compare_rejects_same_case_id_with_substituted_canonical_url(
    tmp_path: Path, demo_state: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    candidate_manifest = _write_manifest(
        tmp_path / "candidate-url.jsonl",
        [
            _row(
                "paired-url-case",
                "https://checkout.test/a",
                decision_at="2026-11-21T12:15:00Z",
                split="blind",
            )
        ],
    )
    baseline_manifest = _write_manifest(
        tmp_path / "baseline-sibling.jsonl",
        [
            _row(
                "paired-url-case",
                "https://checkout.test/b",
                decision_at="2026-11-21T12:15:00Z",
                split="blind",
            )
        ],
    )
    candidate = _freeze(candidate_manifest, demo_state)
    baseline = _freeze(baseline_manifest, demo_state)

    assert candidate.cases[0].canonical_url_sha256 != (
        baseline.cases[0].canonical_url_sha256
    )
    assert candidate.cases[0].verdict == "Malicious"
    assert baseline.cases[0].verdict == "Unknown"

    with pytest.raises(FreezeError) as caught:
        compare_frozen_artifacts(candidate, baseline)
    assert caught.value.reason == "paired_url_mismatch"

    candidate_path = _write_artifact(
        tmp_path / "candidate-url.json", _deep_payload(candidate)
    )
    baseline_path = _write_artifact(
        tmp_path / "baseline-sibling.json", _deep_payload(baseline)
    )
    out = tmp_path / "comparison.json"
    sentinel = b'{"pre-existing": "comparison destination"}\n'
    out.write_bytes(sentinel)

    code = freeze_main(
        [
            "compare",
            "--candidate",
            str(candidate_path),
            "--baseline",
            str(baseline_path),
            "--out",
            str(out),
        ]
    )
    assert code == 2
    assert out.read_bytes() == sentinel
    text = capsys.readouterr()
    terminal = text.out + text.err
    assert "category: paired_url_mismatch" in terminal
    assert "paired-url-case" not in terminal
    assert "https://checkout.test" not in terminal


def test_compare_pairs_same_canonical_input_from_separate_manifests(
    tmp_path: Path, demo_state: Path
) -> None:
    candidate_manifest = _write_manifest(
        tmp_path / "candidate-canonical.jsonl",
        [
            _row(
                "paired-canonical-case",
                "https://CHECKOUT.TEST/a",
                decision_at="2026-11-21T12:15:00Z",
                split="blind",
            )
        ],
    )
    # A second, separately serialized manifest: same canonical URL, different
    # key order and an explicit default port.
    baseline_row = _row(
        "paired-canonical-case",
        "https://checkout.test:443/a",
        decision_at="2026-11-21T12:15:00Z",
        split="blind",
    )
    baseline_manifest = tmp_path / "baseline-canonical.jsonl"
    baseline_manifest.write_text(
        json.dumps(dict(sorted(baseline_row.items()))) + "\n",
        encoding="utf-8",
    )

    candidate = _freeze(candidate_manifest, demo_state, model=True)
    baseline = _freeze(baseline_manifest, demo_state)

    assert candidate.cases[0].canonical_url_sha256 == (
        baseline.cases[0].canonical_url_sha256
    )
    comparison = compare_frozen_artifacts(candidate, baseline)
    assert comparison.matched_case_ids == ("paired-canonical-case",)
    assert comparison.case_count == 1
    assert comparison.primary_scope == "blind"
    assert comparison.primary["verdict_counts"]["candidate"]["Malicious"] == 1
    assert comparison.primary["verdict_counts"]["baseline"]["Malicious"] == 1
    assert comparison.primary["changed_verdict_count"] == 0


def test_compare_rejects_all_admitted_baseline_against_blind_candidate(
    tmp_path: Path, demo_state: Path
) -> None:
    candidate_manifest = _write_manifest(
        tmp_path / "blind.jsonl",
        [
            _row("scope-a", RAW_URLS[0], decision_at="2026-11-21T12:15:00Z", split="blind"),
            _row("scope-b", RAW_URLS[1], decision_at="2026-11-21T12:16:00Z", split="blind"),
        ],
    )
    baseline_manifest = _write_manifest(
        tmp_path / "unassigned.jsonl",
        [
            _row("scope-a", RAW_URLS[0], decision_at="2026-11-21T12:15:00Z", split=None),
            _row("scope-b", RAW_URLS[1], decision_at="2026-11-21T12:16:00Z", split=None),
        ],
    )
    candidate = _freeze(candidate_manifest, demo_state)
    baseline = _freeze(baseline_manifest, demo_state)

    with pytest.raises(FreezeError) as caught:
        compare_frozen_artifacts(candidate, baseline)
    assert caught.value.reason == "scope_mismatch"

    out = tmp_path / "comparison.json"
    code = freeze_main(
        [
            "compare",
            "--candidate",
            str(_write_artifact(tmp_path / "candidate.json", _deep_payload(candidate))),
            "--baseline",
            str(_write_artifact(tmp_path / "baseline.json", _deep_payload(baseline))),
            "--out",
            str(out),
        ]
    )
    assert code == 2
    assert out.exists() is False


def test_compare_requires_feed_only_baseline_and_matching_context(
    tmp_path: Path, demo_state: Path
) -> None:
    manifest = _comparison_manifest(tmp_path)
    candidate = _freeze(manifest, demo_state)
    model_baseline = _freeze(manifest, demo_state, model=True)
    with pytest.raises(FreezeError) as caught:
        compare_frozen_artifacts(candidate, model_baseline)
    assert caught.value.reason == "baseline_not_feed_only"

    custom_policy_manifest = _write_manifest(
        tmp_path / "custom-policy.jsonl",
        [
            _row(
                "case-blind-hit",
                RAW_URLS[0],
                decision_at="2026-11-21T12:15:00Z",
                split="blind",
                policy_id="other-feed-only-v1",
            ),
            _row(
                "case-blind-miss",
                RAW_URLS[1],
                decision_at="2026-11-21T12:16:00Z",
                split="blind",
                policy_id="other-feed-only-v1",
            ),
            _row(
                "case-train-miss",
                RAW_URLS[2],
                decision_at="2026-11-21T12:17:00Z",
                split="train",
                policy_id="other-feed-only-v1",
            ),
        ],
    )
    other_baseline = _freeze(custom_policy_manifest, demo_state)
    with pytest.raises(FreezeError) as caught:
        compare_frozen_artifacts(candidate, other_baseline)
    assert caught.value.reason == "baseline_policy_mismatch"

    shifted_manifest = _write_manifest(
        tmp_path / "shifted.jsonl",
        [
            _row(
                "case-blind-hit",
                RAW_URLS[0],
                decision_at="2026-11-21T12:15:30Z",
                split="blind",
            ),
            _row(
                "case-blind-miss",
                RAW_URLS[1],
                decision_at="2026-11-21T12:16:00Z",
                split="blind",
            ),
            _row(
                "case-train-miss",
                RAW_URLS[2],
                decision_at="2026-11-21T12:17:00Z",
                split="train",
            ),
        ],
    )
    shifted = _freeze(shifted_manifest, demo_state)
    with pytest.raises(FreezeError) as caught:
        compare_frozen_artifacts(candidate, shifted)
    assert caught.value.reason == "paired_context_mismatch"


def test_compare_rejects_snapshot_identity_mismatch(
    tmp_path: Path, two_generation_state: Path
) -> None:
    candidate_manifest = _write_manifest(
        tmp_path / "t2.jsonl",
        [
            _row(
                "snapshot-case",
                RAW_URLS[0],
                decision_at="2026-11-22T12:15:00Z",
                snapshot_id=SNAPSHOT_T2,
                split="blind",
            )
        ],
    )
    baseline_manifest = _write_manifest(
        tmp_path / "t1.jsonl",
        [
            _row(
                "snapshot-case",
                RAW_URLS[0],
                decision_at="2026-11-22T12:15:00Z",
                snapshot_id=SNAPSHOT_T1,
                split="blind",
            )
        ],
    )
    candidate = _freeze(candidate_manifest, two_generation_state)
    baseline = _freeze(baseline_manifest, two_generation_state)
    with pytest.raises(FreezeError) as caught:
        compare_frozen_artifacts(candidate, baseline)
    assert caught.value.reason == "paired_context_mismatch"


# ---------------------------------------------------------------------------
# Manifest admission and CLI sanitization
# ---------------------------------------------------------------------------


def test_manifest_duplicate_and_inconsistent_policy_are_rejected(
    tmp_path: Path, demo_state: Path
) -> None:
    duplicate = _write_manifest(
        tmp_path / "duplicate.jsonl",
        [
            _row("same-id", RAW_URLS[0]),
            _row("same-id", RAW_URLS[1]),
        ],
    )
    with pytest.raises(FreezeError) as caught:
        _freeze(duplicate, demo_state)
    assert caught.value.reason == "duplicate_case_id"

    mixed_policy = _write_manifest(
        tmp_path / "mixed-policy.jsonl",
        [
            _row("policy-a", RAW_URLS[0], policy_id=POLICY_ID),
            _row("policy-b", RAW_URLS[1], policy_id="other-policy-v1"),
        ],
    )
    with pytest.raises(FreezeError) as caught:
        _freeze(mixed_policy, demo_state)
    assert caught.value.reason == "manifest_policy_id_mismatch"

    url_policy = _write_manifest(
        tmp_path / "url-policy.jsonl",
        [
            _row(
                "url-policy-case",
                RAW_URLS[0],
                policy_id="https://policy.test/injected",
            )
        ],
    )
    with pytest.raises(FreezeError) as caught:
        _freeze(url_policy, demo_state)
    assert caught.value.reason == "manifest_invalid_policy_id"

    url_case = _write_manifest(
        tmp_path / "url-case.jsonl",
        [
            _row(
                "https://checkout.test/a",
                RAW_URLS[1],
            )
        ],
    )
    with pytest.raises(FreezeError) as caught:
        _freeze(url_case, demo_state)
    assert caught.value.reason == "manifest_missing_case_id"


def test_cli_freeze_verify_compare_is_sanitized_and_exit_coded(
    tmp_path: Path,
    demo_state: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    manifest = _comparison_manifest(tmp_path)

    # A synthetic freeze is refused in operational mode through the CLI.
    refused = tmp_path / "refused.json"
    code = freeze_main(
        [
            "freeze",
            "--manifest",
            str(manifest),
            "--state-dir",
            str(demo_state),
            "--out",
            str(refused),
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert refused.exists() is False
    assert "synthetic_snapshot_in_operational_mode" in captured.err
    assert "https://" not in captured.out + captured.err

    candidate = tmp_path / "candidate.json"
    code = freeze_main(
        [
            "freeze",
            "--manifest",
            str(manifest),
            "--state-dir",
            str(demo_state),
            "--allow-synthetic-fixture",
            "--model-artifact",
            str(MODEL_TOY),
            "--low-threshold",
            "0.35",
            "--high-threshold",
            "0.65",
            "--generated-at",
            FIXED_NOW,
            "--out",
            str(candidate),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert candidate.exists() is True
    assert "fixture-only" in captured.out
    assert "https://" not in captured.out + captured.err
    assert "case-blind-hit" not in captured.out + captured.err

    baseline = tmp_path / "baseline.json"
    code = freeze_main(
        [
            "freeze",
            "--manifest",
            str(manifest),
            "--state-dir",
            str(demo_state),
            "--allow-synthetic-fixture",
            "--generated-at",
            FIXED_NOW,
            "--out",
            str(baseline),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert baseline.exists() is True
    assert "https://" not in captured.out + captured.err

    code = freeze_main(["verify", "--artifact", str(candidate)])
    captured = capsys.readouterr()
    assert code == 0
    assert "artifact verified" in captured.out
    assert "https://" not in captured.out + captured.err
    assert "case-blind-hit" not in captured.out + captured.err

    comparison_out = tmp_path / "comparison.json"
    code = freeze_main(
        [
            "compare",
            "--candidate",
            str(candidate),
            "--baseline",
            str(baseline),
            "--out",
            str(comparison_out),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert comparison_out.exists() is True
    assert "scope: blind" in captured.out
    assert "Unknown -> Safe: 1" in captured.out
    assert "https://" not in captured.out + captured.err
    assert "case-blind-hit" not in captured.out + captured.err
    comparison_payload = json.loads(comparison_out.read_text(encoding="utf-8"))
    assert comparison_payload["labels_included"] is False
    assert comparison_payload["quality_claim"] == "none"
    assert comparison_payload["matched_case_ids"] == [
        "case-blind-hit",
        "case-blind-miss",
        "case-train-miss",
    ]
    _assert_no_raw_urls(comparison_out.read_text(encoding="utf-8"))

    # Tampering disables verification and comparison.
    tampered = json.loads(candidate.read_text(encoding="utf-8"))
    tampered["cases"][0]["verdict"] = "Safe"
    _write_artifact(tmp_path / "tampered.json", tampered)
    code = freeze_main(["verify", "--artifact", str(tmp_path / "tampered.json")])
    captured = capsys.readouterr()
    assert code == 2
    assert "artifact_checksum_mismatch" in captured.err
    assert "https://" not in captured.err

    blocked_out = tmp_path / "blocked-comparison.json"
    code = freeze_main(
        [
            "compare",
            "--candidate",
            str(tmp_path / "tampered.json"),
            "--baseline",
            str(baseline),
            "--out",
            str(blocked_out),
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert blocked_out.exists() is False
    assert "artifact_checksum_mismatch" in captured.err

    # A missing artifact also disables comparison; no output is written.
    missing_out = tmp_path / "missing-comparison.json"
    code = freeze_main(
        [
            "compare",
            "--candidate",
            str(tmp_path / "absent.json"),
            "--baseline",
            str(baseline),
            "--out",
            str(missing_out),
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert missing_out.exists() is False
    assert "artifact_unreadable" in captured.err
