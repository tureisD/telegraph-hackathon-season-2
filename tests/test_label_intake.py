"""Tests for the reviewer-label intake tool (repair cards L and P).

All fixtures here are synthetic tool-validation data.  They contain reserved
``.test`` names and no real merchant URL, label, receipt or reviewer identity.
No test performs network access, fits a model or uses a live Provider.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from evaluation import output as output_module
from evaluation.freeze import (
    freeze_predictions,
    seal_freeze_artifact,
)
from threat_provider.store import EntryInput, SourceUpdate, publish_generation
from threat_provider.urls import parse_url
from tools import label_intake
from tools.label_intake import (
    ConflictingDecisionError,
    ConflictingLabelError,
    CustodyError,
    DecisionSchemaError,
    DuplicateDecisionError,
    DuplicateLabelError,
    LabelSchemaError,
    MissingDecisionError,
    ScopeError,
    build_private_diagnostics,
    build_public_report,
    load_intake,
    main,
)
from tools.sync_feeds import sync_from_fixtures

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_FEEDS = REPO_ROOT / "fixtures" / "feeds" / "demo"
FREEZE_SNAPSHOT_ID = "snap-20261121T120000Z-01d6f6e9d9"
FREEZE_DECISION_AT = "2026-11-21T12:15:00Z"
FREEZE_GENERATED_AT = "2026-11-22T00:00:00Z"
FREEZE_LABEL_TIME = datetime(2026, 11, 22, 1, 0, tzinfo=timezone.utc)
FREEZE_ATTESTED = datetime(2026, 11, 22, 2, 0, tzinfo=timezone.utc)
OBSERVATION = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)
DECISION = datetime(2026, 11, 2, 9, 0, tzinfo=timezone.utc)
LABEL_TIME = datetime(2026, 11, 3, 9, 0, tzinfo=timezone.utc)
ATTESTED = datetime(2026, 11, 4, 9, 0, tzinfo=timezone.utc)


def iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def label_row(case_id: str, label: str, **overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "case_id": case_id,
        "label": label,
        "label_time": iso(LABEL_TIME),
        "reviewer": "reviewer-synthetic",
        "provenance": "synthetic tool-validation label; not real evidence",
        "group": f"{case_id}.test",
        "campaign": "campaign-synthetic-tool-validation",
        "split": "blind",
        "observation_time": iso(OBSERVATION),
    }
    row.update(overrides)
    return row


def decision_row(
    case_id: str,
    verdict: str | None,
    **overrides: Any,
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "case_id": case_id,
        "provider_verdict": verdict,
        "decision_at": iso(DECISION),
        "observation_time": iso(OBSERVATION),
        "buyer_action": None,
        "run_type": "synthetic",
    }
    row.update(overrides)
    return row


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_text(
        "\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n",
        encoding="utf-8",
    )


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def custody_payload(labels_path: Path, **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": "label-custody/1",
        "reviewer_custody": True,
        "reviewer": "reviewer-synthetic",
        "attested_at": iso(ATTESTED),
        "labels_sha256": hashlib.sha256(labels_path.read_bytes()).hexdigest(),
        "statement": "synthetic tool-validation custody attestation",
    }
    payload.update(overrides)
    return payload


def prepare(
    tmp_path: Path,
    labels: list[dict[str, Any]],
    decisions: list[dict[str, Any]],
    *,
    custody_overrides: dict[str, Any] | None = None,
    csv_inputs: bool = False,
    custody_name: str = "custody.json",
) -> tuple[Path, Path, Path]:
    if csv_inputs:
        labels_path = tmp_path / "labels.csv"
        decisions_path = tmp_path / "decisions.csv"
        write_csv(labels_path, labels)
        write_csv(decisions_path, decisions)
    else:
        labels_path = tmp_path / "labels.jsonl"
        decisions_path = tmp_path / "decisions.jsonl"
        write_jsonl(labels_path, labels)
        write_jsonl(decisions_path, decisions)
    custody_path = tmp_path / custody_name
    custody_path.write_text(
        json.dumps(
            custody_payload(labels_path, **(custody_overrides or {})),
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return labels_path, decisions_path, custody_path


def digests(paths: list[Path]) -> dict[Path, str]:
    return {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}


def staged_siblings(directory: Path) -> list[Path]:
    return sorted(directory.glob(".telegraph-evaluate-*"))


def run_cli(argv: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )


def build_rows(
    *,
    benign_verdicts: list[str | None],
    dangerous_verdicts: list[str | None],
    ambiguous_verdicts: list[str | None],
    buyer_actions: dict[str, str | None] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    labels: list[dict[str, Any]] = []
    decisions: list[dict[str, Any]] = []
    for label, prefix, verdicts in (
        ("benign", "ben", benign_verdicts),
        ("dangerous", "dan", dangerous_verdicts),
        ("ambiguous", "amb", ambiguous_verdicts),
    ):
        for index, verdict in enumerate(verdicts):
            case_id = f"{prefix}-{index:03d}"
            labels.append(label_row(case_id, label))
            decisions.append(
                decision_row(
                    case_id,
                    verdict,
                    buyer_action=(
                        None if buyer_actions is None else buyer_actions.get(case_id)
                    ),
                )
            )
    return labels, decisions


def _publish_operational_freeze_state(state_dir: Path) -> str:
    """Publish one offline synthetic ``synthetic=false`` generation for tests."""

    created = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
    domain_bytes = b"checkout.test"
    exact_bytes = b"https://checkout.test/a"
    summary = publish_generation(
        state_dir,
        [
            SourceUpdate(
                source_id="cert",
                scope="domain",
                required=True,
                stale_after_seconds=1800,
                result="downloaded",
                checked_at=created,
                fetched_at=created,
                entries=(EntryInput(key="checkout.test"),),
                content_sha256=hashlib.sha256(domain_bytes).hexdigest(),
                content_bytes=len(domain_bytes),
                etag='"freeze-test-cert"',
            ),
            SourceUpdate(
                source_id="phishtank",
                scope="exact_url",
                required=True,
                stale_after_seconds=1800,
                result="downloaded",
                checked_at=created,
                fetched_at=created,
                entries=(EntryInput(key="https://checkout.test/a"),),
                content_sha256=hashlib.sha256(exact_bytes).hexdigest(),
                content_bytes=len(exact_bytes),
                etag='"freeze-test-phishtank"',
            ),
        ],
        created_at=created,
        synthetic=False,
        fixture_clock=None,
    )
    return str(summary["snapshot_id"])


def freeze_manifest_row(
    case_id: str,
    *,
    url: str = "https://checkout.test/a",
    snapshot_id: str = FREEZE_SNAPSHOT_ID,
    policy_id: str = "baseline-feed-only-v1",
    split: str | None = "blind",
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "case_id": case_id,
        "url": url,
        "decision_at": FREEZE_DECISION_AT,
        "snapshot_id": snapshot_id,
        "policy_id": policy_id,
    }
    if split is not None:
        row["split"] = split
    return row


def write_freeze_artifact(
    tmp_path: Path,
    *,
    state_dir: Path,
    mode: str,
    case_id: str = "freeze-intake-case",
    url: str = "https://checkout.test/a",
    snapshot_id: str = FREEZE_SNAPSHOT_ID,
    split: str | None = "blind",
    decision_mode: str = "prospective",
) -> tuple[Any, Path]:
    manifest = tmp_path / "freeze-manifest.jsonl"
    write_jsonl(
        manifest,
        [
            freeze_manifest_row(
                case_id,
                url=url,
                snapshot_id=snapshot_id,
                split=split,
            )
        ],
    )
    artifact = freeze_predictions(
        manifest,
        state_dir=state_dir,
        mode=mode,
        generated_at=FREEZE_GENERATED_AT,
        decision_mode=decision_mode,
    )
    artifact_path = tmp_path / "freeze-artifact.json"
    artifact_path.write_text(artifact.to_json(), encoding="utf-8")
    return artifact, artifact_path


def operational_freeze_bundle(
    tmp_path: Path,
    *,
    url: str = "https://checkout.test/a",
    decision_mode: str = "prospective",
) -> tuple[Any, Path, str]:
    state_dir = tmp_path / "operational-state"
    snapshot_id = _publish_operational_freeze_state(state_dir)
    artifact, freeze_path = write_freeze_artifact(
        tmp_path,
        state_dir=state_dir,
        mode="operational",
        url=url,
        snapshot_id=snapshot_id,
        decision_mode=decision_mode,
    )
    return artifact, freeze_path, snapshot_id


def freeze_custody_payload(
    labels_path: Path,
    freeze_path: Path,
    **overrides: Any,
) -> dict[str, Any]:
    payload = custody_payload(
        labels_path,
        attested_at=iso(FREEZE_ATTESTED),
        **overrides,
    )
    if "freeze_sha256" not in overrides:
        payload["freeze_sha256"] = hashlib.sha256(
            freeze_path.read_bytes()
        ).hexdigest()
    return payload


def write_freeze_custody(
    path: Path,
    labels_path: Path,
    freeze_path: Path,
    **overrides: Any,
) -> Path:
    path.write_text(
        json.dumps(
            freeze_custody_payload(labels_path, freeze_path, **overrides),
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return path


def freeze_label_row(
    case_id: str,
    label: str,
    *,
    split: str = "blind",
    **overrides: Any,
) -> dict[str, Any]:
    observation_time = overrides.pop(
        "observation_time", "2026-11-21T12:05:00Z"
    )
    return label_row(
        case_id,
        label,
        split=split,
        label_time=iso(FREEZE_LABEL_TIME),
        observation_time=observation_time,
        **overrides,
    )


def gate_map(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {gate["gate"]: gate for gate in report["gates"]}


def public_text(report: dict[str, Any]) -> str:
    return json.dumps(report, sort_keys=True, ensure_ascii=False)


def intake_argv(
    paths: tuple[Path, Path, Path],
    public_path: Path,
    *,
    private_path: Path | None = None,
    scope: str | None = None,
) -> list[str]:
    argv = [
        "--labels",
        str(paths[0]),
        "--decisions",
        str(paths[1]),
        "--custody",
        str(paths[2]),
        "--public-report",
        str(public_path),
    ]
    if scope is not None:
        argv.extend(["--scope", scope])
    if private_path is not None:
        argv.extend(["--private-diagnostics", str(private_path)])
    return argv


def captured_text(captured: pytest.CaptureFixture[str]) -> str:
    output = captured.readouterr()
    return output.out + output.err


# ---------------------------------------------------------------------------
# Schema and timestamp validation
# ---------------------------------------------------------------------------


def test_schema_requires_provenance(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign")]
    del labels[0]["provenance"]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    with pytest.raises(LabelSchemaError, match="provenance"):
        load_intake(*paths)


def test_unknown_label_rejected(tmp_path: Path) -> None:
    labels = [label_row("case-a", "safe")]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    with pytest.raises(LabelSchemaError, match="unknown label"):
        load_intake(*paths)


def test_label_timestamp_must_be_explicit_utc(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign", label_time="2026-11-03T09:00:00")]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    with pytest.raises(LabelSchemaError, match="naive local time"):
        load_intake(*paths)


def test_label_time_cannot_precede_observation(tmp_path: Path) -> None:
    labels = [
        label_row(
            "case-a",
            "benign",
            label_time=iso(OBSERVATION - timedelta(hours=1)),
        )
    ]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    with pytest.raises(LabelSchemaError, match="earlier than observation_time"):
        load_intake(*paths)


def test_decision_observation_cannot_follow_decision(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign")]
    decisions = [
        decision_row(
            "case-a",
            "Safe",
            observation_time=iso(DECISION + timedelta(minutes=1)),
        )
    ]
    paths = prepare(tmp_path, labels, decisions)
    with pytest.raises(DecisionSchemaError, match="must not see the future"):
        load_intake(*paths)


def test_unknown_provider_verdict_rejected(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign")]
    decisions = [decision_row("case-a", "BENIGN")]
    paths = prepare(tmp_path, labels, decisions)
    with pytest.raises(DecisionSchemaError, match="provider_verdict"):
        load_intake(*paths)


def test_unsupported_field_rejected(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign", unexpected="marker")]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    with pytest.raises(LabelSchemaError, match="unsupported field"):
        load_intake(*paths)


# ---------------------------------------------------------------------------
# Duplicate, conflict and missing-decision validation
# ---------------------------------------------------------------------------


def test_duplicate_label_rejected(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign"), label_row("case-a", "benign")]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    with pytest.raises(DuplicateLabelError, match="duplicate"):
        load_intake(*paths)


def test_conflicting_label_rejected(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign"), label_row("case-a", "dangerous")]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    with pytest.raises(ConflictingLabelError, match="conflicting"):
        load_intake(*paths)


def test_duplicate_decision_rejected(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign")]
    decisions = [decision_row("case-a", "Safe"), decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    with pytest.raises(DuplicateDecisionError, match="duplicate"):
        load_intake(*paths)


def test_conflicting_decision_rejected(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign")]
    decisions = [decision_row("case-a", "Safe"), decision_row("case-a", "Malicious")]
    paths = prepare(tmp_path, labels, decisions)
    with pytest.raises(ConflictingDecisionError, match="conflicting"):
        load_intake(*paths)


def test_labelled_case_without_decision_rejected(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign")]
    decisions = [decision_row("case-b", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    with pytest.raises(MissingDecisionError, match="no frozen decision"):
        load_intake(*paths)


# ---------------------------------------------------------------------------
# Custody
# ---------------------------------------------------------------------------


def test_custody_digest_must_match_labels(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign")]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(
        tmp_path,
        labels,
        decisions,
        custody_overrides={"labels_sha256": "0" * 64},
    )
    with pytest.raises(CustodyError, match="does not match"):
        load_intake(*paths)


def test_custody_requires_reviewer_held_flag(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign")]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(
        tmp_path,
        labels,
        decisions,
        custody_overrides={"reviewer_custody": False},
    )
    with pytest.raises(CustodyError, match="reviewer_custody"):
        load_intake(*paths)


def test_custody_attestation_must_follow_labels(tmp_path: Path) -> None:
    labels = [
        label_row(
            "case-a",
            "benign",
            label_time=iso(ATTESTED + timedelta(hours=1)),
        )
    ]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    with pytest.raises(CustodyError, match="earlier than the latest label_time"):
        load_intake(*paths)


def test_labels_inside_repository_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    labels = [label_row("case-a", "benign")]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    monkeypatch.setattr(label_intake, "_git_root", lambda _: REPO_ROOT)
    with pytest.raises(CustodyError, match="outside the Git work tree"):
        load_intake(*paths)


def test_label_after_decision_is_allowed_and_counted(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign")]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    result = load_intake(*paths)
    report = build_public_report(result)
    assert result.joined[0].label_after_decision is True
    assert report["label_timing"]["labels_after_decision"] == 1
    assert report["label_timing"]["labels_at_or_before_decision"] == 0


# ---------------------------------------------------------------------------
# Counts, denominators and gate boundaries
# ---------------------------------------------------------------------------


def test_exact_gate_boundaries_pass(tmp_path: Path) -> None:
    # 4/200 = 2% false holds; 160/200 = 80% benign coverage.
    benign = ["Malicious"] * 4 + ["Safe"] * 156 + ["Unknown"] * 40
    # 10/200 = 5% dangerous passes; 160/200 = 80% dangerous coverage.
    dangerous = ["Safe"] * 10 + ["Malicious"] * 150 + ["Unknown"] * 40
    # 40/50 = 80% ambiguous coverage.
    ambiguous = ["Safe"] * 40 + ["Unknown"] * 10
    labels, decisions = build_rows(
        benign_verdicts=benign,
        dangerous_verdicts=dangerous,
        ambiguous_verdicts=ambiguous,
    )
    paths = prepare(tmp_path, labels, decisions)
    report = build_public_report(load_intake(*paths))
    gates = gate_map(report)

    assert report["sample_targets"]["met"] == {
        "benign": True,
        "dangerous": True,
        "ambiguous": True,
    }
    for name in (
        "benign_false_hold",
        "dangerous_pass",
        "benign_conclusive_coverage",
        "dangerous_conclusive_coverage",
        "ambiguous_conclusive_coverage",
    ):
        assert gates[name]["status"] == "passed_point_estimate", name

    assert gates["benign_false_hold"]["numerator"] == 4
    assert gates["benign_false_hold"]["denominator"] == 200
    assert gates["dangerous_pass"]["numerator"] == 10
    assert gates["dangerous_pass"]["denominator"] == 200
    assert gates["benign_conclusive_coverage"]["numerator"] == 160
    assert gates["benign_conclusive_coverage"]["denominator"] == 200
    assert gates["dangerous_conclusive_coverage"]["numerator"] == 160
    assert gates["dangerous_conclusive_coverage"]["denominator"] == 200
    assert gates["ambiguous_conclusive_coverage"]["numerator"] == 40
    assert gates["ambiguous_conclusive_coverage"]["denominator"] == 50
    assert report["metrics"]["classes"]["benign"]["coverage"] == 0.8
    assert report["real_quality_claim_measured"] is False
    assert report["pinning"]["decision_time_min"] == iso(DECISION)
    assert report["gate_summary"]["primary"]["failed"] == 0
    assert report["gate_summary"]["primary"]["passed_point_estimate"] == 4
    assert report["gate_summary"]["exploratory"]["passed_point_estimate"] == 1
    assert report["gate_summary"]["all_primary_gates_passed_point_estimate"] is True


def test_gates_fail_just_over_boundaries(tmp_path: Path) -> None:
    # 5/200 = 2.5% false holds and 159/200 = 79.5% benign coverage.
    benign = ["Malicious"] * 5 + ["Safe"] * 154 + ["Unknown"] * 41
    # 11/200 = 5.5% dangerous passes.
    dangerous = ["Safe"] * 11 + ["Malicious"] * 189
    ambiguous = ["Safe"] * 40 + ["Unknown"] * 10
    labels, decisions = build_rows(
        benign_verdicts=benign,
        dangerous_verdicts=dangerous,
        ambiguous_verdicts=ambiguous,
    )
    paths = prepare(tmp_path, labels, decisions)
    report = build_public_report(load_intake(*paths))
    gates = gate_map(report)

    assert gates["benign_false_hold"]["status"] == "failed"
    assert gates["dangerous_pass"]["status"] == "failed"
    assert gates["benign_conclusive_coverage"]["status"] == "failed"
    assert gates["dangerous_conclusive_coverage"]["status"] == "passed_point_estimate"
    assert gates["ambiguous_conclusive_coverage"]["status"] == "passed_point_estimate"
    assert gates["benign_false_hold"]["observed"].startswith("5/200")
    assert gates["dangerous_pass"]["observed"].startswith("11/200")
    assert report["gate_summary"]["primary"]["failed"] == 3
    assert report["gate_summary"]["exploratory"]["failed"] == 0


def test_all_abstain_fails_coverage(tmp_path: Path) -> None:
    labels, decisions = build_rows(
        benign_verdicts=["Unknown"] * 10,
        dangerous_verdicts=["Unknown"] * 10,
        ambiguous_verdicts=["Unknown"] * 5,
    )
    paths = prepare(tmp_path, labels, decisions)
    report = build_public_report(load_intake(*paths))
    gates = gate_map(report)

    assert gates["benign_false_hold"]["status"] == "passed_point_estimate"
    assert gates["dangerous_pass"]["status"] == "passed_point_estimate"
    assert gates["benign_conclusive_coverage"]["status"] == "failed"
    assert gates["dangerous_conclusive_coverage"]["status"] == "failed"
    assert gates["ambiguous_conclusive_coverage"]["status"] == "failed"
    assert report["metrics"]["classes"]["benign"]["coverage"] == 0.0
    assert report["metrics"]["classes"]["benign"]["review_rate"] == 1.0
    assert report["metrics"]["classes"]["benign"]["unanswered_rate"] == 0.0
    assert report["metrics"]["classes"]["benign"]["abstention_rate"] == 1.0
    assert report["gate_summary"]["primary"]["failed"] == 2
    assert report["gate_summary"]["exploratory"]["failed"] == 1


def test_zero_denominator_is_unmeasured(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign")]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    report = build_public_report(load_intake(*paths))
    gates = gate_map(report)
    # No dangerous and no ambiguous labels: those gates are unmeasured, not passed.
    assert gates["dangerous_pass"]["status"] == "unmeasured"
    assert gates["dangerous_conclusive_coverage"]["status"] == "unmeasured"
    assert gates["ambiguous_conclusive_coverage"]["status"] == "unmeasured"
    assert report["sample_targets"]["met"]["dangerous"] is False
    assert report["sample_targets"]["met"]["ambiguous"] is False
    assert report["buyer_evidence"]["buyer_actions_measured"] is False
    assert report["buyer_evidence"]["buyer_issued_hold"] is None
    assert report["buyer_evidence"]["paired_denominator"] == 0


# ---------------------------------------------------------------------------
# Provider-versus-buyer separation
# ---------------------------------------------------------------------------


def test_paired_action_separation(tmp_path: Path) -> None:
    labels = [
        label_row("case-benign-hold", "benign"),
        label_row("case-danger-hold", "dangerous"),
        label_row("case-benign-release", "benign"),
        label_row("case-ambig-unmeasured", "ambiguous"),
    ]
    decisions = [
        # Provider projects HOLD but the buyer released.
        decision_row("case-benign-hold", "Malicious", buyer_action="RELEASE"),
        # Provider and buyer both hold.
        decision_row("case-danger-hold", "Malicious", buyer_action="HOLD"),
        # Provider projects RELEASE but the buyer issued a HOLD on other findings.
        decision_row("case-benign-release", "Safe", buyer_action="HOLD"),
        # No buyer action recorded: unmeasured, not REVIEW and not RELEASE.
        decision_row("case-ambig-unmeasured", "Unknown", buyer_action=None),
    ]
    paths = prepare(tmp_path, labels, decisions)
    report = build_public_report(load_intake(*paths))
    buyer = report["buyer_evidence"]

    assert buyer["provider_projected_hold"] == 2
    assert buyer["buyer_issued_hold"] == 2
    assert buyer["provider_hold_buyer_not_hold"] == 1
    assert buyer["buyer_hold_provider_not_hold"] == 1
    assert buyer["paired_denominator"] == 3
    assert buyer["buyer_unmeasured"] == 1
    assert buyer["pair_counts"]["HOLD->RELEASE"] == 1
    assert buyer["pair_counts"]["HOLD->HOLD"] == 1
    assert buyer["pair_counts"]["RELEASE->HOLD"] == 1
    assert buyer["buyer_issued_actions"]["UNMEASURED"] == 1


def test_unanswered_provider_is_abstention_not_false_hold(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign"), label_row("case-b", "dangerous")]
    decisions = [
        decision_row("case-a", None),
        decision_row("case-b", None),
    ]
    paths = prepare(tmp_path, labels, decisions)
    report = build_public_report(load_intake(*paths))
    assert report["metrics"]["classes"]["benign"]["unanswered"] == 1
    assert report["metrics"]["classes"]["benign"]["false_holds"] == 0
    assert report["metrics"]["classes"]["dangerous"]["dangerous_passes"] == 0
    assert report["metrics"]["classes"]["benign"]["coverage"] == 0.0
    assert report["metrics"]["classes"]["benign"]["review_rate"] == 0.0
    assert report["metrics"]["classes"]["benign"]["unanswered_rate"] == 1.0
    assert report["metrics"]["classes"]["benign"]["abstention_rate"] == 1.0
    assert gate_map(report)["benign_conclusive_coverage"]["status"] == "failed"


def test_unanswered_provider_and_unmeasured_buyer_action_stay_distinct(
    tmp_path: Path,
) -> None:
    labels = [
        label_row("case-unanswered", "benign"),
        label_row("case-review", "benign"),
        label_row("case-buyer-hold", "benign"),
    ]
    decisions = [
        # Provider gave no answer and the buyer action was never measured.
        decision_row("case-unanswered", None, buyer_action=None),
        # Unknown maps to REVIEW; the missing buyer action stays unmeasured.
        decision_row("case-review", "Unknown", buyer_action=None),
        # An unanswered Provider answer with a real buyer-issued HOLD.
        decision_row("case-buyer-hold", None, buyer_action="HOLD"),
    ]
    paths = prepare(tmp_path, labels, decisions)
    report = build_public_report(load_intake(*paths))
    overall = report["metrics"]["overall"]
    buyer = report["buyer_evidence"]

    assert overall["provider_action_counts"]["UNANSWERED"] == 2
    assert overall["provider_action_counts"]["REVIEW"] == 1
    assert overall["unanswered"] == 2
    assert overall["reviews"] == 1
    assert overall["buyer_action_counts"]["UNMEASURED"] == 2
    assert overall["buyer_action_counts"]["HOLD"] == 1
    assert overall["buyer_action_measured"] == 1
    assert buyer["buyer_unmeasured"] == 2
    assert buyer["paired_denominator"] == 1
    assert buyer["pair_counts"]["UNANSWERED->HOLD"] == 1
    assert buyer["buyer_issued_hold"] == 1
    assert buyer["provider_hold_buyer_not_hold"] == 0
    assert buyer["buyer_hold_provider_not_hold"] == 1


# ---------------------------------------------------------------------------
# Scope and input formats
# ---------------------------------------------------------------------------


def test_blind_scope_filters_cases_and_excludes_others(tmp_path: Path) -> None:
    labels = [
        label_row(
            "case-train",
            "benign",
            split="train",
            campaign="campaign-train-only",
        ),
        label_row(
            "case-blind",
            "dangerous",
            split="blind",
            campaign="campaign-blind-only",
        ),
    ]
    decisions = [
        decision_row("case-train", "Safe"),
        decision_row("case-blind", "Malicious"),
    ]
    paths = prepare(tmp_path, labels, decisions)
    result = load_intake(*paths, scope="blind")
    report = build_public_report(result)

    assert len(result.scope_joined) == 1
    assert len(result.scope_excluded) == 1
    assert report["scope"] == "blind"
    assert report["row_accounting"]["scope_cases"] == 1
    assert report["row_accounting"]["scope_excluded"] == 1
    assert report["label_counts"]["dangerous"] == 1
    assert report["label_counts"]["benign"] == 0
    assert report["split_counts"]["train"] == 0
    assert report["split_integrity"]["groups_spanning_splits"] == 0
    assert report["split_integrity"]["campaigns_spanning_splits"] == 0


def test_blind_scope_requires_split_on_every_label(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign", split=None)]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    with pytest.raises(ScopeError, match="no split"):
        load_intake(*paths, scope="blind")


def test_split_overlap_is_reported_without_names(tmp_path: Path) -> None:
    labels = [
        label_row(
            "case-train",
            "benign",
            split="train",
            group="SHARED-GROUP-MARKER.test",
            campaign="SHARED-CAMPAIGN-MARKER",
        ),
        label_row(
            "case-blind",
            "dangerous",
            split="blind",
            group="SHARED-GROUP-MARKER.test",
            campaign="SHARED-CAMPAIGN-MARKER",
        ),
    ]
    decisions = [
        decision_row("case-train", "Safe"),
        decision_row("case-blind", "Malicious"),
    ]
    paths = prepare(tmp_path, labels, decisions)
    report = build_public_report(load_intake(*paths))
    assert report["split_integrity"]["groups_spanning_splits"] == 1
    assert report["split_integrity"]["campaigns_spanning_splits"] == 1
    text = public_text(report)
    assert "SHARED-GROUP-MARKER" not in text
    assert "SHARED-CAMPAIGN-MARKER" not in text


def test_csv_inputs_are_supported(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign"), label_row("case-b", "dangerous")]
    decisions = [
        decision_row("case-a", "Safe", buyer_action="RELEASE"),
        decision_row("case-b", "Malicious", buyer_action="HOLD"),
    ]
    paths = prepare(tmp_path, labels, decisions, csv_inputs=True)
    report = build_public_report(load_intake(*paths))
    assert report["row_accounting"]["joined_cases"] == 2
    assert report["label_counts"] == {
        "benign": 1,
        "dangerous": 1,
        "ambiguous": 0,
    }
    assert report["buyer_evidence"]["buyer_issued_hold"] == 1


def test_json_array_inputs_are_supported(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign"), label_row("case-b", "dangerous")]
    decisions = [
        decision_row("case-a", "Safe", buyer_action="RELEASE"),
        decision_row("case-b", "Malicious", buyer_action="HOLD"),
    ]
    labels_path = tmp_path / "labels.json"
    decisions_path = tmp_path / "decisions.json"
    labels_path.write_text(json.dumps(labels), encoding="utf-8")
    decisions_path.write_text(json.dumps(decisions), encoding="utf-8")
    custody_path = tmp_path / "custody.json"
    custody_path.write_text(
        json.dumps(custody_payload(labels_path), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    report = build_public_report(
        load_intake(labels_path, decisions_path, custody_path)
    )
    assert report["input_identity"]["labels_format"] == "json"
    assert report["input_identity"]["decisions_format"] == "json"
    assert report["row_accounting"]["joined_cases"] == 2


def test_unmatched_decision_is_excluded_and_counted(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign")]
    decisions = [
        decision_row("case-a", "Safe"),
        decision_row("case-extra", "Malicious", buyer_action="HOLD"),
    ]
    paths = prepare(tmp_path, labels, decisions)
    result = load_intake(*paths)
    report = build_public_report(result)
    assert report["row_accounting"]["unmatched_decisions"] == 1
    assert report["exclusions"]["unmatched_decisions"] == 1
    assert report["row_accounting"]["reconciles"] is True
    private = build_private_diagnostics(result)
    assert private["unmatched_decisions"][0]["case_id"] == "case-extra"


# ---------------------------------------------------------------------------
# Public/private output boundaries
# ---------------------------------------------------------------------------


def test_public_report_excludes_case_mapping_urls_and_notes(tmp_path: Path) -> None:
    markers = {
        "case": "SYNTHETIC-CASE-MARKER",
        "reviewer": "SYNTHETIC-REVIEWER-MARKER",
        "provenance": "SYNTHETIC-PROVENANCE-MARKER",
        "note": "SYNTHETIC-NOTE-MARKER",
        "group": "SYNTHETIC-GROUP-MARKER.test",
        "campaign": "SYNTHETIC-CAMPAIGN-MARKER",
        "url": "SYNTHETIC-URL-MARKER",
        "decision_note": "SYNTHETIC-DECISION-NOTE-MARKER",
    }
    labels = [
        label_row(
            markers["case"],
            "benign",
            reviewer=markers["reviewer"],
            provenance=f"{markers['provenance']} https://private.test/SYNTHETIC-URL-MARKER",
            notes=markers["note"],
            group=markers["group"],
            campaign=markers["campaign"],
            url=f"https://private.test/{markers['url']}",
        ),
        label_row(
            "case-ordinary",
            "dangerous",
            reviewer=markers["reviewer"],
            provenance=markers["provenance"],
            notes=markers["note"],
            group=markers["group"],
            campaign=markers["campaign"],
            url=f"https://private.test/{markers['url']}",
        ),
    ]
    decisions = [
        decision_row(
            markers["case"],
            "Safe",
            notes=markers["decision_note"],
            url=f"https://private.test/{markers['url']}",
        ),
        decision_row(
            "case-ordinary",
            "Malicious",
            notes=markers["decision_note"],
            url=f"https://private.test/{markers['url']}",
        ),
    ]
    paths = prepare(tmp_path, labels, decisions)
    result = load_intake(*paths)
    report = build_public_report(result)
    text = public_text(report)

    for marker in markers.values():
        assert marker not in text, marker
    assert "https://" not in text
    assert '"case_id"' not in text
    assert '"provenance"' not in text
    assert '"notes"' not in text
    assert str(tmp_path) not in text
    assert report["custody"]["reviewer_identity_published"] is False
    assert report["custody"]["reviewer_count"] == 1

    # Private diagnostics are explicitly reviewer-only; they may carry the
    # mapping and notes, but the raw URL field is always discarded.
    private = build_private_diagnostics(result)
    private_text = public_text(private)
    assert markers["case"] in private_text
    assert markers["reviewer"] in private_text
    assert markers["provenance"] in private_text
    assert markers["note"] in private_text
    assert markers["decision_note"] in private_text
    assert all("url" not in row for row in private["rows"])


def test_private_diagnostics_require_explicit_cli_opt_in(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    labels = [label_row("case-a", "benign", notes="private-note-marker")]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    private_path = tmp_path / "private.json"

    first = main(
        [
            "--labels",
            str(paths[0]),
            "--decisions",
            str(paths[1]),
            "--custody",
            str(paths[2]),
            "--public-report",
            str(public_path),
        ]
    )
    assert first == 0
    assert public_path.exists()
    assert not private_path.exists()
    first_output = capsys.readouterr()
    assert "warning:" not in first_output.err

    second = main(
        [
            "--labels",
            str(paths[0]),
            "--decisions",
            str(paths[1]),
            "--custody",
            str(paths[2]),
            "--public-report",
            str(public_path),
            "--private-diagnostics",
            str(private_path),
        ]
    )
    assert second == 0
    assert private_path.exists()
    second_output = capsys.readouterr()
    assert "warning:" in second_output.err
    assert "outside Git" in second_output.err
    private_text = private_path.read_text(encoding="utf-8")
    assert "case-a" in private_text
    assert "private-note-marker" in private_text
    assert "private-note-marker" not in public_path.read_text(encoding="utf-8")


def test_private_diagnostics_inside_repository_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    labels = [label_row("case-a", "benign")]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    monkeypatch.setattr(label_intake, "_git_root", lambda _: REPO_ROOT)
    private_path = tmp_path / "private.json"
    code = main(
        [
            "--labels",
            str(paths[0]),
            "--decisions",
            str(paths[1]),
            "--custody",
            str(paths[2]),
            "--public-report",
            str(tmp_path / "public.json"),
            "--private-diagnostics",
            str(private_path),
        ]
    )
    assert code == 2
    text = captured_text(capsys)
    assert "category=custody" in text
    assert "location=custody attestation or labels location" in text
    assert str(REPO_ROOT) not in text
    assert not private_path.exists()


# ---------------------------------------------------------------------------
# Repair card R: output identity, unique staging and input preservation
# ---------------------------------------------------------------------------


def test_custody_named_like_legacy_staging_sibling_survives_publication(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    labels = [
        label_row(
            "CASE-R-PRIVATE-MARKER",
            "benign",
            notes="NOTE-R-PRIVATE-MARKER",
        )
    ]
    decisions = [decision_row("CASE-R-PRIVATE-MARKER", "Safe")]
    paths = prepare(
        tmp_path,
        labels,
        decisions,
        custody_name="public.json.tmp",
    )
    unrelated = tmp_path / "unrelated-sibling.bin"
    unrelated.write_bytes(b"synthetic unrelated sibling; must survive\n")
    tracked = [*paths, unrelated]
    before = digests(tracked)
    public_path = tmp_path / "public.json"

    code = main(intake_argv(paths, public_path))

    assert code == 0
    assert digests(tracked) == before
    assert paths[2].name == "public.json.tmp"
    assert paths[2].exists()
    report = json.loads(public_path.read_text(encoding="utf-8"))
    assert report["report_version"] == label_intake.PUBLIC_REPORT_VERSION
    assert report["row_accounting"]["joined_cases"] == 1
    assert staged_siblings(tmp_path) == []
    text = captured_text(capsys)
    assert "CASE-R-PRIVATE-MARKER" not in text
    assert "NOTE-R-PRIVATE-MARKER" not in text
    assert str(tmp_path) not in text


@pytest.mark.parametrize("flag", ["--public-report", "--private-diagnostics"])
@pytest.mark.parametrize("input_index", [0, 1, 2])
def test_output_destination_cannot_alias_an_input(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    flag: str,
    input_index: int,
) -> None:
    labels = [label_row("case-r-alias", "benign")]
    decisions = [decision_row("case-r-alias", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    before = digests([*paths])
    argv = [
        "--labels",
        str(paths[0]),
        "--decisions",
        str(paths[1]),
        "--custody",
        str(paths[2]),
        flag,
        str(paths[input_index]),
    ]
    if flag == "--private-diagnostics":
        argv.extend(["--public-report", str(public_path)])

    code = main(argv)

    assert code == 2
    assert public_path.exists() is False
    assert digests([*paths]) == before
    text = captured_text(capsys)
    assert "category=output_layout" in text
    assert "count=1" in text
    assert "location=output destination" in text
    for path in paths:
        assert path.name not in text
        assert str(tmp_path) not in text
    assert staged_siblings(tmp_path) == []


def test_public_and_private_destinations_cannot_alias_after_resolution(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    labels = [label_row("case-r-output-alias", "benign")]
    decisions = [decision_row("case-r-output-alias", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    sentinel = b'{"pre-existing": "public report"}\n'
    public_path.write_bytes(sentinel)
    before = digests([*paths])
    sub = tmp_path / "sub"
    sub.mkdir()
    private_alias = sub / ".." / "public.json"

    code = main(intake_argv(paths, public_path, private_path=private_alias))

    assert code == 2
    assert public_path.read_bytes() == sentinel
    assert digests([*paths]) == before
    text = captured_text(capsys)
    assert "category=output_layout" in text
    assert "location=output destination" in text
    assert str(tmp_path) not in text
    assert staged_siblings(tmp_path) == []


@pytest.mark.parametrize("ancestor", ["public", "private"])
@pytest.mark.parametrize("reverse_flags", [False, True])
def test_cli_rejects_nested_public_private_destinations_without_creating_paths(
    tmp_path: Path,
    ancestor: str,
    reverse_flags: bool,
) -> None:
    labels = [label_row("case-r-nested", "benign")]
    decisions = [decision_row("case-r-nested", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    before = digests([*paths])

    out = tmp_path / "out"
    if ancestor == "public":
        public_path = out / "report.json"
        private_path = public_path / "private.json"
    else:
        private_path = out / "report.json"
        public_path = private_path / "private.json"

    argv = [
        sys.executable,
        "-m",
        "tools.label_intake",
        "--labels",
        str(paths[0]),
        "--decisions",
        str(paths[1]),
        "--custody",
        str(paths[2]),
    ]
    flags = [
        ("--public-report", str(public_path)),
        ("--private-diagnostics", str(private_path)),
    ]
    if reverse_flags:
        flags.reverse()
    for flag, value in flags:
        argv.extend([flag, value])

    result = run_cli(argv)

    assert result.returncode == 2
    text = result.stdout + result.stderr
    assert "category=output_layout" in text
    assert "count=1" in text
    assert "location=output destination" in text
    assert str(tmp_path) not in text
    assert out.exists() is False
    assert digests([*paths]) == before
    assert list(tmp_path.rglob("*.tmp")) == []
    assert staged_siblings(tmp_path) == []


@pytest.mark.parametrize("link_kind", ["hardlink", "symlink"])
def test_output_link_alias_of_an_input_is_rejected(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    link_kind: str,
) -> None:
    labels = [label_row("case-r-link-alias", "benign")]
    decisions = [decision_row("case-r-link-alias", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    labels_before = paths[0].read_bytes()
    alias = tmp_path / "aliased-public.json"
    try:
        if link_kind == "hardlink":
            os.link(paths[0], alias)
        else:
            os.symlink(paths[0], alias)
    except (OSError, NotImplementedError):
        pytest.skip(
            f"{link_kind} creation is unavailable on this platform; "
            "resolved-path checks still cover lexical aliases"
        )

    code = main(intake_argv(paths, alias))

    assert code == 2
    assert paths[0].read_bytes() == labels_before
    assert alias.read_bytes() == labels_before
    text = captured_text(capsys)
    assert "category=output_layout" in text
    assert str(tmp_path) not in text
    assert staged_siblings(tmp_path) == []


def test_rejected_layout_preserves_existing_public_report_and_inputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    labels = [label_row("case-r-preserve", "benign")]
    decisions = [decision_row("case-r-preserve", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    sentinel = b'{"pre-existing": "public report"}\n'
    public_path.write_bytes(sentinel)
    before = digests([*paths])

    # Private diagnostics points at the decisions input: the whole layout is
    # rejected before any writer runs.
    code = main(intake_argv(paths, public_path, private_path=paths[1]))

    assert code == 2
    assert public_path.read_bytes() == sentinel
    assert digests([*paths]) == before
    text = captured_text(capsys)
    assert "category=output_layout" in text
    assert "case-r-preserve" not in text
    assert staged_siblings(tmp_path) == []


def test_success_replaces_existing_public_report_atomically(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    labels = [label_row("case-r-replace", "benign")]
    decisions = [decision_row("case-r-replace", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    public_path.write_bytes(b'{"old": "public report"}\n')

    code = main(intake_argv(paths, public_path))

    assert code == 0
    report = json.loads(public_path.read_text(encoding="utf-8"))
    assert report["row_accounting"]["joined_cases"] == 1
    assert report["report_version"] == label_intake.PUBLIC_REPORT_VERSION
    assert staged_siblings(tmp_path) == []
    captured_text(capsys)


def test_staging_failure_leaves_inputs_and_existing_outputs_untouched(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    labels = [label_row("case-r-staging", "benign")]
    decisions = [decision_row("case-r-staging", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    public_sentinel = b'{"pre-existing": "public report"}\n'
    public_path.write_bytes(public_sentinel)
    private_path = tmp_path / "private.json"
    private_sentinel = b'{"pre-existing": "private diagnostics"}\n'
    private_path.write_bytes(private_sentinel)
    before = digests([*paths])

    def fail_staging(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("synthetic staging failure marker")

    monkeypatch.setattr(output_module.tempfile, "mkstemp", fail_staging)

    code = main(intake_argv(paths, public_path, private_path=private_path))

    assert code == 1
    assert public_path.read_bytes() == public_sentinel
    assert private_path.read_bytes() == private_sentinel
    assert digests([*paths]) == before
    text = captured_text(capsys)
    assert "category=write_error" in text
    assert "synthetic staging failure marker" not in text
    assert str(tmp_path) not in text
    assert staged_siblings(tmp_path) == []


def test_public_staging_failure_publishes_only_private_error(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    labels = [label_row("case-r-public-staging", "benign")]
    decisions = [decision_row("case-r-public-staging", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    public_sentinel = b'{"pre-existing": "public report"}\n'
    public_path.write_bytes(public_sentinel)
    private_path = tmp_path / "private.json"
    private_sentinel = b'{"pre-existing": "private diagnostics"}\n'
    private_path.write_bytes(private_sentinel)
    before = digests([*paths])

    real_stage = output_module._stage_output
    calls = {"count": 0}

    def fail_public_stage(destination: Path, text: str) -> Path:
        calls["count"] += 1
        if calls["count"] == 2:
            raise OSError("synthetic public staging failure marker")
        return real_stage(destination, text)

    monkeypatch.setattr(output_module, "_stage_output", fail_public_stage)

    code = main(intake_argv(paths, public_path, private_path=private_path))

    assert code == 1
    assert public_path.read_bytes() == public_sentinel
    assert digests([*paths]) == before
    # The explicit private error target is a complete rejection record, never a
    # partial success report.
    failure = json.loads(private_path.read_text(encoding="utf-8"))
    assert failure["outcome"] == "rejected"
    assert failure["failure"]["category"] == "write_error"
    assert failure["warning"]
    assert staged_siblings(tmp_path) == []
    text = captured_text(capsys)
    assert "category=write_error" in text
    assert "synthetic public staging failure marker" not in text
    assert str(tmp_path) not in text


def test_public_success_is_not_published_when_private_replacement_fails(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    labels = [label_row("case-r-public-last", "benign")]
    decisions = [decision_row("case-r-public-last", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    public_sentinel = b'{"pre-existing": "public report"}\n'
    public_path.write_bytes(public_sentinel)
    private_path = tmp_path / "private.json"
    private_sentinel = b'{"pre-existing": "private diagnostics"}\n'
    private_path.write_bytes(private_sentinel)
    before = digests([*paths])
    real_replace = output_module.os.replace

    def fail_private_replacement(source: Any, destination: Any) -> None:
        if Path(destination).name == "private.json":
            raise OSError("synthetic private replacement failure")
        real_replace(source, destination)

    monkeypatch.setattr(output_module.os, "replace", fail_private_replacement)

    code = main(intake_argv(paths, public_path, private_path=private_path))

    assert code == 1
    # Private success is published first.  Its replacement failure aborts the
    # run before the public success artifact can be replaced, and the private
    # error attempt fails at the same patched step.
    assert public_path.read_bytes() == public_sentinel
    assert private_path.read_bytes() == private_sentinel
    assert digests([*paths]) == before
    text = captured_text(capsys)
    assert "category=write_error" in text
    assert "synthetic private replacement failure" not in text
    assert staged_siblings(tmp_path) == []


def test_unrelated_legacy_staging_siblings_are_never_used(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    labels = [label_row("case-r-legacy-sibling", "benign")]
    decisions = [decision_row("case-r-legacy-sibling", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    private_path = tmp_path / "private.json"
    public_legacy = tmp_path / "public.json.tmp"
    private_legacy = tmp_path / "private.json.tmp"
    public_sentinel = b'{"unrelated": "old public staging sibling"}\n'
    private_sentinel = b'{"unrelated": "old private staging sibling"}\n'
    public_legacy.write_bytes(public_sentinel)
    private_legacy.write_bytes(private_sentinel)
    tracked = [*paths, public_legacy, private_legacy]
    before = digests(tracked)

    code = main(intake_argv(paths, public_path, private_path=private_path))

    assert code == 0
    assert digests(tracked) == before
    assert json.loads(public_path.read_text(encoding="utf-8"))[
        "report_version"
    ] == label_intake.PUBLIC_REPORT_VERSION
    assert json.loads(private_path.read_text(encoding="utf-8"))[
        "report_version"
    ] == label_intake.PRIVATE_DIAGNOSTICS_VERSION
    assert staged_siblings(tmp_path) == []
    captured_text(capsys)


def test_input_failure_preserves_existing_public_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    labels = [label_row("case-r-input-failure", "benign")]
    decisions = [decision_row("case-r-other", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    sentinel = b'{"pre-existing": "public report"}\n'
    public_path.write_bytes(sentinel)
    before = digests([*paths])

    code = main(intake_argv(paths, public_path))

    assert code == 2
    assert public_path.read_bytes() == sentinel
    assert digests([*paths]) == before
    text = captured_text(capsys)
    assert "category=missing_decision" in text
    assert "case-r-input-failure" not in text
    assert staged_siblings(tmp_path) == []


def test_private_error_output_uses_unique_temp_and_preserves_inputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    labels = [label_row("case-r-private-error", "benign")]
    # The labelled case has no frozen decision, so intake rejects after reading
    # every input.
    decisions = [decision_row("case-r-other", "Safe")]
    paths = prepare(
        tmp_path,
        labels,
        decisions,
        custody_name="private.json.tmp",
    )
    private_path = tmp_path / "private.json"
    before = digests([*paths])

    code = main(
        [
            "--labels",
            str(paths[0]),
            "--decisions",
            str(paths[1]),
            "--custody",
            str(paths[2]),
            "--private-diagnostics",
            str(private_path),
        ]
    )

    assert code == 2
    assert private_path.exists()
    assert digests([*paths]) == before
    failure = json.loads(private_path.read_text(encoding="utf-8"))
    assert failure["outcome"] == "rejected"
    assert failure["failure"]["category"] == "missing_decision"
    assert failure["failure"]["count"] == 1
    assert "case-r-private-error" in failure["failure"]["detail"]
    assert staged_siblings(tmp_path) == []
    text = captured_text(capsys)
    assert "category=missing_decision" in text
    assert "case-r-private-error" not in text
    assert str(tmp_path) not in text


def test_both_outputs_keep_private_markers_out_of_public_artifacts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    markers = {
        "case": "R-PRIVATE-CASE-MARKER",
        "reviewer": "R-PRIVATE-REVIEWER-MARKER",
        "provenance": "R-PRIVATE-PROVENANCE-MARKER",
        "note": "R-PRIVATE-NOTE-MARKER",
        "group": "R-PRIVATE-GROUP-MARKER.test",
        "campaign": "R-PRIVATE-CAMPAIGN-MARKER",
        "decision_note": "R-PRIVATE-DECISION-NOTE-MARKER",
    }
    labels = [
        label_row(
            markers["case"],
            "benign",
            reviewer=markers["reviewer"],
            provenance=markers["provenance"],
            notes=markers["note"],
            group=markers["group"],
            campaign=markers["campaign"],
        ),
        label_row("dan-r-001", "dangerous"),
        label_row("amb-r-001", "ambiguous"),
    ]
    decisions = [
        decision_row(markers["case"], "Safe", notes=markers["decision_note"]),
        decision_row("dan-r-001", "Malicious"),
        decision_row("amb-r-001", "Unknown"),
    ]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    private_path = tmp_path / "private.json"

    code = main(intake_argv(paths, public_path, private_path=private_path))

    assert code == 0
    public_text = public_path.read_text(encoding="utf-8")
    private_text = private_path.read_text(encoding="utf-8")
    terminal = captured_text(capsys)
    for marker in markers.values():
        assert marker not in public_text, marker
        assert marker not in terminal, marker
        assert marker in private_text, marker

    report = json.loads(public_text)
    assert report["gate_summary"]["primary"]["total"] == 4
    assert report["gate_summary"]["primary"]["passed_point_estimate"] == 4
    assert report["gate_summary"]["exploratory"]["total"] == 1
    assert report["gate_summary"]["exploratory"]["failed"] == 1
    assert (
        report["gate_summary"]["exploratory"]["counted_as_primary_failure"]
        is False
    )
    assert report["real_quality_claim_measured"] is False
    assert report["evidence_mode"] == "aggregate_intake_only"
    assert '"case_id"' not in public_text
    assert "https://" not in public_text
    assert staged_siblings(tmp_path) == []


# ---------------------------------------------------------------------------
# Public failure privacy
# ---------------------------------------------------------------------------


def test_public_schema_failure_is_sanitized(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case_marker = "https://SCHEMA-CASE-MARKER.test/pay?invoice=secret"
    label_marker = "SCHEMA-LABEL-VALUE-MARKER"
    filename_marker = "SCHEMA-FILENAME-MARKER.jsonl"
    labels = [label_row(case_marker, label_marker)]
    decisions = [decision_row("ordinary-case", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    labels_path = tmp_path / filename_marker
    paths[0].rename(labels_path)
    public_path = tmp_path / "public.json"
    code = main(
        intake_argv((labels_path, paths[1], paths[2]), public_path)
    )
    assert code == 2
    text = captured_text(capsys)

    for marker in (case_marker, label_marker, filename_marker, str(tmp_path)):
        assert marker not in text, marker
    assert "category=schema" in text
    assert "count=1" in text
    assert "location=labels record" in text
    assert not public_path.exists()

    field_dir = tmp_path / "field"
    field_dir.mkdir()
    field_marker = "SCHEMA-FIELD-NAME-MARKER"
    labels = [label_row("case-field", "benign", **{field_marker: "value-marker"})]
    decisions = [decision_row("case-field", "Safe")]
    paths = prepare(field_dir, labels, decisions)
    public_path = field_dir / "public.json"
    code = main(intake_argv(paths, public_path))
    assert code == 2
    text = captured_text(capsys)
    assert field_marker not in text
    assert "value-marker" not in text
    assert "category=schema" in text
    assert "location=labels record" in text
    assert not public_path.exists()


def test_public_scope_failure_is_sanitized(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case_marker = "SCOPE-CASE-MARKER"
    labels = [label_row(case_marker, "benign", split=None)]
    decisions = [decision_row(case_marker, "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    code = main(intake_argv(paths, public_path, scope="blind"))
    assert code == 2
    text = captured_text(capsys)

    assert case_marker not in text
    assert str(tmp_path) not in text
    assert "category=scope" in text
    assert "count=1" in text
    assert "location=scope selection" in text
    assert not public_path.exists()


def test_public_custody_failure_is_sanitized(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case_marker = "https://CUSTODY-CASE-MARKER.test/pay"
    labels = [label_row(case_marker, "benign")]
    decisions = [decision_row(case_marker, "Safe")]
    paths = prepare(
        tmp_path,
        labels,
        decisions,
        custody_overrides={"labels_sha256": "0" * 64},
    )
    public_path = tmp_path / "public.json"
    code = main(intake_argv(paths, public_path))
    assert code == 2
    text = captured_text(capsys)
    for marker in (case_marker, str(tmp_path), paths[2].name):
        assert marker not in text, marker
    assert "category=custody" in text
    assert "count=1" in text
    assert "location=custody attestation or labels location" in text
    assert not public_path.exists()

    # A missing custody path also must not echo the filename or directory.
    missing_custody = tmp_path / "CUSTODY-FILENAME-MARKER.json"
    public_path = tmp_path / "public-missing.json"
    code = main(
        intake_argv((paths[0], paths[1], missing_custody), public_path)
    )
    assert code == 2
    text = captured_text(capsys)
    assert "CUSTODY-FILENAME-MARKER" not in text
    assert str(tmp_path) not in text
    assert "category=custody" in text
    assert not public_path.exists()


def test_public_missing_decision_failure_is_sanitized(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case_marker = "https://MISSING-JOIN-CASE-MARKER.test/pay?invoice=secret"
    labels = [label_row(case_marker, "benign")]
    decisions = [decision_row("ordinary-case", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    code = main(intake_argv(paths, public_path))
    assert code == 2
    text = captured_text(capsys)

    assert case_marker not in text
    assert "https://" not in text
    assert str(tmp_path) not in text
    assert "category=missing_decision" in text
    assert "count=1" in text
    assert "location=labels-to-decisions join" in text
    assert not public_path.exists()


@pytest.mark.parametrize(
    (
        "name",
        "labels",
        "decisions",
        "category",
        "count",
        "location",
    ),
    [
        (
            "duplicate-labels",
            [
                label_row("DUPLICATE-CASE-MARKER-A", "benign"),
                label_row("DUPLICATE-CASE-MARKER-A", "benign"),
                label_row("DUPLICATE-CASE-MARKER-B", "benign"),
                label_row("DUPLICATE-CASE-MARKER-B", "benign"),
            ],
            [
                decision_row("DUPLICATE-CASE-MARKER-A", "Safe"),
                decision_row("DUPLICATE-CASE-MARKER-B", "Safe"),
            ],
            "duplicate",
            2,
            "labels case join key",
        ),
        (
            "conflicting-labels",
            [
                label_row("CONFLICT-LABEL-MARKER", "benign"),
                label_row("CONFLICT-LABEL-MARKER", "dangerous"),
            ],
            [decision_row("CONFLICT-LABEL-MARKER", "Safe")],
            "conflict",
            1,
            "labels case join key",
        ),
        (
            "duplicate-decisions",
            [label_row("DUPLICATE-DECISION-MARKER", "benign")],
            [
                decision_row("DUPLICATE-DECISION-MARKER", "Safe"),
                decision_row("DUPLICATE-DECISION-MARKER", "Safe"),
            ],
            "duplicate",
            1,
            "decisions case join key",
        ),
        (
            "conflicting-decisions",
            [label_row("CONFLICT-DECISION-MARKER", "benign")],
            [
                decision_row("CONFLICT-DECISION-MARKER", "Safe"),
                decision_row("CONFLICT-DECISION-MARKER", "Malicious"),
            ],
            "conflict",
            1,
            "decisions case join key",
        ),
    ],
)
def test_public_duplicate_and_conflict_failures_are_sanitized(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    name: str,
    labels: list[dict[str, Any]],
    decisions: list[dict[str, Any]],
    category: str,
    count: int,
    location: str,
) -> None:
    work = tmp_path / name
    work.mkdir()
    paths = prepare(work, labels, decisions)
    public_path = work / "public.json"
    code = main(intake_argv(paths, public_path))
    assert code == 2
    text = captured_text(capsys)

    markers = {row["case_id"] for row in labels} | {
        row["case_id"] for row in decisions
    }
    for marker in markers:
        assert marker not in text, marker
    assert str(work) not in text
    assert f"category={category}" in text
    assert f"count={count}" in text
    assert f"location={location}" in text
    assert not public_path.exists()


def test_public_write_failure_is_sanitized(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    labels = [label_row("case-a", "benign")]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    blocker = tmp_path / "PUBLIC-WRITE-PATH-MARKER"
    blocker.write_text("not a directory", encoding="utf-8")
    public_path = blocker / "public.json"
    code = main(intake_argv(paths, public_path))
    assert code == 1
    text = captured_text(capsys)

    assert "PUBLIC-WRITE-PATH-MARKER" not in text
    assert str(tmp_path) not in text
    assert "not a directory" not in text
    assert "category=write_error" in text
    assert "count=1" in text
    assert "location=output file" in text
    assert not public_path.exists()


def test_private_diagnostics_opt_in_may_carry_failure_detail(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case_marker = "https://PRIVATE-FAILURE-CASE-MARKER.test/pay"
    labels = [label_row(case_marker, "benign")]
    decisions = [decision_row("ordinary-case", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    private_path = tmp_path / "private.json"
    code = main(
        intake_argv(paths, public_path, private_path=private_path)
    )
    assert code == 2
    text = captured_text(capsys)

    assert case_marker not in text
    assert "https://" not in text
    assert not public_path.exists()
    private = json.loads(private_path.read_text(encoding="utf-8"))
    assert private["outcome"] == "rejected"
    assert private["failure"]["category"] == "missing_decision"
    assert private["failure"]["count"] == 1
    assert case_marker in private["failure"]["detail"]
    assert "outside Git" in private["warning"]


def test_deliberate_ambiguous_referral_is_not_a_primary_gate_failure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    labels = [
        label_row("ben-000", "benign"),
        label_row("dan-000", "dangerous"),
        label_row("amb-000", "ambiguous"),
    ]
    decisions = [
        decision_row("ben-000", "Safe"),
        decision_row("dan-000", "Malicious"),
        # A deliberate referral: ambiguous/Unknown leaves coverage at 0/1.
        decision_row("amb-000", "Unknown"),
    ]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    code = main(intake_argv(paths, public_path))
    assert code == 0

    output = capsys.readouterr()
    text = output.out + output.err
    report = json.loads(public_path.read_text(encoding="utf-8"))
    summary = report["gate_summary"]
    primary = summary["primary"]
    exploratory = summary["exploratory"]

    assert primary["total"] == 4
    assert primary["passed_point_estimate"] == 4
    assert primary["failed"] == 0
    assert primary["unmeasured"] == 0
    assert primary["all_passed_point_estimate"] is True
    assert summary["all_primary_gates_passed_point_estimate"] is True
    assert exploratory["total"] == 1
    assert exploratory["passed_point_estimate"] == 0
    assert exploratory["failed"] == 1
    assert exploratory["counted_as_primary_failure"] is False
    assert report["claim_criteria"]["primary_gates_passed_point_estimate"] == 4
    assert report["claim_criteria"]["primary_gates_failed"] == 0
    assert report["claim_criteria"]["primary_gates_all_passed_point_estimate"] is True
    assert (
        report["claim_criteria"]["exploratory_result_is_not_a_primary_gate_failure"]
        is True
    )
    assert report["claim_criteria"]["sample_targets_met"] is False
    assert report["claim_criteria"]["sample_shortfall"] == {
        "benign": 199,
        "dangerous": 199,
        "ambiguous": 49,
    }
    assert (
        report["claim_criteria"]["sample_targets_and_custody_still_required"] is True
    )
    assert report["claim_criteria"]["custody_requirements_met"] is True
    assert (
        report["claim_criteria"]["custody_requirements_remain_claim_conditions"]
        is True
    )
    assert report["claim_criteria"]["real_quality_claim_eligible"] is False
    classes = {gate["gate"]: gate["gate_class"] for gate in report["gates"]}
    assert classes == {
        "benign_false_hold": "primary",
        "dangerous_pass": "primary",
        "benign_conclusive_coverage": "primary",
        "dangerous_conclusive_coverage": "primary",
        "ambiguous_conclusive_coverage": "exploratory",
    }

    assert "primary passed=4 failed=0 unmeasured=0 total=4" in text
    assert "exploratory passed=0 failed=1 unmeasured=0 total=1" in text
    assert "is not counted as a primary gate failure" in text
    assert "sample shortfall: benign=199 dangerous=199 ambiguous=49" in text
    assert "targets_met=0/3" in text
    assert "custody: reviewer-held attestation verified" in text
    for marker in ("ben-000", "dan-000", "amb-000"):
        assert marker not in text


# ---------------------------------------------------------------------------
# CLI, determinism and offline behavior
# ---------------------------------------------------------------------------


def test_help_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    assert "usage:" in capsys.readouterr().out


def test_requires_an_output_flag(tmp_path: Path) -> None:
    labels = [label_row("case-a", "benign")]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    with pytest.raises(SystemExit) as excinfo:
        main(
            [
                "--labels",
                str(paths[0]),
                "--decisions",
                str(paths[1]),
                "--custody",
                str(paths[2]),
            ]
        )
    assert excinfo.value.code == 2


def test_no_network_access(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    labels = [label_row("case-a", "benign")]
    decisions = [decision_row("case-a", "Safe")]
    paths = prepare(tmp_path, labels, decisions)

    def forbidden(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("label intake attempted network access")

    monkeypatch.setattr(socket, "socket", forbidden)
    report = build_public_report(load_intake(*paths))
    assert report["row_accounting"]["joined_cases"] == 1


# ---------------------------------------------------------------------------
# Freeze artifact to blind intake handoff
# ---------------------------------------------------------------------------


def test_operational_freeze_artifact_intake_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_dir = tmp_path / "operational-state"
    snapshot_id = _publish_operational_freeze_state(state_dir)
    artifact, freeze_path = write_freeze_artifact(
        tmp_path,
        state_dir=state_dir,
        mode="operational",
        snapshot_id=snapshot_id,
    )
    assert artifact.evidence_mode == "operational"
    assert artifact.fixture_only is False

    labels_path = tmp_path / "labels.jsonl"
    write_jsonl(
        labels_path,
        [
            freeze_label_row(
                "freeze-intake-case",
                "dangerous",
                group="checkout.test",
                campaign="campaign-freeze-intake",
            )
        ],
    )
    custody_path = write_freeze_custody(
        tmp_path / "custody.json", labels_path, freeze_path
    )
    public_path = tmp_path / "public.json"
    private_path = tmp_path / "private.json"

    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(freeze_path),
            "--custody",
            str(custody_path),
            "--scope",
            "blind",
            "--public-report",
            str(public_path),
            "--private-diagnostics",
            str(private_path),
        ]
    )
    assert code == 0

    report = json.loads(public_path.read_text(encoding="utf-8"))
    binding = report["freeze_binding"]
    assert report["input_identity"]["decisions_format"] == "freeze"
    assert binding["evidence_mode"] == "operational"
    assert binding["fixture_only"] is False
    assert binding["timing_mode"] == "prospective"
    assert binding["decision_mode"] == "prospective"
    assert binding["blind_evidence_operational"] is True
    assert binding["custody_digest_matches"] is True
    assert binding["file_sha256"] == hashlib.sha256(
        freeze_path.read_bytes()
    ).hexdigest()
    assert binding["artifact_checksum"] == artifact.artifact_checksum
    assert binding["case_count"] == 1
    assert binding["scope_case_count"] == 1
    assert binding["policy_id"] == "baseline-feed-only-v1"
    assert binding["snapshot_ids"] == [snapshot_id]
    assert binding["snapshot_synthetic_count"] == 0
    assert binding["label_urls_checked"] == 0
    assert report["custody"]["freeze_digest_bound"] is True
    assert report["validation"]["freeze_artifact_verified"] is True
    assert report["validation"]["freeze_url_mismatches"] == 0
    assert report["pinning"]["labels_with_supplied_url"] == 0
    assert report["row_accounting"]["joined_cases"] == 1
    assert report["pinning"]["decisions_with_snapshot_id"] == 1
    assert report["pinning"]["decisions_with_policy_id"] == 1
    assert report["real_quality_claim_measured"] is False

    public_text = public_path.read_text(encoding="utf-8")
    for marker in (
        "freeze-intake-case",
        "https://checkout.test/a",
        "reviewer-synthetic",
        "campaign-freeze-intake",
        str(tmp_path),
    ):
        assert marker not in public_text, marker
    private_text = private_path.read_text(encoding="utf-8")
    assert "freeze-intake-case" in private_text
    terminal = captured_text(capsys)
    assert "freeze-intake-case" not in terminal
    assert "https://" not in terminal


def test_public_report_carries_historical_replay_timing_mode(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    artifact, freeze_path, _ = operational_freeze_bundle(
        tmp_path, decision_mode="historical_replay"
    )
    assert artifact.decision_mode == "historical_replay"

    labels_path = tmp_path / "labels.jsonl"
    write_jsonl(
        labels_path,
        [
            freeze_label_row(
                "freeze-intake-case",
                "dangerous",
                group="checkout.test",
                campaign="campaign-freeze-intake",
            )
        ],
    )
    custody_path = write_freeze_custody(
        tmp_path / "custody.json", labels_path, freeze_path
    )
    public_path = tmp_path / "public.json"
    private_path = tmp_path / "private.json"

    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(freeze_path),
            "--custody",
            str(custody_path),
            "--scope",
            "blind",
            "--public-report",
            str(public_path),
            "--private-diagnostics",
            str(private_path),
        ]
    )
    assert code == 0
    report = json.loads(public_path.read_text(encoding="utf-8"))
    binding = report["freeze_binding"]
    assert binding["timing_mode"] == "historical_replay"
    assert binding["decision_mode"] == "historical_replay"
    assert binding["file_sha256"] == hashlib.sha256(
        freeze_path.read_bytes()
    ).hexdigest()
    public_text = public_path.read_text(encoding="utf-8")
    terminal = captured_text(capsys)
    assert '"timing_mode": "historical_replay"' in public_text
    assert "freeze timing mode: historical_replay" in terminal
    for text in (public_text, terminal):
        assert "freeze-intake-case" not in text
        assert "https://" not in text
        assert "campaign-freeze-intake" not in text
        assert artifact.cases[0].canonical_url_sha256 not in text


def test_public_report_marks_legacy_artifact_timing_unrecorded(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    prospective_artifact, freeze_path, _ = operational_freeze_bundle(tmp_path)
    legacy_payload = json.loads(freeze_path.read_text(encoding="utf-8"))
    assert legacy_payload["decision_mode"] == "prospective"
    legacy_payload.pop("decision_mode")
    legacy_path = tmp_path / "legacy-freeze.json"
    legacy_path.write_text(
        json.dumps(
            seal_freeze_artifact(legacy_payload),
            sort_keys=True,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    labels_path = tmp_path / "labels.jsonl"
    write_jsonl(
        labels_path,
        [
            freeze_label_row(
                "freeze-intake-case",
                "dangerous",
                group="checkout.test",
                campaign="campaign-freeze-intake",
            )
        ],
    )
    custody_path = write_freeze_custody(
        tmp_path / "legacy-custody.json", labels_path, legacy_path
    )
    public_path = tmp_path / "legacy-public.json"
    private_path = tmp_path / "legacy-private.json"

    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(legacy_path),
            "--custody",
            str(custody_path),
            "--scope",
            "blind",
            "--public-report",
            str(public_path),
            "--private-diagnostics",
            str(private_path),
        ]
    )
    assert code == 0
    report = json.loads(public_path.read_text(encoding="utf-8"))
    binding = report["freeze_binding"]
    assert binding["timing_mode"] == "unrecorded"
    assert binding["decision_mode"] == "unrecorded"
    assert binding["file_sha256"] == hashlib.sha256(
        legacy_path.read_bytes()
    ).hexdigest()
    public_text = public_path.read_text(encoding="utf-8")
    terminal = captured_text(capsys)
    assert '"timing_mode": "unrecorded"' in public_text
    assert "freeze timing mode: unrecorded" in terminal
    for text in (public_text, terminal):
        assert "freeze-intake-case" not in text
        assert "https://" not in text
        assert "campaign-freeze-intake" not in text
        assert prospective_artifact.cases[0].canonical_url_sha256 not in text


def test_fixture_freeze_artifact_is_labelled_and_rejected_for_blind(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_dir = tmp_path / "fixture-state"
    sync_from_fixtures(DEMO_FEEDS, state_dir)
    artifact, freeze_path = write_freeze_artifact(
        tmp_path,
        state_dir=state_dir,
        mode="fixture",
    )
    assert artifact.fixture_only is True

    labels_path = tmp_path / "labels.jsonl"
    write_jsonl(
        labels_path,
        [
            freeze_label_row(
                "freeze-intake-case",
                "dangerous",
                group="checkout.test",
                campaign="campaign-freeze-intake",
            )
        ],
    )
    custody_path = write_freeze_custody(
        tmp_path / "custody.json", labels_path, freeze_path
    )

    all_public = tmp_path / "all-public.json"
    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(freeze_path),
            "--custody",
            str(custody_path),
            "--scope",
            "all",
            "--public-report",
            str(all_public),
        ]
    )
    assert code == 0
    report = json.loads(all_public.read_text(encoding="utf-8"))
    assert report["freeze_binding"]["fixture_only"] is True
    assert report["freeze_binding"]["blind_evidence_operational"] is False
    assert report["custody"]["freeze_digest_bound"] is True

    blind_public = tmp_path / "blind-public.json"
    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(freeze_path),
            "--custody",
            str(custody_path),
            "--scope",
            "blind",
            "--public-report",
            str(blind_public),
        ]
    )
    assert code == 2
    assert blind_public.exists() is False
    text = captured_text(capsys)
    assert "category=evidence_mode" in text
    assert "location=freeze artifact evidence" in text
    assert "freeze-intake-case" not in text
    assert "https://" not in text


def test_blind_freeze_intake_rejects_tampered_and_resealed_verdict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_dir = tmp_path / "operational-state"
    snapshot_id = _publish_operational_freeze_state(state_dir)
    artifact, freeze_path = write_freeze_artifact(
        tmp_path,
        state_dir=state_dir,
        mode="operational",
        snapshot_id=snapshot_id,
    )
    labels_path = tmp_path / "labels.jsonl"
    write_jsonl(
        labels_path,
        [
            freeze_label_row(
                "freeze-intake-case",
                "dangerous",
                group="checkout.test",
                campaign="campaign-freeze-intake",
            )
        ],
    )

    # A changed verdict without a fresh checksum is rejected by verification.
    tampered_payload = json.loads(freeze_path.read_text(encoding="utf-8"))
    assert tampered_payload["cases"][0]["verdict"] == "Malicious"
    tampered_payload["cases"][0]["verdict"] = "Safe"
    tampered_path = tmp_path / "tampered-freeze.json"
    tampered_path.write_text(
        json.dumps(tampered_payload, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    tampered_custody = write_freeze_custody(
        tmp_path / "tampered-custody.json",
        labels_path,
        tampered_path,
    )
    tampered_public = tmp_path / "tampered-public.json"
    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(tampered_path),
            "--custody",
            str(tampered_custody),
            "--scope",
            "blind",
            "--public-report",
            str(tampered_public),
        ]
    )
    assert code == 2
    assert tampered_public.exists() is False
    tampered_text = captured_text(capsys)
    assert "category=freeze_artifact" in tampered_text
    assert "location=freeze artifact" in tampered_text
    assert "freeze-intake-case" not in tampered_text

    # A resealed changed verdict is a valid artifact, but the custody digest
    # recorded against the original pre-unblinding freeze no longer matches.
    tampered_payload["verdict_counts"] = {
        "Safe": 1,
        "Suspicious": 0,
        "Malicious": 0,
        "Unknown": 0,
    }
    resealed = seal_freeze_artifact(tampered_payload)
    resealed_path = tmp_path / "resealed-freeze.json"
    resealed_path.write_text(
        json.dumps(resealed, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    original_custody = write_freeze_custody(
        tmp_path / "original-custody.json", labels_path, freeze_path
    )
    resealed_public = tmp_path / "resealed-public.json"
    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(resealed_path),
            "--custody",
            str(original_custody),
            "--scope",
            "blind",
            "--public-report",
            str(resealed_public),
        ]
    )
    assert code == 2
    assert resealed_public.exists() is False
    resealed_text = captured_text(capsys)
    assert "category=freeze_binding" in resealed_text
    assert "location=custody-to-freeze binding" in resealed_text
    assert "freeze-intake-case" not in resealed_text


def test_blind_freeze_intake_requires_digest_and_matching_split(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_dir = tmp_path / "operational-state"
    snapshot_id = _publish_operational_freeze_state(state_dir)
    _, freeze_path = write_freeze_artifact(
        tmp_path,
        state_dir=state_dir,
        mode="operational",
        snapshot_id=snapshot_id,
        split="train",
    )
    labels_path = tmp_path / "labels.jsonl"
    write_jsonl(
        labels_path,
        [
            freeze_label_row(
                "freeze-intake-case",
                "dangerous",
                split="blind",
                group="checkout.test",
                campaign="campaign-freeze-intake",
            )
        ],
    )

    missing_digest_custody = write_freeze_custody(
        tmp_path / "missing-digest-custody.json",
        labels_path,
        freeze_path,
        freeze_sha256=None,
    )
    missing_public = tmp_path / "missing-public.json"
    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(freeze_path),
            "--custody",
            str(missing_digest_custody),
            "--scope",
            "blind",
            "--public-report",
            str(missing_public),
        ]
    )
    assert code == 2
    assert missing_public.exists() is False
    missing_text = captured_text(capsys)
    assert "category=freeze_binding" in missing_text
    assert "location=custody-to-freeze binding" in missing_text

    wrong_digest_custody = write_freeze_custody(
        tmp_path / "wrong-digest-custody.json",
        labels_path,
        freeze_path,
        freeze_sha256="0" * 64,
    )
    wrong_public = tmp_path / "wrong-public.json"
    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(freeze_path),
            "--custody",
            str(wrong_digest_custody),
            "--scope",
            "blind",
            "--public-report",
            str(wrong_public),
        ]
    )
    assert code == 2
    assert wrong_public.exists() is False
    wrong_text = captured_text(capsys)
    assert "category=freeze_binding" in wrong_text
    assert "location=custody-to-freeze binding" in wrong_text

    # Correct digest, but the frozen artifact says train while the label says
    # blind: the pair is rejected before any denominator is computed.
    split_custody = write_freeze_custody(
        tmp_path / "split-custody.json", labels_path, freeze_path
    )
    split_public = tmp_path / "split-public.json"
    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(freeze_path),
            "--custody",
            str(split_custody),
            "--scope",
            "blind",
            "--public-report",
            str(split_public),
        ]
    )
    assert code == 2
    assert split_public.exists() is False
    split_text = captured_text(capsys)
    assert "category=freeze_binding" in split_text
    assert "location=labels-to-freeze join" in split_text
    assert "freeze-intake-case" not in split_text


def test_blind_freeze_intake_rejects_label_time_after_frozen_decision(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_dir = tmp_path / "operational-state"
    snapshot_id = _publish_operational_freeze_state(state_dir)
    _, freeze_path = write_freeze_artifact(
        tmp_path,
        state_dir=state_dir,
        mode="operational",
        snapshot_id=snapshot_id,
    )
    labels_path = tmp_path / "labels.jsonl"
    write_jsonl(
        labels_path,
        [
            freeze_label_row(
                "freeze-intake-case",
                "dangerous",
                observation_time="2026-11-21T12:20:00Z",
                group="checkout.test",
                campaign="campaign-freeze-intake",
            )
        ],
    )
    custody_path = write_freeze_custody(
        tmp_path / "custody.json", labels_path, freeze_path
    )
    public_path = tmp_path / "public.json"
    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(freeze_path),
            "--custody",
            str(custody_path),
            "--scope",
            "blind",
            "--public-report",
            str(public_path),
        ]
    )
    assert code == 2
    assert public_path.exists() is False
    text = captured_text(capsys)
    assert "category=schema" in text
    assert "location=labels record" in text
    assert "freeze-intake-case" not in text


def test_ordinary_row_decisions_remain_supported_without_freeze_binding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    labels = [label_row("case-ordinary", "benign")]
    decisions = [decision_row("case-ordinary", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    code = main(intake_argv(paths, public_path))
    assert code == 0
    report = json.loads(public_path.read_text(encoding="utf-8"))
    assert report["input_identity"]["decisions_format"] == "jsonl"
    assert "freeze_binding" not in report
    assert report["custody"]["freeze_digest_bound"] is False
    assert report["validation"]["freeze_artifact_verified"] is False
    assert report["row_accounting"]["joined_cases"] == 1


def test_custody_freeze_choice_rejects_flat_row_substitution(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    artifact, freeze_path, snapshot_id = operational_freeze_bundle(tmp_path)
    assert artifact.cases[0].verdict == "Malicious"

    labels_path = tmp_path / "labels.jsonl"
    write_jsonl(
        labels_path,
        [
            freeze_label_row(
                "freeze-intake-case",
                "dangerous",
                group="checkout.test",
                campaign="campaign-freeze-intake",
            )
        ],
    )
    custody_path = write_freeze_custody(
        tmp_path / "custody.json", labels_path, freeze_path
    )

    flat_path = tmp_path / "flat-decisions.jsonl"
    write_jsonl(
        flat_path,
        [
            {
                "case_id": "freeze-intake-case",
                "provider_verdict": "Safe",
                "decision_at": FREEZE_DECISION_AT,
                "snapshot_id": snapshot_id,
                "policy_id": "baseline-feed-only-v1",
                "run_type": "local",
            }
        ],
    )

    public_path = tmp_path / "public.json"
    private_path = tmp_path / "private.json"
    public_sentinel = b'{"pre-existing": "public report"}\n'
    private_sentinel = b'{"pre-existing": "private diagnostics"}\n'
    public_path.write_bytes(public_sentinel)
    private_path.write_bytes(private_sentinel)

    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(flat_path),
            "--custody",
            str(custody_path),
            "--scope",
            "blind",
            "--public-report",
            str(public_path),
            "--private-diagnostics",
            str(private_path),
        ]
    )
    assert code == 2
    assert public_path.read_bytes() == public_sentinel
    assert private_path.read_bytes() == private_sentinel
    text = captured_text(capsys)
    assert "category=freeze_binding" in text
    assert "location=custody-to-freeze binding" in text
    assert "freeze-intake-case" not in text
    assert staged_siblings(tmp_path) == []

    # The same labels and custody succeed when the custodian's sealed artifact
    # is the actual decisions input.
    sealed_public = tmp_path / "sealed-public.json"
    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(freeze_path),
            "--custody",
            str(custody_path),
            "--scope",
            "blind",
            "--public-report",
            str(sealed_public),
        ]
    )
    assert code == 0
    report = json.loads(sealed_public.read_text(encoding="utf-8"))
    assert report["freeze_binding"]["custody_digest_matches"] is True


def test_freeze_binding_rejection_leaves_both_outputs_untouched(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, freeze_path, _ = operational_freeze_bundle(tmp_path)
    labels_path = tmp_path / "labels.jsonl"
    write_jsonl(
        labels_path,
        [
            freeze_label_row(
                "freeze-intake-case",
                "dangerous",
                group="checkout.test",
                campaign="campaign-freeze-intake",
            )
        ],
    )
    custody_path = write_freeze_custody(
        tmp_path / "custody.json",
        labels_path,
        freeze_path,
        freeze_sha256=None,
    )
    public_path = tmp_path / "public.json"
    private_path = tmp_path / "private.json"
    public_sentinel = b'{"pre-existing": "public report"}\n'
    private_sentinel = b'{"pre-existing": "private diagnostics"}\n'
    public_path.write_bytes(public_sentinel)
    private_path.write_bytes(private_sentinel)

    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(freeze_path),
            "--custody",
            str(custody_path),
            "--scope",
            "blind",
            "--public-report",
            str(public_path),
            "--private-diagnostics",
            str(private_path),
        ]
    )
    assert code == 2
    assert public_path.read_bytes() == public_sentinel
    assert private_path.read_bytes() == private_sentinel
    text = captured_text(capsys)
    assert "category=freeze_binding" in text
    assert "location=custody-to-freeze binding" in text
    assert staged_siblings(tmp_path) == []


def test_sealed_freeze_rejects_sibling_path_label_url(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, freeze_path, _ = operational_freeze_bundle(
        tmp_path, url="https://checkout.test/a"
    )
    labels_path = tmp_path / "labels.jsonl"
    write_jsonl(
        labels_path,
        [
            freeze_label_row(
                "freeze-intake-case",
                "dangerous",
                url="https://checkout.test/b",
                group="checkout.test",
                campaign="campaign-freeze-intake",
            )
        ],
    )
    custody_path = write_freeze_custody(
        tmp_path / "custody.json", labels_path, freeze_path
    )

    public_path = tmp_path / "public.json"
    private_path = tmp_path / "private.json"
    public_sentinel = b'{"pre-existing": "public report"}\n'
    private_sentinel = b'{"pre-existing": "private diagnostics"}\n'
    public_path.write_bytes(public_sentinel)
    private_path.write_bytes(private_sentinel)

    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(freeze_path),
            "--custody",
            str(custody_path),
            "--scope",
            "blind",
            "--public-report",
            str(public_path),
            "--private-diagnostics",
            str(private_path),
        ]
    )
    assert code == 2
    assert public_path.read_bytes() == public_sentinel
    assert private_path.read_bytes() == private_sentinel
    text = captured_text(capsys)
    assert "category=freeze_binding" in text
    assert "location=labels-to-freeze join" in text
    assert "https://checkout.test" not in text
    assert "freeze-intake-case" not in text
    assert staged_siblings(tmp_path) == []


def test_sealed_freeze_accepts_canonical_equivalent_label_url(
    tmp_path: Path,
) -> None:
    canonical_url = "https://checkout.test/a?token=SYNTHETIC-URL-MARKER"
    _, freeze_path, _ = operational_freeze_bundle(tmp_path, url=canonical_url)
    labels_path = tmp_path / "labels.jsonl"
    write_jsonl(
        labels_path,
        [
            freeze_label_row(
                "freeze-intake-case",
                "dangerous",
                url="https://CHECKOUT.TEST:443/a?token=SYNTHETIC-URL-MARKER",
                group="checkout.test",
                campaign="campaign-freeze-intake",
            )
        ],
    )
    custody_path = write_freeze_custody(
        tmp_path / "custody.json", labels_path, freeze_path
    )
    public_path = tmp_path / "public.json"
    private_path = tmp_path / "private.json"

    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(freeze_path),
            "--custody",
            str(custody_path),
            "--scope",
            "blind",
            "--public-report",
            str(public_path),
            "--private-diagnostics",
            str(private_path),
        ]
    )
    assert code == 0
    report = json.loads(public_path.read_text(encoding="utf-8"))
    binding = report["freeze_binding"]
    assert binding["label_urls_checked"] == 1
    assert binding["label_url_mismatches"] == 0
    assert report["validation"]["freeze_url_mismatches"] == 0
    assert report["pinning"]["labels_with_supplied_url"] == 1
    assert report["row_accounting"]["joined_cases"] == 1

    canonical_hash = hashlib.sha256(
        parse_url(canonical_url).url.encode("utf-8")
    ).hexdigest()
    public_text = public_path.read_text(encoding="utf-8")
    private_text = private_path.read_text(encoding="utf-8")
    for text in (public_text, private_text):
        assert "SYNTHETIC-URL-MARKER" not in text
        assert "https://" not in text
        assert canonical_hash not in text
    assert "freeze-intake-case" not in public_text


def test_sealed_freeze_rejects_unparseable_label_url(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, freeze_path, _ = operational_freeze_bundle(tmp_path)
    labels_path = tmp_path / "labels.jsonl"
    write_jsonl(
        labels_path,
        [
            freeze_label_row(
                "freeze-intake-case",
                "dangerous",
                url="not a url",
                group="checkout.test",
                campaign="campaign-freeze-intake",
            )
        ],
    )
    custody_path = write_freeze_custody(
        tmp_path / "custody.json", labels_path, freeze_path
    )

    public_path = tmp_path / "public.json"
    private_path = tmp_path / "private.json"
    public_sentinel = b'{"pre-existing": "public report"}\n'
    private_sentinel = b'{"pre-existing": "private diagnostics"}\n'
    public_path.write_bytes(public_sentinel)
    private_path.write_bytes(private_sentinel)

    code = main(
        [
            "--labels",
            str(labels_path),
            "--decisions",
            str(freeze_path),
            "--custody",
            str(custody_path),
            "--scope",
            "blind",
            "--public-report",
            str(public_path),
            "--private-diagnostics",
            str(private_path),
        ]
    )
    assert code == 2
    assert public_path.read_bytes() == public_sentinel
    assert private_path.read_bytes() == private_sentinel
    text = captured_text(capsys)
    assert "category=freeze_binding" in text
    assert "location=labels-to-freeze join" in text
    assert "not a url" not in text
    assert "freeze-intake-case" not in text


def test_legacy_row_intake_still_ignores_unparseable_label_url(
    tmp_path: Path,
) -> None:
    labels = [label_row("case-legacy-url", "benign", url="not a url")]
    decisions = [decision_row("case-legacy-url", "Safe")]
    paths = prepare(tmp_path, labels, decisions)
    public_path = tmp_path / "public.json"
    code = main(intake_argv(paths, public_path))
    assert code == 0
    report = json.loads(public_path.read_text(encoding="utf-8"))
    assert "freeze_binding" not in report
    assert report["pinning"]["labels_with_supplied_url"] == 1
    assert report["row_accounting"]["joined_cases"] == 1
    public_text = public_path.read_text(encoding="utf-8")
    assert "not a url" not in public_text
    assert "https://" not in public_text


# ---------------------------------------------------------------------------
# Public-safe collection template
# ---------------------------------------------------------------------------


def test_collection_template_is_public_safe_and_schema_valid(tmp_path: Path) -> None:
    template = REPO_ROOT / "fixtures" / "evaluation" / "collection-template"
    labels_text = (template / "labels-template.jsonl").read_text(encoding="utf-8")
    decisions_text = (template / "decisions-template.jsonl").read_text(
        encoding="utf-8"
    )
    labels = [
        json.loads(line) for line in labels_text.splitlines() if line.strip()
    ]
    decisions = [
        json.loads(line) for line in decisions_text.splitlines() if line.strip()
    ]
    custody = json.loads(
        (template / "custody-attestation-template.json").read_text(encoding="utf-8")
    )

    assert len(labels) == len(decisions) == 9
    assert {row["case_id"] for row in labels} == {
        row["case_id"] for row in decisions
    }
    assert all(row["case_id"].startswith("template-") for row in labels)
    assert all(row["reviewer"] == "reviewer-placeholder" for row in labels)
    assert all(row["group"].endswith(".test") for row in labels)
    assert all(
        "http://" not in row["provenance"] and "https://" not in row["provenance"]
        for row in labels
    )
    assert all(
        urlsplit(row["url"]).hostname.endswith(".test")
        for row in decisions
        if row.get("url")
    )
    assert custody["reviewer"] == "reviewer-placeholder"
    assert len(custody["labels_sha256"]) != 64  # placeholder must not validate
    if "freeze_sha256" in custody:
        assert len(custody["freeze_sha256"]) != 64
        # This public template check exercises the legacy row-oriented schema;
        # a non-null freeze digest would require the sealed artifact instead.
        custody.pop("freeze_sha256")

    # Copy to a private temporary location, bind the real digest and prove the
    # template itself is consumable by the intake schema.  This is synthetic
    # tool validation, not evidence.
    shutil.copyfile(template / "labels-template.jsonl", tmp_path / "labels.jsonl")
    shutil.copyfile(
        template / "decisions-template.jsonl", tmp_path / "decisions.jsonl"
    )
    custody["labels_sha256"] = hashlib.sha256(
        (tmp_path / "labels.jsonl").read_bytes()
    ).hexdigest()
    (tmp_path / "custody.json").write_text(
        json.dumps(custody, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    result = load_intake(
        tmp_path / "labels.jsonl",
        tmp_path / "decisions.jsonl",
        tmp_path / "custody.json",
        scope="blind",
    )
    report = build_public_report(result)
    assert report["scope"] == "blind"
    assert report["row_accounting"]["joined_cases"] == 9
    assert report["row_accounting"]["scope_cases"] == 3
    assert report["real_quality_claim_measured"] is False
    assert "template-" not in public_text(report)
