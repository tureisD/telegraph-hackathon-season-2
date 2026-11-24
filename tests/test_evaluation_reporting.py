"""Focused reporting/privacy regressions for repair card J.

These tests exercise the boundary between:

* the reviewer-controlled detailed empirical report, which may contain case
  IDs, row identifiers, filenames and free-text manifest fields, and
* the allowlisted public aggregate written by ``tools.evaluate`` that must not
  contain any of those locators or a case-to-label mapping.

They also pin the three actual snapshot-origin combinations.  Origin is read
from ``Snapshot.synthetic`` on the generations that were opened; a mixed run is
never called operational.  All fixtures use reserved ``.test`` hosts and
temporary state.  No network request, real label or quality claim is involved.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

import evaluation.output as output_module
from evaluation.dataset import load_empirical_manifest
from evaluation.report import (
    EMPIRICAL_PUBLIC_REPORT_VERSION,
    PRIVATE_DIAGNOSTICS,
    PUBLIC_AGGREGATE,
    build_empirical_report,
    build_public_empirical_report,
)
from evaluation.scorer import run_empirical
from evaluation.splits import SCORED_EVENT_KEY_DESCRIPTION
from threat_provider.policy import DEFAULT_POLICY
from threat_provider.store import EntryInput, SourceUpdate, publish_generation
from tools.evaluate import main as evaluate_main
from tools.sync_feeds import sync_from_fixtures

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_FEEDS = REPO_ROOT / "fixtures" / "feeds" / "demo"
EMPIRICAL = REPO_ROOT / "fixtures" / "evaluation" / "empirical.jsonl"
EMPIRICAL_T2_FEEDS = (
    REPO_ROOT / "fixtures" / "evaluation" / "empirical-feeds" / "t2"
)
PINNED_SNAPSHOT_ID = "snap-20261121T120000Z-01d6f6e9d9"
EMPIRICAL_T2_SNAPSHOT_ID = "snap-20261122T120000Z-dfa182dbca"
FIXED_NOW = datetime(2026, 11, 22, 12, 30, tzinfo=timezone.utc)
POLICY_ID = "baseline-feed-only-v1"


# ---------------------------------------------------------------------------
# Fixture helpers
# ---------------------------------------------------------------------------


def _synthetic_state(state_dir: Path) -> Path:
    summary = sync_from_fixtures(DEMO_FEEDS, state_dir)
    assert summary["snapshot_id"] == PINNED_SNAPSHOT_ID
    return state_dir


def _two_synthetic_generations(state_dir: Path) -> Path:
    first = sync_from_fixtures(DEMO_FEEDS, state_dir)
    second = sync_from_fixtures(EMPIRICAL_T2_FEEDS, state_dir)
    assert first["snapshot_id"] == PINNED_SNAPSHOT_ID
    assert second["snapshot_id"] == EMPIRICAL_T2_SNAPSHOT_ID
    return state_dir


def _publish_operational(
    state_dir: Path,
    *,
    created_at: datetime,
    domain: str,
    exact_urls: tuple[str, ...] = (),
) -> str:
    """Publish one real-format (``synthetic=False``) generation offline."""

    domain_bytes = domain.encode("utf-8")
    exact_bytes = "\n".join(exact_urls).encode("utf-8")
    summary = publish_generation(
        state_dir,
        [
            SourceUpdate(
                source_id="cert",
                scope="domain",
                required=True,
                stale_after_seconds=1800,
                result="downloaded",
                checked_at=created_at,
                fetched_at=created_at,
                entries=(EntryInput(key=domain),),
                content_sha256=hashlib.sha256(domain_bytes).hexdigest(),
                content_bytes=len(domain_bytes),
                etag='"offline-cert"',
            ),
            SourceUpdate(
                source_id="phishtank",
                scope="exact_url",
                required=True,
                stale_after_seconds=1800,
                result="downloaded",
                checked_at=created_at,
                fetched_at=created_at,
                entries=tuple(EntryInput(key=url) for url in exact_urls),
                content_sha256=hashlib.sha256(exact_bytes).hexdigest(),
                content_bytes=len(exact_bytes),
                etag='"offline-phishtank"',
            ),
        ],
        created_at=created_at,
        synthetic=False,
    )
    return str(summary["snapshot_id"])


def _empirical_row(
    case_id: str,
    url: str,
    *,
    snapshot_id: str,
    decision_at: datetime,
    label: str = "benign",
    expected_verdict: str = "Unknown",
    group: str | None = None,
    campaign: str | None = None,
    observation_time: str = "2026-11-21T12:05:00Z",
    label_time: str = "2026-11-21T18:00:00Z",
    **extra: Any,
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "case_id": case_id,
        "url": url,
        "label": label,
        "observation_time": observation_time,
        "label_time": label_time,
        "decision_at": decision_at.isoformat().replace("+00:00", "Z"),
        "provenance": "synthetic reporting fixture",
        "reviewer": "reviewer-reporting-fixture",
        "campaign": campaign or f"campaign-{case_id}",
        "group": group or url.split("://", 1)[1].split("/", 1)[0],
        "split": "blind",
        "expected_verdict": expected_verdict,
        "snapshot_id": snapshot_id,
        "policy_id": POLICY_ID,
        "decision_policy_id": POLICY_ID,
    }
    row.update(extra)
    return row


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> Path:
    path.write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
        encoding="utf-8",
    )
    return path


def _report_for(
    manifest: Path,
    state_dir: Path,
    *,
    group_privacy: str = "omitted",
    bootstrap_resamples: int = 0,
):
    result = load_empirical_manifest(manifest)
    run = run_empirical(
        result, state_dir=state_dir, policy=DEFAULT_POLICY
    )
    report = build_empirical_report(
        result,
        run,
        state_dir=str(state_dir),
        group_privacy=group_privacy,
        bootstrap_resamples=bootstrap_resamples,
        generated_at=FIXED_NOW,
    )
    return result, run, report


# ---------------------------------------------------------------------------
# Snapshot origin: synthetic, operational and mixed
# ---------------------------------------------------------------------------


def test_all_synthetic_origin_uses_opened_snapshots(tmp_path: Path) -> None:
    state_dir = _two_synthetic_generations(tmp_path / "state")
    result, run, report = _report_for(EMPIRICAL, state_dir)

    assert result.admitted_count == 10
    assert run.snapshot_synthetic is True
    assert run.data_origin == "synthetic"
    assert run.origin_counts == {
        "snapshots": {"synthetic": 2, "operational": 0},
        "cases": {"synthetic": 10, "operational": 0, "unknown": 0},
    }
    assert report.data_origin == "synthetic"
    assert report.fixture_only is True
    assert report.origin_counts == run.origin_counts
    assert "Synthetic empirical mechanics only" in report.quality_claim_note
    assert all(entry["synthetic"] for entry in report.snapshot_context)

    public = build_public_empirical_report(report).to_dict()
    assert public["data_origin"] == "synthetic"
    assert public["origin"] == {
        "counts": {
            "snapshots": {"synthetic": 2, "operational": 0},
            "cases": {"synthetic": 10, "operational": 0, "unknown": 0},
        },
        "label_custody": "manifest_supplied_not_independently_verified",
    }
    assert public["fixture_only"] is True


def test_all_operational_origin_is_not_called_synthetic_or_mixed(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    snapshot_id = _publish_operational(
        state_dir,
        created_at=datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc),
        domain="op-domain.test",
        exact_urls=("https://op-danger.test/pay",),
    )
    manifest = _write_jsonl(
        tmp_path / "operational.jsonl",
        [
            _empirical_row(
                "op-danger",
                "https://op-danger.test/pay",
                snapshot_id=snapshot_id,
                decision_at=datetime(2026, 11, 21, 12, 15, tzinfo=timezone.utc),
                label="dangerous",
                expected_verdict="Malicious",
            ),
            _empirical_row(
                "op-benign-miss",
                "https://op-benign.test/pay",
                snapshot_id=snapshot_id,
                decision_at=datetime(2026, 11, 21, 12, 16, tzinfo=timezone.utc),
                label="benign",
                expected_verdict="Unknown",
                group="op-benign.test",
            ),
        ],
    )

    result, run, report = _report_for(manifest, state_dir)

    assert result.admitted_count == 2
    assert run.snapshot_synthetic is False
    assert run.data_origin == "operational"
    assert run.origin_counts == {
        "snapshots": {"synthetic": 0, "operational": 1},
        "cases": {"synthetic": 0, "operational": 2, "unknown": 0},
    }
    assert report.data_origin == "operational"
    assert report.fixture_only is False
    assert "operational snapshots only" in report.quality_claim_note
    assert "MIXED" not in report.quality_claim_note
    assert all(not entry["synthetic"] for entry in report.snapshot_context)

    # Native verdict/zero semantics stay intact: one real hit and one clean
    # miss, with detections 0 kept as a valid value.
    assert report.provider_verdict_counts == {
        "Safe": 0,
        "Suspicious": 0,
        "Malicious": 1,
        "Unknown": 1,
    }
    decisions = {entry["case_id"]: entry for entry in report.decisions}
    assert decisions["op-danger"]["detections"] == 1
    assert decisions["op-benign-miss"]["detections"] == 0
    assert decisions["op-benign-miss"]["provider_verdict"] == "Unknown"

    public = build_public_empirical_report(report).to_dict()
    assert public["data_origin"] == "operational"
    assert public["provider_verdict_counts"] == report.provider_verdict_counts
    assert public["provider_detections"]["matched_cases"] == 1


def test_mixed_origin_is_explicit_and_never_operational(
    tmp_path: Path, capsys: Any
) -> None:
    state_dir = _synthetic_state(tmp_path / "state")
    operational_id = _publish_operational(
        state_dir,
        created_at=datetime(2026, 11, 22, 12, 0, tzinfo=timezone.utc),
        domain="mixed-op.test",
        exact_urls=("https://mixed-op.test/pay",),
    )
    manifest = _write_jsonl(
        tmp_path / "mixed.jsonl",
        [
            _empirical_row(
                "mixed-synthetic",
                "https://merchant.test/pay",
                snapshot_id=PINNED_SNAPSHOT_ID,
                decision_at=datetime(2026, 11, 21, 12, 17, tzinfo=timezone.utc),
                label="benign",
                expected_verdict="Unknown",
                observation_time="2026-11-21T12:07:00Z",
                group="merchant.test",
            ),
            _empirical_row(
                "mixed-operational",
                "https://mixed-op.test/pay",
                snapshot_id=operational_id,
                decision_at=datetime(2026, 11, 22, 12, 15, tzinfo=timezone.utc),
                label="dangerous",
                expected_verdict="Malicious",
                observation_time="2026-11-22T12:05:00Z",
                label_time="2026-11-22T18:00:00Z",
                group="mixed-op.test",
            ),
        ],
    )

    result, run, report = _report_for(manifest, state_dir)

    assert result.admitted_count == 2
    assert run.snapshot_synthetic is False
    assert run.data_origin == "mixed"
    assert run.origin_counts == {
        "snapshots": {"synthetic": 1, "operational": 1},
        "cases": {"synthetic": 1, "operational": 1, "unknown": 0},
    }
    assert report.data_origin == "mixed"
    assert report.fixture_only is False
    assert "MIXED snapshot origin" in report.quality_claim_note
    assert "must not be reported as operational evidence" in report.quality_claim_note
    assert "Data origin: " in " ".join(report.notes)
    assert "not an operational run" in " ".join(report.notes)
    assert {entry["synthetic"] for entry in report.snapshot_context} == {
        True,
        False,
    }

    public = build_public_empirical_report(report).to_dict()
    assert public["data_origin"] == "mixed"
    assert public["origin"]["counts"] == run.origin_counts
    assert public["fixture_only"] is False
    assert "MIXED" in public["quality_claim_note"]

    public_path = tmp_path / "mixed-public.json"
    code = evaluate_main(
        [
            "--manifest",
            str(manifest),
            "--state-dir",
            str(state_dir),
            "--scorer",
            "empirical",
            "--bootstrap",
            "0",
            "--report",
            str(public_path),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert "MIXED SNAPSHOT ORIGIN (not operational)" in captured.out
    assert "OPERATIONAL SNAPSHOTS" not in captured.out
    assert json.loads(public_path.read_text(encoding="utf-8"))[
        "data_origin"
    ] == "mixed"


def test_unknown_origin_is_not_silently_operational(tmp_path: Path) -> None:
    """A missing snapshot identity must not become operational by default."""

    state_dir = _two_synthetic_generations(tmp_path / "state")
    result, run, report = _report_for(EMPIRICAL, state_dir)
    # Rebuilding with no snapshot identities exercises the defensive branch.
    from dataclasses import replace

    empty_run = replace(run, snapshots=())
    empty_report = build_empirical_report(
        result,
        empty_run,
        state_dir=str(state_dir),
        bootstrap_resamples=0,
        generated_at=FIXED_NOW,
    )
    assert empty_run.data_origin == "unknown"
    assert empty_report.data_origin == "unknown"
    assert "could not be established" in empty_report.quality_claim_note
    assert empty_run.origin_counts["cases"]["unknown"] == 10


# ---------------------------------------------------------------------------
# Public/private boundary and marker leakage
# ---------------------------------------------------------------------------

CASE_MARKER = "CASE-MARKER-7f3a91"
DUPLICATE_MARKER = "DUP-MARKER-42bc10"
REJECT_MARKER = "REJECT-MARKER-9d0e77"
PROVENANCE_MARKER = "PROVENANCE-MARKER-2c4d88"
REVIEWER_MARKER = "REVIEWER-MARKER-1e2f55"
NOTES_MARKER = "NOTES-MARKER-9a8b33"
LANGUAGE_MARKER = "LANG-MARKER-77bb21"
MERCHANT_MARKER = "MERCHANT-MARKER-88aa44"
URL_PATH_MARKER = "URLPATH-MARKER-6b5c22"
FILENAME_MARKER = "FILE-MARKER-3a1f90"
LABEL_ERROR_MARKER = "LABEL-ERROR-MARKER-5c7d18"
CAMPAIGN_MARKER = "CAMPAIGN-MARKER-0d4e66"


def _marker_manifest(tmp_path: Path, state_dir: Path) -> Path:
    # The first row carries locators in every free-text field.  The second row
    # is an exact duplicate that collapses, and the third is rejected because
    # its label is invalid (the exclusion message echoes the marker).
    common = {
        "url": f"https://priv-one.test/pay?token={URL_PATH_MARKER}",
        "label": "benign",
        "observation_time": "2026-11-21T12:05:00Z",
        "label_time": "2026-11-21T18:00:00Z",
        "snapshot_id": PINNED_SNAPSHOT_ID,
        "group": "priv-one.test",
        "campaign": f"campaign-{CAMPAIGN_MARKER}",
        "split": "blind",
        "expected_verdict": "Unknown",
        "provenance": f"synthetic {PROVENANCE_MARKER} free text",
        "reviewer": REVIEWER_MARKER,
        "notes": NOTES_MARKER,
        "language": LANGUAGE_MARKER,
        "merchant_type": MERCHANT_MARKER,
        "policy_id": POLICY_ID,
        "decision_policy_id": POLICY_ID,
    }
    rows = [
        {
            **common,
            "case_id": f"case-{CASE_MARKER}",
            "decision_at": "2026-11-21T12:15:00Z",
        },
        {
            **common,
            "case_id": f"dup-{DUPLICATE_MARKER}",
            "decision_at": "2026-11-21T12:15:00Z",
        },
        {
            **common,
            "url": "https://priv-reject.test/pay",
            "group": "priv-reject.test",
            "campaign": "campaign-priv-reject",
            "case_id": f"reject-{REJECT_MARKER}",
            "decision_at": "2026-11-21T12:16:00Z",
            "label": LABEL_ERROR_MARKER,
            "observation_time": "2026-11-21T12:06:00Z",
        },
    ]
    return _write_jsonl(
        tmp_path / f"manifest-{FILENAME_MARKER}.jsonl", rows
    )


def test_public_report_and_cli_hide_markers_and_keep_counts_reconciled(
    tmp_path: Path, capsys: Any
) -> None:
    state_dir = _synthetic_state(tmp_path / f"state-{FILENAME_MARKER}")
    manifest = _marker_manifest(tmp_path, state_dir)
    public_path = tmp_path / f"public-{FILENAME_MARKER}.json"
    diagnostics_path = tmp_path / f"diagnostics-{FILENAME_MARKER}.json"

    code = evaluate_main(
        [
            "--manifest",
            str(manifest),
            "--state-dir",
            str(state_dir),
            "--scorer",
            "empirical",
            "--group-privacy",
            "plain",
            "--bootstrap",
            "0",
            "--report",
            str(public_path),
            "--diagnostics-out",
            str(diagnostics_path),
        ]
    )
    captured = capsys.readouterr()
    public_text = public_path.read_text(encoding="utf-8")
    diagnostics_text = diagnostics_path.read_text(encoding="utf-8")
    public = json.loads(public_text)
    diagnostics = json.loads(diagnostics_text)

    assert code == 0
    assert public["report_version"] == EMPIRICAL_PUBLIC_REPORT_VERSION
    assert public["privacy"] == PUBLIC_AGGREGATE
    assert public["contains_locators"] is False
    assert diagnostics["privacy"] == PRIVATE_DIAGNOSTICS
    assert diagnostics["contains_locators"] is True

    # Every possible locator stays out of both public outputs.
    markers = (
        CASE_MARKER,
        DUPLICATE_MARKER,
        REJECT_MARKER,
        PROVENANCE_MARKER,
        REVIEWER_MARKER,
        NOTES_MARKER,
        LANGUAGE_MARKER,
        MERCHANT_MARKER,
        URL_PATH_MARKER,
        FILENAME_MARKER,
        LABEL_ERROR_MARKER,
        CAMPAIGN_MARKER,
        "priv-one.test",
        "priv-reject.test",
    )
    for marker in markers:
        assert marker not in captured.out
        assert marker not in captured.err
        assert marker not in public_text

    # The detailed diagnostics retain the locators a reviewer needs.
    for marker in (
        CASE_MARKER,
        DUPLICATE_MARKER,
        REJECT_MARKER,
        PROVENANCE_MARKER,
        REVIEWER_MARKER,
        NOTES_MARKER,
        LANGUAGE_MARKER,
        MERCHANT_MARKER,
        FILENAME_MARKER,
        LABEL_ERROR_MARKER,
        CAMPAIGN_MARKER,
        "priv-one.test",
    ):
        assert marker in diagnostics_text

    # No case-to-label mapping or per-row list survives the public projection.
    assert "case_id" not in public_text
    assert "line_number" not in public_text
    assert "decisions" not in public
    assert "exclusions" not in public
    assert "merchant_type_strata" not in public
    assert "group_metrics" not in public
    assert "campaign_metrics" not in public
    assert "groups" not in public["deduplication"]
    assert set(public["deduplication"]) == {
        "mode",
        "key",
        "exact_duplicate_groups",
        "collapsed_rows",
        "groups_by_split",
    }
    assert public["deduplication"]["key"] == SCORED_EVENT_KEY_DESCRIPTION
    assert public["deduplication"]["key"] == (
        "canonical_url + label + observation_time + decision_at + "
        "snapshot_id + policy_id"
    )
    assert public["deduplication"]["groups_by_split"] == {
        "train": 0,
        "validation": 0,
        "blind": 1,
    }
    duplicate_group = diagnostics["deduplication"]["groups"][0]
    assert duplicate_group["case_ids"] == [
        f"case-{CASE_MARKER}",
        f"dup-{DUPLICATE_MARKER}",
    ]
    assert duplicate_group["kept_case_id"] == f"case-{CASE_MARKER}"
    assert duplicate_group["split"] == "blind"
    assert duplicate_group["campaigns"] == [
        f"campaign-{CAMPAIGN_MARKER}",
    ]
    assert duplicate_group["group"] == "priv-one.test"
    assert duplicate_group["label"] == "benign"
    assert duplicate_group["decision_at"] is not None
    assert duplicate_group["snapshot_id"] == PINNED_SNAPSHOT_ID
    assert duplicate_group["policy_id"] == POLICY_ID
    assert set(public["regression"]) == {"count", "comparison"}
    assert set(public["conflicting_labels"]) == {
        "count",
        "contradictory_count",
    }
    assert set(public["leakage"]) == {
        "has_leakage",
        "group_leak_count",
        "campaign_leak_count",
    }

    # Counts and denominators reconcile with the private detailed report.
    accounting = public["row_accounting"]
    assert accounting["original_rows"] == 3
    assert accounting["admitted_rows"] == 1
    assert accounting["excluded_rows"] == 1
    assert accounting["exact_duplicates_collapsed"] == 1
    assert accounting["reconciles"] is True
    assert accounting == diagnostics["row_accounting"]
    assert public["provider_verdict_counts"] == diagnostics[
        "provider_verdict_counts"
    ]
    assert public["buyer_actions"] == diagnostics["buyer_actions"]
    assert public["class_detail"] == diagnostics["class_detail"]
    assert sum(public["provider_verdict_counts"].values()) == accounting[
        "admitted_rows"
    ]
    assert sum(public["buyer_actions"].values()) == accounting["admitted_rows"]
    assert sum(public["buyer_actions_by_label"][label]["UNANSWERED"] for label in (
        "benign",
        "dangerous",
        "ambiguous",
    )) == 0

    # The terminal says where the privacy boundary is without echoing paths.
    assert "public aggregate" in captured.out
    assert "private diagnostics" in captured.out
    assert "path withheld" in captured.out

    # Without the opt-in flag no detailed row export is produced at all.
    public_only_path = tmp_path / f"public-only-{FILENAME_MARKER}.json"
    code = evaluate_main(
        [
            "--manifest",
            str(manifest),
            "--state-dir",
            str(state_dir),
            "--scorer",
            "empirical",
            "--group-privacy",
            "plain",
            "--bootstrap",
            "0",
            "--report",
            str(public_only_path),
        ]
    )
    public_only_captured = capsys.readouterr()
    public_only_text = public_only_path.read_text(encoding="utf-8")
    assert code == 0
    assert "private diagnostics" not in public_only_captured.out
    for marker in markers:
        assert marker not in public_only_captured.out
        assert marker not in public_only_captured.err
        assert marker not in public_only_text


def test_public_projection_omits_decision_rows_even_without_cli(
    tmp_path: Path,
) -> None:
    state_dir = _two_synthetic_generations(tmp_path / "state")
    result, run, report = _report_for(EMPIRICAL, state_dir)
    public = build_public_empirical_report(report).to_dict()

    assert public["data_origin"] == "synthetic"
    assert "decisions" not in public
    assert "exclusions" not in public
    assert "manifest_path" not in public
    assert "snapshot_ids" not in public
    assert "state_dir" in public
    assert "path" not in public["state_dir"]
    assert "https://" not in json.dumps(public)
    assert "case_ids" not in json.dumps(public["snapshots"])
    assert public["provider_verdict_counts"] == report.provider_verdict_counts
    assert public["row_accounting"] == report.row_accounting
    assert public["deduplication"]["key"] == SCORED_EVENT_KEY_DESCRIPTION
    assert public["deduplication"]["exact_duplicate_groups"] == 0
    assert public["deduplication"]["collapsed_rows"] == 0
    assert public["deduplication"]["groups_by_split"] == {
        "train": 0,
        "validation": 0,
        "blind": 0,
    }


def test_fatal_duplicate_case_id_error_does_not_echo_marker(
    tmp_path: Path, capsys: Any
) -> None:
    state_dir = _synthetic_state(tmp_path / "state")
    duplicate_id = f"duplicate-{CASE_MARKER}"
    manifest = _write_jsonl(
        tmp_path / f"fatal-{FILENAME_MARKER}.jsonl",
        [
            _empirical_row(
                duplicate_id,
                "https://fatal-one.test/pay",
                snapshot_id=PINNED_SNAPSHOT_ID,
                decision_at=datetime(2026, 11, 21, 12, 15, tzinfo=timezone.utc),
                group="fatal-one.test",
            ),
            _empirical_row(
                duplicate_id,
                "https://fatal-two.test/pay",
                snapshot_id=PINNED_SNAPSHOT_ID,
                decision_at=datetime(2026, 11, 21, 12, 16, tzinfo=timezone.utc),
                group="fatal-two.test",
            ),
        ],
    )
    report_path = tmp_path / f"fatal-public-{FILENAME_MARKER}.json"

    code = evaluate_main(
        [
            "--manifest",
            str(manifest),
            "--state-dir",
            str(state_dir),
            "--scorer",
            "empirical",
            "--report",
            str(report_path),
        ]
    )
    captured = capsys.readouterr()

    assert code == 2
    assert report_path.exists() is False
    assert "error:" in captured.err
    assert "duplicate_case_id" in captured.err
    assert "withheld" in captured.err
    assert CASE_MARKER not in captured.out
    assert CASE_MARKER not in captured.err
    assert FILENAME_MARKER not in captured.out
    assert FILENAME_MARKER not in captured.err


def test_empirical_cli_rejects_diagnostics_path_equal_to_public_report(
    tmp_path: Path,
) -> None:
    state_dir = _synthetic_state(tmp_path / "state")
    manifest = _write_jsonl(
        tmp_path / "same-path.jsonl",
        [
            _empirical_row(
                "same-path",
                "https://same-path.test/pay",
                snapshot_id=PINNED_SNAPSHOT_ID,
                decision_at=datetime(2026, 11, 21, 12, 15, tzinfo=timezone.utc),
                group="same-path.test",
            )
        ],
    )
    same = tmp_path / "same.json"

    with pytest.raises(SystemExit):
        evaluate_main(
            [
                "--manifest",
                str(manifest),
                "--state-dir",
                str(state_dir),
                "--scorer",
                "empirical",
                "--report",
                str(same),
                "--diagnostics-out",
                str(same),
            ]
        )
    assert same.exists() is False


def test_fixture_and_policy_modes_still_work(
    tmp_path: Path, capsys: Any
) -> None:
    """Reporting changes are scoped to empirical mode; older modes still run."""

    toy_report = tmp_path / "toy.json"
    code = evaluate_main(
        [
            "--manifest",
            str(REPO_ROOT / "fixtures" / "evaluation" / "toy.jsonl"),
            "--report",
            str(toy_report),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert json.loads(toy_report.read_text(encoding="utf-8"))[
        "evidence_mode"
    ] == "synthetic_fixture"
    assert "SYNTHETIC FIXTURE" in captured.out

    demo_state = _synthetic_state(tmp_path / "demo-state")
    policy_report = tmp_path / "policy.json"
    code = evaluate_main(
        [
            "--manifest",
            str(REPO_ROOT / "fixtures" / "evaluation" / "demo-policy.jsonl"),
            "--state-dir",
            str(demo_state),
            "--scorer",
            "policy",
            "--as-of",
            "2026-11-21T12:00:00Z",
            "--report",
            str(policy_report),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert json.loads(policy_report.read_text(encoding="utf-8"))[
        "evidence_mode"
    ] == "synthetic_policy_against_demo_snapshot"
    assert "SYNTHETIC POLICY" in captured.out


# ---------------------------------------------------------------------------
# Repair card N: output identity, input protection and atomic publication
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def output_state(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Two synthetic generations, shared read-only by the output tests."""

    return _two_synthetic_generations(
        tmp_path_factory.mktemp("n-output-state") / "state"
    )


def _output_manifest(
    tmp_path: Path, *, case_id: str = f"case-{CASE_MARKER}"
) -> Path:
    return _write_jsonl(
        tmp_path / "output-manifest.jsonl",
        [
            _empirical_row(
                case_id,
                "https://output-boundary.test/pay",
                snapshot_id=PINNED_SNAPSHOT_ID,
                decision_at=datetime(2026, 11, 21, 12, 15, tzinfo=timezone.utc),
                group="output-boundary.test",
                provenance=f"synthetic {PROVENANCE_MARKER}",
            )
        ],
    )


def _empirical_argv(
    manifest: Path,
    state_dir: Path,
    report: str | Path,
    diagnostics: str | Path | None = None,
) -> list[str]:
    argv = [
        "--manifest",
        str(manifest),
        "--state-dir",
        str(state_dir),
        "--scorer",
        "empirical",
        "--group-privacy",
        "omitted",
        "--bootstrap",
        "0",
        "--report",
        str(report),
    ]
    if diagnostics is not None:
        argv.extend(["--diagnostics-out", str(diagnostics)])
    return argv


def test_cli_rejects_dot_parent_and_separator_aliases_of_the_report(
    tmp_path: Path, output_state: Path, capsys: Any
) -> None:
    manifest = _output_manifest(tmp_path)
    public = tmp_path / "public.json"
    sentinel = b'{"pre-existing": "public output"}\n'
    public.write_bytes(sentinel)
    sub = tmp_path / "sub"
    sub.mkdir()

    aliases = [
        sub / ".." / "public.json",
        f"{tmp_path}{os.sep}.{os.sep}public.json",
    ]
    if os.altsep is not None:
        aliases.append(str(public).replace(os.sep, os.altsep))

    for alias in aliases:
        with pytest.raises(SystemExit) as caught:
            evaluate_main(
                _empirical_argv(manifest, output_state, public, alias)
            )
        assert caught.value.code == 2
        captured = capsys.readouterr()
        assert "output_collision" in captured.err
        assert CASE_MARKER not in captured.out
        assert CASE_MARKER not in captured.err
        assert public.read_bytes() == sentinel

    # A fresh (non-existing) destination is not created either.
    fresh = tmp_path / "fresh-public.json"
    with pytest.raises(SystemExit):
        evaluate_main(
            _empirical_argv(
                manifest,
                output_state,
                fresh,
                f"{tmp_path}{os.sep}.{os.sep}fresh-public.json",
            )
        )
    capsys.readouterr()
    assert fresh.exists() is False


def _single_row_manifest_alias_free(tmp_path: Path) -> Path:
    """A fixture-mode manifest with a harmless marker in its content."""

    return _write_jsonl(
        tmp_path / "alias-manifest.jsonl",
        [
            {
                "case_id": f"alias-{CASE_MARKER}",
                "url": "https://alias-manifest.test/pay",
                "label": "benign",
                "observation_time": "2026-11-21T12:05:00Z",
                "label_time": "2026-11-21T18:00:00Z",
                "split": "blind",
                "expected_verdict": "Unknown",
                "provenance": f"synthetic {PROVENANCE_MARKER}",
            }
        ],
    )


def test_cli_rejects_report_aliasing_the_manifest_and_preserves_it(
    tmp_path: Path, capsys: Any
) -> None:
    manifest = _single_row_manifest_alias_free(tmp_path)
    before = manifest.read_bytes()
    sub = tmp_path / "sub"
    sub.mkdir()
    alias = sub / ".." / manifest.name

    with pytest.raises(SystemExit) as caught:
        evaluate_main(
            ["--manifest", str(manifest), "--report", str(alias)]
        )

    captured = capsys.readouterr()
    assert caught.value.code == 2
    assert "output_input_collision" in captured.err
    assert CASE_MARKER not in captured.out
    assert CASE_MARKER not in captured.err
    assert manifest.read_bytes() == before


def test_cli_rejects_report_aliasing_the_model_artifact(
    tmp_path: Path, output_state: Path, capsys: Any
) -> None:
    artifact = tmp_path / "model-artifact.json"
    sentinel = b'{"hand-written": "model artifact"}\n'
    artifact.write_bytes(sentinel)

    with pytest.raises(SystemExit) as caught:
        evaluate_main(
            [
                "--manifest",
                str(REPO_ROOT / "fixtures" / "evaluation" / "demo-policy.jsonl"),
                "--state-dir",
                str(output_state),
                "--scorer",
                "policy",
                "--model-artifact",
                str(artifact),
                "--low-threshold",
                "0.35",
                "--high-threshold",
                "0.65",
                "--as-of",
                "2026-11-21T12:00:00Z",
                "--report",
                str(artifact),
            ]
        )

    captured = capsys.readouterr()
    assert caught.value.code == 2
    assert "output_input_collision" in captured.err
    assert "model-artifact" in captured.err
    assert artifact.read_bytes() == sentinel


@pytest.mark.parametrize("link_kind", ["hardlink", "symlink"])
def test_cli_rejects_existing_file_alias_of_the_manifest(
    tmp_path: Path, capsys: Any, link_kind: str
) -> None:
    manifest = _single_row_manifest_alias_free(tmp_path)
    before = manifest.read_bytes()
    alias = tmp_path / "aliased-report.json"
    try:
        if link_kind == "hardlink":
            os.link(manifest, alias)
        else:
            os.symlink(manifest, alias)
    except (OSError, NotImplementedError):
        pytest.skip(
            f"{link_kind} creation is unavailable on this platform; "
            "resolved-path and samefile checks are still exercised elsewhere"
        )

    with pytest.raises(SystemExit) as caught:
        evaluate_main(["--manifest", str(manifest), "--report", str(alias)])

    captured = capsys.readouterr()
    assert caught.value.code == 2
    assert "output_input_collision" in captured.err
    assert CASE_MARKER not in captured.err
    assert manifest.read_bytes() == before
    assert alias.read_bytes() == before


def test_cli_rejects_hardlinked_public_and_private_destinations(
    tmp_path: Path, output_state: Path, capsys: Any
) -> None:
    manifest = _output_manifest(tmp_path)
    public = tmp_path / "public.json"
    sentinel = b'{"pre-existing": "public output"}\n'
    public.write_bytes(sentinel)
    diagnostics = tmp_path / "diagnostics.json"
    try:
        os.link(public, diagnostics)
    except (OSError, NotImplementedError):
        pytest.skip("hardlink creation is unavailable on this platform")

    with pytest.raises(SystemExit) as caught:
        evaluate_main(
            _empirical_argv(manifest, output_state, public, diagnostics)
        )

    captured = capsys.readouterr()
    assert caught.value.code == 2
    assert "output_collision" in captured.err
    assert CASE_MARKER not in captured.err
    assert public.read_bytes() == sentinel
    assert diagnostics.read_bytes() == sentinel


def test_cli_rejects_output_inside_the_protected_state_directory(
    tmp_path: Path, output_state: Path, capsys: Any
) -> None:
    manifest = _output_manifest(tmp_path)
    pointer = output_state / "current.json"
    pointer_before = pointer.read_bytes()
    report = output_state / "public.json"

    with pytest.raises(SystemExit) as caught:
        evaluate_main(_empirical_argv(manifest, output_state, report))

    captured = capsys.readouterr()
    assert caught.value.code == 2
    assert "output_inside_protected_directory" in captured.err
    assert report.exists() is False
    assert pointer.read_bytes() == pointer_before


def test_cli_rejects_hardlink_alias_of_the_state_pointer(
    tmp_path: Path, output_state: Path, capsys: Any
) -> None:
    manifest = _output_manifest(tmp_path)
    pointer = output_state / "current.json"
    pointer_before = pointer.read_bytes()
    alias = tmp_path / "state-pointer-report.json"
    try:
        os.link(pointer, alias)
    except (OSError, NotImplementedError):
        pytest.skip("hardlink creation is unavailable on this platform")

    with pytest.raises(SystemExit) as caught:
        evaluate_main(_empirical_argv(manifest, output_state, alias))

    captured = capsys.readouterr()
    assert caught.value.code == 2
    assert "output_input_collision" in captured.err
    assert pointer.read_bytes() == pointer_before
    assert alias.read_bytes() == pointer_before


def test_rejected_layout_leaves_every_preexisting_file_unchanged(
    tmp_path: Path, output_state: Path, capsys: Any
) -> None:
    manifest = _output_manifest(tmp_path)
    manifest_before = manifest.read_bytes()
    public = tmp_path / "public.json"
    public_before = b'{"pre-existing": "public output"}\n'
    public.write_bytes(public_before)
    diagnostics = tmp_path / "diagnostics.json"
    diagnostics_before = b'{"pre-existing": "private diagnostics"}\n'
    diagnostics.write_bytes(diagnostics_before)

    # The diagnostics destination is the manifest itself.
    with pytest.raises(SystemExit) as caught:
        evaluate_main(
            _empirical_argv(manifest, output_state, public, manifest)
        )

    captured = capsys.readouterr()
    assert caught.value.code == 2
    assert "output_input_collision" in captured.err
    assert manifest.read_bytes() == manifest_before
    assert public.read_bytes() == public_before
    assert diagnostics.read_bytes() == diagnostics_before


@pytest.mark.parametrize("ancestor", ["public", "private"])
@pytest.mark.parametrize("reverse_flags", [False, True])
def test_cli_rejects_nested_empirical_outputs_without_creating_paths(
    tmp_path: Path,
    output_state: Path,
    ancestor: str,
    reverse_flags: bool,
) -> None:
    out = tmp_path / "out"
    if ancestor == "public":
        report = out / "report.json"
        diagnostics = report / "private.json"
    else:
        diagnostics = out / "report.json"
        report = diagnostics / "private.json"
    state_dir = output_state
    pointer = state_dir / "current.json"
    pointer_before = pointer.read_bytes()
    manifest_before = EMPIRICAL.read_bytes()

    argv = [
        sys.executable,
        "-m",
        "tools.evaluate",
        "--manifest",
        str(EMPIRICAL),
        "--state-dir",
        str(state_dir),
        "--scorer",
        "empirical",
        "--group-privacy",
        "omitted",
        "--bootstrap",
        "0",
    ]
    flags = [
        ("--report", str(report)),
        ("--diagnostics-out", str(diagnostics)),
    ]
    if reverse_flags:
        flags.reverse()
    for flag, value in flags:
        argv.extend([flag, value])

    result = subprocess.run(
        argv,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert result.returncode == 2
    text = result.stdout + result.stderr
    assert "category: output_layout" in text
    assert "output_collision" in text
    assert str(tmp_path) not in text
    assert out.exists() is False
    assert pointer.read_bytes() == pointer_before
    assert list(tmp_path.rglob("*.tmp")) == []
    assert EMPIRICAL.read_bytes() == manifest_before


def test_normal_destinations_keep_public_aggregate_and_private_marker(
    tmp_path: Path, output_state: Path, capsys: Any
) -> None:
    public_path = tmp_path / "empirical-public.json"
    diagnostics_path = tmp_path / "empirical-diagnostics.json"

    code = evaluate_main(
        _empirical_argv(
            EMPIRICAL, output_state, public_path, diagnostics_path
        )
    )
    captured = capsys.readouterr()
    public_text = public_path.read_text(encoding="utf-8")
    diagnostics_text = diagnostics_path.read_text(encoding="utf-8")
    public = json.loads(public_text)
    diagnostics = json.loads(diagnostics_text)

    assert code == 0
    assert public["privacy"] == PUBLIC_AGGREGATE
    assert diagnostics["privacy"] == PRIVATE_DIAGNOSTICS
    assert public["row_accounting"] == diagnostics["row_accounting"]
    assert public["row_accounting"]["original_rows"] == 10
    assert public["row_accounting"]["admitted_rows"] == 10
    assert public["provider_verdict_counts"] == {
        "Safe": 0,
        "Suspicious": 0,
        "Malicious": 6,
        "Unknown": 4,
    }
    assert public["provider_verdict_counts"] == diagnostics[
        "provider_verdict_counts"
    ]

    # Only the reviewer-controlled file carries case-level locators and the
    # private-diagnostics marker.  The public file and terminal stay aggregate.
    assert "case_id" not in public_text
    assert "emp-t1-danger-exact" not in public_text
    assert "emp-t1-danger-exact" in diagnostics_text
    assert PRIVATE_DIAGNOSTICS not in public_text
    assert PRIVATE_DIAGNOSTICS in diagnostics_text
    assert PUBLIC_AGGREGATE not in diagnostics_text
    assert "emp-t1-danger-exact" not in captured.out
    assert "emp-t1-danger-exact" not in captured.err
    assert PRIVATE_DIAGNOSTICS not in captured.out
    assert PRIVATE_DIAGNOSTICS not in captured.err


def test_staging_failure_leaves_existing_outputs_byte_for_byte(
    tmp_path: Path,
    output_state: Path,
    capsys: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = _output_manifest(tmp_path)
    public = tmp_path / "public.json"
    diagnostics = tmp_path / "diagnostics.json"
    public_before = b'{"pre-existing": "public output"}\n'
    diagnostics_before = b'{"pre-existing": "private diagnostics"}\n'
    public.write_bytes(public_before)
    diagnostics.write_bytes(diagnostics_before)

    real_stage = output_module._stage_output
    calls = {"count": 0}

    def failing_stage(destination: Path, text: str) -> Path:
        calls["count"] += 1
        if calls["count"] == 2:
            raise OSError("simulated staging failure")
        return real_stage(destination, text)

    monkeypatch.setattr(output_module, "_stage_output", failing_stage)

    code = evaluate_main(
        _empirical_argv(manifest, output_state, public, diagnostics)
    )

    captured = capsys.readouterr()
    assert code == 1
    assert calls["count"] == 2
    assert public.read_bytes() == public_before
    assert diagnostics.read_bytes() == diagnostics_before
    assert list(tmp_path.glob(".telegraph-evaluate-*")) == []
    assert "output_write_failed" in captured.err
    assert CASE_MARKER not in captured.out
    assert CASE_MARKER not in captured.err


def test_replacement_failure_never_publishes_a_new_public_artifact(
    tmp_path: Path,
    output_state: Path,
    capsys: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = _output_manifest(tmp_path)
    public = tmp_path / "public.json"
    diagnostics = tmp_path / "diagnostics.json"
    public_before = b'{"pre-existing": "public output"}\n'
    diagnostics_before = b'{"pre-existing": "private diagnostics"}\n'
    public.write_bytes(public_before)
    diagnostics.write_bytes(diagnostics_before)

    real_replace = os.replace

    def failing_replace(source: str, destination: str) -> None:
        if Path(destination) == public:
            raise OSError("simulated replacement failure")
        real_replace(source, destination)

    monkeypatch.setattr(output_module.os, "replace", failing_replace)

    code = evaluate_main(
        _empirical_argv(manifest, output_state, public, diagnostics)
    )

    captured = capsys.readouterr()
    assert code == 1
    assert public.read_bytes() == public_before
    diagnostics_bytes = diagnostics.read_bytes()
    if diagnostics_bytes != diagnostics_before:
        # The private file may be replaced first, but only with a complete
        # reviewer-controlled report, never a partial write.
        replacement = json.loads(diagnostics_bytes)
        assert replacement["privacy"] == PRIVATE_DIAGNOSTICS
        assert CASE_MARKER in diagnostics_bytes.decode("utf-8")
    assert list(tmp_path.glob(".telegraph-evaluate-*")) == []
    assert "output_write_failed" in captured.err
    assert CASE_MARKER not in captured.out
    assert CASE_MARKER not in captured.err
