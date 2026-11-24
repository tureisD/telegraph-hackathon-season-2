"""Campaign/group privacy and aggregate sampling-frame regressions (IE-1).

These tests keep every case synthetic and local:

* the public empirical projection is checked with reserved ``.test`` markers in
  the case ID, campaign, tenant group, provenance, reviewer, notes, language,
  merchant type, URL path and manifest filename;
* the aggregate sampling frame is checked against the predeclared
  200 / 200 / 50 target and the current 0-labelled / 30-unlabeled live-CERT
  discovery state;
* the existing ten-case synthetic empirical result is unchanged and no
  sampling-frame count turns it into a quality claim.

No candidate URL is visited, no real label is used, and no network request is
performed.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from evaluation.dataset import load_empirical_manifest
from evaluation.report import (
    EMPIRICAL_PUBLIC_REPORT_VERSION,
    PRIVATE_DIAGNOSTICS,
    PUBLIC_AGGREGATE,
    build_empirical_report,
    build_public_empirical_report,
)
from evaluation.sampling import (
    FRAME_SCHEMA_VERSION,
    SAMPLE_TARGETS,
    SAMPLE_TARGET_TOTAL,
    STRATA,
    SamplingFrameError,
    load_sampling_frame,
)
from evaluation.scorer import run_empirical
from threat_provider.policy import DEFAULT_POLICY
from tools.collect_candidates import collect_from_input, write_batch
from tools.evaluate import main as evaluate_main
from tools.sync_feeds import sync_from_fixtures

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_FEEDS = REPO_ROOT / "fixtures" / "feeds" / "demo"
EMPIRICAL = REPO_ROOT / "fixtures" / "evaluation" / "empirical.jsonl"
EMPIRICAL_T2_FEEDS = (
    REPO_ROOT / "fixtures" / "evaluation" / "empirical-feeds" / "t2"
)
SAMPLING_FRAME = REPO_ROOT / "fixtures" / "evaluation" / "sampling-frame.json"
PINNED_SNAPSHOT_ID = "snap-20261121T120000Z-01d6f6e9d9"
FIXED_NOW = datetime(2026, 11, 22, 12, 30, tzinfo=timezone.utc)
POLICY_ID = "baseline-feed-only-v1"

CASE_MARKER = "CASE-MARK-7f3a91"
DUPLICATE_MARKER = "DUP-MARK-42bc10"
REJECT_MARKER = "REJECT-MARK-9d0e77"
CAMPAIGN_MARKER = "CAMPAIGN-MARK-0d4e66"
GROUP_MARKER = "group-mark-2c4d88"
PROVENANCE_MARKER = "PROV-MARK-2c4d88"
REVIEWER_MARKER = "REVIEWER-MARK-1e2f55"
NOTES_MARKER = "NOTES-MARK-9a8b33"
LANGUAGE_MARKER = "LANG-MARK-77bb21"
MERCHANT_MARKER = "MERCHANT-MARK-88aa44"
URL_PATH_MARKER = "URLPATH-MARK-6b5c22"
FILENAME_MARKER = "FILE-MARK-3a1f90"
LABEL_ERROR_MARKER = "LABEL-ERR-MARK-5c7d18"


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def empirical_state(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Two immutable synthetic generations, no network and no real data."""

    state_dir = tmp_path_factory.mktemp("ie1-state") / "state"
    first = sync_from_fixtures(DEMO_FEEDS, state_dir)
    second = sync_from_fixtures(EMPIRICAL_T2_FEEDS, state_dir)
    assert first["snapshot_id"] == PINNED_SNAPSHOT_ID
    assert second["snapshot_id"] == "snap-20261122T120000Z-dfa182dbca"
    return state_dir


@pytest.fixture(scope="module")
def sampling_frame():
    return load_sampling_frame(SAMPLING_FRAME)


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> Path:
    path.write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
        encoding="utf-8",
    )
    return path


def _empirical_row(
    case_id: str,
    url: str,
    *,
    snapshot_id: str,
    decision_at: str,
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
        "decision_at": decision_at,
        "provenance": f"synthetic privacy fixture {PROVENANCE_MARKER}",
        "reviewer": REVIEWER_MARKER,
        "campaign": campaign or f"campaign-{CAMPAIGN_MARKER}",
        "group": group or url.split("://", 1)[1].split("/", 1)[0],
        "split": "blind",
        "expected_verdict": expected_verdict,
        "snapshot_id": snapshot_id,
        "policy_id": POLICY_ID,
        "decision_policy_id": POLICY_ID,
        "notes": NOTES_MARKER,
        "language": LANGUAGE_MARKER,
        "merchant_type": MERCHANT_MARKER,
    }
    row.update(extra)
    return row


def _all_keys(value: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            keys.add(str(key))
            keys.update(_all_keys(item))
    elif isinstance(value, list):
        for item in value:
            keys.update(_all_keys(item))
    return keys


def _marker_manifest(tmp_path: Path) -> Path:
    common = {
        "url": f"https://{GROUP_MARKER}.test/pay?token={URL_PATH_MARKER}",
        "label": "benign",
        "observation_time": "2026-11-21T12:05:00Z",
        "label_time": "2026-11-21T18:00:00Z",
        "snapshot_id": PINNED_SNAPSHOT_ID,
        "group": f"{GROUP_MARKER}.test",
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
            "url": "https://reject.test/pay",
            "group": "reject.test",
            "campaign": "campaign-reject",
            "case_id": f"reject-{REJECT_MARKER}",
            "decision_at": "2026-11-21T12:16:00Z",
            "label": LABEL_ERROR_MARKER,
            "observation_time": "2026-11-21T12:06:00Z",
        },
    ]
    return _write_jsonl(
        tmp_path / f"manifest-{FILENAME_MARKER}.jsonl", rows
    )


# ---------------------------------------------------------------------------
# Sampling frame: exact aggregate state and strata
# ---------------------------------------------------------------------------


def test_sampling_frame_is_counts_only_and_reconciles_shortfall(
    sampling_frame,
) -> None:
    assert sampling_frame.schema_version == FRAME_SCHEMA_VERSION
    assert sampling_frame.frame_origin == "synthetic_aggregate"
    assert sampling_frame.status_date == "2026-11-24"

    assert sampling_frame.target == {**SAMPLE_TARGETS, "total": SAMPLE_TARGET_TOTAL}
    assert sampling_frame.target == {
        "benign": 200,
        "dangerous": 200,
        "ambiguous": 50,
        "total": 450,
    }
    assert sampling_frame.labeled == {
        "benign": 0,
        "dangerous": 0,
        "ambiguous": 0,
        "total": 0,
    }
    assert sampling_frame.shortfall == {
        "benign": 200,
        "dangerous": 200,
        "ambiguous": 50,
    }
    assert sampling_frame.targets_met == {
        "benign": False,
        "dangerous": False,
        "ambiguous": False,
    }
    assert sampling_frame.all_targets_met is False

    # Three aggregate discovery batches: batch 001 CERT, the excluded pilot
    # input, and the prospective public/repository cohort.  The admitted
    # unlabeled set is 30 historical plus 6 prospective common-processor cases;
    # the 16 pilot rows and 2 prospective leads are exclusions.
    assert sampling_frame.unlabeled_total == 36
    assert sampling_frame.batches == {
        "total": 3,
        "live_discovery": 1,
        "unlabeled_candidates": 36,
        "labeled": 0,
        "network_used": 1,
        "candidate_urls_visited": 0,
    }
    assert sampling_frame.duplicates_collapsed == 0
    assert sampling_frame.exclusions == 18
    assert len(sampling_frame.sha256) == 64

    # All eight protocol strata are present.  Admitted unlabeled cases occupy
    # only unfamiliar-threat (historical) and common-processor (prospective);
    # the pilot and prospective leads are exclusions.
    assert tuple(sampling_frame.strata) == STRATA
    assert sampling_frame.strata == {
        "unfamiliar_threat": {"labeled": 0, "unlabeled_candidates": 30},
        "common_processor": {"labeled": 0, "unlabeled_candidates": 6},
        "same_host_sibling": {"labeled": 0, "unlabeled_candidates": 0},
        "domain_sharing_merchant": {"labeled": 0, "unlabeled_candidates": 0},
        "historical_removal": {"labeled": 0, "unlabeled_candidates": 0},
        "multilingual_merchant": {"labeled": 0, "unlabeled_candidates": 0},
        "delegated_processor": {"labeled": 0, "unlabeled_candidates": 0},
        "hard_benign": {"labeled": 0, "unlabeled_candidates": 0},
    }
    assert sum(
        entry["unlabeled_candidates"] for entry in sampling_frame.strata.values()
    ) == 36
    assert sum(entry["labeled"] for entry in sampling_frame.strata.values()) == 0

    public = sampling_frame.to_public_summary()
    assert public["target"]["total"] == 450
    assert public["labeled"]["total"] == 0
    assert public["unlabeled_candidates"] == 36
    assert public["exclusions"] == 18
    assert public["shortfall"] == {
        "benign": 200,
        "dangerous": 200,
        "ambiguous": 50,
        "total": 450,
    }
    assert public["targets_met"] == {
        "benign": False,
        "dangerous": False,
        "ambiguous": False,
    }
    assert public["all_targets_met"] is False
    assert public["quality_claim"] is False
    assert "no quality claim" in public["note"].lower()
    assert public["frame_sha256"] == hashlib.sha256(
        SAMPLING_FRAME.read_bytes()
    ).hexdigest()

    # The fixture and its public projection contain counts and fixed stratum
    # names only; never a candidate locator.
    serialized = json.dumps(public)
    for marker in (
        "http://",
        "https://",
        ".test",
        CASE_MARKER,
        CAMPAIGN_MARKER,
        GROUP_MARKER,
    ):
        assert marker not in serialized


def test_sampling_frame_rejects_extra_locator_fields_without_echoing_them(
    tmp_path: Path,
) -> None:
    payload = json.loads(SAMPLING_FRAME.read_text(encoding="utf-8"))
    payload["campaign"] = f"campaign-{CAMPAIGN_MARKER}"
    bad = tmp_path / "bad-frame.json"
    bad.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(SamplingFrameError) as caught:
        load_sampling_frame(bad)

    assert caught.value.reason == "sampling_frame_invalid"
    assert CAMPAIGN_MARKER not in str(caught.value)
    assert "http" not in str(caught.value)


def test_sampling_frame_rejects_a_changed_target(tmp_path: Path) -> None:
    payload = json.loads(SAMPLING_FRAME.read_text(encoding="utf-8"))
    payload["target"]["benign"] = 199
    payload["target"]["total"] = 449
    bad = tmp_path / "changed-target.json"
    bad.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(SamplingFrameError) as caught:
        load_sampling_frame(bad)

    assert caught.value.reason == "sampling_frame_invalid"


# ---------------------------------------------------------------------------
# Public empirical report: sampling summary and unchanged result
# ---------------------------------------------------------------------------


def test_public_report_adds_only_sampling_counts_and_keeps_ten_case_result(
    empirical_state: Path, sampling_frame
) -> None:
    result = load_empirical_manifest(
        EMPIRICAL, require_reserved_test_domains=True
    )
    run = run_empirical(
        result, state_dir=empirical_state, policy=DEFAULT_POLICY
    )

    report_without = build_empirical_report(
        result,
        run,
        state_dir=str(empirical_state),
        bootstrap_resamples=0,
        generated_at=FIXED_NOW,
    )
    report_with = build_empirical_report(
        result,
        run,
        state_dir=str(empirical_state),
        bootstrap_resamples=0,
        generated_at=FIXED_NOW,
        sampling_frame=sampling_frame,
    )
    public_without = build_public_empirical_report(report_without).to_dict()
    public_with = build_public_empirical_report(report_with).to_dict()
    public_with_explicit = build_public_empirical_report(
        report_without, sampling_frame=sampling_frame
    ).to_dict()

    # The existing ten-case empirical result is unchanged.
    expected_counts = {
        "Safe": 0,
        "Suspicious": 0,
        "Malicious": 6,
        "Unknown": 4,
    }
    assert report_with.provider_verdict_counts == expected_counts
    assert public_with["provider_verdict_counts"] == expected_counts
    assert public_with["row_accounting"] == public_without["row_accounting"]
    assert public_with["row_accounting"]["admitted_rows"] == 10
    assert public_with["provider_metrics"] == public_without["provider_metrics"]
    assert public_with["gates"] == public_without["gates"]
    assert public_with["buyer_actions"] == public_without["buyer_actions"]

    # A sampling frame does not create a quality claim or change the caveat.
    assert public_with["real_quality_claim_measured"] is False
    assert public_with["quality_claim_note"] == public_without["quality_claim_note"]
    assert "sampling_frame" not in public_without
    assert public_with["sampling_frame"] == sampling_frame.to_public_summary()
    assert (
        public_with_explicit["sampling_frame"]
        == sampling_frame.to_public_summary()
    )
    assert public_with["sampling_frame"]["shortfall"] == {
        "benign": 200,
        "dangerous": 200,
        "ambiguous": 50,
        "total": 450,
    }
    assert public_with["sampling_frame"]["all_targets_met"] is False
    assert any(
        "Sampling frame:" in note and "No quality claim is made." in note
        for note in public_with["notes"]
    )

    # Public JSON contains aggregate counts only, including the frame section.
    public_text = json.dumps(public_with)
    assert "https://" not in public_text
    assert "emp-t1-danger-exact" not in public_text
    assert CASE_MARKER not in public_text
    assert CAMPAIGN_MARKER not in public_text
    assert GROUP_MARKER not in public_text


def test_cli_empirical_output_publishes_sampling_shortfall_without_locators(
    empirical_state: Path, tmp_path: Path, capsys: Any
) -> None:
    public_path = tmp_path / "empirical-public.json"
    diagnostics_path = tmp_path / "empirical-diagnostics.json"

    code = evaluate_main(
        [
            "--manifest",
            str(EMPIRICAL),
            "--state-dir",
            str(empirical_state),
            "--scorer",
            "empirical",
            "--group-privacy",
            "omitted",
            "--bootstrap",
            "0",
            "--sampling-frame",
            str(SAMPLING_FRAME),
            "--report",
            str(public_path),
            "--diagnostics-out",
            str(diagnostics_path),
        ]
    )
    captured = capsys.readouterr()
    public = json.loads(public_path.read_text(encoding="utf-8"))
    diagnostics = json.loads(diagnostics_path.read_text(encoding="utf-8"))

    assert code == 0
    assert public["report_version"] == EMPIRICAL_PUBLIC_REPORT_VERSION
    assert public["privacy"] == PUBLIC_AGGREGATE
    assert diagnostics["privacy"] == PRIVATE_DIAGNOSTICS
    assert public["provider_verdict_counts"] == {
        "Safe": 0,
        "Suspicious": 0,
        "Malicious": 6,
        "Unknown": 4,
    }
    frame = public["sampling_frame"]
    assert frame["labeled"]["total"] == 0
    assert frame["unlabeled_candidates"] == 36
    assert frame["exclusions"] == 18
    assert frame["batches"]["total"] == 3
    assert frame["batches"]["unlabeled_candidates"] == 36
    assert frame["target"]["total"] == 450
    assert frame["shortfall"] == {
        "benign": 200,
        "dangerous": 200,
        "ambiguous": 50,
        "total": 450,
    }
    assert frame["strata"]["unfamiliar_threat"] == {
        "labeled": 0,
        "unlabeled_candidates": 30,
    }
    assert frame["all_targets_met"] is False
    assert public["real_quality_claim_measured"] is False
    assert "sampling frame: labeled=0/450 target" in captured.out
    assert "shortfall benign=200 dangerous=200 ambiguous=50" in captured.out
    assert "no quality claim" in captured.out
    assert "https://" not in public_path.read_text(encoding="utf-8")
    assert "emp-t1-danger-exact" not in captured.out
    assert "emp-t1-danger-exact" not in captured.err
    assert "private diagnostics" in captured.out
    assert "path withheld" in captured.out


# ---------------------------------------------------------------------------
# Campaign/group/case privacy in public output, errors and private diagnostics
# ---------------------------------------------------------------------------


def test_public_empirical_output_excludes_campaign_group_and_case_markers(
    empirical_state: Path, tmp_path: Path, capsys: Any
) -> None:
    manifest = _marker_manifest(tmp_path)
    public_path = tmp_path / f"public-{FILENAME_MARKER}.json"
    diagnostics_path = tmp_path / f"diagnostics-{FILENAME_MARKER}.json"

    code = evaluate_main(
        [
            "--manifest",
            str(manifest),
            "--state-dir",
            str(empirical_state),
            "--scorer",
            "empirical",
            "--group-privacy",
            "plain",
            "--bootstrap",
            "0",
            "--sampling-frame",
            str(SAMPLING_FRAME),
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
    assert public["privacy"] == PUBLIC_AGGREGATE
    assert public["contains_locators"] is False
    assert diagnostics["privacy"] == PRIVATE_DIAGNOSTICS
    assert diagnostics["contains_locators"] is True

    markers = (
        CASE_MARKER,
        DUPLICATE_MARKER,
        REJECT_MARKER,
        CAMPAIGN_MARKER,
        GROUP_MARKER,
        PROVENANCE_MARKER,
        REVIEWER_MARKER,
        NOTES_MARKER,
        LANGUAGE_MARKER,
        MERCHANT_MARKER,
        URL_PATH_MARKER,
        FILENAME_MARKER,
        LABEL_ERROR_MARKER,
    )
    for marker in markers:
        assert marker not in captured.out
        assert marker not in captured.err
        assert marker not in public_text

    # No manifest locator keys survive the public projection.  Aggregate keys
    # such as groups_by_split are counts, not group identities.
    forbidden_keys = {
        "campaign",
        "campaigns",
        "group",
        "groups",
        "case_id",
        "case_ids",
        "line_number",
        "line_numbers",
        "manifest_path",
        "provenance",
        "reviewer",
        "url",
    }
    assert _all_keys(public).isdisjoint(forbidden_keys)
    assert "decisions" not in public
    assert "exclusions" not in public
    assert "merchant_type_strata" not in public
    assert "group_metrics" not in public
    assert "campaign_metrics" not in public
    assert "groups" not in public["deduplication"]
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

    # Counts reconcile between the public aggregate and private diagnostics.
    assert public["row_accounting"] == diagnostics["row_accounting"]
    assert public["row_accounting"] == {
        **public["row_accounting"],
        "original_rows": 3,
        "admitted_rows": 1,
        "excluded_rows": 1,
        "exact_duplicates_collapsed": 1,
        "reconciles": True,
    }
    assert public["provider_verdict_counts"] == diagnostics[
        "provider_verdict_counts"
    ]
    assert public["sampling_frame"] == load_sampling_frame(
        SAMPLING_FRAME
    ).to_public_summary()

    # The explicit private opt-in is the only place markers may appear.
    for marker in (
        CASE_MARKER,
        DUPLICATE_MARKER,
        REJECT_MARKER,
        CAMPAIGN_MARKER,
        GROUP_MARKER,
        PROVENANCE_MARKER,
        REVIEWER_MARKER,
        NOTES_MARKER,
        LANGUAGE_MARKER,
        MERCHANT_MARKER,
        FILENAME_MARKER,
        LABEL_ERROR_MARKER,
    ):
        assert marker in diagnostics_text


def test_public_empirical_error_does_not_echo_campaign_or_group_marker(
    tmp_path: Path, capsys: Any
) -> None:
    rows = [
        _empirical_row(
            f"train-{CASE_MARKER}",
            f"https://train-{GROUP_MARKER}.test/pay",
            snapshot_id=PINNED_SNAPSHOT_ID,
            decision_at="2026-11-21T12:15:00Z",
            group=f"train-{GROUP_MARKER}.test",
            campaign=f"campaign-{CAMPAIGN_MARKER}",
            observation_time="2026-11-21T12:05:00Z",
            split="train",
        ),
        _empirical_row(
            f"blind-{CASE_MARKER}",
            "https://blind.test/pay",
            snapshot_id=PINNED_SNAPSHOT_ID,
            decision_at="2026-11-22T12:15:00Z",
            group="blind.test",
            campaign=f"campaign-{CAMPAIGN_MARKER}",
            observation_time="2026-11-22T12:05:00Z",
            label_time="2026-11-22T18:00:00Z",
            split="blind",
        ),
    ]
    manifest = _write_jsonl(tmp_path / "leak.jsonl", rows)
    report_path = tmp_path / "leak-public.json"

    code = evaluate_main(
        [
            "--manifest",
            str(manifest),
            "--state-dir",
            str(tmp_path / "absent-state"),
            "--scorer",
            "empirical",
            "--report",
            str(report_path),
        ]
    )
    captured = capsys.readouterr()

    assert code == 2
    assert report_path.exists() is False
    assert "split_leakage" in captured.err
    assert "withheld" in captured.err
    for marker in (
        CASE_MARKER,
        CAMPAIGN_MARKER,
        GROUP_MARKER,
        PROVENANCE_MARKER,
        REVIEWER_MARKER,
        NOTES_MARKER,
        LANGUAGE_MARKER,
        MERCHANT_MARKER,
    ):
        assert marker not in captured.out
        assert marker not in captured.err


def test_cli_rejects_an_invalid_sampling_frame_without_echoing_markers(
    empirical_state: Path, tmp_path: Path, capsys: Any
) -> None:
    payload = json.loads(SAMPLING_FRAME.read_text(encoding="utf-8"))
    payload["campaign"] = f"campaign-{CAMPAIGN_MARKER}"
    bad_frame = tmp_path / f"frame-{FILENAME_MARKER}.json"
    bad_frame.write_text(json.dumps(payload), encoding="utf-8")
    report_path = tmp_path / "should-not-exist.json"

    code = evaluate_main(
        [
            "--manifest",
            str(EMPIRICAL),
            "--state-dir",
            str(empirical_state),
            "--scorer",
            "empirical",
            "--bootstrap",
            "0",
            "--sampling-frame",
            str(bad_frame),
            "--report",
            str(report_path),
        ]
    )
    captured = capsys.readouterr()

    assert code == 2
    assert report_path.exists() is False
    assert "sampling_frame_invalid" in captured.err
    assert "withheld" in captured.err
    assert CAMPAIGN_MARKER not in captured.out
    assert CAMPAIGN_MARKER not in captured.err
    assert FILENAME_MARKER not in captured.out
    assert FILENAME_MARKER not in captured.err


def test_candidate_batch_status_and_packet_keep_campaign_counts_only(
    tmp_path: Path,
) -> None:
    """A URL-shaped campaign name must not reach public batch exports."""

    url_shaped_campaign = f"https://campaign-{CAMPAIGN_MARKER}.example/path"
    input_path = tmp_path / "candidates.jsonl"
    _write_jsonl(
        input_path,
        [
            {
                "url": "https://candidate-one.test/pay",
                "candidate_provenance": "synthetic candidate fixture",
                "strata": ["unfamiliar_threat"],
            }
        ],
    )
    batch = collect_from_input(
        input_path,
        batch_id="batch-001",
        campaign=url_shaped_campaign,
        clock=lambda: FIXED_NOW,
    )
    result = write_batch(batch, tmp_path / "batch-001", generated_at=FIXED_NOW)

    status = result.status
    assert status["campaign_count"] == 1
    assert status["campaign_identifiers"] == "withheld_public_counts_only"
    assert "campaigns" not in status

    status_text = result.status_path.read_text(encoding="utf-8")
    packet_text = "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted(result.packet_dir.rglob("*"))
        if path.is_file()
    )
    for document in (status_text, packet_text):
        assert CAMPAIGN_MARKER not in document
        assert url_shaped_campaign not in document
        assert "campaign_count" in document


def test_sampling_frame_is_a_protected_input_not_an_output_alias(
    empirical_state: Path, tmp_path: Path, capsys: Any
) -> None:
    frame_path = tmp_path / "frame.json"
    frame_path.write_bytes(SAMPLING_FRAME.read_bytes())
    before = frame_path.read_bytes()

    with pytest.raises(SystemExit) as caught:
        evaluate_main(
            [
                "--manifest",
                str(EMPIRICAL),
                "--state-dir",
                str(empirical_state),
                "--scorer",
                "empirical",
                "--bootstrap",
                "0",
                "--sampling-frame",
                str(frame_path),
                "--report",
                str(frame_path),
            ]
        )
    captured = capsys.readouterr()

    assert caught.value.code == 2
    assert "output_input_collision" in captured.err
    assert frame_path.read_bytes() == before


def test_sampling_frame_flag_is_empirical_only(tmp_path: Path, capsys: Any) -> None:
    report_path = tmp_path / "fixture-with-frame.json"
    with pytest.raises(SystemExit) as caught:
        evaluate_main(
            [
                "--manifest",
                str(REPO_ROOT / "fixtures" / "evaluation" / "toy.jsonl"),
                "--sampling-frame",
                str(SAMPLING_FRAME),
                "--report",
                str(report_path),
            ]
        )
    captured = capsys.readouterr()

    assert caught.value.code == 2
    assert report_path.exists() is False
    assert "only supported with --scorer empirical" in captured.err
