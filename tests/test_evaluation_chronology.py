"""Card O: sparse chronological splits and same-scope comparator metrics.

The reproduced chronology failure used two eligible rows in separate
groups/campaigns, one ``train`` observation later than one ``blind``
observation, and no ``validation`` rows.  The old helper compared only
``train``/``validation`` and ``validation``/``blind``, so both comparisons were
skipped and the CLI admitted the manifest.  These tests pin the corrected rule:
every consecutive *populated* split is compared, and a boundary is strict.

The reproduced comparison failure used a correctly ordered two-row manifest
with one ``train`` and one ``blind`` case.  Candidate metrics used the single
blind case while comparator metrics used all admitted cases, so the primary
gate denominators differed.  These tests pin one primary case-ID selection for
both policies and keep all-admitted statistics under an explicit label.

All data is synthetic and uses reserved ``.test`` hosts.  No socket, feed
refresh or real label is involved.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from evaluation.dataset import ContextOverrides, load_empirical_manifest, load_manifest
from evaluation.report import (
    EMPIRICAL_RETROSPECTIVE,
    build_empirical_report,
    build_public_empirical_report,
)
from evaluation.scorer import (
    EmpiricalPolicyRun,
    PolicyCaseResult,
    SnapshotIdentity,
)
from evaluation.splits import (
    CrossSplitDuplicateError,
    SplitChronologyError,
)
from tools.evaluate import main as evaluate_main
from tools.sync_feeds import sync_from_fixtures

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_FEEDS = REPO_ROOT / "fixtures" / "feeds" / "demo"
MODEL_TOY = REPO_ROOT / "fixtures" / "evaluation" / "model-toy.json"
SNAPSHOT_ID = "snap-20261121T120000Z-01d6f6e9d9"
SNAPSHOT_CREATED_AT = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
FIXED_NOW = datetime(2026, 11, 22, 12, 30, tzinfo=timezone.utc)
BASELINE_POLICY_ID = "baseline-feed-only-v1"
MODEL_POLICY_ID = "baseline-feed-only-v1+model"
MODEL_ID = "synthetic-demo-logistic-1"


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _row(
    case_id: str,
    *,
    split: str,
    observation_time: datetime,
    label: str = "benign",
    snapshot_id: str = SNAPSHOT_ID,
    expected_verdict: str = "Unknown",
) -> dict[str, Any]:
    """One valid synthetic empirical row, reserved ``.test`` only."""

    decision_at = observation_time + timedelta(minutes=10)
    label_time = observation_time + timedelta(hours=6)
    return {
        "case_id": case_id,
        "url": f"https://{case_id}.test/pay",
        "label": label,
        "observation_time": _iso(observation_time),
        "label_time": _iso(label_time),
        "decision_at": _iso(decision_at),
        "provenance": "synthetic chronology fixture (reserved .test domain)",
        "reviewer": "reviewer-chronology-fixture",
        "campaign": f"campaign-{case_id}",
        "group": f"{case_id}.test",
        "split": split,
        "expected_verdict": expected_verdict,
        "snapshot_id": snapshot_id,
        "policy_id": BASELINE_POLICY_ID,
    }


def _write_manifest(
    tmp_path: Path, rows: list[dict[str, Any]], name: str = "manifest.jsonl"
) -> Path:
    path = tmp_path / name
    path.write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
        encoding="utf-8",
    )
    return path


# ---------------------------------------------------------------------------
# Sparse chronology: train < blind without validation rows
# ---------------------------------------------------------------------------


def test_sparse_reversed_train_blind_is_rejected(tmp_path: Path) -> None:
    path = _write_manifest(
        tmp_path,
        [
            _row(
                "sparse-train-late",
                split="train",
                observation_time=datetime(2026, 11, 22, 12, tzinfo=timezone.utc),
            ),
            _row(
                "sparse-blind-early",
                split="blind",
                observation_time=datetime(2026, 11, 21, 12, tzinfo=timezone.utc),
            ),
        ],
        "sparse-reversed.jsonl",
    )

    with pytest.raises(SplitChronologyError) as caught:
        load_empirical_manifest(path, require_reserved_test_domains=True)

    violations = caught.value.violations
    assert len(violations) == 1
    violation = violations[0]
    assert violation.earlier_split == "train"
    assert violation.later_split == "blind"
    assert violation.earlier_case_ids == ("sparse-train-late",)
    assert violation.later_case_ids == ("sparse-blind-early",)
    assert violation.earlier_max == datetime(
        2026, 11, 22, 12, tzinfo=timezone.utc
    )
    assert violation.later_min == datetime(
        2026, 11, 21, 12, tzinfo=timezone.utc
    )


def test_sparse_equal_train_blind_boundary_is_rejected(tmp_path: Path) -> None:
    boundary = datetime(2026, 11, 21, 12, tzinfo=timezone.utc)
    path = _write_manifest(
        tmp_path,
        [
            _row("sparse-train-equal", split="train", observation_time=boundary),
            _row("sparse-blind-equal", split="blind", observation_time=boundary),
        ],
        "sparse-equal.jsonl",
    )

    with pytest.raises(SplitChronologyError) as caught:
        load_empirical_manifest(path, require_reserved_test_domains=True)

    assert len(caught.value.violations) == 1
    violation = caught.value.violations[0]
    assert (violation.earlier_split, violation.later_split) == ("train", "blind")
    assert violation.earlier_max == violation.later_min == boundary


def test_sparse_ordered_train_blind_is_admitted(tmp_path: Path) -> None:
    path = _write_manifest(
        tmp_path,
        [
            _row(
                "sparse-train-early",
                split="train",
                observation_time=datetime(2026, 11, 21, 12, tzinfo=timezone.utc),
            ),
            _row(
                "sparse-blind-late",
                split="blind",
                observation_time=datetime(2026, 11, 22, 12, tzinfo=timezone.utc),
            ),
        ],
        "sparse-ordered.jsonl",
    )

    result = load_empirical_manifest(path, require_reserved_test_domains=True)

    assert result.admitted_count == 2
    assert result.excluded_count == 0
    assert result.collapsed_count == 0
    assert result.reconciles is True
    assert result.chronology_violations == ()
    assert [case.split for case in result.cases] == ["train", "blind"]


def test_fixture_loader_shares_the_sparse_chronology_rule(
    tmp_path: Path,
) -> None:
    path = _write_manifest(
        tmp_path,
        [
            _row(
                "fixture-sparse-train-late",
                split="train",
                observation_time=datetime(2026, 11, 22, 12, tzinfo=timezone.utc),
            ),
            _row(
                "fixture-sparse-blind-early",
                split="blind",
                observation_time=datetime(2026, 11, 21, 12, tzinfo=timezone.utc),
            ),
        ],
        "fixture-sparse-reversed.jsonl",
    )

    with pytest.raises(SplitChronologyError) as caught:
        load_manifest(
            path,
            overrides=ContextOverrides(
                snapshot_id=SNAPSHOT_ID,
                policy_id=BASELINE_POLICY_ID,
                as_of=datetime(2026, 11, 22, 23, 59, tzinfo=timezone.utc),
            ),
            require_reserved_test_domains=True,
        )

    violation = caught.value.violations[0]
    assert (violation.earlier_split, violation.later_split) == ("train", "blind")


def test_sparse_reversed_manifest_exits_2_from_empirical_cli(
    tmp_path: Path, capsys: Any
) -> None:
    path = _write_manifest(
        tmp_path,
        [
            _row(
                "cli-sparse-train-late",
                split="train",
                observation_time=datetime(2026, 11, 22, 12, tzinfo=timezone.utc),
            ),
            _row(
                "cli-sparse-blind-early",
                split="blind",
                observation_time=datetime(2026, 11, 21, 12, tzinfo=timezone.utc),
            ),
        ],
        "cli-sparse-reversed.jsonl",
    )
    report_path = tmp_path / "should-not-exist.json"

    code = evaluate_main(
        [
            "--manifest",
            str(path),
            "--state-dir",
            str(tmp_path / "state-not-used"),
            "--scorer",
            "empirical",
            "--report",
            str(report_path),
        ]
    )
    captured = capsys.readouterr()

    assert code == 2
    assert report_path.exists() is False
    assert "chronology_violation" in captured.err


# ---------------------------------------------------------------------------
# All three splits: strict ordering is retained
# ---------------------------------------------------------------------------


def test_all_splits_ordered_is_admitted(tmp_path: Path) -> None:
    path = _write_manifest(
        tmp_path,
        [
            _row(
                "all-train",
                split="train",
                observation_time=datetime(2026, 11, 20, 12, tzinfo=timezone.utc),
            ),
            _row(
                "all-validation",
                split="validation",
                observation_time=datetime(2026, 11, 21, 12, tzinfo=timezone.utc),
            ),
            _row(
                "all-blind",
                split="blind",
                observation_time=datetime(2026, 11, 22, 12, tzinfo=timezone.utc),
            ),
        ],
        "all-splits-ordered.jsonl",
    )

    result = load_empirical_manifest(path, require_reserved_test_domains=True)

    assert result.admitted_count == 3
    assert result.chronology_violations == ()
    assert [case.split for case in result.cases] == [
        "train",
        "validation",
        "blind",
    ]


def test_all_splits_equal_validation_blind_boundary_is_rejected(
    tmp_path: Path,
) -> None:
    boundary = datetime(2026, 11, 21, 12, tzinfo=timezone.utc)
    path = _write_manifest(
        tmp_path,
        [
            _row(
                "all-train-ok",
                split="train",
                observation_time=datetime(2026, 11, 20, 12, tzinfo=timezone.utc),
            ),
            _row("all-validation-equal", split="validation", observation_time=boundary),
            _row("all-blind-equal", split="blind", observation_time=boundary),
        ],
        "all-splits-equal.jsonl",
    )

    with pytest.raises(SplitChronologyError) as caught:
        load_empirical_manifest(path, require_reserved_test_domains=True)

    assert len(caught.value.violations) == 1
    violation = caught.value.violations[0]
    assert (violation.earlier_split, violation.later_split) == (
        "validation",
        "blind",
    )
    assert violation.earlier_max == violation.later_min == boundary


# ---------------------------------------------------------------------------
# Existing admission behavior stays intact
# ---------------------------------------------------------------------------


def test_canonical_alias_collapse_is_unaffected(tmp_path: Path) -> None:
    base = _row(
        "alias-canonical-a",
        split="train",
        observation_time=datetime(2026, 11, 21, 12, tzinfo=timezone.utc),
    )
    path = _write_manifest(
        tmp_path,
        [
            dict(
                base,
                url="https://Alias-Event.test/%E2%82%AC",
                group="alias-event.test",
            ),
            dict(
                base,
                case_id="alias-canonical-b",
                url="https://alias-event.test:443/€",
                group="alias-event.test",
            ),
        ],
        "alias-collapse.jsonl",
    )

    result = load_empirical_manifest(path, require_reserved_test_domains=True)

    assert result.original_row_count == 2
    assert result.admitted_count == 1
    assert result.collapsed_count == 1
    assert result.reconciles is True
    assert result.exact_duplicates[0].case_ids == (
        "alias-canonical-a",
        "alias-canonical-b",
    )


def test_cross_split_duplicate_is_still_a_named_error(tmp_path: Path) -> None:
    base = _row(
        "cross-split-train",
        split="train",
        observation_time=datetime(2026, 11, 21, 12, tzinfo=timezone.utc),
    )
    path = _write_manifest(
        tmp_path,
        [
            base,
            dict(base, case_id="cross-split-blind", split="blind"),
        ],
        "cross-split.jsonl",
    )

    with pytest.raises(CrossSplitDuplicateError) as caught:
        load_empirical_manifest(path, require_reserved_test_domains=True)

    assert caught.value.reason == "duplicate_event_across_splits"
    assert caught.value.duplicates[0].splits == ("train", "blind")


# ---------------------------------------------------------------------------
# Comparator scope and denominators
# ---------------------------------------------------------------------------


def _snapshot_identity() -> SnapshotIdentity:
    return SnapshotIdentity(
        snapshot_id=SNAPSHOT_ID,
        created_at=SNAPSHOT_CREATED_AT,
        synthetic=True,
        fixture_clock=None,
        checksum="a" * 64,
    )


def _policy_case(
    *,
    case_id: str,
    label: str,
    split: str,
    verdict: str,
    policy_id: str,
    model_id: str | None,
    decision_at: datetime,
    observation_time: datetime,
) -> PolicyCaseResult:
    return PolicyCaseResult(
        case_id=case_id,
        label=label,
        split=split,
        group=f"{case_id}.test",
        campaign=f"campaign-{case_id}",
        observation_time=observation_time,
        expected_verdict="Unknown",
        provider_verdict=verdict,
        detections=0,
        matched_scope=None,
        reason_codes=(),
        snapshot_id=SNAPSHOT_ID,
        policy_id=policy_id,
        model_id=model_id,
        decided_at=decision_at,
        source_check_times=(),
        label_time=observation_time.replace(hour=18, minute=0),
        label_after_decision=True,
        decision_policy_id=policy_id,
    )


def _run(
    cases: list[PolicyCaseResult], *, policy_id: str, model_id: str | None = None
) -> EmpiricalPolicyRun:
    after = sum(1 for case in cases if case.label_after_decision)
    return EmpiricalPolicyRun(
        cases=tuple(cases),
        snapshots=(_snapshot_identity(),),
        decision_policy_id=policy_id,
        policy_ids=(policy_id,),
        model_id=model_id,
        model_metadata=(
            None if model_id is None else {"model_id": model_id}
        ),
        low_threshold=None if model_id is None else 0.35,
        high_threshold=None if model_id is None else 0.65,
        evidence_mode=EMPIRICAL_RETROSPECTIVE,
        label_after_decision_count=after,
        label_not_after_decision_count=len(cases) - after,
    )


def _two_row_scope_report(tmp_path: Path):
    """Train benign + blind dangerous: deliberately different class mixes."""

    train_observation = datetime(2026, 11, 21, 12, 5, tzinfo=timezone.utc)
    blind_observation = datetime(2026, 11, 21, 12, 25, tzinfo=timezone.utc)
    manifest = _write_manifest(
        tmp_path,
        [
            _row(
                "scope-train-benign",
                split="train",
                observation_time=train_observation,
                label="benign",
            ),
            _row(
                "scope-blind-dangerous",
                split="blind",
                observation_time=blind_observation,
                label="dangerous",
            ),
        ],
        "scope-two-row.jsonl",
    )
    loaded = load_empirical_manifest(
        manifest, require_reserved_test_domains=True
    )

    train_case = next(
        case for case in loaded.cases if case.split == "train"
    )
    blind_case = next(
        case for case in loaded.cases if case.split == "blind"
    )
    candidate_run = _run(
        [
            _policy_case(
                case_id=train_case.case_id,
                label=train_case.label,
                split=train_case.split,
                verdict="Safe",
                policy_id=MODEL_POLICY_ID,
                model_id=MODEL_ID,
                decision_at=train_case.decision_at,
                observation_time=train_case.observation_time,
            ),
            _policy_case(
                case_id=blind_case.case_id,
                label=blind_case.label,
                split=blind_case.split,
                verdict="Malicious",
                policy_id=MODEL_POLICY_ID,
                model_id=MODEL_ID,
                decision_at=blind_case.decision_at,
                observation_time=blind_case.observation_time,
            ),
        ],
        policy_id=MODEL_POLICY_ID,
        model_id=MODEL_ID,
    )
    baseline_run = _run(
        [
            _policy_case(
                case_id=train_case.case_id,
                label=train_case.label,
                split=train_case.split,
                verdict="Unknown",
                policy_id=BASELINE_POLICY_ID,
                model_id=None,
                decision_at=train_case.decision_at,
                observation_time=train_case.observation_time,
            ),
            _policy_case(
                case_id=blind_case.case_id,
                label=blind_case.label,
                split=blind_case.split,
                verdict="Unknown",
                policy_id=BASELINE_POLICY_ID,
                model_id=None,
                decision_at=blind_case.decision_at,
                observation_time=blind_case.observation_time,
            ),
        ],
        policy_id=BASELINE_POLICY_ID,
    )
    report = build_empirical_report(
        loaded,
        candidate_run,
        baseline_run=baseline_run,
        state_dir=str(tmp_path / "state"),
        group_privacy="omitted",
        bootstrap_resamples=0,
        generated_at=FIXED_NOW,
    )
    return report, build_public_empirical_report(report)


def test_comparator_uses_the_same_primary_cases_and_denominators(
    tmp_path: Path,
) -> None:
    report, public_report = _two_row_scope_report(tmp_path)
    data = report.to_dict()
    public = public_report.to_dict()

    # Candidate and comparator both use the single blind case, not 1 vs 2.
    assert data["primary_scope"] == "blind"
    assert data["provider_metrics"]["scope"] == "blind"
    assert data["provider_metrics"]["total"] == 1
    assert data["baseline"]["primary_scope"] == "blind"
    assert data["baseline"]["case_count"] == 1
    assert data["baseline"]["provider_metrics"]["scope"] == "blind"
    assert data["baseline"]["provider_metrics"]["total"] == 1

    # All-admitted statistics stay available but are explicitly separate.
    assert data["provider_metrics_by_split"]["all_admitted"]["total"] == 2
    assert data["baseline"]["all_admitted_provider_metrics"]["scope"] == (
        "all_admitted"
    )
    assert data["baseline"]["all_admitted_provider_metrics"]["total"] == 2
    assert data["baseline"]["provider_verdict_counts_scope"] == "all_admitted"
    assert sum(data["baseline"]["provider_verdict_counts"].values()) == 2

    candidate_gates = {gate["gate"]: gate for gate in data["gates"]}
    baseline_gates = {
        gate["gate"]: gate for gate in data["baseline"]["gates"]
    }
    assert set(candidate_gates) == set(baseline_gates)
    for name in candidate_gates:
        assert candidate_gates[name]["scope"] == "blind"
        assert baseline_gates[name]["scope"] == "blind"
        assert (
            candidate_gates[name]["denominator"]
            == baseline_gates[name]["denominator"]
        )

    # The blind case is dangerous, so the benign denominator is empty and the
    # dangerous denominator is one.  The old comparator used the train benign
    # row too and reported a benign denominator of one.
    assert candidate_gates["benign_false_hold"]["denominator"] == 0
    assert baseline_gates["benign_false_hold"]["denominator"] == 0
    assert candidate_gates["dangerous_pass"]["denominator"] == 1
    assert baseline_gates["dangerous_pass"]["denominator"] == 1
    assert candidate_gates["dangerous_pass"]["numerator"] == 0
    assert baseline_gates["dangerous_pass"]["numerator"] == 0
    assert (
        candidate_gates["dangerous_conclusive_coverage"]["numerator"],
        candidate_gates["dangerous_conclusive_coverage"]["denominator"],
    ) == (1, 1)
    assert (
        baseline_gates["dangerous_conclusive_coverage"]["numerator"],
        baseline_gates["dangerous_conclusive_coverage"]["denominator"],
    ) == (0, 1)

    # The public aggregate preserves the same scope and denominators.
    assert public["primary_scope"] == "blind"
    assert public["provider_metrics"]["scope"] == "blind"
    assert public["provider_metrics"]["total"] == 1
    assert public["baseline"]["primary_scope"] == "blind"
    assert public["baseline"]["case_count"] == 1
    assert public["baseline"]["provider_metrics"]["scope"] == "blind"
    assert public["baseline"]["provider_metrics"]["total"] == 1
    assert (
        public["baseline"]["all_admitted_provider_metrics"]["total"] == 2
    )
    public_candidate_gates = {
        gate["gate"]: gate for gate in public["gates"]
    }
    public_baseline_gates = {
        gate["gate"]: gate for gate in public["baseline"]["gates"]
    }
    for name in public_candidate_gates:
        assert public_candidate_gates[name]["denominator"] == (
            public_baseline_gates[name]["denominator"]
        )
        assert public_candidate_gates[name]["scope"] == "blind"
        assert public_baseline_gates[name]["scope"] == "blind"

    serialized = json.dumps(public)
    assert "https://" not in serialized
    assert "scope-train-benign.test" not in serialized
    assert "scope-blind-dangerous.test" not in serialized


def test_two_row_cli_model_comparison_uses_one_blind_case(
    tmp_path: Path,
) -> None:
    """Reproduce card O's two-row model run through the public CLI."""

    state_dir = tmp_path / "state"
    sync_from_fixtures(DEMO_FEEDS, state_dir)
    manifest = _write_manifest(
        tmp_path,
        [
            _row(
                "cli-train-benign",
                split="train",
                observation_time=datetime(
                    2026, 11, 21, 12, 5, tzinfo=timezone.utc
                ),
                label="benign",
            ),
            _row(
                "cli-blind-dangerous",
                split="blind",
                observation_time=datetime(
                    2026, 11, 21, 12, 25, tzinfo=timezone.utc
                ),
                label="dangerous",
            ),
        ],
        "cli-two-row.jsonl",
    )
    report_path = tmp_path / "public-report.json"

    code = evaluate_main(
        [
            "--manifest",
            str(manifest),
            "--state-dir",
            str(state_dir),
            "--scorer",
            "empirical",
            "--model-artifact",
            str(MODEL_TOY),
            "--low-threshold",
            "0.35",
            "--high-threshold",
            "0.65",
            "--group-privacy",
            "omitted",
            "--bootstrap",
            "0",
            "--report",
            str(report_path),
        ]
    )
    public_text = report_path.read_text(encoding="utf-8")
    public = json.loads(public_text)

    assert code == 0
    assert public["primary_scope"] == "blind"
    assert public["provider_metrics"]["scope"] == "blind"
    assert public["provider_metrics"]["total"] == 1
    assert public["baseline"]["primary_scope"] == "blind"
    assert public["baseline"]["case_count"] == 1
    assert public["baseline"]["provider_metrics"]["scope"] == "blind"
    assert public["baseline"]["provider_metrics"]["total"] == 1
    assert public["baseline"]["all_admitted_provider_metrics"]["total"] == 2

    candidate_gates = {gate["gate"]: gate for gate in public["gates"]}
    baseline_gates = {
        gate["gate"]: gate for gate in public["baseline"]["gates"]
    }
    for name in candidate_gates:
        assert candidate_gates[name]["scope"] == "blind"
        assert baseline_gates[name]["scope"] == "blind"
        assert (
            candidate_gates[name]["denominator"]
            == baseline_gates[name]["denominator"]
        )

    assert "https://" not in public_text
    assert "cli-train-benign.test" not in public_text
    assert "cli-blind-dangerous.test" not in public_text
