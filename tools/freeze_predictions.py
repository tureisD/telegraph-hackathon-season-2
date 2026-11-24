"""Freeze, verify and compare label-free prediction artifacts.

Subcommands
-----------
``freeze``
    Read a label-free manifest with ``case_id``, ``url``, ``decision_at``,
    ``snapshot_id`` and ``policy_id`` per row.  Open every pinned generation by
    id, call the production ``parse_url`` and ``policy.decide`` path and write a
    versioned, checksum-sealed JSON artifact.  Operational mode requires
    ``synthetic=false`` snapshots.  Local and test work must pass
    ``--allow-synthetic-fixture``; that artifact is permanently marked
    fixture-only.

``verify``
    Recompute the artifact checksum and validate its schema, finite fields,
    snapshot identities and evidence mode.  A missing, corrupt or tampered file
    is rejected before any comparison.

``compare``
    Pair a candidate artifact with a feed-only baseline artifact on exactly the
    same case IDs.  Report counts, verdict and buyer-action transitions,
    abstentions and matched IDs.  Preserve the primary-scope rule from
    :mod:`evaluation.report`: ``blind`` when any blind case exists, otherwise
    ``all_admitted``.  There are no labels, so no quality claim is produced.

Exit status
-----------
``0``  the command completed.
``2``  invalid input, an unknown pinned snapshot, a synthetic snapshot in an
       operational freeze, a failed artifact checksum/schema check, or a
       mismatched comparison roster.
``1``  an output write failure.

Public terminal output never includes a raw URL, a case ID, a file path or raw
exception text.  The explicit ``--out`` files contain opaque case IDs but no
URL, label, reviewer or provenance field.  No command uses the network.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Sequence

from evaluation import EvaluationError
from evaluation.freeze import (
    DECISION_MODES,
    FreezeComparison,
    FreezeError,
    FrozenArtifact,
    compare_frozen_artifacts,
    freeze_predictions,
    load_frozen_artifact,
)
from evaluation.output import (
    OutputLayoutError,
    publish_outputs_atomically,
    validate_output_layout,
)

EXIT_COMPLETED = 0
EXIT_OUTPUT_FAILURE = 1
EXIT_INVALID_INPUT = 2

_CATEGORY_RE = re.compile(r"^[a-z0-9_]{1,64}$")

_EXAMPLES = """\
examples:
  # Local/test operation on a synthetic fixture generation (fixture-only).
  python -m tools.freeze_predictions freeze \\
      --manifest C:\\private-evaluation\\freeze-manifest.jsonl \\
      --state-dir .local\\empirical --allow-synthetic-fixture \\
      --out C:\\private-evaluation\\candidate-freeze.json

  # Operational freeze: every pinned snapshot must be synthetic=false.
  python -m tools.freeze_predictions freeze \\
      --manifest C:\\private-evaluation\\freeze-manifest.jsonl \\
      --state-dir C:\\provider-state \\
      --out C:\\private-evaluation\\candidate-freeze.json

  # Historical replay: decision_at is reconstructed from a pinned generation
  # that existed at that time. The artifact records decision_mode explicitly.
  python -m tools.freeze_predictions freeze \\
      --manifest C:\\private-evaluation\\freeze-manifest.jsonl \\
      --state-dir C:\\provider-state \\
      --decision-mode historical_replay \\
      --generated-at 2026-11-24T00:41:00Z \\
      --out C:\\private-evaluation\\historical-replay-freeze.json

  # A model-enabled candidate appends the +model suffix to the manifest policy.
  python -m tools.freeze_predictions freeze \\
      --manifest C:\\private-evaluation\\freeze-manifest.jsonl \\
      --state-dir .local\\empirical --allow-synthetic-fixture \\
      --model-artifact fixtures\\evaluation\\model-toy.json \\
      --low-threshold 0.35 --high-threshold 0.65 \\
      --out C:\\private-evaluation\\candidate-freeze.json

  python -m tools.freeze_predictions verify \\
      --artifact C:\\private-evaluation\\candidate-freeze.json

  # Hand the verified artifact to blind intake. The custodian records its
  # SHA-256 as freeze_sha256 in the label-custody/1 attestation.
  python -m tools.label_intake \\
      --labels C:\\private-evaluation\\labels.jsonl \\
      --decisions C:\\private-evaluation\\candidate-freeze.json \\
      --custody C:\\private-evaluation\\custody.json \\
      --scope blind \\
      --public-report C:\\private-evaluation\\public-report.json

  # The baseline manifest uses the same case IDs, decision instants and
  # snapshot ids, with policy_id baseline-feed-only-v1 and no model artifact.
  python -m tools.freeze_predictions compare \\
      --candidate C:\\private-evaluation\\candidate-freeze.json \\
      --baseline C:\\private-evaluation\\baseline-freeze.json \\
      --out C:\\private-evaluation\\paired-comparison.json

exit status:
  0  command completed
  2  invalid input, rejected artifact/checksum, unknown snapshot, synthetic
     snapshot in operational mode, or mismatched comparison case set
  1  output write failure
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tools.freeze_predictions",
        description=(
            "Freeze label-free predictions against pinned snapshots, verify the "
            "artifact checksum, and compare a candidate with the feed-only "
            "baseline on exactly the same cases."
        ),
        epilog=_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    freeze = subparsers.add_parser(
        "freeze",
        help="score a label-free manifest and write a frozen prediction artifact",
        description=(
            "Score each manifest row at its own decision_at against its pinned "
            "snapshot_id. Operational mode requires synthetic=false snapshots; "
            "--allow-synthetic-fixture is the explicit fixture-only path."
        ),
    )
    freeze.add_argument(
        "--manifest",
        required=True,
        help="label-free JSONL manifest (case_id, url, decision_at, snapshot_id, policy_id)",
    )
    freeze.add_argument(
        "--state-dir",
        required=True,
        help="provider state directory containing immutable snapshot generations",
    )
    freeze.add_argument(
        "--out",
        required=True,
        help="destination for the versioned frozen prediction JSON artifact",
    )
    freeze.add_argument(
        "--allow-synthetic-fixture",
        action="store_true",
        help=(
            "explicit local/test mode: permits synthetic snapshots and labels the "
            "artifact synthetic_fixture/fixture_only; without this flag every "
            "opened snapshot must be synthetic=false"
        ),
    )
    freeze.add_argument(
        "--model-artifact",
        default=None,
        help="optional local model artifact; the frozen policy id gains a +model suffix",
    )
    freeze.add_argument(
        "--low-threshold",
        type=float,
        default=None,
        help="frozen lower model threshold (requires --model-artifact)",
    )
    freeze.add_argument(
        "--high-threshold",
        type=float,
        default=None,
        help="frozen upper model threshold (requires --model-artifact)",
    )
    freeze.add_argument(
        "--generated-at",
        default=None,
        help="optional UTC freeze time for reproducible artifacts (Z or +00:00)",
    )
    freeze.add_argument(
        "--decision-mode",
        choices=DECISION_MODES,
        default="prospective",
        help=(
            "prospective (default) or historical_replay for a reconstructed "
            "decision instant backed by a pinned snapshot that existed then"
        ),
    )

    verify = subparsers.add_parser(
        "verify",
        help="verify one frozen prediction artifact's schema and checksum",
        description=(
            "Reject a missing, corrupt, non-finite or tampered artifact before "
            "it can be used for comparison."
        ),
    )
    verify.add_argument(
        "--artifact",
        required=True,
        help="frozen prediction JSON artifact to verify",
    )

    compare = subparsers.add_parser(
        "compare",
        help="compare a candidate freeze with a feed-only baseline on the same cases",
        description=(
            "Require exact case-set, decision-instant, snapshot and split "
            "agreement. The baseline must be baseline-feed-only-v1 with no "
            "model. No labels or quality claim are involved."
        ),
    )
    compare.add_argument(
        "--candidate",
        required=True,
        help="candidate frozen prediction artifact",
    )
    compare.add_argument(
        "--baseline",
        required=True,
        help="feed-only baseline frozen prediction artifact (model disabled)",
    )
    compare.add_argument(
        "--out",
        default=None,
        help="optional destination for the versioned comparison JSON",
    )
    return parser


def _error_category(exc: BaseException) -> str:
    reason = None
    if isinstance(exc, FreezeError):
        reason = exc.reason
    elif isinstance(exc, EvaluationError):
        reason = getattr(exc, "reason", None)
    elif isinstance(exc, OSError):
        reason = "input_unavailable"
    if isinstance(reason, str) and _CATEGORY_RE.fullmatch(reason):
        return reason
    return "invalid_input"


def _reject(operation: str, exc: BaseException, *, suffix: str) -> int:
    category = _error_category(exc)
    print(
        f"error: {operation} rejected (category: {category}); {suffix}",
        file=sys.stderr,
    )
    return EXIT_INVALID_INPUT


def _counts_line(label: str, counts: dict[str, int]) -> str:
    return label + ": " + ", ".join(
        f"{name} {counts.get(name, 0)}" for name in counts
    )


def _format_summary(artifact: FrozenArtifact) -> list[str]:
    lines = [
        f"schema: {artifact.schema_version}",
        f"decision mode: {artifact.decision_mode}",
        (
            f"evidence: {artifact.evidence_mode}"
            + (" (fixture-only; labels: none; quality claim: none)"
               if artifact.fixture_only
               else " (labels: none; quality claim: none)")
        ),
        f"cases: {len(artifact.cases)}",
        f"policy: {artifact.policy_id} (model: {artifact.model_id or 'none'})",
        _counts_line("verdicts", artifact.verdict_counts),
        f"artifact checksum: {artifact.artifact_checksum}",
    ]
    return lines


def _run_freeze(args: argparse.Namespace) -> int:
    outputs = [("--out", Path(args.out))]
    protected_files = [("--manifest", Path(args.manifest))]
    if args.model_artifact is not None:
        protected_files.append(("--model-artifact", Path(args.model_artifact)))
    try:
        validate_output_layout(
            outputs=outputs,
            protected_files=protected_files,
            protected_directories=[("--state-dir", Path(args.state_dir))],
        )
    except OutputLayoutError as exc:
        print(
            "error: prediction freeze rejected "
            f"(category: {exc.reason}); no artifact was written",
            file=sys.stderr,
        )
        return EXIT_INVALID_INPUT

    try:
        artifact = freeze_predictions(
            args.manifest,
            state_dir=args.state_dir,
            mode="fixture" if args.allow_synthetic_fixture else "operational",
            model_artifact=args.model_artifact,
            low_threshold=args.low_threshold,
            high_threshold=args.high_threshold,
            generated_at=args.generated_at,
            decision_mode=args.decision_mode,
        )
    except (FreezeError, EvaluationError, OSError) as exc:
        return _reject(
            "prediction freeze",
            exc,
            suffix="no artifact was written",
        )

    try:
        publish_outputs_atomically([(Path(args.out), artifact.to_json())])
    except OSError:
        print(
            "error: could not publish the frozen prediction artifact "
            "(category: output_write_failed); this run is not complete",
            file=sys.stderr,
        )
        return EXIT_OUTPUT_FAILURE

    print("frozen predictions written (path withheld from terminal output)")
    for line in _format_summary(artifact):
        print(line)
    return EXIT_COMPLETED


def _run_verify(args: argparse.Namespace) -> int:
    try:
        artifact = load_frozen_artifact(args.artifact)
    except (FreezeError, EvaluationError, OSError) as exc:
        return _reject(
            "artifact verification",
            exc,
            suffix="the artifact must not be used",
        )
    print("frozen prediction artifact verified")
    for line in _format_summary(artifact):
        print(line)
    print("labels: none")
    return EXIT_COMPLETED


def _format_comparison(comparison: FreezeComparison) -> list[str]:
    primary = comparison.primary
    candidate_counts = primary["verdict_counts"]["candidate"]
    baseline_counts = primary["verdict_counts"]["baseline"]
    candidate_actions = primary["buyer_action_counts"]["candidate"]
    baseline_actions = primary["buyer_action_counts"]["baseline"]
    lines = [
        "frozen prediction comparison (labels: none; quality claim: none)",
        f"scope: {comparison.primary_scope}",
        f"cases: {comparison.case_count} (matched: {len(comparison.matched_case_ids)})",
        f"candidate: {comparison.candidate_policy_id} (artifact checksum verified)",
        f"baseline: {comparison.baseline_policy_id} (feed-only; artifact checksum verified)",
        _counts_line("primary verdicts (candidate)", candidate_counts),
        _counts_line("primary verdicts (baseline)", baseline_counts),
    ]
    transitions = primary["verdict_transitions"]
    if transitions:
        for transition in transitions:
            lines.append(
                "  primary verdict transition "
                f"{transition['from_verdict']} -> {transition['to_verdict']}: "
                f"{transition['count']}"
            )
    else:
        lines.append("  primary verdict transitions: none")
    lines.extend(
        [
            (
                "primary abstentions (Unknown): "
                f"candidate {primary['abstentions']['candidate']}; "
                f"baseline {primary['abstentions']['baseline']}"
            ),
            _counts_line("primary buyer-action projection (candidate)", candidate_actions),
            _counts_line("primary buyer-action projection (baseline)", baseline_actions),
            f"decision mode: {comparison.decision_mode}",
            (
                f"evidence: {comparison.evidence_mode}"
                + (" (fixture-only; no quality claim)"
                   if comparison.fixture_only
                   else " (no quality claim)")
            ),
        ]
    )
    if comparison.primary_scope != "all_admitted":
        lines.append(
            "all-admitted statistics are reported separately in the comparison JSON"
        )
    return lines


def _run_compare(args: argparse.Namespace) -> int:
    if args.out is not None:
        try:
            validate_output_layout(
                outputs=[("--out", Path(args.out))],
                protected_files=[
                    ("--candidate", Path(args.candidate)),
                    ("--baseline", Path(args.baseline)),
                ],
            )
        except OutputLayoutError as exc:
            print(
                "error: prediction comparison rejected "
                f"(category: {exc.reason}); no comparison was produced",
                file=sys.stderr,
            )
            return EXIT_INVALID_INPUT

    try:
        candidate = load_frozen_artifact(args.candidate)
        baseline = load_frozen_artifact(args.baseline)
        comparison = compare_frozen_artifacts(candidate, baseline)
    except (FreezeError, EvaluationError, OSError) as exc:
        return _reject(
            "prediction comparison",
            exc,
            suffix="no comparison was produced",
        )
    if args.out is not None:
        try:
            publish_outputs_atomically(
                [(Path(args.out), comparison.to_json())]
            )
        except OSError:
            print(
                "error: could not publish the frozen comparison "
                "(category: output_write_failed); this run is not complete",
                file=sys.stderr,
            )
            return EXIT_OUTPUT_FAILURE
        print("comparison written (path withheld from terminal output)")

    for line in _format_comparison(comparison):
        print(line)
    return EXIT_COMPLETED


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "freeze":
        if (args.low_threshold is None) != (args.high_threshold is None):
            print(
                "error: prediction freeze rejected "
                "(category: threshold_pair_required); no artifact was written",
                file=sys.stderr,
            )
            return EXIT_INVALID_INPUT
        if args.model_artifact is None and args.low_threshold is not None:
            print(
                "error: prediction freeze rejected "
                "(category: thresholds_without_model); no artifact was written",
                file=sys.stderr,
            )
            return EXIT_INVALID_INPUT
        return _run_freeze(args)
    if args.command == "verify":
        return _run_verify(args)
    if args.command == "compare":
        return _run_compare(args)
    parser.error("a subcommand is required")


if __name__ == "__main__":
    raise SystemExit(main())
