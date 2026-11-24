"""Score an evaluation manifest and write a JSON quality report.

Three modes share validated manifest loading and the production decision path:

``--scorer fixture`` (default)
    The W05 stage-1 *fixture* command.  It applies the buyer-facing decision
    mapping to the manifest's ``expected_verdict`` field, computes counts,
    rates, Wilson intervals and the W05 gates, and writes a JSON report.  It
    does not open a feed snapshot, call a model or use the network.  Its
    evidence mode remains ``synthetic_fixture``.

``--scorer policy``
    A **synthetic regression** run.  It scores every admitted case with the
    production functions ``threat_provider.urls.parse_url``,
    ``GenerationStore.open_snapshot`` (current pointer) and
    ``threat_provider.policy.decide`` at one run-wide ``as_of``.
    ``expected_verdict`` stays a frozen regression oracle; the report's
    metrics come from the actual ``provider_verdict``.  This is not empirical
    or blind evidence.

``--scorer empirical``
    A frozen-decision run.  Every manifest row must carry ``decision_at`` and
    ``snapshot_id`` (optionally ``decision_policy_id``).  Each case is scored
    against its pinned generation opened by id at that case's own decision
    instant; the current pointer is never used.  Labels may arrive after the
    decision and are recorded, never passed into ``policy.decide``.  Snapshot
    origin is reported as ``synthetic``, ``operational`` or ``mixed`` from the
    generations actually opened; a mixed run is never called operational.

    ``--report`` receives an allowlisted **public aggregate** with counts,
    denominators, uncertainty, version identities and origin only.  Case IDs,
    row identifiers, filenames, free-text provenance, group keys and URL
    fragments are excluded from that file and from the terminal summary.
    Detailed row diagnostics are written only when ``--diagnostics-out`` is
    supplied, and that file is reviewer-controlled.  An optional local model
    artifact runs the same frozen cases with the model enabled and includes the
    baseline summary.  An optional ``--sampling-frame`` adds the aggregate
    target/labeled/unlabeled/shortfall/strata summary; it contains counts only
    and never makes a quality claim.

Exit status
-----------
``0``
    The command completed.  **Quality-gate failures still exit 0**; they are
    findings, not command errors.
``2``
    Invalid arguments, an unreadable file, a broken manifest (schema errors
    that leave no admissible rows, duplicate case IDs, conflicting labels,
    split leakage, chronological ordering violations, missing/inconsistent run
    context), a missing/mismatched snapshot, an unusable model artifact, or a
    destination that aliases another output, the manifest, the model artifact
    or the protected state directory.  A rejected layout writes nothing.
``1``
    An unexpected failure, such as a staging or atomic-replacement failure.
    Outputs are staged as unique temporary siblings and are replaced only when
    complete; a failed publication is never reported as success.

Documented toy command (unchanged)::

    python -m tools.evaluate --manifest fixtures/evaluation/toy.jsonl \\
        --state-dir .local/demo --report .local/toy-report.json

Policy-backed synthetic regression command::

    python -m tools.evaluate --manifest fixtures/evaluation/demo-policy.jsonl \\
        --state-dir .local/demo --scorer policy \\
        --as-of 2026-11-21T12:00:00Z --report .local/demo-policy-report.json

Empirical command (public summary plus optional private diagnostics)::

    python -m tools.evaluate --manifest fixtures/evaluation/empirical.jsonl \\
        --state-dir .local/empirical --scorer empirical \\
        --report .local/empirical-public-report.json \\
        --diagnostics-out .local/empirical-private-diagnostics.json

Do not relabel fixture, synthetic-regression or synthetic empirical output as
independent real evidence.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Sequence

from evaluation import EvaluationError
from evaluation.dataset import (
    EXACT_DUPLICATE_POLICIES,
    ContextOverrides,
    load_empirical_manifest,
    load_manifest,
)
from evaluation.report import (
    EMPIRICAL_RETROSPECTIVE,
    PROSPECTIVE_SHADOW,
    build_empirical_report,
    build_policy_report,
    build_public_empirical_report,
    build_report,
    format_policy_summary,
    format_public_empirical_summary,
    format_summary,
)
from evaluation.output import (
    OutputLayoutError,
    publish_outputs_atomically,
    validate_output_layout,
)
from evaluation.sampling import load_sampling_frame
from evaluation.scorer import PolicyScoringError, compare_runs, run_empirical, run_policy
from threat_provider.model import (
    LinearModelScorer,
    ModelArtifactError,
    load_model_artifact,
)
from threat_provider.policy import Policy

EXIT_COMPLETED = 0
EXIT_INVALID_INPUT = 2

_EXAMPLES = """\
examples:
  python -m tools.evaluate --manifest fixtures/evaluation/toy.jsonl \\
      --state-dir .local/demo --report .local/toy-report.json
  python -m tools.evaluate --manifest fixtures/evaluation/demo-policy.jsonl \\
      --state-dir .local/demo --scorer policy \\
      --as-of 2026-11-21T12:00:00Z --report .local/demo-policy-report.json
  python -m tools.evaluate --manifest fixtures/evaluation/demo-policy.jsonl \\
      --state-dir .local/demo --scorer policy \\
      --model-artifact fixtures/evaluation/model-toy.json \\
      --low-threshold 0.35 --high-threshold 0.65 \\
      --as-of 2026-11-21T12:00:00Z \\
      --report .local/demo-policy-model-report.json
  python -m tools.evaluate --manifest fixtures/evaluation/empirical.jsonl \\
      --state-dir .local/empirical --scorer empirical \\
      --evidence-mode retrospective --group-privacy plain \\
      --sampling-frame fixtures/evaluation/sampling-frame.json \\
      --report .local/empirical-public-report.json \\
      --diagnostics-out .local/empirical-private-diagnostics.json

  The empirical --report is a shareable aggregate.  --diagnostics-out is
  reviewer-controlled and contains case IDs, row identifiers and free text.
  --sampling-frame is an optional counts-only aggregate with target shortfall;
  it contains no candidate URL, campaign, group or case identifier.

exit status:
  0  command completed (gate failures do not change the exit status)
  2  invalid arguments, unreadable file, broken manifest, conflicting labels,
     missing/mismatched snapshot or unusable model artifact
  1  unexpected failure such as an unwritable report path
"""


def _empirical_error_category(exc: BaseException) -> str:
    """Return a fixed, non-echoing category for a rejected empirical run.

    Exception messages from the loader and scorer can contain case IDs,
    filenames, free-text labels and URL fragments.  The public terminal must
    not echo them; the category is selected from stable fields or the class
    name and is validated against a small safe alphabet.
    """

    if isinstance(exc, PolicyScoringError):
        reason = exc.reason
    else:
        reason = getattr(exc, "reason", None)
    if isinstance(reason, str) and re.fullmatch(r"[a-z0-9_]{1,64}", reason):
        return reason
    if isinstance(exc, OSError):
        return "input_unavailable"
    name = type(exc).__name__
    mapping = {
        "DuplicateCaseIDError": "duplicate_case_id",
        "ExactDuplicateError": "exact_duplicate_rows",
        "ConflictingLabelError": "conflicting_labels",
        "NoAdmissibleCasesError": "no_admissible_cases",
        "ContextConsistencyError": "inconsistent_context",
        "ModelArtifactError": "model_artifact_error",
        "SamplingFrameError": "sampling_frame_invalid",
        "SplitChronologyError": "chronology_violation",
        "SplitLeakageError": "split_leakage",
        "ValueError": "invalid_value",
        "TypeError": "invalid_value",
    }
    return mapping.get(name, "evaluation_error")


def _empirical_error_line(exc: BaseException) -> str:
    return (
        "error: empirical evaluation rejected "
        f"(category: {_empirical_error_category(exc)}); case-level details are "
        "withheld from public output"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tools.evaluate",
        description=(
            "Score a JSONL evaluation manifest. The default fixture scorer "
            "uses expected_verdict and performs no snapshot or network work. "
            "The policy scorer is a synthetic regression run against the "
            "current generation. The empirical scorer uses a per-case "
            "decision_at and pinned snapshot_id."
        ),
        epilog=_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--manifest",
        required=True,
        help="path to the JSONL manifest to validate and score",
    )
    parser.add_argument(
        "--scorer",
        choices=("fixture", "policy", "empirical"),
        default="fixture",
        help=(
            "fixture uses the manifest's expected_verdict; policy is a synthetic "
            "regression against the current generation; empirical uses per-case "
            "decision_at and snapshot_id (default: fixture)"
        ),
    )
    parser.add_argument(
        "--state-dir",
        default=None,
        help=(
            "operational state directory; required by --scorer policy/empirical "
            "and recorded only (not read) by the fixture scorer"
        ),
    )
    parser.add_argument(
        "--evidence-mode",
        choices=("retrospective", "prospective_shadow"),
        default="retrospective",
        help=(
            "empirical evidence label; prospective_shadow requires every "
            "label_time to be after its decision_at (default: retrospective)"
        ),
    )
    parser.add_argument(
        "--group-privacy",
        choices=("plain", "hashed", "omitted"),
        default="plain",
        help=(
            "empirical report group/campaign keys: plain (reserved .test only), "
            "hashed or omitted (default: plain)"
        ),
    )
    parser.add_argument(
        "--model-artifact",
        default=None,
        help=(
            "local JSON logistic artifact for --scorer policy; requires both "
            "thresholds and never fetches anything"
        ),
    )
    parser.add_argument(
        "--low-threshold",
        type=float,
        default=None,
        help="frozen lower model threshold for --scorer policy (0 <= low < high)",
    )
    parser.add_argument(
        "--high-threshold",
        type=float,
        default=None,
        help="frozen upper model threshold for --scorer policy (low < high <= 1)",
    )
    parser.add_argument(
        "--report",
        required=True,
        help=(
            "destination path for the JSON report (parent directories are "
            "created); must not alias the diagnostics file or any input"
        ),
    )
    parser.add_argument(
        "--diagnostics-out",
        default=None,
        help=(
            "empirical mode only: reviewer-controlled detailed diagnostics "
            "containing case IDs, row identifiers and free-text provenance. "
            "Never share this file; the public --report omits those fields"
        ),
    )
    parser.add_argument(
        "--sampling-frame",
        default=None,
        help=(
            "empirical mode only: aggregate evaluation-sampling-frame/1 JSON "
            "with target, labeled, unlabeled and stratum counts. Adds a "
            "counts-only shortfall summary to the public report; no locators"
        ),
    )
    parser.add_argument(
        "--format",
        choices=("json",),
        default="json",
        help="report format (only json in this stage)",
    )
    parser.add_argument(
        "--bootstrap",
        type=int,
        default=1_000,
        help="group-cluster bootstrap resamples; 0 disables it (default: 1000)",
    )
    parser.add_argument(
        "--bootstrap-seed",
        type=int,
        default=20_261_121,
        help="deterministic seed for the group bootstrap (default: 20261121)",
    )
    parser.add_argument(
        "--max-examples",
        type=int,
        default=50,
        help="maximum case IDs listed per error example category (default: 50)",
    )
    parser.add_argument(
        "--exact-duplicates",
        choices=EXACT_DUPLICATE_POLICIES,
        default="collapse",
        help=(
            "collapse exact (url, label, observation_time) duplicates by keeping "
            "the first row, keep them all, or fail (default: collapse)"
        ),
    )
    parser.add_argument(
        "--snapshot-id",
        default=None,
        help="CLI override for the pinned snapshot id",
    )
    parser.add_argument(
        "--policy-id",
        default=None,
        help="CLI override for the pinned policy id",
    )
    parser.add_argument(
        "--as-of",
        default=None,
        help="CLI override for the UTC decision instant (Z or +00:00)",
    )
    parser.add_argument(
        "--allow-leakage",
        action="store_true",
        help=(
            "score a manifest that reuses a group or campaign across splits; "
            "the leakage is still reported (default: reject)"
        ),
    )
    parser.add_argument(
        "--allow-non-test-urls",
        action="store_true",
        help=(
            "permit non-.test URLs (for the later restricted manifest); the "
            "default enforces the reserved-domain rule for toy fixtures"
        ),
    )
    parser.add_argument(
        "--include-example-urls",
        action="store_true",
        help=(
            "include full example URLs in the report; only safe for "
            "reserved-domain synthetic fixtures"
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.bootstrap < 0:
        parser.error("--bootstrap must be >= 0")
    if args.max_examples < 0:
        parser.error("--max-examples must be >= 0")

    model_flags = (
        args.model_artifact is not None
        or args.low_threshold is not None
        or args.high_threshold is not None
    )
    if args.scorer == "fixture":
        if model_flags:
            parser.error(
                "--model-artifact/--low-threshold/--high-threshold require "
                "--scorer policy or empirical"
            )
        if args.evidence_mode != "retrospective":
            parser.error("--evidence-mode requires --scorer empirical")
        if args.group_privacy != "plain":
            parser.error("--group-privacy requires --scorer empirical")
    else:
        if args.state_dir is None:
            parser.error(f"--state-dir is required with --scorer {args.scorer}")
        if (args.low_threshold is None) != (args.high_threshold is None):
            parser.error(
                "--low-threshold and --high-threshold must be supplied together"
            )
        if args.model_artifact is not None and args.low_threshold is None:
            parser.error(
                "--model-artifact requires --low-threshold and --high-threshold"
            )
        if args.model_artifact is None and args.low_threshold is not None:
            parser.error(
                "--low-threshold/--high-threshold require --model-artifact"
            )
        if args.scorer == "policy":
            if args.evidence_mode != "retrospective":
                parser.error("--evidence-mode requires --scorer empirical")
            if args.group_privacy != "plain":
                parser.error("--group-privacy requires --scorer empirical")
        else:
            if args.as_of is not None:
                parser.error(
                    "--as-of is not used in empirical mode; every row pins "
                    "its own decision_at"
                )
            if args.snapshot_id is not None:
                parser.error(
                    "--snapshot-id is not used in empirical mode; every row "
                    "pins its own snapshot_id"
                )
            if args.include_example_urls:
                parser.error("--include-example-urls is not allowed in empirical mode")

    if args.diagnostics_out is not None and args.scorer != "empirical":
        parser.error("--diagnostics-out is only supported with --scorer empirical")
    if args.sampling_frame is not None and args.scorer != "empirical":
        parser.error("--sampling-frame is only supported with --scorer empirical")

    # Validate every destination against every other destination, the manifest,
    # the optional model artifact and the state directory before any writer,
    # parent-directory creation or truncation.  Resolved paths plus samefile
    # catch lexical aliases, hardlinks and symlinks.
    output_destinations: list[tuple[str, Path]] = [
        ("--report", Path(args.report))
    ]
    if args.diagnostics_out is not None:
        output_destinations.append(
            ("--diagnostics-out", Path(args.diagnostics_out))
        )
    protected_files: list[tuple[str, Path]] = [
        ("--manifest", Path(args.manifest))
    ]
    if args.model_artifact is not None:
        protected_files.append(
            ("--model-artifact", Path(args.model_artifact))
        )
    if args.sampling_frame is not None:
        protected_files.append(
            ("--sampling-frame", Path(args.sampling_frame))
        )
    protected_directories: list[tuple[str, Path]] = []
    if args.state_dir is not None:
        protected_directories.append(("--state-dir", Path(args.state_dir)))
    try:
        validate_output_layout(
            outputs=output_destinations,
            protected_files=protected_files,
            protected_directories=protected_directories,
        )
    except OutputLayoutError as exc:
        parser.error(f"{exc} (category: {exc.reason})")

    overrides = ContextOverrides(
        snapshot_id=args.snapshot_id,
        policy_id=args.policy_id,
        as_of=args.as_of,
    )

    if args.scorer == "empirical":
        try:
            empirical_result = load_empirical_manifest(
                Path(args.manifest),
                exact_duplicate_policy=args.exact_duplicates,
                allow_leakage=args.allow_leakage,
                require_reserved_test_domains=not args.allow_non_test_urls,
            )
        except (EvaluationError, OSError) as exc:
            print(_empirical_error_line(exc), file=sys.stderr)
            return EXIT_INVALID_INPUT
        result = None
    else:
        try:
            result = load_manifest(
                Path(args.manifest),
                overrides=overrides,
                exact_duplicate_policy=args.exact_duplicates,
                allow_leakage=args.allow_leakage,
                require_reserved_test_domains=not args.allow_non_test_urls,
            )
        except (EvaluationError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_INVALID_INPUT
        empirical_result = None

    if args.scorer == "fixture":
        try:
            report = build_report(
                result,
                manifest_path=args.manifest,
                include_example_urls=args.include_example_urls,
                bootstrap_resamples=args.bootstrap,
                bootstrap_seed=args.bootstrap_seed,
                max_examples=args.max_examples,
                state_dir=args.state_dir,
            )
        except EvaluationError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_INVALID_INPUT
        summary = format_summary
    elif args.scorer == "empirical":
        try:
            sampling_frame = (
                load_sampling_frame(Path(args.sampling_frame))
                if args.sampling_frame is not None
                else None
            )
            policy_id = args.policy_id or "baseline-feed-only-v1"
            evidence_mode = (
                PROSPECTIVE_SHADOW
                if args.evidence_mode == "prospective_shadow"
                else EMPIRICAL_RETROSPECTIVE
            )
            baseline_policy = Policy(policy_id=policy_id)
            baseline_empirical = run_empirical(
                empirical_result,
                state_dir=args.state_dir,
                policy=baseline_policy,
                evidence_mode=evidence_mode,
            )
            if args.model_artifact is not None:
                artifact = load_model_artifact(Path(args.model_artifact))
                model = LinearModelScorer(artifact)
                model_policy = Policy(
                    policy_id=f"{policy_id}+model",
                    low_threshold=args.low_threshold,
                    high_threshold=args.high_threshold,
                )
                model_run = run_empirical(
                    empirical_result,
                    state_dir=args.state_dir,
                    policy=model_policy,
                    model=model,
                    evidence_mode=evidence_mode,
                )
                report = build_empirical_report(
                    empirical_result,
                    model_run,
                    baseline_run=baseline_empirical,
                    manifest_path=args.manifest,
                    state_dir=args.state_dir,
                    group_privacy=args.group_privacy,
                    bootstrap_resamples=args.bootstrap,
                    bootstrap_seed=args.bootstrap_seed,
                    sampling_frame=sampling_frame,
                )
            else:
                report = build_empirical_report(
                    empirical_result,
                    baseline_empirical,
                    manifest_path=args.manifest,
                    state_dir=args.state_dir,
                    group_privacy=args.group_privacy,
                    bootstrap_resamples=args.bootstrap,
                    bootstrap_seed=args.bootstrap_seed,
                    sampling_frame=sampling_frame,
                )
        except (EvaluationError, ModelArtifactError, OSError, ValueError) as exc:
            print(_empirical_error_line(exc), file=sys.stderr)
            return EXIT_INVALID_INPUT
        public_report = build_public_empirical_report(report)
        summary = format_public_empirical_summary
        report_for_output = public_report
    else:
        try:
            baseline_policy = Policy(policy_id=result.context.policy_id)
            baseline_run = run_policy(
                result,
                state_dir=args.state_dir,
                policy=baseline_policy,
            )
            if args.model_artifact is not None:
                artifact = load_model_artifact(Path(args.model_artifact))
                model = LinearModelScorer(artifact)
                model_policy = Policy(
                    policy_id=f"{result.context.policy_id}+model",
                    low_threshold=args.low_threshold,
                    high_threshold=args.high_threshold,
                )
                model_run = run_policy(
                    result,
                    state_dir=args.state_dir,
                    policy=model_policy,
                    model=model,
                )
                paired = compare_runs(baseline_run, model_run)
                report = build_policy_report(
                    result,
                    model_run,
                    baseline_run=baseline_run,
                    paired=paired,
                    manifest_path=args.manifest,
                    state_dir=args.state_dir,
                )
            else:
                report = build_policy_report(
                    result,
                    baseline_run,
                    manifest_path=args.manifest,
                    state_dir=args.state_dir,
                )
        except (EvaluationError, ModelArtifactError, OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_INVALID_INPUT
        summary = format_policy_summary

    if args.scorer == "empirical":
        publication: list[tuple[Path, str]] = []
        if args.diagnostics_out is not None:
            publication.append(
                (Path(args.diagnostics_out), report.to_json() + "\n")
            )
        # Public last: if a replacement fails, no new public success artifact
        # has been published.
        publication.append(
            (Path(args.report), report_for_output.to_json() + "\n")
        )
        try:
            publish_outputs_atomically(publication)
        except OSError:
            print(
                "error: could not publish evaluation outputs atomically "
                "(category: output_write_failed); this run is not complete "
                "and its artifacts must not be used",
                file=sys.stderr,
            )
            return 1
        print(summary(report_for_output))
        print("public report written (path withheld from terminal output)")
        if args.diagnostics_out is not None:
            print(
                "private diagnostics written (reviewer-controlled; path withheld)"
            )
        return EXIT_COMPLETED

    destination = Path(args.report)
    try:
        publish_outputs_atomically(
            [(destination, report.to_json() + "\n")]
        )
    except OSError:
        print(
            "error: could not write the report atomically "
            "(category: output_write_failed); this run is not complete",
            file=sys.stderr,
        )
        return 1

    print(summary(report))
    print(f"report: {destination}")
    return EXIT_COMPLETED


if __name__ == "__main__":
    raise SystemExit(main())
