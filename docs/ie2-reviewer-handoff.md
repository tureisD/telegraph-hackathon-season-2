# IE-2 reviewer handoff

> **24 November 2026 update.** The eligible pilot subset is **30 admitted
> unlabeled** cases (batch-001 CERT/unfamiliar-threat cohort) with **16 pilot
> leads excluded**, **0 labeled / 450 target**. The 30 cases are sealed in a
> **historical-replay freeze** against a pinned operational snapshot:
> `.local/pilot/2026-11-24/freeze/pilot-feed-only-freeze.json`, file SHA-256
> `aefaa70a2174a3228a660e498ca3cda99776d906c4f127055bfc0c0de844746b`.
> Snapshot `snap-20261124T003837Z-6e83d37bd0`, policy
> `baseline-feed-only-v1`, evidence mode `operational`, decision mode
> `historical_replay` (not prospective), decision instant
> `2026-11-24T00:40:00Z`, split `blind`. The 16 later pilot rows are excluded
> leads; do not use the 00:40 instant for them. Candidate locations remain
> restricted under `.local/collection/`; the current reviewer packet is
> `.local/pilot/2026-11-24/reviewer-packet/`. This handoff covers only the sealed
> 30-case freeze; later prospective admissions are outside this packet. No
> predictions or verdicts are reproduced in this handoff or the reviewer packet.
> See [label-collection-status.md](label-collection-status.md).

**Prepared 22 November 2026; updated 24 November 2026. Audience: the
independent human reviewer/custodian who controls the blind labels.** This is a
docs-only handoff. It is not evidence, it is not a quality claim, and it
authorizes no external contact, deployment, registration, spend or publication.

## Current state at a glance

| Item | State |
| --- | --- |
| Target labels | 200 benign / 200 dangerous / 50 ambiguous = **450** |
| Actual labels | **0 / 450** |
| Batch 001 candidates | **30 unlabeled** live-CERT discovery candidates |
| Discovery source size | 126,457 validated domain entries |
| Candidate location | `.local/collection/batch-001/` (Git-ignored, not committed) |
| Current reviewer packet | `.local/pilot/2026-11-24/reviewer-packet/` |
| Pilot admissions | **30 admitted unlabeled; 16 excluded/leads** |
| Class assignment | None; the 30 admitted candidates are not assigned to benign, dangerous or ambiguous |
| Sealed freeze | File SHA-256 `aefaa70a2174a3228a660e498ca3cda99776d906c4f127055bfc0c0de844746b`; predictions absent from packet/handoff |
| Operational snapshot/policy | Pinned/frozen: `snap-20261124T003837Z-6e83d37bd0`; `baseline-feed-only-v1`; evidence `operational` |
| Decision mode | `historical_replay` (not prospective live) |
| Labels/custody | **0 / 450**; no reviewer-held labels or custody attestation |
| Quality gates | **Unmeasured** |
| Buyer action evidence | **None** |

Batch 001 is candidate discovery only. A feed entry is not a dangerous label,
and a feed miss is not a benign label. The 30 admitted cases are a single
CERT-selected cohort, not a labelled sample or progress toward a quality claim.

The freeze is already sealed. **Do not open the freeze artifact's prediction
fields before labels are sealed.** A synthetic demo snapshot is **not valid**
for real-label scoring. This freeze is operational historical replay, not a
prospective live run. Real candidate decisions cannot be scored until the
reviewer's labels and custody attestation are sealed.

## 1. Reviewer role and custody

The independent reviewer/custodian owns the blind labels. Engineering does not
receive the case-to-label mapping before the blind labels are sealed.

- The reviewer retains the case-to-label mapping **outside Git**.
- The reviewer establishes each label by independent adjudication and records
  `reviewer`, `provenance`, `label_time`, group and campaign.
- Feed discovery is candidate discovery only. The Provider/feed can never be
  the sole truth source for a label.
- The reviewer uses the custody-attestation template and binds the attestation
  to the **labels-file SHA-256** and the **sealed freeze file SHA-256**
  (`freeze_sha256`). The labels are not valid blind-intake input without that
  declaration.
- The reviewer packet and the handoff do not contain predictions or verdicts.
  Do not open the freeze artifact's prediction fields until labels are sealed.
- Public test-page identities and blind labels stay out of tuning. Do not add a
  hostname exception for a test page, a fixture or a judge case.
- If two reviewers disagree, the custodian adjudicates or excludes the case
  with a recorded reason. Do not silently choose the Provider's answer.
- Do not share blind labels, case IDs or the mapping with engineering before
  the labels and custody attestation are sealed.

## 2. Exact inputs and handling

No real candidate URL, real label or real reviewer identity appears in this
document. Private labels and diagnostics use placeholders; the restricted sealed
artifact path is included only for digest verification. Replace every
angle-bracketed placeholder privately.

| Input | Location | Handling |
| --- | --- | --- |
| Batch 001 candidate file | `.local/collection/batch-001/candidates.jsonl` | Restricted; Git-ignored. Do not commit, publish or paste into a public report. |
| Reviewer packet | `.local/pilot/2026-11-24/reviewer-packet/` | Instructions, admission counts, labels template and pre-bound custody template. No predictions/verdicts. |
| Admitted roster | `.local/pilot/2026-11-24/freeze/admitted-cases.jsonl` | 30 label-free restricted rows. Candidate URLs and case IDs stay restricted. |
| Freeze admission summary | `.local/pilot/2026-11-24/freeze/admission-summary.json` and the packet copy | Counts, reasons and metadata only; no predictions or verdicts. |
| Sealed freeze artifact | `.local/pilot/2026-11-24/freeze/pilot-feed-only-freeze.json` | Restricted; file SHA-256 `aefaa70a2174a3228a660e498ca3cda99776d906c4f127055bfc0c0de844746b`. Do not open predictions before labels are sealed; contents are not reproduced here or in the packet. |
| Labels template | `.local/pilot/2026-11-24/reviewer-packet/labels-template.jsonl`; public-safe source at `fixtures/evaluation/collection-template/labels-template.jsonl` | Placeholder schema only. Copy it outside Git and replace it with real labels. |
| Custody template | `.local/pilot/2026-11-24/reviewer-packet/custody-attestation-template.json` | The current packet copy is pre-bound to the sealed freeze digest; complete `labels_sha256`, reviewer, time and statement outside Git. The public generic template remains a placeholder. |
| Real labels | `<PRIVATE_LABELS_JSONL>` outside Git | Reviewer-held only. |
| Real decisions | `.local/pilot/2026-11-24/freeze/pilot-feed-only-freeze.json` after labels are sealed | Restricted sealed artifact; do not copy its predictions/verdicts into the packet or a handoff. |
| Private diagnostics | `<PRIVATE_DIAGNOSTICS_JSON>` outside Git | Reviewer-only. Never publish or commit. |
| Public aggregate | `<PUBLIC_AGGREGATE_REPORT_JSON>` | Allowlisted aggregate only, after review. |

The candidate file contains restricted canonical URLs and tenant groups
necessary for adjudication. The packet and handoff do **not** contain those real
candidate URLs or any prediction/verdict values. Do not copy the candidate file
into a public report or a Git commit.

### Minimum reviewer label fields

Use the labels template as the schema. Record at least:

- `case_id`
- `label` (`benign`, `dangerous` or `ambiguous`)
- `label_time` (UTC, `Z` or `+00:00`; it may be later than the decision)
- `reviewer`
- `provenance` (how the label was established independently)
- `group` (tenant/registrable-domain group)
- `campaign`
- `split` (`train`, `validation` or `blind`; required for `--scope blind` and
  checked against the frozen artifact split)
- optional `url`: the exact payment URL for the case. When the sealed freeze is
  joined, intake canonicalizes it with the serving parser and requires the same
  canonical digest as the frozen case. ID-only label rows remain valid. URL
  values and per-case digests never appear in public output or errors.

Keep the reviewer-held file outside Git. Do not add labels to
`candidates.jsonl`.

### Decision input

The only blind decisions input is the sealed freeze artifact. Its per-case
schema and prediction content are **not reproduced** in this handoff or the
reviewer packet; do not open it before labels are sealed. After labels and
custody are sealed, pass it as `--decisions`; `tools.label_intake` verifies the
freeze digest and the operational evidence.

A flat row-oriented decisions file is not the current blind path. If the custody
attestation contains `freeze_sha256`, `--decisions` must be that exact sealed
artifact; a flat row file is rejected. Do not substitute a synthetic demo
snapshot or a hand-built decisions file.

## 3. Target, actual and shortfall

| Class | Target | Actual labels | Shortfall |
| --- | ---: | ---: | ---: |
| `benign` | 200 | 0 | 200 |
| `dangerous` | 200 | 0 | 200 |
| `ambiguous` | 50 | 0 | 50 |
| **Total** | **450** | **0** | **450** |

Batch 001 adds **30 unlabeled candidates**, not labels. Candidate counts by
stratum:

| Stratum | Candidates | Label status |
| --- | ---: | --- |
| Unfamiliar threats | 30 | unlabeled |
| Common processors | 0 | empty |
| Same-host siblings | 0 | empty |
| Domain-sharing merchants | 0 | empty |
| Historical removals | 0 | empty |
| Multilingual merchants | 0 | empty |
| Delegated processors | 0 | empty |
| Hard benign cases | 0 | empty |

A candidate count is not a class count. The 30 candidates are not assigned to
benign, dangerous or ambiguous. Do not fabricate, duplicate or pad cases to
reach a target. If fewer admissible cases exist, report the actual denominator
and unresolved shortfall.

## 4. Freeze requirements and decision evidence

The freeze is **already sealed**. These are verification conditions, not a
request to re-freeze or re-run predictions. The policy, thresholds, evaluation
code and sealed artifact are frozen before labels are opened; do not change
them.

1. Confirm the pinned **operational snapshot** `snap-20261124T003837Z-6e83d37bd0`
   and policy `baseline-feed-only-v1` (model none). The sealed artifact records
   evidence mode `operational` and decision mode `historical_replay`; it is not
   prospective live and not a synthetic demo.
2. Verify the artifact file digest with OS hashing only:
   `aefaa70a2174a3228a660e498ca3cda99776d906c4f127055bfc0c0de844746b`.
   Do not open the artifact's prediction fields and do not run a verifier whose
   output prints verdict counts before labels are sealed.
3. The 30 admitted cases are one CERT feed-selected cohort. Feed discovery is
   not a label; the 16 later rows are excluded leads and are not in this freeze.
4. Every admitted case's `decision_at` and snapshot/policy identity come from the
   sealed artifact. `observation_time <= decision_at`.
5. The custodian records `freeze_sha256` (the actual artifact file digest above)
   and `labels_sha256` after the labels file is final, in the `label-custody/1`
   attestation outside Git, before unblinding. Intake rejects a missing or
   mismatched digest.
6. `label_time` is recorded. A label may arrive after the decision; it must
   never enter the decision, a threshold, a feature or a tuning step.
7. Split strictly by time and group: `train` < `validation` < `blind`. Keep
   tenant groups and campaigns disjoint across splits. No future evidence. A
   freeze artifact used for `--scope blind` must carry frozen split values and
   operational evidence; a fixture-only artifact is rejected.
8. Fit only on train/validation; select thresholds only on
   validation/calibration. Never tune on blind.
9. Compare the same frozen blind cases with the model disabled. If an
   authorized paired comparator exists, report it separately.
10. Do not change the policy, threshold, evaluation code, freeze artifact or
    labels after seeing blind results. A miss remains a miss; a fresh holdout is
    required for a new claim.

The target 200 / 200 / 50 applies to the blind split. Development cases do not
count toward it, and blind cases must not be used to fill development strata.

## 5. Reviewer procedure

Use this exact order: **sealed freeze/digest -> independent labels -> custody
attestation -> blind intake**. Do not open predictions before labels are sealed.

1. Confirm the sealed freeze. Verify the artifact file SHA-256 with OS hashing
   (see section 6) and compare it with
   `aefaa70a2174a3228a660e498ca3cda99776d906c4f127055bfc0c0de844746b`.
   Do not open the artifact's prediction fields. Do not run
   `tools.freeze_predictions verify` for this handoff.
2. Confirm the current counts: **0 / 450 labels**, **30 admitted unlabeled**
   cases, **16 excluded/leads**, and the current packet at
   `.local/pilot/2026-11-24/reviewer-packet/`. There is no reviewer-held labels
   file and no custody attestation yet.
3. Copy the labels template and custody template to private locations outside
   Git. Do not copy predictions or verdict values. Do not use the legacy
   decisions template for the current blind run; the decisions input is the
   sealed artifact. Never edit `candidates.jsonl` to add labels.
4. Independently adjudicate the admitted cases. Use evidence separate from
   CERT; a feed hit is not a label and the 30 hits are one feed-selected cohort.
   Record `reviewer`, `provenance`, `label_time`, group, campaign and `split`
   for every row. Do not inspect predictions while labeling.
5. Fill missing strata only with independently sourced cases. Do not fabricate,
   pad, duplicate or reclassify ambiguous cases into benign or dangerous. If
   fewer labels exist, report the actual denominator and shortfall.
6. Compute the labels-file SHA-256. Complete the custody attestation with
   `labels_sha256`, the sealed `freeze_sha256` above, reviewer, attestation time
   and statement. Keep the labels and attestation outside Git.
7. Seal the labels and custody attestation. Do not change them after opening
   blind predictions; a later label change requires a new freeze and holdout.
8. After labels and custody are sealed, run the frozen blind intake with the
   sealed artifact as `--decisions` and `--scope blind`. Keep private
   diagnostics outside Git. Return only the allowlisted aggregate report.
9. Report actual counts, per-class coverage and uncertainty, false holds,
   dangerous passes, review/abstention rates, gate statuses, exclusions,
   conflicts and target shortfall. Do not return the case-to-label mapping.

## 6. Safe command shapes

Use placeholders privately; these are not real paths or values. Run from the
repository root with the frozen revision. Confirm the exact flags with the
frozen tool's `--help` first.

Copy the public-safe labels and custody templates outside Git:

```powershell
Copy-Item -LiteralPath <PUBLIC_LABELS_TEMPLATE> -Destination <PRIVATE_LABELS_JSONL>
Copy-Item -LiteralPath <PUBLIC_CUSTODY_TEMPLATE> -Destination <CUSTODY_ATTESTATION_JSON>
```

The freeze is already sealed. Do not re-freeze it. Verify the artifact file
digest with OS hashing only; do **not** run `tools.freeze_predictions verify` for
this handoff because its output can expose verdict counts:

```powershell
$artifact = ".local\pilot\2026-11-24\freeze\pilot-feed-only-freeze.json"
$expected = "aefaa70a2174a3228a660e498ca3cda99776d906c4f127055bfc0c0de844746b"
$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $artifact).Hash.ToLower()
if ($actual -ne $expected) { throw "freeze digest mismatch" }
$actual
```

On a host with `sha256sum`, the equivalent digest-only check is
`sha256sum .local/pilot/2026-11-24/freeze/pilot-feed-only-freeze.json`; compare
the hex string with the expected value. Neither form prints predictions or
verdict counts.

Compute the labels file digest for the custody attestation:

```powershell
(Get-FileHash -Algorithm SHA256 -LiteralPath <PRIVATE_LABELS_JSONL>).Hash.ToLower()
```

Put the label digest in `labels_sha256`. The current packet custody copy already
contains the sealed freeze file digest in `freeze_sha256`; do not replace it
with a content checksum or a flat decisions file. The custodian records the
freeze digest before unblinding; intake only verifies that the supplied file
still matches it. Once `freeze_sha256` is present, intake requires the sealed
artifact and rejects a flat decisions file, even when the case ID and row
context match.

If the operator also prepared a frozen empirical manifest, run the frozen
evaluation against the pinned operational state:

```powershell
.\.venv\Scripts\python.exe -m tools.evaluate `
  --manifest <PRIVATE_FROZEN_BLIND_MANIFEST_JSONL> `
  --state-dir <PINNED_OPERATIONAL_STATE_DIR> `
  --scorer empirical `
  --allow-non-test-urls `
  --exact-duplicates error `
  --group-privacy omitted `
  --report <PRIVATE_EVALUATION_REPORT_JSON>
```

Run the frozen label intake with the sealed artifact and blind scope. Intake
re-verifies the artifact, requires operational evidence and a matching custody
digest, and writes an allowlisted aggregate report. `--private-diagnostics` is
reviewer-only and prints a warning:

```powershell
.\.venv\Scripts\python.exe -m tools.label_intake `
  --labels <PRIVATE_LABELS_JSONL> `
  --decisions .local\pilot\2026-11-24\freeze\pilot-feed-only-freeze.json `
  --custody <CUSTODY_ATTESTATION_JSON> `
  --scope blind `
  --public-report <PUBLIC_AGGREGATE_REPORT_JSON> `
  --private-diagnostics <PRIVATE_DIAGNOSTICS_JSON>
```

The empirical manifest is a separate frozen scoring artifact, not the raw
labels template. Do not point `tools.evaluate` at a placeholder template. Keep
the empirical report and private diagnostics outside Git. Row-oriented
decisions remain supported for existing callers only when custody omits
`freeze_sha256`; they are not bound to the pre-unblinding freeze digest and are
not the recommended blind handoff.

If a label row supplies `url`, intake canonicalizes it and requires the frozen
case's canonical URL digest. Omit `url` for ID-only rows; do not copy a URL from
a different sibling or a search result. URL values and per-case digests stay out
of public reports and error text.

This remains a tool-validation handoff: **0 / 450 labels**, no reviewer-held
blind set and no custody attestation yet. The 30-case historical-replay freeze
is sealed; it is not prospective live evidence and not a quality claim.

Return only the aggregate public report and the aggregate evaluation summary.
Do not hand over case IDs, candidate URLs, labels, reviewer identity, group or
campaign names, provenance text or private diagnostics.

## 7. What is explicitly not established

- **No real labels or custody:** 0 / 450; the sealed freeze and unlabeled
  candidate batch are not labels.
- **No reviewer run or reviewer-held blind set:** the sealed freeze is not a
  label set.
- **No prospective live run:** the freeze is historical replay against a pinned
  operational snapshot, not a forward shadow study.
- **No quality gates:** false-hold, dangerous-pass and coverage gates are
  unmeasured.
- **No buyer action:** no buyer-issued HOLD/RELEASE/REVIEW set and no actual
  final invoice actions.
- **No independent app run:** no external invoice-app team has used the service.
- **No routed or targeted receipt:** no attributable live Provider call, serving
  miner identity or Telegraph receipt.
- **No deployment, registration or payment evidence.**
- **No external authorization:** this handoff does not authorize contact,
  spend, deployment, registration, publication or a public post.

## Cross-links

- [Evaluation protocol](evaluation-protocol.md)
- [Label collection status](label-collection-status.md)
- [Invoice-app integration](invoice-app-integration.md)
- [Release evidence](../RELEASE.md)
