# Label collection status

**Status date: 24 November 2026. Current labeled count: 0 / 450. Historical
frozen admitted: 30. Prospective admitted unlabeled: 6. Leads/exclusions: 18.
No quality claim is made.** This is a public, non-sensitive operations status.
The restricted candidate files, real labels and reviewer identity stay outside
Git. This document contains no real candidate URL, domain, label or buyer
action.

## Ownership roles

| Role | Responsibility |
| --- | --- |
| Independent reviewer / custodian | Holds the case-to-label mapping outside Git, establishes labels independently of the Provider/feed, records provenance and label times, and attests custody. |
| Engineering owner | Maintains the candidate collector and evaluation tooling. Does not decide labels or see blind labels before freeze. |
| Operator | Owns deployment, operational snapshot publication, registration and any external action under explicit authorization. |
| Invoice-app integration owner | Owns buyer workflow integration, final invoice actions and app-side scenarios. This status does not edit that owner's files. |

## Target and current count

| Class | Target | Currently labeled | Admitted unlabeled |
| --- | ---: | ---: | ---: |
| `benign` | 200 | 0 | 0 |
| `dangerous` | 200 | 0 | 0 |
| `ambiguous` | 50 | 0 | 0 |
| **Total** | **450** | **0** | **36** |

The 36 admitted cases are **unlabeled**. They are not assigned to a class and
do not reduce the target shortfall. Leads and exclusions are not labels and not
admitted cases.

## Cohorts

| Cohort | Discovered | Admitted unlabeled | Leads/exclusions | Labels |
| --- | ---: | ---: | ---: | ---: |
| Historical frozen (`batch-001`) | 30 | 30 | 0 | 0 |
| Prior pilot (`pilot-2026-11-24`) | 16 | 0 | 16 | 0 |
| Prospective (`prospective-2026-11-24`) | 8 | 6 | 2 | 0 |
| **Total** | **54** | **36** | **18** | **0** |

## Historical frozen cohort

The historical cohort is unchanged: **30 admitted CERT/unfamiliar-threat
feed-selected cases**, **0 labels**, `split="blind"`.

- Historical replay artifact:
  `.local/pilot/2026-11-24/freeze/pilot-feed-only-freeze.json`
- Artifact SHA-256:
  `aefaa70a2174a3228a660e498ca3cda99776d906c4f127055bfc0c0de844746b`
- Decision instant: `2026-11-24T00:40:00Z`
- Private contract:
  `.local/pilot/2026-11-24/freeze/admitted-cases.jsonl` and
  `.local/pilot/2026-11-24/freeze/admission-summary.json`

The historical freeze was not modified or re-frozen. No prospective case was
added to it, and its 00:40 decision instant was not reused.

Batch 001 facts:

- Validated source entries: **126,457** domains; deterministic hash sample of
  **30** candidates; `sampled=true`.
- Source content SHA-256:
  `9215e8002d3cbcaad19c617a2b5e2f322e0d7afa6e7b974b03ef2e3ba6034905`.
- Candidate file SHA-256:
  `6fdc66cedc46ddce6e0d4ff24507c51c8c78c5c402165f92a048be818d9d5605`.
- Discovered at: `2026-11-22T12:48:06.541310Z`; generated at
  `2026-11-22T12:48:11.197905Z`.
- Campaign count: **1**; group count: **30**.
- `labeled=0`, `labels_emitted=0`, `candidate_urls_visited=0`,
  `credentials_used=false`.

## Prior pilot exclusions

The 16 `pilot-2026-11-24` rows remain excluded/leads, not admitted cases:

| Prior pilot stratum | Rows |
| --- | ---: |
| Common processors | 5 |
| Same-host siblings | 2 |
| Domain-sharing merchants | 2 |
| Historical removals | 0 |
| Multilingual merchants | 3 |
| Delegated processors | 3 |
| Hard benign | 1 |

They observed `2026-11-24T00:45:00Z`, after their batch generation and the
historical decision instant. Fifteen of sixteen were host-root URLs; the two
domain-sharing rows used different hosts/registrable domains; the delegated
rows had no buyer-approved processor binding. They were not labelled or padded.
The original pilot batch and its reviewer packet remain unchanged.

## Prospective cohort

The prospective cohort is separate from the historical freeze. It used only
public, repository and archived sources; CERT was not used as a label source.
No candidate URL was visited and no label was assigned.

| Prospective stratum | Admitted unlabeled | Leads | Discovered |
| --- | ---: | ---: | ---: |
| Common processors | 6 | 1 | 7 |
| Unfamiliar threats | 0 | 1 | 1 |
| **Total** | **6** | **2** | **8** |

- Admitted cases have documented public hosted-checkout or processor payment
  context. They are unlabeled common-processor candidates.
- One lead is a public documentation page, not itself a payment link.
- One lead is an archived public off-feed test page with no payment context.
- The collector's future-time guard passed for this cohort: all observations
  predate the batch generation time.
- Batch status: 8 unlabeled candidates, 0 labels, `network_used=false`,
  `candidate_urls_visited=0`, 2 campaigns (count only), 7 groups.
- Restricted cohort path:
  `.local/collection/prospective-2026-11-24/`
  - `input.jsonl`
  - `batch/candidates.jsonl` and `batch/batch-status.json`
  - `admitted-cases.jsonl`
  - `admission-summary.json`
  - `reviewer-packet/` with counts-only README, aggregate summary, labels
    template and custody template.

Admitted-file SHA-256:
`96a43f62caf9e8fbfe3f6c8a528a216a65ca4201ca3ec2bc90221e80971b2fca`.

## Operational snapshot

One read-only CERT-only operational generation was captured earlier with the
existing CLI. The state stays under the Git-ignored local pilot tree:

```powershell
.\.venv\Scripts\python.exe -m tools.sync_feeds `
  --mode operational `
  --state-dir .local/pilot/2026-11-24/state `
  --source cert `
  --allow-network
```

Public-safe metadata:

| Field | Value |
| --- | --- |
| Snapshot ID | `snap-20261124T003837Z-6e83d37bd0` |
| Snapshot checksum | `e49360cb28eea357f925cfe043fc42cb2338df8c0bb26d178bc7347d34b70e65` |
| Created at | `2026-11-24T00:38:37.880417Z` |
| CERT checked at | `2026-11-24T00:38:32.643117Z` |
| CERT entries | **126,849** |
| Coverage | `cert-only`; `CERT-only coverage; PhishTank not selected` |
| Synthetic | `false` |
| Policy identity | `baseline-feed-only-v1` |
| Historical verification instant | `2026-11-24T00:40:00Z` |

On 24 November at 02:07:35 UTC the production HTTP service assessed all six prospective candidates on loopback using a new CERT-only snapshot and actual request times. All six returned `Unknown`. The six-case freeze matched the HTTP verdicts; its file SHA-256 is `15827338048efc9c6d215b7ddee49ceb2d236106572c1e1a4c6556c753bb1f5c`. These are unlabeled service probes with no assigned blind split. The historical freeze remains a separate cohort.

## Candidate counts by stratum

| Stratum | Admitted unlabeled | Leads/exclusions | Discovered |
| --- | ---: | ---: | ---: |
| Unfamiliar threats | 30 | 1 | 31 |
| Common processors | 6 | 6 | 12 |
| Same-host siblings | 0 | 2 | 2 |
| Domain-sharing merchants | 0 | 2 | 2 |
| Historical removals | 0 | 0 | 0 |
| Multilingual merchants | 0 | 3 | 3 |
| Delegated processors | 0 | 3 | 3 |
| Hard benign cases | 0 | 1 | 1 |
| **Total** | **36** | **18** | **54** |

The public sampling frame in
[`fixtures/evaluation/sampling-frame.json`](../fixtures/evaluation/sampling-frame.json)
remains counts-only under schema `evaluation-sampling-frame/1`. It records
**36 admitted unlabeled** cases (30 historical unfamiliar-threat and 6
prospective common-processor) and `exclusions=18`. The cohort and exclusion
detail is in this document. No candidate URL or named campaign list is present.

The `historical_removal` stratum remains zero. The 30 batch-001 CERT hosts were
checked against the 24 November CERT generation; all 30 were still present. No
other removal source is already authorized, so no candidate was fabricated or
inferred from a feed miss. A live feed miss is not a benign label.

A CERT entry is candidate-discovery evidence, never a label. The reviewer must
not treat presence in a feed as a dangerous label or absence as benign.

## Collector future-time guard

The collector rejects any candidate row whose `discovered_at` is later than the
collection clock or batch generation instant, before creating the output
directory or files. A valid historical observation remains admissible. This
prevented the prospective cohort from repeating the prior pilot's future-time
inconsistency.

## Chronological split and grouping plan

- Collect development cases first, then validation/calibration, then blind.
  The blind split opens only after the policy, model/threshold artifacts and
  evaluation code are frozen.
- Order is strict by observation time: `train` < `validation` < `blind`.
- Group by registrable domain or private-suffix tenant and by campaign. Keep a
  group or campaign in at most one split. Resolve straddling components before
  opening blind labels.
- `observation_time <= decision_at`; a label may arrive later. Record
  `label_time` and count labels that arrived after the decision. A later label
  must never enter the decision, threshold or tuning step.
- Deduplicate aliases and near duplicates before splitting.
- The target quotas apply to the blind split. Report actual denominators and
  unresolved gates if fewer admissible cases arrive.

The detailed rules are predeclared in
[`docs/evaluation-protocol.md`](evaluation-protocol.md).

## Custody

- The independent reviewer retains the case-to-label mapping outside the Git
  work tree. Candidate files and real labels are never committed.
- Feeds and the Provider are candidate-discovery or decision inputs only,
  never the sole source of a label.
- For every case the reviewer records who labeled it, when, how the label was
  established, and the tenant/campaign. A `label-custody/1` attestation binds
  the statement to the labels-file SHA-256.
- Public test-page identities and blind labels stay out of tuning.
- The labels template in the packet is public-safe placeholder material. The
  real labels file must be created outside Git and must not be pasted into this
  repository or a public report.

## Required decision evidence

The historical snapshot/policy evidence exists, but neither cohort has labels
or frozen per-case decision rows. Every real case still needs its **own frozen
decision instant, pinned snapshot and policy identity**, plus an independent
label.

Until then, do not score a case, report recall or false-hold rates, or infer a
buyer action from its candidate source. The 36 admitted cases remain
candidate-only; the 18 leads/exclusions remain non-evidence. The
historical-removal stratum remains unmeasured.

## Invoice-app scenarios to sample

Coordinate with the invoice-app integration owner; do not edit that owner's
files. The sampled workflow should include:

1. **Supplier payment hit** — the URL signal matches a known adverse entry and
   the invoice otherwise passes.
2. **Clean processor** — a legitimate approved processor with all other
   findings passing.
3. **Same-host sibling** — one bad path or tenant beside a legitimate sibling.
4. **Unavailable Provider** — timeout, 503, malformed answer or no usable
   snapshot; the buyer must see an explicit unanswered/review path.
5. **Ambiguous referral** — an inconclusive URL answer referred to the reviewer,
   with the final action owned by the buyer.

The app scenarios must keep supplier identity, approved-processor policy and
final payment authorization on the buyer side. A Provider projection is not a
buyer-issued HOLD.

## Current gaps

- **No real labels:** 0 / 450.
- **No reviewer collection run:** no reviewer-held blind set yet.
- **Two cohorts, no labels:** 30 historical frozen and 6 prospective admitted,
  all unlabeled.
- **18 leads/exclusions:** 16 prior pilot rows plus 2 prospective leads.
- **Historical removals not sourced:** the stratum is 0; no authorized removal
  source exists in this pilot and the batch-001 hosts were not removed.
- **One operational snapshot only:** no recurring CERT job, no second
  generation and no per-case frozen decision rows. PhishTank permission is
  still absent and no PhishTank request was made.
- **No buyer action evidence:** no buyer-issued HOLD/RELEASE/REVIEW set or
  external buyer run. The authorized buyer checkout is still absent.
- **No routed or targeted receipt:** W08 operator evidence is separate.
- **Quality unmeasured:** independent labels and buyer outcomes are still pending for both cohorts.

## Next reviewer actions

1. Open the historical packet under
   `.local/pilot/2026-11-24/reviewer-packet/` and the prospective packet under
   `.local/collection/prospective-2026-11-24/reviewer-packet/`.
2. Independently verify the 36 admitted cases and assign labels with provenance
   and label time. Do not treat CERT presence or absence as a label.
3. Keep labels and per-case evidence outside Git; use the labels and custody
   templates in each packet.
4. Keep the six production probes identified as prospective and unassigned. Establish splits before collecting and scoring the next blind cohort.
5. Revisit leads only with valid observation times and documented payment or
   stratum evidence; do not retroactively admit them or pad the target.
6. For a cohort frozen with a blind split, use label intake with `--scope blind` and hand only
   aggregate counts and gates to the release-evidence owner.
7. Keep candidate files, real labels, buyer identity, receipts and private
   diagnostics out of Git and out of public reports.

## Tooling and references

- [Evaluation protocol](evaluation-protocol.md)
- [Feed operations](feed-operations.md)
- [Candidate collector](../tools/collect_candidates.py)
- [Public-safe collection templates](../fixtures/evaluation/collection-template/README.md)
- [Label-intake tool](../tools/label_intake.py) (ownership remains with its
  concurrent owner; this status does not modify it)

The historical cohort used the configured CERT public feed for discovery only.
The prospective cohort used public vendor/marketplace documentation and one
repository archived public fixture; no CERT label source, PhishTank access,
paid call, registration, publication, public post, third-party outreach or
candidate URL visit was performed. No labels were assigned.
