# Evaluation protocol for independent buyer evidence

**Status: predeclared, 22 November 2026. No independent labels, reviewer-held
blind set, fitted candidate model or external buyer run exists yet.** This
document fixes the rules before collection. It is a protocol, not evidence and
not a quality claim. Tool development used synthetic rows only; no independent
reviewer labels or buyer evidence exist in this checkout. The implemented
support at this date is the synthetic tool-validation path in
[`tools/label_intake.py`](../tools/label_intake.py), the label-free freeze and
same-case comparison path in
[`tools/freeze_predictions.py`](../tools/freeze_predictions.py), the
synthetic/offline split and report mechanics in
[`evaluation/splits.py`](../evaluation/splits.py) and
[`evaluation/report.py`](../evaluation/report.py), and the public-safe templates
in
[`fixtures/evaluation/collection-template/`](../fixtures/evaluation/collection-template/).

Owner: L (independent evaluator and buyer-evidence owner). Reviewer/custodian:
a person independent of the Provider implementation. Operator and W08 release
owner: separate roles that own deployment, registration, payment and any
external action. This protocol authorizes no spend, registration, publication or
third-party contact.

The decision under test is the one in repair card L: **can the service help an
invoice reviewer stop an unsafe payment link while keeping routine supplier
payments moving?** The historical pair alone does not answer it. The review
must report both wrong-release risk (dangerous passes) and abstention burden
(reviews and unanswered answers). Five synthetic feed hits cannot establish
recall on unfamiliar links.

## 1. What this protocol decides, and what it does not

This protocol decides whether a later, independently labelled, frozen
evaluation may support a buyer-value claim. It separates four claims that must
never be merged:

| Claim | Minimum evidence | Current status |
| --- | --- | --- |
| Provider decision quality on unfamiliar links | Reviewer-held labels, chronological blind split, frozen policy/model, aggregate report | **Not measured** |
| Buyer workflow improvement | Actual final invoice actions, paired baseline, other findings held fixed, attributable run | **Not measured** |
| Routed or targeted service availability | Telegraph request/receipt identifying the actual serving miner | **Not measured; W08 operator owns it** |
| Independent adoption | An external buyer team's own run and record | **Not measured; requires authorization** |

A local replay, a synthetic feed hit, a manifest pass or an internal receipt is
not any of the four claims above. A provider-only projected HOLD is not a
buyer-issued HOLD. No result from this protocol may be described as independent,
blind or production evidence unless every custody, freeze and attribution
condition below was actually met and recorded.

## 2. Case unit and target sample

A case is one payment-link decision for one invoice at one decision instant. Its
unit is:

- one URL (or a grouped alias of it),
- one decision time,
- one pinned evidence snapshot and policy,
- one label in `benign`, `dangerous` or `ambiguous`,
- one tenant group and one campaign.

The blind target is:

| Label | Target | Meaning |
| --- | ---: | --- |
| `benign` | 200 | A legitimate supplier, processor or merchant payment link that should not be held on the URL signal alone. |
| `dangerous` | 200 | A link independently established as abusive or unsafe for this payment context. |
| `ambiguous` | 50 | The evidence does not support a reliable benign or dangerous label. Kept separate from both error budgets. |

If fewer admissible cases arrive, report the **actual denominator** for each
class, the shortfall from target, the exclusions and the unresolved gates. Do
not pad a class with aliases, near duplicates or reused campaigns. A smaller set
may be reported as exploratory, but it cannot silently pass a sample target.
At the full target, the four primary gates permit at most **4 benign false
holds** and **10 dangerous passes**, and require at least **160 conclusive
benign cases** and **160 conclusive dangerous cases**. The exploratory
ambiguous-coverage result reports the corresponding **40 conclusive ambiguous
cases** separately. These are exact boundary examples, not quotas to fill.

### Case strata

Every stratum is sampled in both the development material and the blind set
where it applies. A stratum with too few blind cases is reported as
underpowered, not omitted.

| Stratum | What belongs there | Required label provenance |
| --- | --- | --- |
| Common processors | Widely used payment processors and hosted checkout links, including a legitimate processor on an unexpected invoice. | Independent invoice/processor record plus a benign adjudication, or independently confirmed abuse for the dangerous variant. |
| Domain-sharing merchants | Several merchants or tenants on one registrable domain or private-suffix tenant, including a bad sibling beside a good one. | Per-tenant evidence; do not transfer a sibling's label. Group them so split leakage is testable. |
| Historical removals | A link that was listed earlier and was removed or delisted before the decision. | Source history plus independent review; a live feed miss alone is not a benign label. |
| Novel dangerous cases | Abuse not present in the serving feed or in any tuning dictionary, including unfamiliar hosts and paths. | Independent adjudication with date and evidence; never a feed-only label. |
| Multilingual merchants | Legitimate non-English or IDN merchant pages, including scripts that trigger confusable-looking features. | Independent merchant identity and payment context; language alone is not a label. |
| Legitimate delegated processors | Approved third-party payment pages on a host unrelated to the supplier name. | Buyer-approved processor binding and invoice evidence; the URL signal does not own this decision. |
| Hard benign cases | Legitimate links that resemble abuse: long paths, brand-like labels, shared hosts, redirects, recent registrations or a historical listing. | Independent review that resolves the resemblance. These are the main test of false-hold burden. |

Reserved `.test` examples in the repository are templates only. They are not
strata evidence and must not be counted toward a real target.

## 3. Grouping, sampling and split

Sampling is grouped, not independent rows:

- Derive the tenant group from the serving URL parser: registrable domain or
  private-suffix tenant. Do not trust a caller-supplied group string when the
  parser can derive one. The intake tool is an aggregate join: it records the
  reviewer-supplied group/campaign and reports overlap counts, but the empirical
  evaluation must derive the canonical group itself; the intake field is not
  authoritative for scoring.
- A campaign is the collection or adjudication batch that produced related
  cases. Cases from one campaign stay together.
- Aliases, near duplicates and repeated observations of the same event are
  grouped or collapsed before splitting. A duplicate must not straddle a split
  boundary.
- Choose groups/campaigns for `train`, then later groups/campaigns for
  `validation`/calibration, then untouched groups/campaigns for `blind`.
  Campaign and tenant components are atomic: a group or campaign may appear in
  at most one split. A component that would straddle a boundary is excluded
  with its reason, or the boundary is moved before any blind label is revealed.
- Chronology applies to every consecutive pair of populated splits. Empty splits
  are skipped, but the remaining splits are still compared in `train` ->
  `validation` -> `blind` order, so with no `validation` rows the latest
  `train` observation must still be strictly earlier than the earliest `blind`
  observation. Every boundary is strict: `train < validation`,
  `validation < blind`, and `train < blind` when validation is empty. Equal
  observation timestamps at an adjacent populated boundary are invalid. A
  sparse train/blind manifest with reversed or equal times is rejected with
  `SplitChronologyError` ([split checks](../evaluation/splits.py)). Random row
  splits are not acceptable.
- No future evidence: the decision uses only the snapshot, policy and feature
  values available at `decision_at`. `observation_time <= decision_at`.
  `label_time` may be after `decision_at`; that is normal for a label
  established later. Record both times and count how many labels arrived after
  the decision. A label that arrived after the decision must never enter the
  decision, a threshold, a feature or a tuning step.
- Split assignment is recorded per case. The blind split is not opened for
  tuning, threshold selection, feature selection or error inspection by the
  implementation owner.

The blind targets in section 2 apply to the blind split. Development sets may be
sized as needed; they never borrow blind cases. If case volume is short, reduce
the claim, not the split discipline.

## 4. Label custody and provenance

1. An **independent reviewer/custodian** retains the case-to-label mapping in a
   location outside the Git work tree. The mapping is not committed, pasted
   into a public report or shared with the implementation owner before freeze.
2. The feed and the Provider may supply candidate evidence, but **neither may
   be the sole truth source**. A feed hit is not automatically a label. A feed
   miss is not automatically benign. A provider verdict is never a label.
3. For every case the reviewer records `reviewer`, `provenance`, `label_time`,
   the method used to establish the label, and the group/campaign. Provenance
   must let a second reviewer understand why the label is admissible without
   visiting a live payment link. The intake tool accepts a
   `label-custody/1` attestation bound to the labels-file SHA-256.
4. Public test-page identities and blind labels stay out of tuning. A public
   phishing test page is archived evidence, not a training row, not a special
   case rule and not a threshold input. Do not add a hostname exception for a
   test page or a judge fixture.
5. Conflicting labels are adjudicated by the custodian. An unresolved conflict
   is reported and excluded; it is not silently resolved in favour of the
   Provider. Ambiguous evidence remains `ambiguous`.
6. The labels file lives outside the repository. `tools.label_intake.py`
   rejects a labels path inside a Git work tree. Private diagnostics may contain
   case IDs, labels, provenance and notes; keep them outside Git too, and never
   publish them.

## 5. Freeze before unblinding

Before blind results are revealed:

- freeze the serving policy, model artifact (if any), feature order, feature
  transforms, thresholds and policy identifiers;
- freeze the evaluation code, intake tool, manifest/schema and this protocol;
- record a content digest or release revision for each frozen item;
- produce one checksum-sealed prediction artifact with
  `tools.freeze_predictions freeze`. Each row pins `case_id`, canonical URL,
  `decision_at`, `snapshot_id`, `policy_id` and `split`; the artifact contains a
  canonical URL hash, not the raw URL or label;
- record the freeze artifact file's SHA-256 in the reviewer custody attestation
  as `freeze_sha256` before unblinding. Once custody names a freeze digest,
  `tools.label_intake` requires that matching verified sealed artifact and
  rejects a flat row file, even for the same case ID. A missing or mismatched
  digest is rejected, and `--scope blind` requires operational evidence (a
  fixture-only artifact is rejected);
- record the artifact's `decision_mode`: `prospective` for a decision made at
  artifact production, or `historical_replay` for a reconstructed decision backed
  by a pinned generation that existed at that time. Historical replay proves
  reproducibility, not a live buyer receipt or a new operational run. A legacy
  artifact without the field is reported as `unrecorded`; it is never inferred
  as prospective or historical;
- labels may optionally include `url`. On a sealed-artifact join, intake
  canonicalizes it with the serving parser and requires the frozen case's
  canonical digest. Mismatched or unparseable supplied URLs are rejected;
  ID-only label rows remain valid. URL values and per-case digests are never
  published;
- record the split boundaries, group/campaign assignments and exclusion rules;
- fit only on `train`; select thresholds and any calibration on
  `validation`/calibration; never fit on `blind`;
- compare the frozen candidate with the **same frozen cases and the model
  disabled** (the feed-only baseline). Candidate and baseline artifacts must
  carry the same case IDs and canonical URL hashes; a sibling-path or URL
  substitution under one case ID is rejected. If an authorized paired comparator
  is available, use the same cases, interleaved in the same time window, and
  report raw wins, losses, ties, unanswered calls, latency and spend. A
  comparator claim is separate from the offline accuracy claim.

If the blind result misses a primary gate, record that run as a miss. Revise
only on development data, then obtain a fresh untouched holdout before making a
new claim. Do not re-label, re-threshold, drop difficult cases or add a
test-page rule after seeing blind errors.

## 6. Decision evidence and scoring

Every decision record must carry `case_id`, `provider_verdict`, `decision_at`,
and pinned `snapshot_id`/`policy_id` where available. The preferred frozen
source is the sealed `evaluation-freeze/1` artifact; its per-case verdict,
decision instant, split, snapshot id/checksum and policy identity are verified
again at intake. If custody contains `freeze_sha256`, that sealed artifact is
the required decisions input; a flat row file is not a substitute even when its
case IDs and context match. When a label row supplies an optional `url`, intake
canonicalizes it with the serving parser and compares its digest with the frozen
case; mismatched or unparseable URLs are rejected, while ID-only rows remain
valid. The verdict spelling is exactly `Safe`, `Suspicious`, `Malicious` or
`Unknown`; a missing answer is recorded as null/`UNANSWERED`, never invented as
`Safe` or `Malicious`. Verified intake also carries the artifact's timing mode
(`historical_replay`, `prospective` or `unrecorded`) into the aggregate. A
historical-replay run is a reproducible reconstruction from a pinned historical
generation; it is not a live buyer receipt.

Buyer-facing projection used by this protocol:

| Provider verdict | Website finding | Provider-projected action |
| --- | --- | --- |
| `Safe` | pass | RELEASE |
| `Malicious` | fail | HOLD (projected only) |
| `Suspicious` | review | REVIEW |
| `Unknown` | review | REVIEW |
| no answer | unanswered | UNANSWERED |

The Provider only projects an action. **The buyer issues the final invoice
action.** The buyer's other findings (supplier identity, sanctions, approved
processor, FX, adverse media) are held at their actual values; changing the URL
finding is the only intervention. `tools.label_intake.py` computes both:

- `provider_projected_hold`: cases whose frozen verdict projects HOLD;
- `buyer_issued_hold`: cases whose actual final invoice action was HOLD.

It also reports provider/buyer action counts, paired differences, reviews,
unanswered answers and abstentions. A missing buyer action is unmeasured, not a
REVIEW and not a RELEASE. The intake tool aggregates the action and run type;
buyer identity, invoice context, receipt/attribution details and restricted
evidence stay in a separate reviewer-held record or private notes.

`UNANSWERED` is a Provider answer state: it stays in the class denominator and
lowers conclusive coverage. `UNMEASURED` is a missing buyer action: it is not a
REVIEW and not an UNANSWERED Provider answer, and it stays out of the paired
provider/buyer denominator. The intake report keeps the two counts separate.

The primary offline scoring sets are the blind split and the feed-only baseline.
Report exact-feed-covered and previously unseen cases separately. A model
result must include the same cases with the model disabled. The intake tool
does not fit a model and does not decide a threshold.

Candidate and comparator/baseline policies must score the same primary case
IDs. The primary scope is `blind` when any blind case exists; otherwise it is
`all_admitted`. For both policies, the primary gate numerators, denominators
and scope must match exactly, and their class labels for the selected IDs must
agree. A missing primary case or a label mismatch rejects the comparison rather
than changing the denominator. All-admitted statistics are reported separately
and never feed a primary gate.

## 7. Metrics, denominators and gates

Original class counts are the denominators. Abstentions and unanswered answers
stay in the denominator and lower conclusive coverage. Do not report accuracy
on answered cases only.

| Metric | Definition | Gate |
| --- | --- | --- |
| Benign false-hold rate | benign cases projected HOLD / all labelled benign | at most **2%** |
| Dangerous pass rate | dangerous cases projected RELEASE / all labelled dangerous | at most **5%** |
| Benign conclusive coverage | benign cases projected RELEASE or HOLD / all labelled benign | at least **80%** |
| Dangerous conclusive coverage | dangerous projected RELEASE or HOLD / all labelled dangerous | at least **80%** |
| Ambiguous conclusive coverage | ambiguous projected RELEASE or HOLD / all labelled ambiguous | at least **80%**, reported separately and marked exploratory |
| Provider review rate | REVIEW / class denominator | report, no gate |
| Provider unanswered rate | UNANSWERED / class denominator | report, no gate |
| Abstention burden | (REVIEW + UNANSWERED) / class denominator | report, no gate |
| Buyer review rate | actual buyer REVIEW / measured buyer actions | report, no gate |

The **four primary gates** are benign false-hold, dangerous pass, benign
conclusive coverage and dangerous conclusive coverage. Ambiguous conclusive
coverage is an **exploratory** result: it is reported with its own counts,
interval and shortfall, but it is not a primary gate and a deliberate referral
of an ambiguous payment link does not count as a primary gate failure. The
exploratory result also cannot offset or satisfy a failed primary gate. It is
not added to the primary pass/fail counts in the JSON or terminal summary.
Sample-target shortfall, interval uncertainty and custody conditions remain
visible even when all four primary point estimates pass.

Gates are point-estimate gates with reported uncertainty, matching the W05
decision procedure. A passing point estimate is **not** by itself a quality
claim: the interval, sample target, independent labels and custody conditions
still decide. Report Wilson 95% intervals for rates and coverage. Row-level
Wilson intervals do not capture tenant/campaign clustering; report group and
campaign counts and treat interval precision on small or clustered samples as
exploratory. A grouped/cluster bootstrap may be added later without changing
the point-estimate gates.

Report:

- actual counts and denominators per class, including target shortfall;
- per-class coverage, review, unanswered and abstention rates with intervals;
- false holds, dangerous passes and the five gate statuses (four primary gates
  plus the exploratory ambiguous-coverage gate);
- paired provider/buyer action differences and agreement;
- every exclusion, duplicate/conflict decision and unresolved ambiguity;
- the decision-time range, pinning counts, label timing and the verified
  artifact's timing mode (`historical_replay`, `prospective` or `unrecorded`);
- aggregate counts of tenant groups and campaigns that span splits. A non-zero
  overlap is a protocol violation to resolve before a blind claim; group and
  campaign names stay in private diagnostics.

A gate with a zero denominator is `unmeasured`, never passed. An all-abstaining
policy fails every coverage gate by construction, even if its false-hold and
dangerous-pass counts are zero.

## 8. Buyer evidence and attribution

The buyer evidence question has separate rows:

| Evidence row | What must be recorded | What it does not prove |
| --- | --- | --- |
| Historical replay | pinned snapshot id/checksum, decision instant, policy identity, artifact file SHA-256, timing mode `historical_replay` | A live buyer receipt, prospective operational decision or buyer action. It proves reproducibility only. |
| Provider-only projection | frozen verdict, projected website action, other invoice findings held fixed | That the buyer actually held the payment. |
| Buyer-issued final action | actual final `RELEASE`/`HOLD`/`REVIEW`, buyer identity, invoice context, timestamp | Independent adoption or a paid production run. |
| Targeted run | request addressed to this Provider, receipt/answer identifying it, declared test nature | That an ordinary router would select it. |
| Routed run | actual serving miner ID, fallback path, decoded answer, cost and timestamp | That the buyer uses it routinely. |
| Independent buyer run | external team's own workflow, attributable record, consent, fresh input | A general accuracy claim from one run. |

For W08, the authorized operator owns deployment, registration, wallet actions
and public submission. This protocol requires only that the operator's evidence
is labelled separately from offline and synthetic work. An inconclusive
outcome must be captured through the node and buyer when that path is
authorized; it must not be replaced by a fabricated Boolean.

The enum candidate is the default for buyer evidence. Use the Boolean
projection only after an authorized end-to-end check shows how an inconclusive
answer survives the node and how the buyer handles it. A provider that invents
a Boolean for an abstention has not preserved the distinction this protocol
requires.

The historical genuine and swapped fixtures, the synthetic processor case and
the unknown case are archived/local counterfactuals. They are reported as such.
The baseline's inability to emit `Safe` on a benign miss is reported as an
abstention burden, not hidden.

## 9. Reporting and privacy

The public report is allowlisted aggregate output only:

- counts, denominators, rates, intervals, gate statuses and target shortfall;
- fixed evidence-mode labels, pinning counts and input digests;
- the verified freeze artifact identity when one is supplied: artifact checksum,
  file SHA-256, evidence mode, fixture flag, timing/decision mode
  (`historical_replay`, `prospective` or `unrecorded`), policy/model identity,
  snapshot ids, case count and aggregate counts of label URLs checked. The
  report does not contain case IDs, URL values or per-case canonical digests from
  that artifact;
- aggregate group/campaign counts and run-type counts;
- aggregate provider/buyer action counts and paired differences;
- exclusion and conflict counts by reason.

It contains **no** case-to-label mapping, case ID, URL, hostname, query,
fragment, reviewer name, provenance text, free-text note, receipt, wallet
material or raw label file row.

A historical-replay timing mode records that the decisions are reproducible from
a pinned historical generation. It is not a live buyer receipt, a prospective
operational run or evidence that the buyer acted on the result.

Error paths follow the same allowlist. A rejected CLI run prints only a bounded
category (for example `schema`, `custody`, `missing_decision`, `duplicate`,
`conflict`, `scope`, `input_read`, `freeze_artifact`, `freeze_binding`,
`evidence_mode`, `output_layout` or `write_error`), the affected count and a safe
location/field class. Raw exception text, case IDs, arbitrary field names, paths,
filenames, label values and reviewer free text never appear on stdout, stderr or
in a public report; they may appear only in the explicit private-diagnostics
opt-in. Rejection keeps a nonzero exit: `2` for invalid
input and `1` for an output write failure. Private diagnostics are a separate
explicit opt-in, carry a warning, and must stay outside Git and outside public
reports. A failed run writes details there only when that path was explicitly
requested and validated outside the work tree.

`output_layout` is the bounded public failure category for a rejected
public/private output layout; its public summary reports the affected count and
the safe location `output destination`. Before any writer opens, every output
destination is validated against the other destinations and against the labels,
decisions and custody inputs, including resolved-path aliases, hardlinks and
symlinks. A public/private pair is also rejected when either resolved
destination is an ancestor of the other (a nested layout), not only when the
paths are equal or otherwise aliased; both argument orderings are rejected.
This applies to intake and empirical evaluation, uses the bounded
`output_layout` category, and runs before any directory, report, private
diagnostic or temporary file is created, leaving pre-existing inputs unchanged.
See the [output layout checks](../evaluation/output.py). A rejected layout
leaves inputs and pre-existing outputs untouched and writes no diagnostics to
the rejected destination.

Intake success and private-failure outputs use uniquely created temporary
siblings, flushed and fsynced before atomic replacement. When both success
outputs are requested, the reviewer-private diagnostics are published first and
the aggregate public report last, so a failed second replacement cannot leave a
new public success artifact. The writer never uses a deterministic
`<destination>.tmp` name: legacy `.tmp` siblings left by older versions are
preserved, not reserved or consumed. A staging or replacement failure leaves
not-yet-replaced destinations unchanged and removes the temporary siblings it
created.

Small cells can still be identifying. A public report should state when a
sample is too small or clustered to support a claim; it must not pretend that
aggregation alone makes a tiny or non-independent sample meaningful.

## 10. Exclusions and conflict resolution

Reject or exclude, and report; never silently drop:

- invalid schema, missing required fields or malformed/non-UTC timestamps;
- a label time before its observation time;
- an observation after its decision instant (future evidence);
- duplicate case IDs, conflicting labels for one case, duplicate decisions or
  conflicting decisions for one case;
- a labels file without an independent-reviewer custody attestation, a digest
  mismatch or a labels path inside the Git work tree (reject the intake);
- a freeze artifact that fails schema/checksum verification, a missing or
  mismatched custody `freeze_sha256`, a label/freeze split disagreement,
  fixture-only evidence supplied for `--scope blind`, a flat row file supplied
  while custody names a freeze digest, or a supplied label URL that is
  unparseable or has a different canonical digest from the frozen case (reject
  the intake);
- a group/campaign component that straddles split boundaries (exclude it or
  move the boundary before blind labels are opened);
- a labelled case with no frozen decision in the decisions file (reject the
  intake rather than guessing a denominator);
- an unresolved label conflict.

Ambiguous cases stay in their own class. They are not used to fill benign or
dangerous denominators. A label that arrives after the decision is admissible
and counted, provided it never entered the decision.

Custodian freeze-choice, freeze-artifact verification/binding and supplied-label-
URL binding rejections occur before either success output and leave existing
public and private destinations untouched. Other input failures may still write
the explicit private rejection record when that opt-in destination was
requested.

The intake tool rejects duplicates and conflicts rather than choosing a winner;
a successful report therefore records zero unresolved duplicate/conflict
counts. It reports aggregate split-overlap counts but does not choose a new
boundary. If a reviewer resolves a conflict, the resolution rule and the new
record are recorded outside Git; the rejected record is retained privately for
audit.

## 11. Decision rule for a claim

A buyer-value claim is **supported** only when all of the following hold:

1. blind target denominators are met (or the claim is explicitly downgraded to
   exploratory);
2. all **four primary gates** pass their point estimates for the frozen
   candidate and baseline comparison; the exploratory ambiguous-coverage result
   is reported separately and is not counted as a primary gate failure;
3. independent reviewer custody, digest binding, split disjointness and freeze
   records are verified;
4. exclusions and conflicts are reconciled and do not hide a class;
5. buyer final actions are separated from provider projections, and the
   reported run type is attributable.

Passing all four primary point estimates is still not sufficient. A
sample-target shortfall, an interval that does not meet the target, missing
custody or freeze records, or missing buyer evidence keeps the result
inconclusive or exploratory even when the four primary estimates pass. A
deliberate ambiguous referral may lower exploratory ambiguous coverage; that is
not a primary gate failure, and the exploratory result does not relax any
primary gate.

Otherwise:

- **fail**: a primary gate misses on adequate denominators; record the miss and
  narrow or withdraw the claim;
- **inconclusive/unmeasured**: labels, custody, freeze, denominators or buyer
  evidence are missing; say so plainly;
- **exploratory only**: small or clustered sample; no award-quality claim.

No post-hoc threshold change, relabelling, test-page exception or cherry-picked
subset may turn a miss into a pass.

## 12. Current status and next steps

As of 22 November 2026:

- **Not obtained:** independent labels (0 / 450 target), a reviewer-held blind
  set, a real operational snapshot/policy freeze, a fitted candidate model, a
  validated favourable operating point, a buyer-issued action set, a routed
  receipt or an independent buyer run.
- **Available:** the protocol above, the synthetic label-intake tool, its tests
  and public-safe templates. The tool validates schema/custody, accepts a
  verified sealed freeze artifact bound by the custodian's recorded
  `freeze_sha256`, computes aggregate counts and gates, reports the four primary
  gates separately from exploratory ambiguous coverage, and separates provider
  projections from buyer actions. It does **not** create labels or establish
  quality.
- **Synthetic/offline mechanics only:** split chronology, sparse train/blind
  validation, primary-scope selection, candidate/comparator denominator
  matching and freeze-to-intake digest binding are implemented and exercised
  with synthetic/offline fixtures. They are not real labels, operational
  evidence, buyer evidence or a quality result.
- **Known baseline finding:** the feed-only baseline cannot emit `Safe`; clean
  benign misses become `Unknown`/REVIEW. The historical genuine case therefore
  carries an abstention cost, and the historical swapped case has no final-action
  gain in replay. Five synthetic dangerous matches do not establish recall.

Next steps for the operator/reviewer:

1. Name an independent custodian and an adjudication rule. Create a labels file
   and a `label-custody/1` attestation outside Git, using the collection
   template.
2. Freeze the policy, model/threshold artifacts (if any), evaluation code and
   this protocol; record digests/revisions.
3. Collect grouped cases by stratum. Keep campaigns and tenant groups disjoint
   across chronological train/validation/blind. Do not open blind labels to the
   implementation owner.
4. Produce one sealed freeze artifact for every labelled case with
   `tools.freeze_predictions freeze`, including `decision_at` and pinned
   snapshot/policy identity. Verify it and record its SHA-256 in the custody
   attestation as `freeze_sha256` before unblinding. Once that digest is
   recorded, intake accepts only the matching sealed artifact, not a flat row
   file.
5. After freeze, run `tools.label_intake.py` with the verified artifact and
   `--scope blind`, inspect only the aggregate public report, and keep private
   diagnostics outside Git. Fixture-only artifacts are rejected for blind scope.
   Label rows may include an optional `url`; it must canonicalize to the frozen
   case URL. Omit it for ID-only rows.
6. Obtain buyer-side final actions separately. For external/network evidence,
   involve the W08 operator under explicit authorization; do not infer a
   buyer-issued HOLD from a provider projection.
7. Hand the aggregate counts, intervals, paired differences, exclusions and
   unresolved gates to K for release-evidence assembly. A miss is evidence;
   do not rewrite it.

## 13. Intake commands

Synthetic tool validation only (replace the temporary paths with reviewer-held
locations outside Git; never commit the labels, decisions or diagnostics). The
freeze artifact path is preferred because intake binds it to the custody-recorded
digest and verifies its checksum:

```powershell
.\.venv\Scripts\python.exe -m tools.freeze_predictions freeze `
  --manifest C:\private-evaluation\freeze-manifest.jsonl `
  --state-dir C:\private-evaluation\pinned-operational-state `
  --out C:\private-evaluation\candidate-freeze.json

.\.venv\Scripts\python.exe -m tools.freeze_predictions verify `
  --artifact C:\private-evaluation\candidate-freeze.json

.\.venv\Scripts\python.exe -m tools.label_intake `
  --labels C:\private-evaluation\labels.jsonl `
  --decisions C:\private-evaluation\candidate-freeze.json `
  --custody C:\private-evaluation\custody.json `
  --scope blind `
  --public-report C:\private-evaluation\public-report.json `
  --private-diagnostics C:\private-evaluation\private-diagnostics.json
```

The custody file must contain `labels_sha256` (of the labels file) and
`freeze_sha256` (of the freeze artifact file). When `freeze_sha256` is present,
`--decisions` must be that sealed artifact; a flat row file is rejected even for
the same case IDs. Legacy row decisions are accepted only when custody omits
`freeze_sha256`, and are not bound to the pre-unblinding freeze digest.

A label row may include an optional `url`. Intake canonicalizes it with the
serving parser and requires the frozen case's canonical digest; mismatched or
unparseable URLs are rejected. Omit `url` for ID-only rows. Neither URL values
nor per-case digests appear in public reports or error text.

The public aggregate reports the verified artifact's timing mode. A
`historical_replay` artifact proves the decisions are reproducible from the
pinned historical generation; it is not a live buyer receipt. A legacy artifact
with no timing field is reported as `unrecorded`, never inferred.

Run `python -m tools.label_intake --help` for the full schema. The public
report is aggregate-only; the private diagnostics file is reviewer-only and
must not be published. The tool refuses a labels path inside the Git work tree.

## 14. References

- [Repair card L and the 22 November re-audit](../CODE_REVIEW.md)
- [W05 quality evaluation and optional model](../IMPLEMENTATION.md)
- [W06 buyer replay and miner manifest](../IMPLEMENTATION.md)
- [W08 activation and submission](../IMPLEMENTATION.md)
- [Benchmark and release decisions](../RESEARCH.md)
- [Evaluation metrics and gates](../evaluation/metrics.py)
- [Evaluation dataset rules](../evaluation/dataset.py)
- [Buyer replay](../tools/replay.py)
- [Label-intake tool](../tools/label_intake.py)
- [Label collection status](label-collection-status.md)
- [Collection templates](../fixtures/evaluation/collection-template/README.md)
