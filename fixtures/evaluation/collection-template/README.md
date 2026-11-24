# Public-safe label collection template

**This directory is a template, not evidence.** It contains reserved `.test`
names and placeholder identities only. It has no real labels, merchant URLs,
reviewer identities, receipts or provider results. Do not count these rows
toward the 200 benign / 200 dangerous / 50 ambiguous blind target.

The template is for the independent reviewer/custodian. Copy it to a private
location **outside the Git work tree** before replacing placeholders. The
intake tool rejects a labels file that is inside the repository.

## Files

| File | Purpose |
| --- | --- |
| `labels-template.jsonl` | One placeholder label row per example class and split. Replace every value and add the real rows. |
| `custody-attestation-template.json` | `label-custody/1` attestation. The generic public copy keeps `labels_sha256` and `freeze_sha256` as placeholders. The current restricted pilot packet copy is pre-bound to the sealed freeze digest; fill only the reviewer, time, statement and labels digest there. |
| `decisions-template.jsonl` | Legacy row-oriented decisions schema. The current blind handoff uses a sealed freeze artifact, not this template. |

For the current pilot, use the restricted packet copy at
`.local/pilot/2026-11-24/reviewer-packet/custody-attestation-template.json`.
It already contains the actual sealed-freeze digest in `freeze_sha256`; do not
copy that value into this public generic template. See the
[IE-2 reviewer handoff](../../../docs/ie2-reviewer-handoff.md) for the current
sequence and digest-only verification command.

## Do not put private material here

- No real case IDs, URLs, merchant names, reviewer names or labels.
- No full payment links, query strings, receipts, wallet material or private
  correspondence.
- The `url` field in the decisions file is accepted for compatibility and is
  always discarded by the tool. Use a reserved `.test` value in this template;
  omit it for real data unless the private source already contains it.
- Keep real labels, private diagnostics and the case-to-label mapping outside
  Git. Publish only the aggregate public report after review.

## Schema

The intake tool rejects duplicate case IDs, conflicting labels for one case,
duplicate or conflicting decisions, missing decisions, malformed/non-UTC
timestamps and a custody digest mismatch. It never chooses a winner for a
conflict; resolve the audit privately and resubmit a clean file.

### Labels (`labels-template.jsonl`)

One JSON object per line. Required unless marked optional.

| Field | Type | Rule |
| --- | --- | --- |
| `case_id` | string | Unique non-empty case identifier. |
| `label` | string | `benign`, `dangerous` or `ambiguous`. |
| `label_time` | ISO-8601 UTC | When the label was established; `Z` or `+00:00`. May be after `decision_at`. |
| `reviewer` | string | Person or pseudonym who established the label. |
| `provenance` | string | How the label was established, independently of the Provider/feed. |
| `group` | string | Registrable-domain or private-suffix tenant group. |
| `campaign` | string | Collection/adjudication campaign. |
| `split` | optional string | `train`, `validation` or `blind`. |
| `observation_time` | optional ISO-8601 UTC | When the case was observed; must not be after its decision or label. |
| `notes` | optional string | Private notes. Never appears in the public report. |
| `url` | optional string | Accepted and discarded; never appears in either output. |
| `language` | optional string | Merchant language/script, for private diagnostics. |
| `merchant_type` | optional string | Buyer-side merchant/processor category, for private diagnostics. |

### Decisions (`decisions-template.jsonl`)

| Field | Type | Rule |
| --- | --- | --- |
| `case_id` | string | Must match a label row. |
| `provider_verdict` | string or null | `Safe`, `Suspicious`, `Malicious`, `Unknown`, or `null` for no answer. |
| `decision_at` | ISO-8601 UTC | Frozen decision instant. |
| `observation_time` | optional ISO-8601 UTC | Must not be after `decision_at`. |
| `buyer_action` | optional string | Actual final invoice action: `RELEASE`, `HOLD`, `REVIEW`, or null/absent when unmeasured. |
| `run_type` | optional string | `targeted`, `routed`, `independent`, `local`, `synthetic` or `unspecified`. |
| `notes` | optional string | Private notes. Never appears in the public report. |
| `url` | optional string | Accepted and discarded. |
| `snapshot_id` | optional string | Pinned evidence identity, if available. |
| `policy_id` | optional string | Pinned policy identity, if available. |

Provider verdict to projected action is fixed: `Safe` -> RELEASE, `Malicious`
-> HOLD (projected only), `Suspicious`/`Unknown` -> REVIEW, null -> UNANSWERED.
A provider-projected HOLD is **not** a buyer-issued HOLD. The tool counts buyer
actions only when explicitly supplied. Keep buyer identity, invoice context,
receipt/attribution details and any restricted evidence in a separate
reviewer-held record or private notes; the public aggregate needs only the
action and run type.

### Custody (`custody-attestation-template.json`)

```json
{
  "schema_version": "label-custody/1",
  "reviewer_custody": true,
  "reviewer": "reviewer-placeholder",
  "attested_at": "2026-11-22T18:00:00Z",
  "labels_sha256": "<replace with the lowercase sha256 of the labels file>",
  "freeze_sha256": "<replace with the lowercase sha256 of the sealed freeze artifact>",
  "statement": "I retain the case-to-label mapping outside the repository and attest that the labels were established independently of the Provider/feed, and that the sealed freeze digest above is the one I reviewed."
}
```

`reviewer_custody` may be `true` or `"reviewer_held"`. `labels_sha256` must
match the exact labels file bytes. `freeze_sha256` must match the exact sealed
freeze artifact file bytes. When `freeze_sha256` is present, intake requires the
sealed artifact as `--decisions`; a flat row file is rejected even when it has
the same case ID. `attested_at` must not be earlier than the latest
`label_time`.

The public generic template keeps both digests as placeholders. The current
pilot packet copy is the one to complete: it already contains the actual sealed
freeze digest in `freeze_sha256`, so the reviewer fills the labels digest,
reviewer identity, time and statement outside Git.

## Workflow

For the current pilot, the freeze is **already sealed** and the restricted packet
copy already has `freeze_sha256`. Do not re-freeze and do not open prediction
fields before labels are sealed. The generic public template remains a
placeholder. For any new run, freeze the policy/model/thresholds and evaluation
code before opening blind labels; fit only on `train`, calibrate on
`validation`, and never tune on `blind`.

1. Copy the labels template and the current restricted packet custody template
   to private locations outside Git. Do not copy predictions or verdict values.
2. Independently label cases using evidence separate from the feed. Replace the
   placeholder label rows and add the real rows. Keep the labels file outside
   Git.
3. Compute the labels digest:

   ```powershell
   (Get-FileHash -Algorithm SHA256 -LiteralPath <PRIVATE_LABELS_JSONL>).Hash.ToLower()
   ```

4. Fill `labels_sha256` in the current packet custody copy. Its `freeze_sha256`
   is already the sealed artifact file digest. If using this generic template
   for a different frozen run, fill `freeze_sha256` from the sealed artifact
   digest as well. Use OS hashing only; do not run a verifier that prints
   verdict counts.
5. Fill reviewer, attestation time and statement, and keep the attestation
   outside Git if it names a private reviewer.
6. After labels and custody are sealed, run intake with the sealed artifact as
   `--decisions` and `--scope blind`:

   ```powershell
   .\.venv\Scripts\python.exe -m tools.label_intake `
     --labels <PRIVATE_LABELS_JSONL> `
     --decisions <SEALED_FREEZE_ARTIFACT_JSON> `
     --custody <CUSTODY_ATTESTATION_JSON> `
     --scope blind `
     --public-report <PUBLIC_AGGREGATE_REPORT_JSON> `
     --private-diagnostics <PRIVATE_DIAGNOSTICS_JSON>
   ```

   `--private-diagnostics` is an explicit reviewer-only opt-in. It prints a
   warning and must stay outside Git. Omit it when only the aggregate public
   report is needed.

7. Review the aggregate report for counts, denominators, Wilson intervals,
   gate statuses, exclusions and paired provider/buyer actions. Do not publish
   a quality claim unless the target denominators, custody, freeze and buyer
   evidence are all real. This template does not satisfy any of them.

## Split and campaign rules

- Chronological `train` < `validation` < `blind` by observation time.
- Keep tenant groups and campaigns disjoint across splits. Do not reuse a
  campaign to fill a class.
- Aliases and near duplicates are grouped or collapsed before splitting.
- A label may arrive after `decision_at`; that is normal. It must never enter
  the decision. An observation after its decision is future evidence and is
  rejected.
- Public test-page identities and blind labels stay out of tuning.
- Ambiguous cases remain their own class and are not used as benign or
  dangerous denominators.

## Expected tool behavior on this template

The placeholder `labels_sha256` and `freeze_sha256` are not valid 64-character
digests, so the tool rejects the generic template until they are replaced. The
current packet custody copy has the actual freeze digest but still needs the
labels digest and reviewer fields. The tool also rejects a labels file inside
the Git work tree. Run `python -m tools.label_intake --help` for the current
schema and commands.
