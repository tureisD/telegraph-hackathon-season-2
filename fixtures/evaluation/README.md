# Evaluation fixtures

These files are synthetic. They contain reserved `.test` hosts only and never
real merchant URLs, labels, receipts or feed contents. Nothing here measures
production quality.

## `toy.jsonl` (stage 1)

Plain fixture manifest scored by the default `--scorer fixture` path. Its
`expected_verdict` values are recorded fixture decisions, not policy or model
predictions. The documented command is unchanged:

```powershell
.\.venv\Scripts\python.exe -m tools.evaluate --manifest fixtures/evaluation/toy.jsonl --state-dir .local/demo --report .local/toy-report.json
```

## `demo-policy.jsonl` (stage 2)

Synthetic policy-regression manifest scored against the pinned demo
generation:

* `snapshot_id`: `snap-20261121T120000Z-01d6f6e9d9`
* `policy_id`: `baseline-feed-only-v1`
* `as_of`: `2026-11-21T12:00:00Z`

It exercises exact matches, a fragment-exact match, domain matches, a
two-source match, same-host siblings, feed-uncovered clean misses, delegated
processor domain hits and ambiguous rows. Groups and campaigns are disjoint
across `train`, `validation` and `blind`.

Every verdict comes from the production path
`parse_url` + `GenerationStore.open_snapshot` + `policy.decide`. The report
computes metrics from the actual `provider_verdict`; `expected_verdict` stays a
frozen regression oracle (baseline `Malicious` for hits, `Unknown` for misses).
Labels are synthetic ground truth. A benign row that the demo feed covers is a
false hold, and every benign miss is `Unknown` because the feed-only baseline
cannot emit `Safe`; the benign coverage gate therefore fails by construction.
That is an honest fixture finding, not a quality claim.

The `group` field is validated against the serving parser's canonical
`tenant_group`. For reserved `.test` hosts the parser has no public-suffix
entry and conservatively returns the whole hostname, so subdomain rows carry
their full hostname as the group. A declared group that does not match is
excluded as `group_mismatch`; the supplied string is never trusted for split
evidence.

## `empirical.jsonl` (stage 3, empirical mechanics)

This manifest demonstrates the frozen-decision empirical mode, not blind
quality. Every row has its own `decision_at`, `snapshot_id` and optional
`decision_policy_id`. Decisions are made against the pinned generation at that
instant; `label_time` may be later and is recorded but never passed to
`policy.decide`.

The fixture uses two immutable synthetic generations:

| Generation | Fixture source | Snapshot id | What it proves |
| --- | --- | --- | --- |
| t1 | `fixtures/feeds/demo` | `snap-20261121T120000Z-01d6f6e9d9` | `future-hit.test/pay` is clean and the earlier decision is `Unknown` |
| t2 | `fixtures/evaluation/empirical-feeds/t2` | `snap-20261122T120000Z-dfa182dbca` | the same URL is an exact hit and the later decision is `Malicious` |

The t1 row is scored after t2 is already the current pointer, proving the run
uses the pinned id rather than the current generation. A later feed hit cannot
change the earlier prediction.

Regenerate both generations in a temporary state directory. **Both outputs must
live outside the state tree** in a separate output directory:

```powershell
$state = Join-Path $env:TEMP ("telegraph-empirical-" + [guid]::NewGuid().ToString())
$out = Join-Path $env:TEMP ("telegraph-empirical-output-" + [guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $out | Out-Null
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/feeds/demo --state-dir $state
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/evaluation/empirical-feeds/t2 --state-dir $state
.\.venv\Scripts\python.exe -m tools.evaluate --manifest fixtures/evaluation/empirical.jsonl --state-dir $state --scorer empirical --report (Join-Path $out 'empirical-public-report.json') --diagnostics-out (Join-Path $out 'empirical-private-diagnostics.json')
```

Destination layouts are rejected before any writer opens when an output
resolves into the `--state-dir` tree, aliases the manifest or model artifact,
or aliases the other output through `..`/separator normalization, a hardlink or
a symlink. Nested public/private destinations are rejected in either ancestor
direction, with either flag order, before any directory, file or temporary
sibling is created. A rejected layout writes nothing (bounded category
`output_layout`). Completed outputs are staged as **uniquely created** temporary
siblings, flushed and fsynced, then atomically replaced. When both outputs are
requested, reviewer-private diagnostics publish first and the public aggregate
last; a failed public replacement cannot leave a new public success artifact.
Legacy `<destination>.tmp` siblings are preserved, never reserved or consumed.
A failed publication is not reported as success.

The run is labelled `empirical_retrospective` with `data_origin=synthetic`.
`--report` is the **shareable public aggregate**: counts, denominators,
uncertainty, pinning counts, policy/snapshot identities, origin, aggregate
buyer actions (`Safe -> RELEASE`, `Malicious -> HOLD`,
`Suspicious/Unknown -> REVIEW`) and provisional gates. It contains no case ID,
row or line identifier, filename, free-text provenance/notes, group key or URL
fragment. `--diagnostics-out` is an explicit reviewer-controlled export that
may contain case IDs, row identifiers and free text; keep it outside Git and
never publish it. If `--diagnostics-out` is omitted, no private diagnostics file
is created.

**Primary scope and comparator.** `primary_scope` is `blind` when a blind split
exists, otherwise `all_admitted`. Candidate metrics and gates use only that
primary scope. With a model artifact, the nested `baseline` comparator is
scored on the same primary case IDs and class denominators; its
`primary_scope` and `case_count` identify the basis. Its
`provider_verdict_counts` are labelled `provider_verdict_counts_scope:
all_admitted`, and its separate `all_admitted_provider_metrics` never feed the
primary gates. Matching gate denominators between candidate and comparator are
the acceptance check. The public aggregate itself never exposes case IDs.

Use `--group-privacy hashed` or `--group-privacy omitted` for restricted
manifests; plain group IDs are refused for non-`.test` data. Public and private
outputs reconcile for the same run but follow different privacy rules.

`--evidence-mode prospective_shadow` is available when every `label_time` is
strictly after its `decision_at`. That label describes the run shape, not a
claim that the labels are independent or reviewer-held. Synthetic data remains
synthetic evidence in either mode.

Final synthetic Q/R follow-up run: 10/10 rows admitted, 6 Malicious / 4
Unknown, buyer actions 6 HOLD / 4 REVIEW / 0 RELEASE. Public aggregate
`.local/final5/empirical-output/public-report.json`, SHA-256
`F6AB12C3315A26C4FC13E629052EB9249A952C79C75E2F79E7C79B725209B607`;
reviewer-only diagnostics
`.local/final5/empirical-output/private-diagnostics.json`, SHA-256
`2F8DF8C303FAF4A793B76B1C98FB2D4CAE837EC323EB82AA613C742EAF4A1364`.
Both are outside the empirical state tree. These are synthetic fixture results,
not blind or buyer evidence.

A model-enabled verification run using `model-toy.json` produced
`.local/final5/empirical-output/model-public-report.json` (SHA-256
`97255B185EDEEA1E3B26735EE53D88D4BF62FEDA56FE02B2AF027D35683C2F23`). It
reports `primary_scope=blind`, comparator `case_count=10`,
`provider_verdict_counts_scope=all_admitted`, a separate
`all_admitted_provider_metrics`, and candidate/comparator gate denominators
`4/4/5/5`. The artifact is synthetic and not a quality claim.

### Sampling frame (IE-1)

`sampling-frame.json` is a public-safe aggregate input for
`tools.evaluate --sampling-frame`. It reports target 450, **0 labeled**, **30
unlabeled** batch-001 candidates, eight strata, zero candidate URLs visited and
per-class shortfall. The public report adds only counts; it contains no
campaign, group, case or URL locator. Unlabeled candidates are not labels.

### Frozen predictions (IE-3)

`tools.freeze_predictions.py` provides `freeze`, `verify` and `compare` over
label-free manifests. Operational mode requires `synthetic=false` snapshots;
`--allow-synthetic-fixture` is the explicit fixture path and permanently marks
the artifact fixture-only. `compare` requires the same case IDs, decision
instants, snapshot identities and `canonical_url_sha256` for candidate and
feed-only baseline; a sibling substitution under the same case ID exits 2 and
leaves the destination untouched, while the same canonical input serialized in
separate manifests pairs. The synthetic smoke froze 10 cases, verified both
artifacts and compared 10 matched cases at `primary_scope=blind`.

A verified freeze artifact can be passed directly to `tools.label_intake`. The
custody attestation must bind the exact `freeze_sha256`; blind intake requires
operational (non-fixture) evidence and checks case, split, time, snapshot and
policy consistency. Changed verdicts, wrong freeze digests, split mismatches and
fixture-as-operational claims are rejected. Ordinary row-oriented decisions
remain accepted. The synthetic smoke used `--scope all` and produced an
aggregate report bound to the freeze digest. This is synthetic mechanics, not
quality evidence.

Regenerate the demo state first:

```powershell
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/feeds/demo --state-dir .local/demo
.\.venv\Scripts\python.exe -m tools.evaluate --manifest fixtures/evaluation/demo-policy.jsonl --state-dir .local/demo --scorer policy --as-of 2026-11-21T12:00:00Z --report .local/demo-policy-report.json
```

## Independent-reviewer collection template

[`collection-template/`](collection-template/) contains public-safe placeholder
rows for reviewer labels, frozen decisions and a `label-custody/1` attestation.
It is a template, not evidence; its placeholder digest is deliberately invalid
and the tool rejects it until replaced. Copy it outside Git before use.

[`tools/label_intake.py`](../../tools/label_intake.py) validates reviewer-held
labels against frozen decisions and the custody attestation. Its public output
is `--public-report`; `--private-diagnostics` is reviewer-only. The intake tool
refuses a labels path inside the Git work tree. The predeclared target, split,
custody, exclusion and gate rules are in
[`docs/evaluation-protocol.md`](../../docs/evaluation-protocol.md).

On rejection, the public CLI and public report emit only a bounded `category`,
`count` and safe `location`; case IDs, field values, paths, filenames and free
text stay in the explicitly requested private diagnostics file (or nowhere when
it is omitted). The tool reports the four primary gates separately from the
exploratory ambiguous-coverage gate: `gate_summary.primary` covers
benign-false-hold, dangerous-pass and the two conclusive-coverage gates, while
`gate_summary.exploratory` marks ambiguous coverage as
`counted_as_primary_failure: false`. An exploratory miss is not a primary gate
failure.

Card R publication is atomic: the tool validates labels/decisions/custody and
all input-output identities before writing, stages each output as a uniquely
created temporary sibling, flushes and fsyncs it, then replaces atomically.
Private diagnostics publish first and the public report last. Legacy
`<destination>.tmp` siblings are preserved and never reserved or consumed. A
rejected layout reports only `category=output_layout`, `count` and
`location=output destination`; staging/replacement failures are `write_error`
and leave existing outputs unchanged.

Current collection status is **0 / 450 labels**; batch 001 has 30 unlabeled
live-CERT discovery candidates from 126,457 validated domains, with no candidate
URL visited and no operational snapshot/policy frozen. See
[`docs/label-collection-status.md`](../../docs/label-collection-status.md) and
the private reviewer procedure in
[`docs/ie2-reviewer-handoff.md`](../../docs/ie2-reviewer-handoff.md). External
evidence is listed in
[`docs/app3-operator-handoff.md`](../../docs/app3-operator-handoff.md).

The APP-2 buyer-enum layer rejects Boolean-shaped, forged-enum and
contradictory answered records before action and re-projects arbitrary case IDs
and finding names to opaque public identity; see
[`docs/buyer-enum-integration.md`](../../docs/buyer-enum-integration.md). The
local demo still returns `REVIEW` for buyer-enum fixture URLs absent from the
ordinary demo generation; tests cover the bound HOLD/RELEASE and sibling binding
flows.

No independent labels, reviewer-held blind set, fitted model, buyer-issued HOLD,
routed receipt or external buyer run exists in this checkout. The protocol and
intake tooling are not quality evidence.

## `model-toy.json` (stage 2, optional)

A hand-written synthetic logistic artifact. It was **not** trained or fitted on
any manifest, and its coefficients have no quality meaning. It only exercises
the artifact loader, deterministic feature extraction, sigmoid scoring, model
scope checks and the paired baseline/model report.

Artifact schema (`w05-linear-model/1`):

| Field | Meaning |
| --- | --- |
| `schema_version` | `w05-linear-model/1` |
| `artifact_id` | Stable model id, e.g. `synthetic-demo-logistic-1` |
| `feature_schema_version` | Optional; only `url-features/1` is supported when present |
| `feature_order` | Stable ordered names from `threat_provider.model.FEATURE_NAMES`; no duplicates |
| `coefficients` | Finite numbers, exactly one per feature |
| `intercept` | Finite number |
| `transforms` | Optional map from a feature name to a transform object such as `{"kind": "identity"}` or `{"kind": "log1p"}`; default identity |
| `parameters` | Optional fixed `brand_tokens` and `shared_host_suffixes` |
| `scope` | `max_url_bytes`, `allowed_schemes`, optional `max_hostname_bytes`; IP literals are always rejected |
| `checksum` | `sha256:<hex>` over canonical JSON (sorted keys, compact separators, UTF-8) with `checksum` excluded |

Loading rejects missing fields, wrong types, non-finite numbers, duplicate or
unknown feature names, coefficient-length mismatches, invalid transforms/scope
and checksum mismatches. There is no partial-scoring fallback.

Thresholds are separate frozen caller configuration, not artifact fields:

```powershell
.\.venv\Scripts\python.exe -m tools.evaluate --manifest fixtures/evaluation/demo-policy.jsonl --state-dir .local/demo --scorer policy --model-artifact fixtures/evaluation/model-toy.json --low-threshold 0.35 --high-threshold 0.65 --as-of 2026-11-21T12:00:00Z --report .local/demo-policy-model-report.json
```

The paired report shows how the same frozen cases move between the baseline and
the model-enabled policy (Safe/Suspicious/Unknown transitions, abstentions and
fresh-Malicious preservation). It is fixture-only evidence; no blind labels,
calibration or real model quality are measured.
