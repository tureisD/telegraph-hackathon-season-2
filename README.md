# Telegraph URL reputation Provider

A callable URL reputation Provider for agents reviewing supplier payment links.
It answers with evidence-backed signals, abstains when evidence is insufficient,
and keeps supplier identity and payment authorization on the buyer side.

This repository also contains the offline decision replay and the evidence
needed to connect a real Telegraph request to the miner that served it.

## Status

**24 November 2026.** The production HTTP service answered six processor-candidate requests on loopback against a freshly downloaded CERT Polska snapshot of 126,865 domains. All six returned `Unknown`; a separate feed-listed control returned `Malicious`. The independent label count is zero. Public deployment, Telegraph routing and an actual buyer decision are pending. [Run record and review](CODE_REVIEW.md)

| Work order | Scope | State |
| --- | --- | --- |
| W01 | Foundation, health/readiness, captured child contracts | Implemented |
| W02 | URL parsing and matching keys | Implemented |
| W03 | Feed ingestion and immutable snapshots | Implemented for the synthetic demo and CERT-only operational refresh, including overlapping-refresh merge/retry, conditional-304 validation, unreadable-prior abort/retry, missing-prior plan abort/restore and the fixture-state guard; one dated live CERT observation exists, recurring transport and PhishTank permission remain unverified |
| W04 | Decision policy and HTTP adapters | Implemented, including explicit `production`/`demo`/`replay` modes and an 8 KiB ingress body limit |
| W05 | Evaluation harness and optional model | Harness, synthetic policy/model runs, empirical decision-time mode, scored-event admission, sparse chronology, shared comparator scope, public/private output separation, atomic intake publication, sampling frame and label-free freeze/compare implemented; real blind labels pending |
| W06 | Buyer replay, invoice/buyer-enum reference and miner manifest | Replay allowlist, manifest-derived external-path verification, invoice-app reference and APP-2 enum integration documented. Live registration, independent app consumption and buyer evidence pending |
| W07 | Load, recovery and deployment | Final 600 s load, cold-start, HTTP 100k/40k benchmark (14/14) and committed recovery run (17/17) recorded; distinct demo/production volumes and 33 static checks. Docker execution remains pending |
| W08 | Activation and submission (operator access) | Blocked on operator |

[CODE_REVIEW.md](CODE_REVIEW.md) records the 21 November review and the
22 November re-audits with repair cards A–P and the Q/R follow-ups. That scope
is complete; IE-1/IE-3 and APP-1/APP-2 are complete at local reference scope.
The tree is frozen for the final evidence set. The planning sources are
`IMPLEMENTATION.md` and `RESEARCH.md`,
[feed operations](docs/feed-operations.md) documents the updater,
[evaluation protocol](docs/evaluation-protocol.md) fixes the independent buyer
protocol, [invoice-app integration](docs/invoice-app-integration.md) and
[buyer enum integration](docs/buyer-enum-integration.md) define the app roles,
[IE-2 reviewer handoff](docs/ie2-reviewer-handoff.md) and
[APP-3 operator handoff](docs/app3-operator-handoff.md) list external evidence,
and [label-collection status](docs/label-collection-status.md) records
collection progress.

Historical demo benchmark source fingerprint (rule 2):
`910c2d881ab2ff1972ace759a3c776a2d0ecb82055689a0acd3ec4544b07cc3f`
over **109 files**. The final 600-second run completed **344,479 requests at
574.079 req/s** with warm p95 **123.929 ms**, zero correctness failures and exit
0. Full report hashes are in [RELEASE.md](RELEASE.md).

The five independent re-review findings (APP-2 binding/identity, IE-3
canonical comparison and freeze→intake binding, Q interrupted-first-publication
recovery) are repaired and covered; the lead reproduced all five 18/18. The
earlier `09274b95…b225` (109 files), `d94899ad…13be` (94 files),
`c67a986d…b90e9` (90 files) and `3bbd8dd7…d451` (88 files) sets remain
historical evidence, as do the version-1 `94a5eea9…a0d1` reports. None was
rewritten by the repairs.

The 600-second pre-cache load report is retained unchanged at
`.local/load-600s-before-cache.json` (SHA-256
`bc366137f5dab9b574f5988342c7db8015ef45c433d38702314376b04fdb108b`). It is a
schema-1 report with no source fingerprint and no cold-process claim. It is
historical evidence, not the current revision's result, and its warm p95
215.257 ms missed the 150 ms target. The phase-2 report with fingerprint
`94a5eea9…a0d1` is likewise preserved as historical revision-1 evidence; the
version-2 rule does not rewrite it.

## Install

Requires Python 3.11 on Windows (`.venv\Scripts\python.exe`) or Linux
(`.venv/bin/python`).

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.lock
.\.venv\Scripts\python.exe -m pip install --no-deps -e .
```

`pyproject.toml` carries the direct dependency pins; `requirements.lock` is the
full environment that produced the recorded test results.

## Test

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

All default tests are offline. They need no wallet, feed access or network.

## Run

### Production with current CERT evidence

With permitted CERT access, run a one-shot refresh, then start the service. The production process uses the system clock and a separate state directory. The serving path reads the local evidence and never visits the submitted URL.

```powershell
Remove-Item Env:THREAT_PROVIDER_AS_OF -ErrorAction SilentlyContinue
$env:THREAT_PROVIDER_MODE = "production"
$env:THREAT_PROVIDER_STATE_DIR = ".local/submission-live/production-state"
.\.venv\Scripts\python.exe -m tools.sync_feeds --mode operational --source cert --allow-network --state-dir $env:THREAT_PROVIDER_STATE_DIR
if ($LASTEXITCODE -ne 0) { throw "CERT refresh failed" }
.\.venv\Scripts\python.exe -m uvicorn threat_provider.api:app --host 127.0.0.1 --port 8000 --no-access-log
```

In another terminal, check `Invoke-RestMethod http://127.0.0.1:8000/readyz`. Expect HTTP 200, `mode=production`, `synthetic=false` and `pinned_clock=false` with fresh evidence. Use the enum route for invoice workflows. A confirmed feed match returns `Malicious`; the feed-only policy abstains with `Unknown` on a miss. Arrange permitted periodic refreshes before running a persistent service.

### Offline fixture demo for development

The following commands exercise synthetic examples for regression testing.

```powershell
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/feeds/demo --state-dir .local/demo
$env:THREAT_PROVIDER_MODE = "demo"
$env:THREAT_PROVIDER_STATE_DIR = ".local/demo"
$env:THREAT_PROVIDER_AS_OF = "2026-11-21T12:00:00Z"
.\.venv\Scripts\python.exe -m uvicorn threat_provider.api:app --host 127.0.0.1 --port 8000
```

`production` is the default mode. It rejects a pinned `THREAT_PROVIDER_AS_OF`
clock and a synthetic generation with HTTP 503 instead of freezing freshness or
serving fixture answers. `demo` and `replay` require both the pinned clock and
the synthetic generation. They are local-review paths, not operational modes.
For an operational deployment, set `THREAT_PROVIDER_STATE_DIR`, leave
`THREAT_PROVIDER_AS_OF` unset, and either leave the mode unset or set
`THREAT_PROVIDER_MODE=production`. A fresh process with no configured state
answers `/readyz` with HTTP 503 and a category reason such as `no_store` or
`no_generation`. Liveness stays independent of feed freshness.

```powershell
.\.venv\Scripts\python.exe -c "import httpx; print(httpx.post('http://127.0.0.1:8000/v1/url-reputation', json={'url': 'https://checkout.test/a'}).text)"
# {"url":"https://checkout.test/a","verdict":"Malicious","detections":1,"summary":"..."}

.\.venv\Scripts\python.exe -c "import httpx; r=httpx.post('http://127.0.0.1:8000/v1/url-verdict', json={'url': 'https://checkout.test/a'}); print(r.status_code, r.text)"
# 200 {"safe":false} for this exact hit; 409 with no Boolean for a clean miss
```

### Offline buyer replay

```powershell
.\.venv\Scripts\python.exe -m tools.replay --case fixtures/workflows/swapped.json --state-dir .local/demo
```

This is a **local counterfactual**: it reproduces the decision with the same
parser, snapshot and policy as the service, holds the archived non-website
findings fixed, and compares the buyer action. It is not an archived capture and
not a new live call. `--json --out PATH` writes the sanitized record. The default
record is allowlist-only: case ID, reason codes and typed findings; it excludes
URLs, comparison URLs, notes and provenance. `--include-restricted` is a warned
opt-in for a private local record and must not be attached to a public report.

### Evaluation modes

The empirical manifest pins two generations, so a fresh state must contain
both the demo generation and the T2 generation before scoring. Publish them in
order into the same empty store:

```powershell
$empiricalState = ".local/final5/empirical-state"
$empiricalOut = ".local/final5/empirical-output"
New-Item -ItemType Directory -Force -Path $empiricalOut | Out-Null
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/feeds/demo --state-dir $empiricalState --keep-generations 5
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/evaluation/empirical-feeds/t2 --state-dir $empiricalState --keep-generations 5
.\.venv\Scripts\python.exe -m tools.evaluate --scorer empirical --manifest fixtures/evaluation/empirical.jsonl --state-dir $empiricalState --sampling-frame fixtures/evaluation/sampling-frame.json --report "$empiricalOut/public-report.json" --diagnostics-out "$empiricalOut/private-diagnostics.json"
```

The first command publishes `snap-20261121T120000Z-01d6f6e9d9`; the second
publishes `snap-20261122T120000Z-dfa182dbca` and keeps the earlier generation
in the same store. The empirical mode then selects each case's frozen
`decision_at` and `snapshot_id`, uses canonical URL/tenant grouping and reports
buyer actions separately. It never falls back to the current pointer.

**Output destinations (N).** Both outputs must be outside the entire
`--state-dir` tree. The CLI resolves and normalizes destinations and rejects
lexical aliases, hardlink/symlink aliases, outputs that alias each other, the
manifest or the model artifact, and any layout inside the protected state tree
before a writer opens. Nested public/private destinations are rejected in either
ancestor direction, with either flag order, before any directory, file or
temporary sibling is created. Completed outputs are staged as uniquely named
temporary siblings, flushed and fsynced, then atomically replaced; the writer
private first and public last. Legacy `<destination>.tmp` siblings are preserved,
never reserved or consumed. A failed publication is never reported as success.
Keep the output directory separate from state and Git.

`--report` is the shareable **public aggregate**: counts, denominators,
uncertainty, policy/snapshot identities and origin only. It excludes case IDs,
row and line identifiers, filenames, free-text provenance, group keys and URL
fragments. `--diagnostics-out` is an explicit reviewer-controlled file that may
contain those locators; keep it outside Git and never publish it. If it is
omitted, no private diagnostics file is created. Final synthetic result: 10/10
admitted, 6 Malicious / 4 Unknown, 6 HOLD / 4 REVIEW / 0 RELEASE; the public file
contained no case ID or URL, and the private file existed only because
`--diagnostics-out` was requested.

**Primary scope and comparator (O).** `primary_scope` is `blind` when a blind
split exists, else `all_admitted`. Candidate and comparator use the same primary
case IDs and class denominators. A model-enabled public report exposes
`baseline.primary_scope`, `baseline.case_count`,
`baseline.provider_verdict_counts_scope=all_admitted` and a separately labelled
`baseline.all_admitted_provider_metrics`. The final model-enabled verification
had comparator `case_count=10` and matching candidate/comparator gate
denominators `4/4/5/5`; all-admitted statistics never feed the primary gates.
Chronology compares consecutive populated splits, so sparse `train < blind` is
valid with no validation rows, while an equal boundary is rejected.

**Sampling frame (IE-1).** `--sampling-frame` adds a counts-only public summary:
target, labeled, unlabeled, eight strata, batches and per-class shortfall. The
final frame reports **0 / 450 labels**, 30 unlabeled batch-001 candidates and
zero candidate URLs visited; it contains no campaign, group, case or URL
locator. Unlabeled candidates are not labels and do not reduce the shortfall.

**Frozen predictions (IE-3).** `tools/freeze_predictions.py` provides
`freeze`, `verify` and `compare` over label-free manifests. Operational mode
rejects synthetic snapshots; `--allow-synthetic-fixture` is the explicit
fixture-only path and the artifact is permanently marked `synthetic_fixture`.
`compare` uses the same case IDs, decisions and snapshot identities for the
candidate and the feed-only baseline. Each paired case must also have the same
`canonical_url_sha256`; a sibling substitution under the same case ID exits 2
and leaves the destination untouched. The same canonical input serialized in
separate manifests still pairs. The final synthetic smoke froze 10 cases,
verified both artifacts and compared them on `primary_scope=blind` with 10
matched cases.

A verified freeze artifact can be supplied directly to `tools.label_intake`.
The custody attestation must include the matching `freeze_sha256`; blind intake
requires operational, non-fixture evidence and checks case/split/time/snapshot/
policy consistency. Changed verdicts, wrong freeze digests, split mismatches and
fixture-as-operational claims are rejected; ordinary row-oriented decisions
remain supported. The synthetic freeze→intake smoke used `--scope all` and
produced an aggregate report bound to the freeze digest. This is synthetic
mechanics, not quality evidence.

The bundled manifest is synthetic; this is not a blind quality result. Policy
and fixture regression modes remain available and are labelled synthetic.
`tests/test_load.py` verifies that a fresh temporary state retains and reopens
both pinned generations.

### Independent-evaluation protocol and intake

[docs/evaluation-protocol.md](docs/evaluation-protocol.md) predeclares the
200 benign / 200 dangerous / 50 ambiguous blind target, grouped and chronological
splits, reviewer custody and the 2% / 5% / 80% gates.
[tools/label_intake.py](tools/label_intake.py) validates reviewer labels against
frozen decisions and a `label-custody/1` attestation. Its public output is
`--public-report`; `--private-diagnostics` is reviewer-only. Public-safe
placeholder templates are in
[fixtures/evaluation/collection-template/](fixtures/evaluation/collection-template/).

**Public failure and gate classes (P).** On rejection, the public CLI prints
only a bounded category, affected count and safe location class. Case IDs,
field values, paths, filenames and free text stay in the explicitly requested
private diagnostics file, or nowhere if it is omitted. The four primary gates
are reported separately from exploratory ambiguous coverage:
`gate_summary.primary` covers benign false-hold, dangerous pass and both
conclusive-coverage gates; `gate_summary.exploratory` marks ambiguous coverage
as `counted_as_primary_failure: false`. An exploratory miss is not a primary
gate failure. No independent labels, blind set, fitted model, buyer-issued HOLD,
routed receipt or external buyer run exists; the protocol is not quality
evidence.

### Invoice-app reference integration

[docs/invoice-app-integration.md](docs/invoice-app-integration.md) and
[docs/buyer-enum-integration.md](docs/buyer-enum-integration.md) define the
single **Invoice-app integration owner** plus the APP-1 reference adapter and
APP-2 buyer-enum layer. The owner owns the adapter, final-action mapping, other
invoice findings and app-side privacy; the Provider owns only its verdict
contract.

APP-1 requires the enum response `url` to match the requested canonical URL.
A `Safe` answer echoed for a sibling path is `unanswered` -> `REVIEW`, never
`RELEASE`; a Boolean cannot prove this binding. `--out` rejects the case file or
an ancestor and public case IDs are opaque.

APP-2 rejects Boolean-shaped records, forged enum projections and contradictory
answered enum records before deriving an action, and validates the comparison
provider the same way. A valid bound `Safe` still maps to `RELEASE`; wrong URL,
`Unknown`, outage and malformed success keep their REVIEW/unanswered behavior.
Arbitrary case IDs and finding names are re-projected to opaque public identity
in primary, comparison and error output, so supplied markers do not appear.

Local workflow demo results: `swapped` and the hit side of `sibling` produce app
`HOLD`; `genuine`, `processor`, `unknown` and an unreachable Provider produce
`REVIEW`. The dedicated buyer-enum CLI against the ordinary demo generation
answers `REVIEW` for its fixture URLs not present in that generation; the
targeted tests exercise HOLD/RELEASE and sibling-path binding with fake
transports. This is local reference evidence, not independent app consumption.
There is no independent app run, buyer-issued `HOLD`, routed receipt or payment
authorization.

The external-evidence handoffs are
[docs/ie2-reviewer-handoff.md](docs/ie2-reviewer-handoff.md) for the reviewer and
[docs/app3-operator-handoff.md](docs/app3-operator-handoff.md) for the
operator/app runner. Both keep labels and external actions outside Git.

### Label collection status

[docs/label-collection-status.md](docs/label-collection-status.md) records the
public, non-sensitive status: **0 / 450 labels** (0 benign, 0 dangerous, 0
ambiguous). Batch 001 collected **30 unlabeled live-CERT discovery candidates**
from **126,457 validated domains**; candidate URLs were not visited, no labels
were emitted, and no operational snapshot or policy was frozen. Candidate URLs,
labels and reviewer identity remain outside Git. The batch is discovery
evidence only, not a quality result.

## Child contracts captured 21 November 2026

`fixtures/protocol/` contains small live projections of the two public child
intents. They keep request parameters, response fields, format versions,
lifecycle, retrieval time and source URL, and exclude miner registries and
evaluation payloads.

- `URL_SCAN_VERDICT` returns a native JSON Boolean `safe`.
- `URL_SAFE_GENERAL` returns `verdict` (`Safe`, `Suspicious`, `Malicious`,
  `Unknown`), integer `detections` in `[0, 1000]`, plus off-chain `url` and
  `summary`. Its on-chain request caps `url` at 256 bytes.

`threat_provider/intents.py` verifies these projections. A changed required key,
native type, enum spelling or size limit fails verification so the fixture,
adapter and manifest move together. Re-capture from the devnode before a live
registration; the node is authoritative.

## Handling rules

- Parse a submitted URL once; never fetch it to decide its label.
- Never log request bodies, query strings or credential-bearing URLs.
- Treat a feed miss as `Unknown`, not as `Safe`.
- Keep confirmed abuse, model suspicion and unavailable evidence distinct.
- A favorable URL verdict never authorizes payment by itself.
- Source freshness is half-open: evidence is fresh when
  `checked_at <= decision_at < checked_at + stale_after`. A check time after the
  decision instant is `future`, has a negative age and never contributes
  evidence. Readiness reports `required_evidence_future` when a required source
  is in the future at the decision instant.
- Production rejects synthetic generations and pinned clocks with HTTP 503.
  `demo` and `replay` require both and are local-review modes, not operational
  modes.

## Verified locally

- The offline suite passes with no wallet, live feed or network access:
  **953 passed, 5 skipped, 1 upstream warning**. Skips are two opt-in live CERT
  tests (feed check and candidate discovery) and three Windows symlink-privilege
  tests. `pip check` reports no broken requirements, `deploy.check_static`
  passes 33/33, and 131 text files pass the whitespace/final-newline scan.
- The deterministic demo generation serves Malicious/1 for an exact feed hit,
  Malicious/2 when two sources match, Unknown/0 on a clean miss, Boolean `false`
  and `true` only on conclusive paths, and sanitized 422/409/503 branches.
- Buyer replay uses the production parser, snapshot and policy; the synthetic
  swapped case moves the buyer action from REVIEW to HOLD, while the archived
  genuine and historical cases are reported as observed abstentions.
- Both candidate manifests verify against the real local app; model-only
  Safe/Suspicious cases are not counted as passed because the feed-only baseline
  cannot produce them.
- Evaluation is synthetic and fixture-only. The baseline benign-coverage gate
  fails because a feed-only baseline cannot emit `Safe`. Empirical mode scores
  each case at its own `decision_at` and `snapshot_id` with canonical grouping;
  its public aggregate contains no case IDs, URLs, provenance or group keys,
  while the reviewer-controlled diagnostics file does. Outputs must be outside
  the state tree; aliases and write-through layouts are rejected before writers
  open. Sparse chronology compares consecutive populated splits. Candidate and
  comparator share primary case IDs and denominators, and all-admitted baseline
  statistics are labelled separately. The bundled manifest is still synthetic
  and real blind labels are absent.
- The sampling frame is counts-only: **0 / 450 labels**, 30 unlabeled batch-001
  candidates, eight strata, zero candidate URLs visited and the full per-class
  shortfall. It contains no case/group/campaign locator.
- The label-free freeze smoke froze 10 synthetic cases, verified both artifact
  checksums and compared candidate and feed-only baseline on the same 10 cases
  (`primary_scope=blind`). Operational mode rejects synthetic snapshots; the
  fixture path is explicit. This is synthetic mechanics, not quality.
- The manifest verifier constructs the outbound request from the manifest's
  declared `external_path`, method and field mapping. A wrong external path
  fails; a different served path can pass only when the manifest mapping is
  correct. Final enum and Boolean baseline checks both `baseline_pass`, exit 0;
  both manifests still hash `4a76c8a5…f81` and `db28a852…477`. Local
  verification is not registration.
- The final 600-second load run completed **344,479 requests at 574.079 req/s**
  with warm p50 86.781 / p95 **123.929** / p99 216.691 ms, zero wrong,
  malformed, 5xx, timeout, connection or unexpected-status failures, and target
  met (exit 0). Driver peak RSS 87.664 MiB; server peak RSS 71.074 MiB. An
  earlier final4 attempt missed at 197.146 ms under host load and is preserved
  separately; the 215.257 ms pre-cache miss and prior
  105.962/129.831/148.253/134.763 ms runs remain historical evidence.
- The final cold-process run measured a 1.961 s-old process: readiness 6.248 ms,
  first inference request 60.442 ms, next 50 sequential requests p95 3.719 ms,
  zero failures.
- The HTTP-enabled 100k-domain/40k-URL benchmark completes **14/14** checks on
  Windows: 13,271,040-byte database, initial publish 1,073.154 ms, first
  validated open 134.954 ms, cached-open p95 1.478 ms, fresh Uvicorn health
  1.363 s / first request 32.953 ms. It exited 0, the caller survived, and no
  owned listener remained. The committed `tools.recovery_check` runner passes
  **17/17** checks on a fresh state, restart 1.359 s, including expiry,
  failed-refresh retention, deletion, restart, log hygiene and owned-process
  cleanup. `deploy.check_static` passes **33/33**. [RELEASE.md](RELEASE.md)
  holds all final report paths and hashes.

## Not verified, or blocked on the operator

- No live Telegraph call, registration, activation, receipt or serving-miner
  identity exists.
- The manifest base URL is loopback; a public HTTPS base must replace it before
  registration.
- CERT recurring transport and a PhishTank application key/permission are not
  confirmed. One dated live CERT observation (126,590 entries,
  `2026-11-22T01:35:56Z`, temporary state discarded) proves a single
  download/parse/validate/publish path, not a schedule or permission.
- Label collection is **0 / 450**; batch 001 has 30 unlabeled live-CERT
  discovery candidates from 126,457 validated domains. No real labels,
  reviewer-held blind set or operational snapshot/policy freeze exists. All 6
  HOLD values in the synthetic empirical report are Provider projections.
- The invoice-app and buyer-enum integrations are local reference layers only.
  The CLI against the ordinary demo returns REVIEW for buyer-enum fixture URLs
  absent from that generation; HOLD/RELEASE and sibling binding are covered by
  tests with fake transports. No independent app, buyer-issued HOLD,
  routed/targeted receipt or payment authorization exists.
- No reviewer-held labels or blind set: [IE-2 handoff](docs/ie2-reviewer-handoff.md)
  describes the private inputs but they do not exist. No external app or
  operator evidence: [APP-3 handoff](docs/app3-operator-handoff.md) lists what
  remains.
- No external deployment, TLS certificate or public endpoint was created.
- The retained 600-second pre-cache report is schema 1, has no source
  fingerprint, and missed the warm p95 target at 215.257 ms. It is preserved as
  historical evidence; the final rule-2 result is in
  [RELEASE.md](RELEASE.md). Docker is unavailable on the review host, so the
  image and compose layout were not built or smoke-tested.
- No Git commit exists. The rule-2 fingerprint and report hashes identify the
  frozen working tree, but they do not replace a cloneable release revision.

A second live intent, a scanner that visits submitted URLs, and any TLS or IP
miner remain outside the first release. [RELEASE.md](RELEASE.md) holds the
detailed evidence table and the operator checklist.

## Operations

W07 has local measurement tools and a minimal deployment configuration. The
offline driver tests use a loopback fake app; they are not a Provider load
result. The final rule-2 600-second run, cold-process run, HTTP-enabled
100k/40k benchmark and committed recovery run are recorded in
[RELEASE.md](RELEASE.md). Docker is unavailable on the current review host, so
the image has not been built or smoke-tested.

### Operational feed refresh

The updater is the only state writer. Its supported default is CERT-only:

```powershell
.\.venv\Scripts\python.exe -m tools.sync_feeds `
  --mode operational --state-dir C:\ProgramData\Telegraph\state `
  --source cert --allow-network
```

Overlapping CERT/PhishTank runs merge unrelated sources from the latest
generation; a source absent from a plan is never dropped. A `304` is accepted
only when the request actually sent a validator and the retained representation
still matches. It advances only `checked_at`. A `304` after an unconditional
`200` is `unconditional_not_modified`; a contradictory validator is
`unverified_not_modified`; a representation replaced during the conditional
request returns `refresh_plan_stale` (exit 2, no pointer change, rerun that
source). Failed refreshes retain the prior entries and original check/fetch
times. If `current.json` exists but cannot be read or validated under the writer
lock, publication aborts with `prior_generation_unreadable`: pointer bytes,
generation inventory, digests, counts and lookups are preserved, and the CLI
exits 2 with `published=false`, `publication=aborted`, `retry=rerun_refresh`.
A later readable retry publishes normally; never delete state to work around an
unreadable pointer. If the refresh plan expected a prior generation but
`current.json` is absent under the writer lock, the updater aborts with
`refresh_plan_previous_missing`: no replacement pointer or staging generation is
written, immutable files stay in place, and the CLI exits 2 with
`retry=restore_current_pointer` and `recovery=explicit_pointer_restoration`.
This is pointer loss, not an empty store: two fresh-process scheduled retries
may each exit 2 while preserving the pointer absence and immutable files. A
genuinely empty store initializes normally. Restore the known-good pointer
atomically, verify both source lookups, then retry; the retry retains both CERT
and PhishTank. An interrupted **first pointer publication** can leave immutable
generation files without an unambiguous current pointer; recovery starts in a
separate clean state, verifies the new pointer, inventory, readiness and both
lookups, and does not guess from the orphaned files. Post-publication pointer
loss still refuses retries and preserves immutable files. Fixture mode refuses
operational state with `operational_state_rejected` and leaves the pointer
unchanged.

PhishTank needs explicit opt-in plus a key file or permission statement. The
full command, scheduler examples, cadence, partial-failure behavior, invalid-row
allowance and state permissions are in
[docs/feed-operations.md](docs/feed-operations.md). One real CERT observation on
22 November 2026 published 126,590 domain entries with `synthetic=false` at
`2026-11-22T01:35:56Z`; the temporary state was discarded. That is a single
observation, not recurring permission. CERT-only coverage is incomplete: a
non-selected prior source is retained with its original check time and reported
as `source_not_selected`, never as fresh.

### Local load test (warm service)

Start the service against a validated snapshot first. For the synthetic demo
only, publish the fixture generation and select explicit demo mode:

```powershell
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/feeds/demo --state-dir .local/demo
$env:THREAT_PROVIDER_MODE = "demo"
$env:THREAT_PROVIDER_STATE_DIR = ".local/demo"
$env:THREAT_PROVIDER_AS_OF = "2026-11-21T12:00:00Z"
.\.venv\Scripts\python.exe -m uvicorn threat_provider.api:app --host 127.0.0.1 --port 8000
```

Production is the default mode. Then run the load command from another
terminal with the serving PID:

```powershell
.\.venv\Scripts\python.exe -m tools.load_test --base-url http://127.0.0.1:8000 --concurrency 50 --seconds 600 --early-window-samples 100 --server-pid <serving-pid> --report .local/load-report.json
```

The base must be loopback. `--allow-remote` overrides the refusal but prints a
warning; it does not authorize an external load run. Add `--server-pid <pid>`
to sample the service process RSS on Windows or Linux. On Windows a
`.venv\Scripts\python.exe` launcher can spawn the real interpreter as a child;
pass the child listener PID so the report measures the serving process. Without
a PID the server RSS is `null` with a reason and the driver RSS is still
recorded. `--fail-on-target` makes a warm p95 above the proposed 150 ms target
return nonzero (it falls back to all measured samples when the run is too short
to produce warm samples); without it a target miss is reported but does not
fail the run.

The declared mix is fresh exact hits, unique misses (a new reserved `.test`
host and case value per request), repeated identical inputs, malformed 422
cases and a planned inconclusive 409. The full table is in
[fixtures/load/README.md](fixtures/load/README.md). Its expected outcomes
match `fixtures/feeds/demo` at the pinned fixture clock; a different snapshot
requires updating the declared fixtures and expectations together rather than
weakening wrong-decision detection.

Report `schema_version` 2 records the sanitized base URL, host spec, tool
versions, UTC timestamps, concurrency, the declared mix with expected outcomes
per fixture, preflight liveness/readiness (including the reported mode and
pinned-clock state), throughput, early-window and warm p50/p95/p99,
attempted/completed, planned versus actual 409/422, wrong
decisions, malformed successes, 5xx, timeouts, connection errors, unexpected
statuses, review rate (409 plus enum `Unknown`), sampled RSS for driver and
server, the **source fingerprint**, target result, correctness result and the
exit code. Schema 2 renamed the old `latency_ms.cold` block to
`latency_ms.early_window` and added `source_fingerprint`. Schema-1 reports keep
their original field names and are not reinterpreted. The old `--cold-samples`
flag is removed; use `--early-window-samples` for the measured-window ordering
boundary.

Warmup is excluded from every measured metric. Within the measured window the
first 100 completed responses (configurable with `--early-window-samples`) form
the **early window**; later responses are **warm**. The early window is an
ordering boundary inside an already-running measured window. It is **not** a
cold-process measurement and must not be reported as one. Percentiles use
nearest rank. Planned 409/422 responses are expected outcomes. A 5xx, timeout,
connection error, unexpected status, malformed 2xx schema or wrong verdict is a
correctness failure. The review rate reflects the declared synthetic mix, not
live traffic, and a zero-failure run is meaningful only with its completed
count and duration.

Exit codes: `0` completed without correctness failure (and without an
enforced target miss); `2` invalid input or an unreachable/unhealthy base;
`3` correctness failure or an enforced target miss. Request bodies, response
bodies, submitted URLs and query values are never written to the report or
standard output. Run `python -m tools.load_test --help` for the full contract.

Final rule-2 result: 344,479 completed in 600.055 s (574.079 req/s), early
p95 24.406 ms, warm p50 86.781 / p95 **123.929** / p99 216.691 ms; planned/actual
200, 409 and 422 counts all identical; zero correctness failures; driver peak
RSS 87.664 MiB and server peak RSS 71.074 MiB; target met, exit 0. Report
`.local/final5/load-600s-final.json`, SHA-256
`8CF0FDBDD9FC8016C9FABFA92774E1F587A367BC0A8B149FFAE45875FA4090D0`.

### Cold-process measurement

Start the provider immediately before this command and pass the serving PID.
The tool reads the OS process creation time and refuses a process older than
`--max-uptime-seconds` (default 30), so an early sample from an already-running
service is never labelled cold:

```powershell
.\.venv\Scripts\python.exe -m tools.cold_start --base-url http://127.0.0.1:8000 --server-pid <serving-pid> --samples 50 --report .local/cold-start.json
```

It records readiness, the first inference request over a fresh connection, the
first N sequential requests with p50/p95/p99, failures, sampled server RSS and
the exact source fingerprint. If the OS start time is unavailable, pass
`--server-started-at <ISO-8601-UTC>` and record that weaker evidence in the
report. Exit codes are `0` fresh/ready/correct, `2` input, reachability or
freshness failure, and `3` readiness or response failure. Final result: uptime
1.961 s, readiness 6.248 ms, first request 60.442 ms, next-50 p95 3.719 ms,
zero failures, server peak RSS 60.371 MiB, exit 0. Report
`.local/final5/cold-start-final.json`, SHA-256
`247EF8289F21976E015F075D2094EA9A4EAF25A9AD0CCE93E02AE5E0758D0331`.

### Realistic snapshot benchmark

```powershell
.\.venv\Scripts\python.exe -m tools.bench_snapshot --report .local/bench-snapshot.json
```

The default build creates a temporary synthetic generation with at least
100,000 domain rows and 40,000 exact-URL rows, then measures initial publish,
first validated open, cached opens, exact/domain/miss lookups, refresh and
replacement, the first request on the new generation, removal, failed-refresh
retention, expiry, readiness outage, reader restart, a fresh Uvicorn process
and peak RSS. It adds nothing to Git and deletes its temporary state. Use
`--domains`/`--urls`/`--samples` for a smaller run and `--no-http` to skip the
fresh process. `--no-http` yields 13 checks; the default HTTP run yields 14.
The HTTP-enabled Windows run now completes normally: process cleanup uses
Windows handles and `Popen` wait/poll semantics and never calls
`os.kill(pid, 0)`. Final result: 14/14 checks, exit 0, 100,000 domain +
40,000 exact-URL rows, 13,271,040-byte database, initial publish 1,073.154 ms,
first validated open 134.954 ms, cached-open p95 1.478 ms, first request on the
new generation 162.033 ms, fresh Uvicorn health 1.363 s / first request
32.953 ms, benchmark peak RSS 209.324 MiB and service peak 60.684 MiB. Report
`.local/final5/bench-http-final.json`, SHA-256
`BA9FDCFCD6AB6B362DDB88EB64A1D8184D6BDA22BC67EC49E2657E2FCD611D0B`.

### Portable recovery check

`tools/recovery_check.py` is the committed replacement for the former ignored
`.local` script. It takes a fresh state/output directory, publishes the
synthetic demo fixture and exercises the real loopback HTTP surface:

```powershell
.\.venv\Scripts\python.exe -m tools.recovery_check `
  --state-dir .local/final5/recovery-state `
  --report .local/final5/recovery-final.json
```

The state directory must not exist or must be empty; the runner refuses a file,
the repository root or any non-empty directory. It starts Uvicorn explicitly in
`THREAT_PROVIDER_MODE=demo` with the fixture clock, uses dynamically assigned
loopback ports, and stops every process it owns. It checks normal readiness and
both routes, a credential-marker log leak, expiry, failed-refresh retention,
deletion propagation and restart. The sanitized report records allowlisted
status and typed fields only - no request body, response body, URL, query value
or secret marker. Exit codes are `0` all checks passed, `2` invalid input or
state, `1` an unexpected runtime failure and `3` a failed check.

Measured on 22 November 2026 against a fresh state: 17/17 checks passed, exit 0,
restart to healthy 1.359 s. The report is
`.local/final5/recovery-final.json`, SHA-256
`F3D03E232299E75143E218ABA99F37798BDC487AE42380EFAFCD6781F5B60C20`. This is
local synthetic HTTP evidence, not operational evidence.

### Source fingerprint and reproduction revision

**Rule version 2.** Every load, cold-start, benchmark and recovery report
carries a deterministic repository fingerprint and the rule version. Included:

- implementation, test, fixture and configuration files with suffix `.py`,
  `.json`, `.yaml`, `.yml`, `.toml` or `.lock` under `deploy/`, `evaluation/`,
  `fixtures/`, `miners/`, `tests/`, `threat_provider/` and `tools/`;
- public reproduction inputs under `fixtures/` with suffix `.jsonl` or filename
  `cert_domains.txt` (the evaluation manifests and both synthetic CERT feed
  texts that determine a measurement);
- `pyproject.toml`, `requirements.lock`, `deploy/Dockerfile` and
  `deploy/Dockerfile.dockerignore`.

Excluded: `.git`, `.venv`, `.local`, cache directories, generated reports,
`CODE_REVIEW.md`, all Markdown and other documentation-only files, and fixture
data files whose filename contains `blind`, `private`, `restricted`, `holdout`
or `label`. Private labels therefore stay outside the fingerprint even if a
copy is accidentally placed under `fixtures/`. Paths are sorted
repository-relative POSIX paths. The aggregate is SHA-256 over the UTF-8 domain
separator `telegraph-source-fingerprint-v2` and one NUL byte, then for each
file in order: UTF-8 path, one NUL byte, then the 32 raw bytes of the file's
SHA-256. Both the aggregate and a `public_inputs` block with explicit
dataset/feed hashes appear in each report.

Card L's public tooling and templates are included where the rule applies:
`tools/label_intake.py`, `tests/test_label_intake.py`, and the
`decisions-template.jsonl` and `custody-attestation-template.json` files under
`fixtures/evaluation/collection-template/`.
`fixtures/evaluation/collection-template/labels-template.jsonl` is excluded by
the private-label filename guard (the guard also keeps real label files out).
All Markdown files, including the evaluation protocol and collection-template
README, are excluded as documentation. They remain committed and reviewable but
do not enter the executable/public-input digest.

**Version 1 is historical.** The phase-2 report identity
`94a5eea90e139773ebe06c67af0021c73cbebb5790158e3131a14d97eef2a0d1` over 68
files, its report files and their recorded SHA-256 values are preserved as
historical evidence. They are not recomputed under version 2 and their meaning
is unchanged. Rule 2 adds inputs, so a new fingerprint is expected even when
the executable code is otherwise unchanged. The empirical manifest additionally
pins content-derived snapshot ids, so a changed feed text changes the generation
id and scoring fails instead of reusing the old evidence identity.

Identity checks in `tests/test_load.py` copy a JSONL manifest and a
`cert_domains.txt`, change one row and one line respectively, and confirm each
changes the aggregate and its explicit public-input hash. Writing generated
output under `.local/` or another excluded directory does not change it.

Print the current fingerprint without contacting a service:

```powershell
.\.venv\Scripts\python.exe -m tools.load_test --fingerprint-only
```

**Final frozen-tree result after the five re-review repairs:** aggregate
`910c2d881ab2ff1972ace759a3c776a2d0ecb82055689a0acd3ec4544b07cc3f`,
rule 2, 109 files, 10 evaluation manifests, 2 CERT feed inputs, recorded at
`2026-11-22T16:53:10Z` UTC. The final load, cold-start, benchmark and recovery
reports all carry this aggregate. The earlier 109-file `09274b95…b225`,
94-file `d94899ad…13be`, 90-file `c67a986d…b90e9` and 88-file
`3bbd8dd7…d451` sets remain historical evidence in `.local/final4`,
`.local/final3`, `.local/final2`, `.local/final` and `RELEASE.md`. Git has no
commit in this checkout yet, so the fingerprint identifies the tree but does not
replace a tagged release revision. An operator must create and tag one before
publishing.


### Deployment and rollback

`deploy/` contains a read-only non-root service image, a compose layout with
the service and a separately invoked operational updater (CERT-only by default),
a local-only demo override and operator notes. The service defaults to
`THREAT_PROVIDER_MODE=production`; `docker-compose.demo.yml` is the explicit
synthetic-demo override. Production uses the explicit
`telegraph-provider-state` volume; the demo stack uses
`telegraph-provider-demo-state` for both reader and writer. Explicit volume
names are global, so project names do not separate them. The updater receives
the only read-write state mount and no PhishTank key is baked into the image or
YAML. `deploy.check_static` passes **33/33** configuration checks, including
resolved reader/writer agreement and distinct volume identities. No external
deployment has been performed or is authorized by that artifact. The reverse
proxy should enforce an 8 KiB request-body limit, matching the application's
ingress limit. See [docs/feed-operations.md](docs/feed-operations.md) for
scheduling and permissions.

Bootstrap order:

1. Publish a validated snapshot with the updater. It is the only state writer
   and alone receives a read-write state mount.
2. Start the service with the snapshot mounted read-only.
3. Require `/healthz` 200, then `/readyz` 200 with a loaded snapshot and
   policy, before enabling the TLS reverse-proxy route.
4. Terminate TLS at the proxy and keep the container port on loopback.
5. Schedule the updater separately; never run it inside the service container.

Rollback uses immutable identifiers: the previous image tag, the previous
`policy_id`, and the previous known-good `current.json` pointer plus its
generation file. Restore the pointer atomically, start the previous image and
require both probes to pass before restoring traffic. Exact commands, the
`THREAT_PROVIDER_STATE_DIR` contract, retention guidance and TLS examples are
in [deploy/README.md](deploy/README.md).
