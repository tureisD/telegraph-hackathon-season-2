# Release evidence and operator checklist

Dated **22 November 2026** (work orders W01–W07; repair cards A–P plus Q/R
follow-ups complete; IE-1/IE-3 and APP-1/APP-2 local reference work complete;
the five independent re-review findings repaired and reproduced 18/18; IE-2 and
APP-3 handoffs documented; label collection started). This file separates what
was measured from what remains unverified. The tree is frozen
for this final evidence set; the source fingerprint is recorded below. A later
agent must keep synthetic, local, operational, routed and independent claims
distinct. The planning sources are [IMPLEMENTATION.md](IMPLEMENTATION.md),
[RESEARCH.md](RESEARCH.md) and [AGENTS.md](AGENTS.md);
[CODE_REVIEW.md](CODE_REVIEW.md) holds the review and repair assignments,
[docs/feed-operations.md](docs/feed-operations.md) documents the operational
updater, [docs/evaluation-protocol.md](docs/evaluation-protocol.md) fixes the
independent buyer protocol,
[docs/invoice-app-integration.md](docs/invoice-app-integration.md) and
[docs/buyer-enum-integration.md](docs/buyer-enum-integration.md) define the app
roles, [docs/ie2-reviewer-handoff.md](docs/ie2-reviewer-handoff.md) and
[docs/app3-operator-handoff.md](docs/app3-operator-handoff.md) list external
evidence, and [docs/label-collection-status.md](docs/label-collection-status.md)
records collection progress.

## Status reconciliation

| Area | Current state |
| --- | --- |
| W01–W06 | Implemented and covered by the offline suite. W03 has fixture and CERT-only operational refresh paths; one dated live CERT observation exists, but recurring transport and PhishTank permission remain unverified. |
| W07 | Final local load, cold-start, benchmark and recovery evidence recorded below under the final rule-2 fingerprint. |
| Repair cards A–F | Complete at their local scope. The Docker image build/smoke test and external deployment remain open. |
| Card G · updater/store | Complete. Overlapping refreshes merge unrelated sources or reject only a stale conditional check with `refresh_plan_stale`; a `304` is valid only for a conditional request and retained representation; fixture mode refuses operational state. |
| Card H · deployment isolation | Complete. Production and demo use distinct explicit volumes, `telegraph-provider-state` and `telegraph-provider-demo-state`; the static check passes 33/33. Docker execution remains unverified. |
| Card I · evaluation admission | Complete. Admission validates the scored event (decision time, snapshot/policy context) before representative selection; conflicting split/campaign assignments are rejected before collapse. Sparse chronology compares consecutive populated splits, and candidate/comparator share primary scope. |
| Card J · evaluation reporting | Complete. Empirical `--report` is an allowlisted public aggregate; `--diagnostics-out` is reviewer-controlled and may contain case IDs, row identifiers and free text. |
| Card K · reproduction and release | Final evidence set complete. Fingerprint, full suite, load/cold/benchmark/recovery, two-generation empirical run, manifests and replay are recorded below. |
| Card L · independent buyer evidence | Protocol and intake tooling complete; no independent labels, reviewer-held blind set, fitted model, buyer-issued action, routed receipt or external buyer run exists. |
| Card M · publication safety | Complete. An existing but unreadable `current.json` aborts with `prior_generation_unreadable`; pointer, inventory, digests, counts and lookups are preserved; CLI exits 2 with `published=false`, `publication=aborted`, `retry=rerun_refresh`; a readable retry succeeds. |
| Card N · output safety | Complete. Empirical outputs must be outside the state tree; lexical/hardlink/symlink aliases, inputs and each other are rejected before writers open; completed outputs publish via temp siblings and atomic replacement. |
| Card O · chronology and comparator | Complete. Consecutive populated splits obey `train < blind` even with empty validation; equal boundaries are rejected. Candidate and comparator use the same primary case IDs/denominators; all-admitted baseline statistics are separately labelled. |
| Card P · label-intake privacy | Complete. Public failures emit only category/count/safe location; details stay private. Four primary gates are separate from exploratory ambiguous coverage. |
| Card Q · missing prior plan | Complete. An existing pointer that cannot be read aborts with `prior_generation_unreadable`; a plan expecting a prior generation with an absent pointer aborts with `refresh_plan_previous_missing`. Pointer-less retained generations are pointer loss, not an empty store: two fresh-process retries exit 2 and preserve immutable files; explicit pointer restore plus retry retains both sources. A genuinely empty store initializes. An interrupted first pointer publication is recovered in a separate clean state with pointer/inventory/readiness/lookup verification; post-publication pointer loss still refuses. |
| Card R · intake output safety | Complete. Unique-temp staging, flush/fsync, private-first/public-last atomic replacement, pre-write input/output identity validation and legacy `.tmp` preservation. Nested public/private destinations are rejected in either ancestor direction and either flag order before any directory/file/temp is created. `output_layout` is the bounded public failure category. |
| IE-1 · sampling frame | Complete. Counts-only public frame: 0/450 labels, 30 unlabeled batch-001 candidates, eight strata, shortfall; no campaign/group/case locator. |
| IE-3 · frozen predictions | Complete. Label-free freeze/verify/compare; operational mode rejects synthetic snapshots; fixture mode explicit. Paired comparison requires equal `canonical_url_sha256`, so same-case sibling substitution exits 2 and leaves the destination untouched; separately serialized manifests with the same canonical input pair. Verified freeze→blind intake binds custody `freeze_sha256` and checks case/split/time/snapshot/policy; changed verdict, wrong freeze, split mismatch and fixture-as-operational are rejected; row intake remains supported. Synthetic smoke only. |
| APP-1 · reference adapter | Complete locally. Enum response `url` must bind to the requested canonical URL; Safe sibling echo -> REVIEW, never RELEASE; Boolean cannot prove binding; `--out` rejects the case file/ancestor; public IDs are opaque. |
| APP-2 · buyer enum | Complete locally. Boolean records, forged enum projections and contradictory answered enum records are rejected before action, including the comparison provider. Arbitrary case IDs/finding names are re-projected to opaque public identity; markers are absent. Valid bound Safe still RELEASE; wrong URL/Unknown/outage/malformed behavior preserved. |
| IE-2 / APP-3 handoffs | Documents complete; no independent reviewer run, external app evidence, registration or routed receipt exists. |
| Invoice-app reference | Complete locally. One owner role and a local adapter; swapped/sibling-hit HOLD, genuine/processor/unknown/unreachable REVIEW. No independent app, buyer-issued HOLD, routed receipt or payment authorization. |
| Label collection | Started. **0 / 450 labels**; batch 001 has 30 unlabeled live-CERT discovery candidates from 126,457 validated domains; no visit, label, operational snapshot or policy freeze. |
| Docker | Not built or smoke-tested: no Docker executable on the review host. The 33 static checks are configuration evidence, not a container run. |
| External deployment, TLS, registration and receipts | Not performed; operator authorization required. |

## Revision

- No Git commit exists yet. The checkout is not reproducible from a clone until
  an operator creates a release revision.
- **Final rule-2 fingerprint (frozen tree after the five re-review repairs,
  22 November 2026):**
  `910c2d881ab2ff1972ace759a3c776a2d0ecb82055689a0acd3ec4544b07cc3f`
  over **109 files**, computed at `2026-11-22T16:53:10Z` UTC and unchanged by
  the documentation-only edits. The load, cold-start, benchmark and recovery
  reports in `.local/final5` all embed this aggregate.
- **Historical rule-2 fingerprints:**
  `09274b95c4848d1e9e6d4ae52ed50e67062a1dba45de075492783d1787f2b225` over
  109 files (`.local/final4`),
  `d94899ada27926631decd64d9bf6623abe852b335d9f7e7ea8ce51e5647713be` over
  94 files (`.local/final3`),
  `c67a986ddc963ab13d80577a0d381f41841697341b54d902c0ea51c53c5b90e9` over
  90 files (`.local/final2`) and
  `3bbd8dd75d51ebfd19f29165548a4c1e3e1475bb93032c8cd166094b5124d451` over
  88 files (`.local/final`). Their reports, hashes and rows remain historical
  evidence and were not rewritten by later work.
- **Historical version-1 fingerprint:** `94a5eea9…a0d1` over 68 files. Its
  reports and recorded hashes remain evidence for the earlier revision
  (`2026-11-21T22:39:42Z` to `22:50:39Z` UTC). Rule 2 does not recompute or
  reinterpret it.
- **Historical phase-1 rule-2 intermediates:** the card-K phase-1 reports carry
  `af5d60b7…3de6` (benchmark) and `7f55e0a0…030d` (recovery); intermediate
  fingerprint-only checks returned `38526257…4a8a`, `3828541d…96c8`,
  `9473f389…2b31` and `3bbd8dd7…d451`. They are preserved as historical
  working-tree snapshots, not binding evidence.
- Candidate package: `telegraph-threat-provider` 0.1.0, Python 3.11.
- Demo snapshot: `snap-20261121T120000Z-01d6f6e9d9`
  (`sha256 43ec9193253bffe6eda931036cdaeb09ba0aafff05d274f49cef7c0b754ef3cc`).
- T2 empirical snapshot: `snap-20261122T120000Z-dfa182dbca`
  (`sha256 bbf9f661a965abcfe4f60ca3e8f7953a67608391ccdc901663661492c665f76d`).
- Fixture clock and decision instant for the demo:
  `2026-11-21T12:00:00Z`; T2 fixture clock `2026-11-22T12:00:00Z`.
- Enum manifest: `miners/url-reputation/miner.yaml`
  (`sha256 4a76c8a5b24a7b3ccaaab484b688a5fd41cb3145bc291f9cd91792bfa12ffb81`).
- Boolean research candidate: `miners/url-reputation/miner.boolean-candidate.yaml`
  (`sha256 db28a852a1084ad3af45d550957d3f07712be09fbc3306ec40b4e85edd6bd477`).
- Candidate identity `7310061` / `telegraph-url-reputation-provider` was free in
  a read-only registry snapshot at 2026-11-21 17:27 UTC. It is not reserved,
  registered or activated.

## Source fingerprint and reproduction revision

**Rule version 2.** Load, cold-start, benchmark and recovery reports carry a
deterministic fingerprint, so a result can be tied to executable contents
without a Git commit. Included:

- implementation, test, fixture and configuration files with suffix `.py`,
  `.json`, `.yaml`, `.yml`, `.toml` or `.lock` under `deploy/`, `evaluation/`,
  `fixtures/`, `miners/`, `tests/`, `threat_provider/` and `tools/`;
- public reproduction inputs under `fixtures/` with suffix `.jsonl` or filename
  `cert_domains.txt`: the evaluation manifests and both synthetic CERT feed
  texts;
- `pyproject.toml`, `requirements.lock`, `deploy/Dockerfile` and
  `deploy/Dockerfile.dockerignore`.

Excluded: `.git`, `.venv`, `.local`, cache directories, generated reports,
`CODE_REVIEW.md`, all Markdown and other documentation-only files, and fixture
data files whose filename contains `blind`, `private`, `restricted`, `holdout`
or `label`. This keeps private label copies out of the digest even if they are
placed under `fixtures/`. Paths are sorted repository-relative POSIX paths.
The aggregate is SHA-256 over the UTF-8 domain separator
`telegraph-source-fingerprint-v2` and one NUL byte, then for each file in order:
UTF-8 path, NUL, then the 32 raw bytes of the file's SHA-256. Each report also
contains a `public_inputs` block with the explicit dataset and feed hashes.

Card L's public tooling and templates are covered as follows:
`tools/label_intake.py`, `tests/test_label_intake.py`,
`fixtures/evaluation/collection-template/decisions-template.jsonl` and
`fixtures/evaluation/collection-template/custody-attestation-template.json`
are included. `fixtures/evaluation/collection-template/labels-template.jsonl`
is **excluded** by the private-label filename guard; it is a placeholder
template, but the same guard keeps real label files out. All Markdown files,
including [docs/evaluation-protocol.md](docs/evaluation-protocol.md) and the
collection-template README, are excluded as documentation. The protocol and
templates are still committed and reviewable; they are simply outside the
executable/public-input digest.

The version-1 identity `94a5eea9…a0d1` over 68 files and every report that
carries it remain historical evidence. Rule 2 is a new identity, not a
recomputation of those files. The empirical manifest also pins
content-derived snapshot ids, so changing a feed text changes the generation
id and the empirical run fails rather than silently reusing the old evidence
identity.

```powershell
.\.venv\Scripts\python.exe -m tools.load_test --fingerprint-only
```

**Final evidence result after the five re-review repairs:** aggregate
`910c2d881ab2ff1972ace759a3c776a2d0ecb82055689a0acd3ec4544b07cc3f`,
rule 2, 109 files, 10 evaluation manifests and 2 CERT feed inputs, recorded at
`2026-11-22T16:53:10Z` UTC. The full-suite, load, cold-start, benchmark and
recovery commands ran against this identity; the documentation edits for this
release are Markdown-only and do not change it. The earlier `09274…b225`,
`d948…13be`, `c67a…b90e9` and `3bbd…d451` sets are preserved as history.

Record the aggregate, rule version, file count and UTC time in every release
table. A report whose fingerprint differs from the deployed source is not
evidence for that deployment. The operator must create and tag a Git revision
before publishing; the fingerprint supplements a commit, it does not replace
one.

### Final evidence set

All artifacts below were produced on the frozen source above. Exact commands
are in **Final phase-2 commands**.

| Artifact | Result | Path | SHA-256 |
| --- | --- | --- | --- |
| Offline suite | **953 passed, 5 skipped, 1 warning** in 101.04 s (final run; `-rs` skip list is two opt-in live CERT tests and three Windows symlink-privilege tests) | terminal | n/a |
| Dependency check | `pip check`: no broken requirements | terminal | n/a |
| Static deployment check | **33/33**, exit 0 | terminal | n/a |
| Text hygiene scan | 131 text files; **0 trailing-whitespace files, 0 missing final newline, 0 CRLF files** (excludes `.git`, `.venv`, `.local`, caches and `*.egg-info`) | terminal | n/a |
| Final 600 s load, concurrency 50 | **344,479 completed, 574.079 req/s, warm p95 123.929 ms**, 0 failures, target met, exit 0 | `.local/final5/load-600s-final.json` | `8CF0FDBDD9FC8016C9FABFA92774E1F587A367BC0A8B149FFAE45875FA4090D0` |
| Cold process | uptime 1.961 s, readiness 6.248 ms, first request 60.442 ms, next-50 p95 3.719 ms, 0 failures, exit 0 | `.local/final5/cold-start-final.json` | `247EF8289F21976E015F075D2094EA9A4EAF25A9AD0CCE93E02AE5E0758D0331` |
| HTTP 100k/40k benchmark | **14/14 checks**, 13,271,040-byte DB, exit 0 | `.local/final5/bench-http-final.json` | `BA9FDCFCD6AB6B362DDB88EB64A1D8184D6BDA22BC67EC49E2657E2FCD611D0B` |
| Recovery runner | **17/17 checks**, restart 1.359 s, exit 0 | `.local/final5/recovery-final.json` | `F3D03E232299E75143E218ABA99F37798BDC487AE42380EFAFCD6781F5B60C20` |
| Empirical public aggregate + sampling frame | 10/10 admitted, 6 Malicious / 4 Unknown, 6 HOLD / 4 REVIEW, 0/450 labels, 30 unlabeled, no locators | `.local/final5/empirical-output/public-report.json` | `F6AB12C3315A26C4FC13E629052EB9249A952C79C75E2F79E7C79B725209B607` |
| Empirical private diagnostics | reviewer-controlled; contains case IDs/URLs/provenance; **do not publish** | `.local/final5/empirical-output/private-diagnostics.json` | `2F8DF8C303FAF4A793B76B1C98FB2D4CAE837EC323EB82AA613C742EAF4A1364` |
| Model-enabled comparator aggregate | `primary_scope=blind`, comparator `case_count=10`, gate denominators `4/4/5/5` | `.local/final5/empirical-output/model-public-report.json` | `97255B185EDEEA1E3B26735EE53D88D4BF62FEDA56FE02B2AF027D35683C2F23` |
| Enum manifest baseline | `baseline_pass`, exit 0; 2 success + 2 branch passes, 2 model-only skipped | `.local/final5/verify-enum-final.json` | `6604080F1326B58209E3332F59090ED7764A485B007E19FB5434424D7CE0B457` |
| Boolean manifest baseline | `baseline_pass`, exit 0; 1 success + 3 branch passes, 1 model-only skipped | `.local/final5/verify-boolean-final.json` | `8DA3963379CCC58A91C5265E95E3F898ADC19417A288E3A6802B27D2F3E13394` |
| Buyer replay, demo state | `Malicious`/1, local final action HOLD vs archived REVIEW; no URL/notes/provenance in public record | `.local/final5/replay-swapped-public.json` | `702E6633FBE6FC6DB1267D0B727F865D853DC1056192978E14DB19AC77309E96` |

The empirical public report and private diagnostics reconcile for the same run
but have different privacy rules. The public file is
`w05-evaluation-empirical-public/1`, `privacy=public_aggregate`,
`contains_locators=false`. The diagnostics file is
`w05-evaluation-empirical/1`,
`privacy=reviewer_controlled_private_diagnostics`, `contains_locators=true`.
Both outputs were written to `.local/final5/empirical-output`, outside the
`--state-dir` tree, and no private file is created when `--diagnostics-out` is
omitted (verified with `public-only.json`). The public report includes the
counts-only sampling frame: target 450, labeled 0, unlabeled 30, eight strata
and per-class shortfall, with no locator.

The model-enabled row is a **format/comparator verification**, not a quality
claim. It uses the synthetic `model-toy.json` artifact and confirms
`primary_scope=blind`, `baseline.case_count=10`,
`baseline.provider_verdict_counts_scope=all_admitted`, a separate
`baseline.all_admitted_provider_metrics`, and matching candidate/comparator
gate denominators `4/4/5/5`.

Additional verification artifacts: `public-only.json` SHA-256
`01F89E7FAB500E3C276ACCFDCDEDC7D28C89949A907210E4F0D3BE57E199BF05` (no
private file created), `model-private-diagnostics.json` SHA-256
`6052A71AD21BEFF6988273DE5A60CEBF9CDEDABF403537E02E30245CEC800810`
(reviewer-only), and the final fingerprint JSON SHA-256
`ECAB2661C667AEB1BB1633A778408DEE484568152B002EA7B270491CE81DF706`.

The IE-3 synthetic smoke produced a candidate freeze
`.local/final5/freeze-output/candidate-freeze.json` (SHA-256
`2ABF2920FFC195E95F23F3627C36FBB50DF9E04940A41CABEB0728A37D2DC119`), a
feed-only baseline freeze `.local/final5/freeze-output/baseline-freeze.json`
(SHA-256 `08488DD77E831F24E91E26240B3744D09600BEE5A028CD24073AF7E75E673EE6`)
and a comparison `.local/final5/freeze-output/comparison.json` (SHA-256
`10916F8E92DDFC8782134EC15BC9FD22C55BD5F060021DB3BF2BC3CE4B145073`). Both
artifacts verified; the comparison requires equal canonical URL digests and uses
`primary_scope=blind`, 10 matched cases, with candidate/baseline verdict and
buyer-action counts separate. It is fixture-only synthetic mechanics, not
quality evidence.

The freeze→intake binding smoke produced public aggregate SHA-256
`BC450DFFE9AA33F23F2E98454C2CC411F95604D0B734FC56F5237AAEF699432F` and
reviewer-only diagnostics SHA-256
`3F15AD17D1FC66BF9CA5E38153FE0BF59D74C0143DFFC7DE3B975EE27B9B8C3C`. The
custody attestation bound the exact freeze digest; the report records
`custody_digest_matches=true`, 10 scope cases, four primary gates (2 passed /
2 failed) and one exploratory ambiguous-coverage result. Synthetic tool
validation only.

### M–R and integration verification

**M · publication abort.** Targeted tests
`test_publication_read_failure_aborts_cli_without_pointer_change_and_retry_succeeds`
and `test_fixture_cli_reports_publication_read_failure_without_publishing`
confirm that an existing but unreadable pointer aborts with
`prior_generation_unreadable`, leaves pointer bytes, generation inventory,
digests, counts and lookups unchanged, returns exit 2 with `published=false`,
`publication=aborted`, `retry=rerun_refresh`, and succeeds on a readable retry.
The operator procedure is documented in
[docs/feed-operations.md](docs/feed-operations.md).

**N · output layout.** Targeted tests reject lexical `..`/separator aliases,
hardlinks/symlinks, alias-of-manifest/model-artifact, alias-of-other-output and
any output inside the protected state tree before writers open. A normal run
keeps the public aggregate and private marker separate; staging/replacement
failures leave existing outputs byte-for-byte unchanged. Nested public/private
destinations are rejected in either ancestor direction and either flag order
before any directory/file/temp is created. The final empirical outputs are
outside `.local/final5/empirical-state`.

**O · chronology and comparator.** Targeted tests cover sparse `train < blind`
without validation, equal-boundary rejection, reversed rejection, and the same
primary IDs/denominators for candidate and comparator. The model-enabled public
report fields above were inspected directly. All-admitted baseline metrics are
nested separately and do not feed the primary gates.

**P · label-intake privacy and gates.** Targeted tests emit schema, scope,
custody, missing-decision, duplicate and conflict failures; the public
stdout/stderr/file contain only `category`, `count` and a safe `location`, while
markers and paths are absent. Private diagnostics are explicit opt-in and may
carry detail. Gate tests assert four primary gates and one separately marked
exploratory ambiguous-coverage gate; an exploratory miss is not a primary
failure.

**Q · missing prior plan.** Targeted CLI and store tests
`test_cli_removed_pointer_exits_2_and_restore_then_retry_keeps_both_sources` and
`test_refresh_plan_with_missing_previous_pointer_aborts_and_preserves_state`
confirm the abort category, summary fields, preserved pointer/generations and
both-source convergence after explicit pointer restoration and retry. An
interrupted first pointer publication leaves ambiguous immutable files; recovery
uses a separate clean state and verifies the new pointer, inventory, readiness
and both lookups. Post-publication pointer loss still refuses retries and
preserves the immutable files. The procedure is documented in
[docs/feed-operations.md](docs/feed-operations.md).

**R · intake publication.** Targeted tests cover unique staging, legacy
`.tmp` sibling preservation, atomic replacement, staging/replacement failure
behavior, input preservation and `output_layout` failures. Private diagnostics
publish before the public aggregate; a public failure cannot leave a new public
success file.

**APP-2 · binding and identity.** Targeted tests reject Boolean adapter records,
Boolean records forged into enum shape, contradictory enum verdict/finding pairs
and contradictory comparison providers before any action is derived. A valid
bound `Safe` still produces `RELEASE`; wrong URL, `Unknown`, outage and malformed
success retain their REVIEW/unanswered behavior. Arbitrary case IDs and finding
names in primary, comparison and error output are re-projected to opaque public
identity, and supplied markers are absent.

**IE-3 · canonical comparison and freeze intake.** Comparison requires equal
`canonical_url_sha256`; a sibling substitution under the same case ID exits 2
and leaves the destination untouched, while the same canonical input from
separately serialized manifests pairs. Verified freeze artifacts are accepted by
label intake when custody binds `freeze_sha256`; case, split, label time,
snapshot and policy checks run, and changed verdicts, wrong freeze digests, split
mismatches and fixture-as-operational claims are rejected. Ordinary row-oriented
intake remains supported.

**Invoice-app reference.** The local demo recorded `swapped`/`sibling` hit
`HOLD`; `genuine`, `processor`, `unknown` and unreachable `REVIEW`. Adapter
outputs contained no URL, notes or provenance. The integration is a reference
adapter only: no independent app, buyer-issued HOLD, routed receipt or payment
authorization. See
[docs/invoice-app-integration.md](docs/invoice-app-integration.md).

**Label collection.** Status is **0 / 450** labels. Batch 001 has 30 unlabeled
live-CERT discovery candidates from 126,457 validated domains; no candidate URL
was visited, no label was emitted, and no operational snapshot/policy was
frozen. See
[docs/label-collection-status.md](docs/label-collection-status.md).

### Identity acceptance checks

`tests/test_load.py` copies one evaluation `.jsonl` row and one
`cert_domains.txt` line, changes each and confirms the aggregate and the
corresponding `public_inputs` hash change. Generated output under `.local/` or
another excluded directory does not change the identity, and a
`private-labels.jsonl` copy under `fixtures/` is excluded. Re-run the check
after any change to the inclusion rule.

A portable-copy check on 22 November 2026 copied only the intended source and
public fixtures (156 files; no `.local`, `.venv`, `.git` or IDE state) into a
temporary directory outside the checkout. From that copy,
`python -m tools.load_test --fingerprint-only` exited 0 and listed
`tools/recovery_check.py`; the committed recovery command passed 17/17; and the
two `tools.sync_feeds` publications plus `tools.evaluate --scorer empirical`
admitted 10/10 rows against both pinned snapshots. The copy's fingerprint was
`38526257…4a8a` over 88 files. It differed from the checkout only because
another card edited `tests/test_label_intake.py` after the copy was made. This
proves the documented commands do not depend on the ignored `.local` runner or
pre-existing local state.

Phase-1 packaging checks (safe before the freeze; this is what card K ran):

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_load.py tests/test_recovery.py
.\.venv\Scripts\python.exe -m tools.bench_snapshot --domains 100000 --urls 40000 --samples 200 --report .local/phase3/bench-http-final.json
.\.venv\Scripts\python.exe -m tools.recovery_check --state-dir <fresh-temp-dir> --report .local/phase3/recovery-final.json
.\.venv\Scripts\python.exe -m tools.load_test --fingerprint-only
```

### Final evidence commands

These are the exact tool commands used for the final evidence set. The PowerShell
service-launch wrappers are omitted; Uvicorn was loopback-only with
`--log-level warning --no-access-log`, and `<listener-pid>` is the PID from
`Get-NetTCPConnection -LocalPort 8050 -State Listen`.

```powershell
.\.venv\Scripts\python.exe -m tools.load_test --fingerprint-only
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m deploy.check_static

# Fresh demo service (empty state; demo mode; pinned fixture clock)
$env:THREAT_PROVIDER_MODE = "demo"
$env:THREAT_PROVIDER_STATE_DIR = ".local/final5/demo-state"
$env:THREAT_PROVIDER_AS_OF = "2026-11-21T12:00:00Z"
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/feeds/demo --state-dir $env:THREAT_PROVIDER_STATE_DIR
.\.venv\Scripts\python.exe -m uvicorn threat_provider.api:app --host 127.0.0.1 --port 8050 --log-level warning --no-access-log

# Readiness and probes
Invoke-RestMethod http://127.0.0.1:8050/readyz
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8050/v1/url-reputation -ContentType 'application/json' -Body '{"url":"https://checkout.test/a"}'
Invoke-WebRequest -UseBasicParsing -Method Post -Uri http://127.0.0.1:8050/v1/url-verdict -ContentType 'application/json' -Body '{"url":"https://checkout.test/a"}'

# Final load
.\.venv\Scripts\python.exe -m tools.load_test --base-url http://127.0.0.1:8050 --concurrency 50 --seconds 600 --warmup-seconds 5 --early-window-samples 100 --server-pid <listener-pid> --fail-on-target --report .local/final5/load-600s-final.json

# Cold process: start a fresh demo Uvicorn on 8051 immediately before this
.\.venv\Scripts\python.exe -m tools.cold_start --base-url http://127.0.0.1:8051 --server-pid <fresh-listener-pid> --samples 50 --report .local/final5/cold-start-final.json

# Benchmark and recovery
.\.venv\Scripts\python.exe -m tools.bench_snapshot --domains 100000 --urls 40000 --samples 200 --report .local/final5/bench-http-final.json
.\.venv\Scripts\python.exe -m tools.recovery_check --state-dir .local/final5/recovery-state --report .local/final5/recovery-final.json

# Two-generation empirical run: outputs outside the state tree
$out = ".local/final5/empirical-output"
New-Item -ItemType Directory -Force -Path $out | Out-Null
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/feeds/demo --state-dir .local/final5/empirical-state --keep-generations 5
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/evaluation/empirical-feeds/t2 --state-dir .local/final5/empirical-state --keep-generations 5
.\.venv\Scripts\python.exe -m tools.evaluate --scorer empirical --manifest fixtures/evaluation/empirical.jsonl --state-dir .local/final5/empirical-state --sampling-frame fixtures/evaluation/sampling-frame.json --report "$out/public-report.json" --diagnostics-out "$out/private-diagnostics.json"
# Comparator-format verification with the synthetic artifact
.\.venv\Scripts\python.exe -m tools.evaluate --scorer empirical --manifest fixtures/evaluation/empirical.jsonl --state-dir .local/final5/empirical-state --sampling-frame fixtures/evaluation/sampling-frame.json --model-artifact fixtures/evaluation/model-toy.json --low-threshold 0.35 --high-threshold 0.65 --report "$out/model-public-report.json" --diagnostics-out "$out/model-private-diagnostics.json"
# No-diagnostics check
.\.venv\Scripts\python.exe -m tools.evaluate --scorer empirical --manifest fixtures/evaluation/empirical.jsonl --state-dir .local/final5/empirical-state --sampling-frame fixtures/evaluation/sampling-frame.json --report "$out/public-only.json"

# IE-3 synthetic freeze/verify/compare (fixture-only)
.\.venv\Scripts\python.exe -m tools.freeze_predictions freeze --manifest fixtures/evaluation/empirical.jsonl --state-dir .local/final5/empirical-state --allow-synthetic-fixture --model-artifact fixtures/evaluation/model-toy.json --low-threshold 0.35 --high-threshold 0.65 --generated-at 2026-11-22T16:00:00Z --out .local/final5/freeze-output/candidate-freeze.json
.\.venv\Scripts\python.exe -m tools.freeze_predictions freeze --manifest fixtures/evaluation/empirical.jsonl --state-dir .local/final5/empirical-state --allow-synthetic-fixture --generated-at 2026-11-22T16:00:00Z --out .local/final5/freeze-output/baseline-freeze.json
.\.venv\Scripts\python.exe -m tools.freeze_predictions verify --artifact .local/final5/freeze-output/candidate-freeze.json
.\.venv\Scripts\python.exe -m tools.freeze_predictions compare --candidate .local/final5/freeze-output/candidate-freeze.json --baseline .local/final5/freeze-output/baseline-freeze.json --out .local/final5/freeze-output/comparison.json
# Freeze -> intake binding smoke (labels/custody outside Git; synthetic only)
.\.venv\Scripts\python.exe -m tools.label_intake --labels <PRIVATE_LABELS_JSONL> --decisions .local/final5/freeze-output/candidate-freeze.json --custody <PRIVATE_CUSTODY_JSON> --scope all --public-report .local/final5/intake-smoke/public-report.json --private-diagnostics .local/final5/intake-smoke/private-diagnostics.json

# Manifests with a demo server on 8022 and an empty production server on 8023
.\.venv\Scripts\python.exe -m tools.verify_manifest --manifest miners\url-reputation\miner.yaml --base-url http://127.0.0.1:8022 --no-evidence-base-url http://127.0.0.1:8023 --out .local/final5/verify-enum-final.json
.\.venv\Scripts\python.exe -m tools.verify_manifest --manifest miners\url-reputation\miner.boolean-candidate.yaml --base-url http://127.0.0.1:8022 --no-evidence-base-url http://127.0.0.1:8023 --out .local/final5/verify-boolean-final.json

# Replay and reference integrations against the demo state
$env:THREAT_PROVIDER_MODE = "demo"
.\.venv\Scripts\python.exe -m tools.replay --case fixtures/workflows/swapped.json --state-dir .local/final5/demo-state --json --out .local/final5/replay-swapped-public.json
.\.venv\Scripts\python.exe -m tools.invoice_app_demo --case fixtures/workflows/swapped.json --base-url http://127.0.0.1:8022 --json --out .local/final5/invoice-swapped.json
.\.venv\Scripts\python.exe -m tools.invoice_app_demo --case fixtures/workflows/genuine.json --base-url http://127.0.0.1:8022 --json --out .local/final5/invoice-genuine.json
.\.venv\Scripts\python.exe -m tools.invoice_app_demo --case fixtures/workflows/processor.json --base-url http://127.0.0.1:8022 --json --out .local/final5/invoice-processor.json
.\.venv\Scripts\python.exe -m tools.invoice_app_demo --case fixtures/workflows/sibling.json --base-url http://127.0.0.1:8022 --json --out .local/final5/invoice-sibling.json
.\.venv\Scripts\python.exe -m tools.invoice_app_demo --case fixtures/workflows/unknown.json --base-url http://127.0.0.1:8022 --json --out .local/final5/invoice-unknown.json
.\.venv\Scripts\python.exe -m tools.buyer_enum_integration --case fixtures/buyer_enum/sibling.json --base-url http://127.0.0.1:8022 --json --out .local/final5/buyer-enum-sibling.json

# Close-out
.\.venv\Scripts\python.exe -m tools.load_test --fingerprint-only
git status --short --branch
```

## Offline reproduction

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.lock
.\.venv\Scripts\python.exe -m pip install --no-deps -e .
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/feeds/demo --state-dir .local/demo
.\.venv\Scripts\python.exe -m tools.replay --case fixtures/workflows/swapped.json --state-dir .local/demo
```

For the empirical manifest, publish both pinned generations into the same
fresh temporary store before scoring. The demo publication creates
`snap-20261121T120000Z-01d6f6e9d9`; the T2 publication creates
`snap-20261122T120000Z-dfa182dbca` and retains the first:

```powershell
$empiricalState = ".local/final5/empirical-state"
$out = ".local/final5/empirical-output"
New-Item -ItemType Directory -Force -Path $out | Out-Null
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/feeds/demo --state-dir $empiricalState --keep-generations 5
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/evaluation/empirical-feeds/t2 --state-dir $empiricalState --keep-generations 5
.\.venv\Scripts\python.exe -m tools.evaluate --scorer empirical --manifest fixtures/evaluation/empirical.jsonl --state-dir $empiricalState --report "$out/public-report.json" --diagnostics-out "$out/private-diagnostics.json"
```

Final result on 22 November 2026: 10/10 rows admitted, snapshot ids
`snap-20261121T120000Z-01d6f6e9d9` and `snap-20261122T120000Z-dfa182dbca`,
dataset SHA-256
`194482693595dba4c09a226edae61a853cddc815354e7eb38f33aebc401519e1`, provider
verdicts 6 Malicious / 4 Unknown, buyer actions 6 HOLD / 4 REVIEW / 0 RELEASE,
0 regression against the frozen expected verdicts. The public aggregate
contained no case ID, URL, provenance or group key; the private diagnostics
file did contain those locators and is reviewer-only. Both were outside the
state tree. Public report
`.local/final5/empirical-output/public-report.json`, SHA-256
`0833CCD9E3B404815801D2E95ACC2E7E930B89F4E50C5B985E2917FEDA97E65A`; private
diagnostics SHA-256
`5D52569B679F57D0400B5928B725A0C311266BD3B1F9C296D0DBB1221AFCC675`.
The public report includes the counts-only sampling frame: 0/450 labels, 30
unlabeled candidates, eight strata and per-class shortfall, with no locator.

A no-diagnostics run produced `public-only.json` and no private file. A
model-enabled format check produced `model-public-report.json` with
`primary_scope=blind`, `baseline.case_count=10`,
`baseline.provider_verdict_counts_scope=all_admitted`, separate
`baseline.all_admitted_provider_metrics`, and matching gate denominators
`4/4/5/5`. The model artifact is synthetic, not a quality claim. This remains
synthetic fixture evidence, not blind quality. `tests/test_load.py` covers the
fresh-state publication of both pinned generations.

For the local HTTP surface, select explicit demo mode, set the state directory
and pin the synthetic fixture clock, then run Uvicorn:

```powershell
$env:THREAT_PROVIDER_MODE = "demo"
$env:THREAT_PROVIDER_STATE_DIR = ".local/demo"
$env:THREAT_PROVIDER_AS_OF = "2026-11-21T12:00:00Z"
.\.venv\Scripts\python.exe -m uvicorn threat_provider.api:app --host 127.0.0.1 --port 8000
```

`production` is the default mode and rejects both the pinned clock and the
synthetic generation. `demo` and `replay` require both. They are local review
paths, not operational modes.

## Evidence by mode

| Mode | What exists | What it does not establish |
| --- | --- | --- |
| Offline tests | 953 passed, 5 skipped, 1 upstream Starlette deprecation warning; skips are two opt-in live CERT tests and three Windows symlink-privilege tests; `pip check` clean | Nothing about live feeds, live routing or real labels |
| Synthetic demo | Deterministic `.test` generation and two HTTP projections | Real phishing recall or benign safety |
| Local manifest pass | Both candidate manifests verified against the real local Uvicorn app; baseline profile passes, model-only cases skipped, 503 via an empty-state server | The public base, node activation or a receipt |
| Archived replay | Six buyer cases replayed with production code; archived non-website findings held fixed | A new live call, or detection of the historical test page |
| Synthetic evaluation | 19-case policy regression and a hand-written model artifact | Real blind quality, calibration or threshold selection |
| Empirical-mode plumbing | Per-case `decision_at`/`snapshot_id` scoring, canonical grouping, sparse chronology, shared comparator scope, output layout guards and public/private separation on a synthetic manifest | Real blind labels; a trained or released model |
| Feed updater | Fixture mode plus CERT-only operational mode with overlapping-refresh merge/retry, conditional-304 validation, unreadable-prior abort/retry, missing-prior plan abort/restore, fixture-state guard, gzip/bzip2, partial failure and invalid-row limits | Live CERT recurring transport or PhishTank permission |
| Label intake | Predeclared protocol/templates, public failure sanitization, four primary gates plus separate exploratory ambiguous coverage, unique-temp atomic publication, legacy `.tmp` preservation and nested-output rejection; synthetic tool validation only | Independent labels, reviewer-held blind set, buyer actions |
| Sampling frame | Counts-only 0/450 target, 30 unlabeled candidates, eight strata and shortfall in the public report | Any real label or quality measurement |
| Frozen predictions | Label-free freeze/verify/compare; operational mode rejects synthetic snapshots; explicit fixture-only smoke | Real labels or a quality claim |
| Invoice/buyer-enum reference | Local adapters map enum/Boolean results to app actions; hit HOLD, genuine/sibling/uncertainty/outage flows tested; response-URL binding required; no URLs in public output | Independent app, buyer-issued HOLD, routed receipt, payment authorization |
| Snapshot readiness | Half-open TTL, `future` source status, `required_evidence_future`, mode-transition and source-order guards, OS-owned writer lock, cached validation | Independent concurrent-host stress; a second writer process on another host filesystem |
| Load | Final rule-2 600-second run, cold-start, HTTP-enabled 100k/40k benchmark and 17-check recovery run in the tables below | Telegraph round-trip latency, external hosting or real traffic |

### Local HTTP results (real Uvicorn, demo snapshot, pinned clock, `THREAT_PROVIDER_MODE=demo`)

| Request | Status | Body |
| --- | --- | --- |
| `GET /readyz` | 200 | ready, `synthetic:true`, both required sources fresh |
| enum `https://checkout.test/a` | 200 | `Malicious`, detections 1 |
| enum `https://both.test/pay` | 200 | `Malicious`, detections 2 |
| enum `https://merchant.test/pay` | 200 | `Unknown`, detections 0 |
| Boolean `https://checkout.test/a` | 200 | `{"safe":false}` |
| Boolean `https://merchant.test/pay` | 409 | `inconclusive`, no Boolean key |
| credentials-bearing input | 422 | sanitized reason `credentials`, no echoed URL |
| extra JSON field | 422 | sanitized reason `extra_field` |
| enum with no generation | 503 | `service_unavailable`, no fabricated verdict |

### Feed operations

`tools/sync_feeds.py` has two explicit modes. Fixture mode is the offline demo
and refuses network flags. Operational mode requires at least one `--source`
and `--allow-network`; it never accepts `--fixture-dir` and always publishes
`synthetic=false`. The supported default is CERT-only:

```powershell
.\.venv\Scripts\python.exe -m tools.sync_feeds --mode operational --state-dir <operational-state> --source cert --allow-network
```

PhishTank is contacted only with `--allow-phishtank` plus a key file or an
explicit permission statement. A non-selected prior source is carried forward
from the latest generation with its original check time and reported as
`last_result: "retained_after_error"`, `error_category: "source_not_selected"`.
That is a coverage limitation, not a successful two-source refresh.

Card G's overlap and conditional semantics are implemented and tested:

- An operational run captures the current snapshot id and each source's
  checked time, digest, count, ETag and Last-Modified before fetching. Under
  the writer lock, unrelated sources that appeared in a newer generation are
  **merged unchanged** (`refresh_plan.status=merged`) rather than dropped.
- A `304` is accepted only when the outgoing request actually carried a
  validator and the retained representation and validator still match. It
  advances only `checked_at`; entries, digest, count, validators and
  `fetched_at` remain. A `304` after an unconditional `200` is
  `unconditional_not_modified`; a contradictory validator is
  `unverified_not_modified`; a representation replaced during the conditional
  request is `refresh_plan_stale` (exit 2, no pointer change, rerun that
  source).
- A failed refresh retains the prior entries and both original check and fetch
  times. Fixture mode refuses a state directory whose current generation is
  operational (`operational_state_rejected`), even with a newer fixture clock,
  and does not change the pointer.
- Card M: if `current.json` exists but cannot be read or validated under the
  writer lock, publication aborts with `prior_generation_unreadable` rather
  than treating it as first publication. Pointer bytes, generation inventory,
  digests, counts and lookups are preserved; the CLI exits 2 with
  `published=false`, `publication=aborted`, `retry=rerun_refresh`; a later
  readable retry succeeds. Operator guidance is in
  [docs/feed-operations.md](docs/feed-operations.md).
- Card Q: if a refresh plan expected a prior generation but `current.json` is
  absent under the writer lock, publication aborts with
  `refresh_plan_previous_missing`; no replacement pointer or staging generation
  is written, immutable files are preserved, and recovery is explicit pointer
  restoration followed by retry. The retry retains both CERT and PhishTank.

**Dated live observation.** On 22 November 2026 one real CERT run
(`--mode operational --source cert --allow-network --state-dir
<new-temporary-directory>`) exited 0 and published **126,590** domain entries
with `synthetic=false` at generation timestamp **2026-11-22T01:35:56Z**. The
temporary state was discarded. This is one download/parse/validate/publish
observation, not recurring permission or a scheduled refresh. PhishTank
recurring access remains unverified. Full commands, scheduler examples and
state permissions are in [docs/feed-operations.md](docs/feed-operations.md).

### Snapshot and mode semantics

`GenerationStore.open_snapshot(snapshot_id)` can pin a specific immutable
generation and `generation_ids()` lists what is retained. Source freshness is
half-open: `checked_at <= decision_at < checked_at + stale_after`. A check time
after the decision instant is `future`, has a negative age and contributes no
evidence. Readiness reports `required_evidence_future` when a required source
is in the future. The store rejects source-time regressions, future timestamps,
and demo/operational mode transitions; the writer lock is OS-owned.

`production` is the default mode and rejects synthetic snapshots and pinned
clocks with HTTP 503. `demo` and `replay` require an explicit state directory,
a synthetic generation and a pinned clock. The application bounds request
bodies at 8 KiB before JSON decoding.

Card H gives the two Compose stacks distinct explicit state volumes:
production uses `telegraph-provider-state`; the demo stack uses
`telegraph-provider-demo-state` for both its reader and writer. Explicit volume
names are global to the Docker daemon, so project names cannot separate them;
the demo seed and serve commands use the demo stack exclusively. The production
updater stays in operational mode, and the demo override never receives a
PhishTank key. `python -m deploy.check_static` passed **33/33** checks,
including resolved reader/writer volume agreement and distinct demo/production
identities. This is static configuration evidence; Docker was not executed.

Final commands used a demo server on 8022 and a fresh empty production-state
server on 8023:

```powershell
.\.venv\Scripts\python.exe -m tools.verify_manifest `
  --manifest miners\url-reputation\miner.yaml `
  --base-url http://127.0.0.1:8022 `
  --no-evidence-base-url http://127.0.0.1:8023 `
  --out .local/final5/verify-enum-final.json
.\.venv\Scripts\python.exe -m tools.verify_manifest `
  --manifest miners\url-reputation\miner.boolean-candidate.yaml `
  --base-url http://127.0.0.1:8022 `
  --no-evidence-base-url http://127.0.0.1:8023 `
  --out .local/final5/verify-boolean-final.json
```

Enum result: `baseline_pass`, exit 0; 2 success checks passed, 2 model-only
checks skipped, 2 branch checks passed (422 and 503) and the Boolean 409 branch
not applicable. Boolean result: `baseline_pass`, exit 0; 1 success check
passed, 1 model-only check skipped, 3 branch checks passed (422, 409 and 503).
Model-only mapping is exercised by the in-process fixture app and W04 tests,
not claimed on the real baseline. Reports and hashes are in the final evidence
table above.

The verifier derives each outbound request from the manifest's declared
`external_path`, method and field mapping. `path` remains the logical
intent-mapping reference. A wrong external path fails; a deliberately different
but correctly served path passes. The two committed manifest byte digests are
`4a76c8a5…f81` (enum) and `db28a852…477` (Boolean candidate). A local pass is
still not registration, node activation or a receipt.

The replay default record is allowlist-only: case ID, evidence mode, reason
codes and typed findings, without the raw URL, comparison URL, notes or
provenance. `--include-restricted` is a warned local opt-in for a private
record; do not attach it to a public report. Final replay of the synthetic
`swapped` case against the demo state (mode `demo`, local counterfactual)
returned `Malicious`/1 at the exact URL and buyer action **HOLD**, versus
archived **REVIEW**; exit 0. Report
`.local/final5/replay-swapped-public.json`, SHA-256
`702E6633FBE6FC6DB1267D0B727F865D853DC1056192978E14DB19AC77309E96`. The public
record contains no `https://` value and no `url`, `notes` or `provenance` field
(verified by grep); the finding name `website_url` is not a URL value.

### Buyer replay (local counterfactual)

| Case | Local website finding | Local final action | Archived | Changed |
| --- | --- | --- | --- | --- |
| swapped (synthetic exact hit) | Malicious / fail | HOLD | REVIEW | yes |
| genuine | Unknown / review | REVIEW | RELEASE | yes |
| historical-swapped | Unknown / review | REVIEW | REVIEW | no |
| processor | Unknown / review | REVIEW | RELEASE | yes |
| sibling `/a` | Malicious / fail | HOLD | RELEASE | yes |
| sibling `/b` | Unknown / review | REVIEW | RELEASE | yes |
| unknown | Unknown / review | REVIEW | RELEASE | yes |

The historical swapped row records the archived URL miner's `safe:true` false
negative and this Provider's observed abstention. No detection or fix is
claimed for that public test page. The synthetic swapped case is the one that
moves the buyer action from REVIEW to HOLD on a matching exact-feed entry.

### Evaluation (synthetic only)

`fixtures/evaluation/demo-policy.jsonl` against the pinned demo snapshot:

- Provider verdicts: 10 Malicious, 9 Unknown, 0 Safe, 0 Suspicious.
- Blind slice (6 synthetic cases): benign false holds 1/2 (gate failed),
  dangerous passes 0/2 (point estimate passed), benign coverage 1/2 and
  dangerous coverage 1/2 (both gates failed).
- Regression against the frozen fixture oracle: 0.
- The benign-coverage failure is the expected baseline consequence: a feed-only
  baseline never emits `Safe`.

Card I's scored-event admission now validates the eligible input before choosing
a representative: canonical URL, label, observation time, decision time and the
pinned snapshot/policy context. Conflicting split or campaign assignments are
rejected before collapse; identical same-context aliases still collapse; distinct
dated decisions remain distinct; an invalid row cannot displace a valid one. The
report reconciles original, invalid, excluded, exact-duplicate/collapsed and
admitted counts. The synthetic 10-case result remains reproducible.

The hand-written model artifact changed 3 cases (2 Unknown to Safe, 1 Unknown to
Suspicious) on the same frozen cases. It is not trained, calibrated or a quality
claim. Real blind labels, reviewer custody and a fitted artifact are absent.

Final empirical-mode run on `fixtures/evaluation/empirical.jsonl` with the demo
and synthetic T2 generations: 10 original, 10 admitted, 0 excluded; provider
verdicts 6 Malicious, 4 Unknown; buyer actions HOLD 6, REVIEW 4, RELEASE 0,
UNANSWERED 0. Blind split: dangerous PASS 0 / FAIL 5 / REVIEW 0 (coverage
100.00%); benign PASS 0 / FAIL 1 / REVIEW 3 (false-hold 25.00%, coverage
25.00%); ambiguous REVIEW 1. Provisional gates: benign false-hold failed,
benign coverage failed, dangerous-pass point estimate passed, dangerous coverage
passed. These are synthetic fixture results, not blind evidence.

The public aggregate
`.local/final5/empirical-output/public-report.json` (SHA-256
`0833CCD9E3B404815801D2E95ACC2E7E930B89F4E50C5B985E2917FEDA97E65A`) is
`public_aggregate`, `contains_locators=false`; it contains no case ID, URL,
provenance, filename or group key. The reviewer-controlled diagnostics
`.local/final5/empirical-output/private-diagnostics.json` (SHA-256
`5D52569B679F57D0400B5928B725A0C311266BD3B1F9C296D0DBB1221AFCC675`) is
`reviewer_controlled_private_diagnostics`, `contains_locators=true`; it must
stay outside Git and outside public reports. Both are outside the empirical
state tree; a `--report`-only run created no private file. Snapshot origin is
reported explicitly as all-synthetic, all-operational or mixed; a mixed run is
never labelled operational.

Card N rejects output destinations inside the `--state-dir` tree and any
lexical, hardlink or symlink alias of the other output, the manifest or the
model artifact before a writer opens. Completed outputs stage as temporary
siblings and replace atomically. Card O's sparse chronology and shared
comparator scope are documented above; the model-enabled public report
`model-public-report.json` (SHA-256
`D378E6F52765C4B75D726A403926CCCE15150098C5EB6C07AFF62C71E6045688`) shows
`primary_scope=blind`, comparator `case_count=10`,
`provider_verdict_counts_scope=all_admitted`, a separate
`all_admitted_provider_metrics`, and matching gate denominators `4/4/5/5`.

### Independent-evaluation protocol and intake (card L)

[docs/evaluation-protocol.md](docs/evaluation-protocol.md) predeclares the
200 benign / 200 dangerous / 50 ambiguous blind target, grouped and chronological
train/validation/blind split, reviewer custody, exclusions and the 2% / 5% / 80%
gates. [tools/label_intake.py](tools/label_intake.py) validates reviewer labels
against a frozen decisions file and a `label-custody/1` attestation. Its public
output is `--public-report` (aggregate only); `--private-diagnostics` is an
explicit reviewer-only opt-in. Public-safe placeholder templates are in
[fixtures/evaluation/collection-template/](fixtures/evaluation/collection-template/).

Card P's public failure boundary is implemented: a rejected intake prints only
a bounded `category`, `count` and safe `location`; case IDs, field values,
paths, filenames and free text are absent from stdout/stderr and from any
public file. Detail exists only in explicitly requested private diagnostics.
The public gate summary separates four primary gates from one exploratory
ambiguous-coverage gate; `counted_as_primary_failure: false` means an
exploratory miss does not fail the primary claim.

No independent labels, reviewer-held blind set, fitted model, buyer-issued
HOLD, routed receipt or external buyer run exists. The protocol and tooling are
**not** evidence of quality; they define what a later admissible evaluation
must satisfy.

### Sampling frame (IE-1)

`fixtures/evaluation/sampling-frame.json` is public-safe aggregate input. The
final frame reports target 450, **0 labeled**, **30 unlabeled** batch-001
candidates, eight strata, zero candidate URLs visited and per-class shortfall
`benign 200 / dangerous 200 / ambiguous 50`. The public empirical report adds
this counts-only block; it has no campaign, group, case or URL locator.
Unlabeled candidates are not labels and do not reduce the shortfall.
[docs/ie2-reviewer-handoff.md](docs/ie2-reviewer-handoff.md) gives the private
reviewer procedure; no labels or reviewer-held blind set exist.

### Frozen predictions (IE-3)

`evaluation/freeze.py` and `tools/freeze_predictions.py` provide `freeze`,
`verify` and `compare` over label-free manifests. Operational mode rejects
synthetic snapshots; `--allow-synthetic-fixture` is the explicit fixture-only
path and the artifact is permanently marked `synthetic_fixture`. `compare`
requires the same case IDs, decision instants and snapshot identities for the
candidate and feed-only baseline. The synthetic smoke froze 10 cases, verified
both artifacts and compared 10 matched cases at `primary_scope=blind`. This is
synthetic mechanics, not a quality claim. [docs/app3-operator-handoff.md](docs/app3-operator-handoff.md)
records the external operator sequence.

### Invoice-app reference integration

[docs/invoice-app-integration.md](docs/invoice-app-integration.md) defines the
single Invoice-app integration owner. The local adapter `tools/invoice_app_demo.py`
produced: `swapped` HOLD, `sibling` primary HOLD / comparison REVIEW, and
`genuine`, `processor`, `unknown` and unreachable REVIEW. All six outputs were
allowlisted (no URL, notes or provenance). This is local reference evidence, not
independent app consumption, a buyer-issued HOLD, a routed receipt or payment
authorization.

| Case | Local final action | Report | SHA-256 |
| --- | --- | --- | --- |
| swapped | HOLD | `.local/final5/invoice-swapped.json` | `B27B7E7C9B1EEB873999E48AABFDFC3680DC03BECE128B83DCC9B5BE18D3A12A` |
| genuine | REVIEW | `.local/final5/invoice-genuine.json` | `6BB692386A81EFF66BD9852D1991C9B2ED55E4C0F6830A8C0434AE4F05795A64` |
| processor | REVIEW | `.local/final5/invoice-processor.json` | `731ED4984B26E171AC414616455A93B79572735AB6189E196D5B2364D7B754DE` |
| sibling | HOLD (comparison REVIEW) | `.local/final5/invoice-sibling.json` | `6D301706E541F96B2BE71C1D845CD8A580013FBA3D6D90A089CA40913B4668E2` |
| unknown | REVIEW | `.local/final5/invoice-unknown.json` | `0B910695B71D806270667510B91CFCBE560FB7EBFC0B0387545DFECC3B082AAF` |
| unreachable | REVIEW | `.local/final5/invoice-unreachable.json` | `BA84350C04304EEF584F284F339766352CC3ACA454F3772B34DDDF79E16D8F0B` |

### Buyer-enum reference integration (APP-1/APP-2)

[docs/buyer-enum-integration.md](docs/buyer-enum-integration.md) defines the
APP-2 buyer-side enum layer. APP-1 requires the enum response `url` to bind to
the requested canonical URL; a `Safe` answer echoed for a sibling path becomes
`unanswered` -> `REVIEW`, never `RELEASE`. A Boolean cannot prove that binding.
`--out` rejects the case file or an ancestor and public IDs are opaque.

The local demo CLI returned `REVIEW` for buyer-enum fixture URLs absent from
the ordinary demo generation. Targeted tests exercise exact-hit HOLD, genuine
processor RELEASE, sibling HOLD/REVIEW, sibling-path echo REVIEW, uncertainty
REVIEW and outage REVIEW with preserved other findings. Public records contain
no URL, notes or provenance.

| Local check | Report | SHA-256 |
| --- | --- | --- |
| buyer-enum exact-hit (demo) | `.local/final5/buyer-enum-exact-hit.json` | `62CB73CC108145E3362CBDCB6062CA68458FBE646C7E18437EC30704C6F8C8C8` |
| buyer-enum genuine-processor (demo) | `.local/final5/buyer-enum-genuine-processor.json` | `22D4876EE34DED1E64E7AAD54F29741FCB08A306DFD968F51E7F1442D880CFC8` |
| buyer-enum sibling (demo) | `.local/final5/buyer-enum-sibling.json` | `BA4FA1EBD8DCF0F6000084E0134B6AE8E929549A7CF5C3D0B5F2973C74CDCFE9` |
| buyer-enum unknown (demo) | `.local/final5/buyer-enum-unknown.json` | `B1BD3A73BB4AC8F8F786E663AD3CBD31F234A0F7C47C250B66972407B59F0547` |
| buyer-enum unreachable | `.local/final5/buyer-enum-unreachable.json` | `199FDDD8830F3DC42F234F4284C8038E1033FEF60A0C6183EF409480AD618245` |

### Label collection status

[docs/label-collection-status.md](docs/label-collection-status.md) records
**0 / 450 labels** (0 benign, 0 dangerous, 0 ambiguous). Batch 001 contains
**30 unlabeled live-CERT discovery candidates** sampled from **126,457 validated
domains**; candidate URLs were never visited, no labels were emitted, and no
operational snapshot or policy was frozen. Candidate URLs, labels and reviewer
identity remain outside Git. The batch is discovery evidence, not a quality
result.

### Load, cold start and recovery

Pre-cache load reports use load schema 1, which had no source fingerprint and
misleadingly named its first measured window `cold`. They are retained as
historical evidence and are **not** reinterpreted. New load and cold-start
reports use load schema 2. The benchmark and recovery tools have their own
schema 1 and also carry the repository fingerprint and rule version.

| Run | Result |
| --- | --- |
| Short local smoke, concurrency 6, 2.014 s (schema 1) | 313 completed, 155.4 req/s, first-100 p95 27.4 ms, warm p50 20.1 / p95 27.6 / p99 31.1 ms; 0 wrong, 0 malformed, 0 5xx, 0 timeouts; server RSS 63.7 MiB |
| Schema-2 tooling smoke, concurrency 6, 3.005 s, demo mode, source fingerprint `c72625ba…764d6` | 1,675 completed, 557.4 req/s, early-window n=20 p95 13.358 ms, warm p50 9.148 / p95 13.694 / p99 16.257 ms; 0 wrong, 0 malformed, 0 5xx, 0 timeouts; server RSS 62.84 MiB. Planned/actual 409 252/252 and 422 336/336. Target met in this short smoke; **not** the 600 s acceptance result. |
| Full local run before the validation-cache fix, concurrency 50, 600 s (schema 1) | Retained at `.local/load-600s-before-cache.json`, SHA-256 `bc366137f5dab9b574f5988342c7db8015ef45c433d38702314376b04fdb108b`. 213,629 completed, 356.0 req/s, warm p50 142.3 / p95 **215.257** / p99 306.1 ms; 0 correctness failures; **target missed**. No source fingerprint exists for this report. |
| 30-second check after the validation-cache fix, concurrency 50 (schema 1) | 14,247 completed, 473.9 req/s, warm p50 95.4 / p95 131.4 / p99 166.0 ms; 0 correctness failures; target met in this short check. Not a substitute for the full run and has no source fingerprint. |
| **Post-cache final**, concurrency 50, 600.049 s measured, demo mode, source fingerprint `94a5eea9…a0d1` | **295,282 completed**, 492.096 req/s, early-window n=100 p50 6.358 / p95 19.389 / p99 50.665 ms, warm p50 107.616 / p95 **123.988** / p99 148.407 ms; planned/actual 200 191,933/191,933, 409 44,293/44,293, 422 59,056/59,056; 0 wrong, 0 malformed, 0 5xx, 0 timeouts, 0 connection errors, 0 unexpected statuses; review rate 60.0% (declared mix); driver peak RSS 88.602 MiB, server peak RSS 70.914 MiB; **target met**, exit 0. Report `.local/phase2/load-600s-final.json`, SHA-256 `1C7B2EE891FA45B29D05194BB50D05D795D7420618A83412678B74FD11B94C73`. Host: 8 logical CPUs, 8,390,369,280 bytes RAM, Windows 10.0.19045, CPython 3.11.9. |
| Historical 3bbd 600 s run, concurrency 50, 600.047 s measured, demo mode, source fingerprint `3bbd8dd7…d451` | **369,465 completed**, **615.727 req/s**, early-window n=100 p50 5.095 / p95 40.786 / p99 52.598 ms, warm p50 84.161 / p95 **105.962** / p99 123.878 ms; planned/actual 200 240,152/240,152, 409 55,420/55,420, 422 73,893/73,893; **0 wrong, 0 malformed, 0 5xx, 0 timeouts, 0 connection errors, 0 unexpected statuses**; review rate 60.0% (declared mix); driver peak RSS 92.379 MiB, server peak RSS 70.285 MiB; **target met**, exit 0. Report `.local/final/load-600s-final.json`, SHA-256 `60CE1DB7E8ACB673E678AC07D70EB59B0EA2D7C07510EF451386FB2DBEB9DD07`. Host: 8 logical CPUs, 8,390,369,280 bytes RAM, Windows 10.0.19045, CPython 3.11.9. Historical, preserved. |
| Historical c67a 600 s run, concurrency 50, 600.053 s measured, demo mode, source fingerprint `c67a986d…b90e9` | **324,453 completed**, **540.707 req/s**, early-window n=100 p50 4.447 / p95 9.211 / p99 38.710 ms, warm p50 93.618 / p95 **129.831** / p99 158.925 ms; planned/actual 200 210,892/210,892, 409 48,669/48,669, 422 64,892/64,892; **0 wrong, 0 malformed, 0 5xx, 0 timeouts, 0 connection errors, 0 unexpected statuses**; review rate 60.0% (declared mix); driver peak RSS 90.930 MiB, server peak RSS 70.133 MiB; **target met**, exit 0. Report `.local/final2/load-600s-final.json`, SHA-256 `CF5177DD5D03CA736F5FD0D51D0C4FC588C1752FD6FFC47DBC70633CD183FDB0`. Historical, preserved. |
| Historical d948 600 s run, concurrency 50, 600.049 s measured, demo mode, source fingerprint `d94899ad…713be` | **283,282 completed**, **472.098 req/s**, early-window n=100 p50 7.966 / p95 90.805 / p99 176.459 ms, warm p50 105.351 / p95 **148.253** / p99 192.030 ms; planned/actual 200 184,133/184,133, 409 42,493/42,493, 422 56,656/56,656; **0 wrong, 0 malformed, 0 5xx, 0 timeouts, 0 connection errors, 0 unexpected statuses**; review rate 60.0% (declared mix); driver peak RSS 83.297 MiB, server peak RSS 70.352 MiB; **target met**, exit 0. Report `.local/final3/load-600s-final.json`, SHA-256 `597CF544041B8986664783A698140C47E6ED5D6A551BB33714C2B06CE2D08900`. Historical, preserved. |
| Historical 09274 600 s run, concurrency 50, 600.051 s measured, demo mode, source fingerprint `09274b95…2b225` | **314,344 completed**, **523.862 req/s**, early-window n=100 p50 12.615 / p95 20.491 / p99 30.680 ms, warm p50 96.126 / p95 **134.763** / p99 169.808 ms; planned/actual 200 204,323/204,323, 409 47,152/47,152, 422 62,869/62,869; **0 wrong, 0 malformed, 0 5xx, 0 timeouts, 0 connection errors, 0 unexpected statuses**; review rate 60.0% (declared mix); driver peak RSS 83.254 MiB, server peak RSS 70.582 MiB; **target met**, exit 0. Report `.local/final4/load-600s-final.json`, SHA-256 `D892EF052E8A34B53DA720B71312AEC8967BA80B34FCB9FFAA7640C56022A5BF`. An earlier final4 attempt missed at 197.146 ms and is preserved at `.local/final4/load-600s-attempt1-missed.json`. Historical, preserved. |
| **Final post-repair 600 s run**, concurrency 50, 600.055 s measured, demo mode, source fingerprint `910c2d88…c3f` | **344,479 completed**, **574.079 req/s**, early-window n=100 p50 4.797 / p95 24.406 / p99 53.419 ms, warm p50 86.781 / p95 **123.929** / p99 216.691 ms; planned/actual 200 229,911/229,911, 409 51,672/51,672, 422 68,896/68,896; **0 wrong, 0 malformed, 0 5xx, 0 timeouts, 0 connection errors, 0 unexpected statuses**; review rate 60.0% (declared mix); driver peak RSS 87.664 MiB, server peak RSS 71.074 MiB; **target met**, exit 0. Report `.local/final5/load-600s-final.json`, SHA-256 `8CF0FDBDD9FC8016C9FABFA92774E1F587A367BC0A8B149FFAE45875FA4090D0`. Host: 8 logical CPUs, 8,390,369,280 bytes RAM, Windows 10.0.19045, CPython 3.11.9. |
| Post-cache preliminary 600 s run, same tooling before the final tooling fingerprint, source fingerprint `880827c6…3ebaa` | 298,057 completed, 496.712 req/s, early p95 12.953 ms, warm p50 106.418 / p95 125.247 / p99 149.085 ms; 0 correctness failures; target met. Retained at `.local/phase2/load-600s-pre-final.json`, SHA-256 `5CA12BC9A9D518F8A36DD0CF677283B261D059AE63449DD5DAF699BDF03EC45F`. Not the binding result because the fingerprint predates final tooling edits. |
| Cold-process measurement, source fingerprint `94a5eea9…a0d1` | Process start evidence `process_start_time`, age 1.542 s at check, `/readyz` 200 `ready`/`demo`/synthetic in 5.614 ms; first inference request over a fresh connection 77.290 ms; first 50 sequential requests p50 3.081 / p95 4.062 / p99 77.290 ms; 0 failures; server peak RSS 60.562 MiB; exit 0. Report `.local/phase2/cold-start-final.json`, SHA-256 `A5B2B9B5AC40A0DFD24F73F497B6891F7411B06E4EA7D515F15477B0491549F6`. |
| Historical 3bbd cold process, source fingerprint `3bbd8dd7…d451` | Process start evidence `process_start_time`, uptime 1.756 s at check, `/readyz` 200 `ready`/`demo`/synthetic in 4.992 ms; first inference request 59.924 ms; next 50 sequential requests p50 3.023 / p95 4.012 / p99 59.924 ms; 0 failures; server peak RSS 60.469 MiB; exit 0. Report `.local/final/cold-start-final.json`, SHA-256 `344418C120BEBA352B056DEE4E9D5B45DCA6D86D619F559E7719379FE33B4AF9`. Historical, preserved. |
| Historical c67a cold process, source fingerprint `c67a986d…b90e9` | Process start evidence `process_start_time`, uptime 2.282 s at check, `/readyz` 200 `ready`/`demo`/synthetic in 5.635 ms; first inference request 60.643 ms; next 50 sequential requests p50 3.051 / p95 3.869 / p99 60.643 ms; 0 failures; server peak RSS 60.602 MiB; exit 0. Report `.local/final2/cold-start-final.json`, SHA-256 `5092C9FCBAC96FCB7E9D0666DCFA2F4D1F9208937932FD6C7459BE7AEC22A21B`. Historical, preserved. |
| Historical d948 cold process, source fingerprint `d94899ad…713be` | Process start evidence `process_start_time`, uptime 1.950 s at check, `/readyz` 200 `ready`/`demo`/synthetic in 6.016 ms; first inference request 50.802 ms; next 50 sequential requests p50 3.206 / p95 3.861 / p99 50.802 ms; 0 failures; server peak RSS 60.559 MiB; exit 0. Report `.local/final3/cold-start-final.json`, SHA-256 `6B04DAD5D0B0A4690C56391141ABEA7CC498B5D2077BDF9203C28E6A1DA68320`. Historical, preserved. |
| Historical 09274 cold process, source fingerprint `09274b95…2b225` | Process start evidence `process_start_time`, uptime 2.055 s at check, `/readyz` 200 `ready`/`demo`/synthetic in 5.334 ms; first inference request 72.320 ms; next 50 sequential requests p50 3.088 / p95 4.364 / p99 72.320 ms; 0 failures; server peak RSS 60.734 MiB; exit 0. Report `.local/final4/cold-start-final.json`, SHA-256 `3FDFED31AD479FE50A94AE0F7CF251CF72D203015EF501B7660C8AB13250EFAF`. Historical, preserved. |
| **Final post-repair cold process**, source fingerprint `910c2d88…c3f` | Process start evidence `process_start_time`, uptime 1.961 s at check, `/readyz` 200 `ready`/`demo`/synthetic in 6.248 ms; first inference request 60.442 ms; next 50 sequential requests p50 3.161 / p95 3.719 / p99 60.442 ms; 0 failures; server peak RSS 60.371 MiB; exit 0. Report `.local/final5/cold-start-final.json`, SHA-256 `247EF8289F21976E015F075D2094EA9A4EAF25A9AD0CCE93E02AE5E0758D0331`. |
| Realistic 100k-domain / 40k-URL benchmark, source fingerprint `94a5eea9…a0d1` | Historical version-1 row, retained unchanged. 14/14 checks. 100,000 domain + 40,000 exact-URL rows, 13,271,040-byte database. Initial publish 1,082.343 ms; first validated open 139.643 ms; 200 cached opens p50 1.134 / p95 1.357 ms; lookup p95 exact 0.043 / domain-descendant 0.117 / miss 0.028 ms; refresh publish 1,434.140 ms; first request on the new generation 200 `Malicious` in 161.030 ms; removal publish 1,430.327 ms; failed-refresh retain publish 1,356.448 ms; expiry at 15:00:04Z returned 0 matches and readiness `no_usable_required_source`; reader restart open 226.101 ms / first lookup 21.930 ms; pinned old generation open 0.625 ms / lookup 20.042 ms, 4 generations retained; fresh Uvicorn health 1.584 s, first request 200 `Malicious` in 28.971 ms; benchmark process peak RSS 209.863 MiB, service peak 60.832 MiB. Report `.local/phase2/bench-100k-final.json`, SHA-256 `1A50799365C3BA73747A8F50E6B1F80BB4D13AA6141A414A18D8E93EBA5E578F`. |
| **Card-K HTTP-enabled 100k/40k benchmark**, provisional rule-2 fingerprint `af5d60b7…3de6` over 88 files | **14/14 checks, exit 0, caller survived, no owned listener remained** on Windows 10.0.19045. 100,000 domain + 40,000 exact-URL rows, 13,271,040-byte database. Initial publish 2,977.235 ms; first validated open 390.825 ms; 200 cached opens p50 3.629 / p95 6.832 ms; lookup p95 exact 0.165 / domain-descendant 0.518 / miss 0.129 ms; refresh publish 3,613.232 ms; first request on the new generation 200 `Malicious` in 432.066 ms; removal publish 3,802.505 ms; failed-refresh retain publish 3,261.223 ms; expiry returned 0 matches and readiness `no_usable_required_source`; reader restart open 235.265 ms / first lookup 26.986 ms; pinned old generation open 1.353 ms / lookup 36.158 ms, 4 generations retained; fresh Uvicorn health 2.216 s, first request 200 `Malicious` in 72.443 ms; benchmark process peak RSS 207.551 MiB, service peak 60.434 MiB. This run shared the host with other agents, so its publish/open timings are slower and not directly comparable to the archived idle-host row. Report `.local/phase3/bench-http-final.json`, SHA-256 `8DEBADB5A3B1BAECB07EB099F8CC0C6419E1401D67915419A18AB9BFDA813DFC`. |
| Historical 3bbd HTTP-enabled 100k/40k benchmark, source fingerprint `3bbd8dd7…d451` over 88 files | **14/14 checks, exit 0**. 100,000 domain + 40,000 exact-URL rows, 13,271,040-byte database. Initial publish 1,052.116 ms; first validated open 131.104 ms; 200 cached opens p50 1.153 / p95 1.584 ms; lookup p95 exact 0.034 / domain-descendant 0.121 / miss 0.049 ms; refresh publish 1,403.211 ms; first request on the new generation 200 `Malicious` in 163.700 ms; removal publish 1,434.216 ms; failed-refresh retain publish 1,401.141 ms; expiry returned 0 matches and readiness `no_usable_required_source`; reader restart open 124.925 ms / first lookup 17.052 ms; pinned old generation open 0.544 ms / lookup 15.191 ms, 4 generations retained; fresh Uvicorn health 1.384 s, first request 200 `Malicious` in 30.309 ms; benchmark process peak RSS 185.996 MiB, service peak 60.613 MiB. Report `.local/final/bench-http-final.json`, SHA-256 `D5D3AE4A727A0AC397AB5C57097A6D00DF7659976E459ACC43C433E7098A88EC`. Historical, preserved. |
| Historical c67a HTTP-enabled 100k/40k benchmark, source fingerprint `c67a986d…b90e9` over 90 files | **14/14 checks, exit 0**. 100,000 domain + 40,000 exact-URL rows, 13,271,040-byte database. Initial publish 1,077.247 ms; first validated open 137.448 ms; 200 cached opens p50 1.221 / p95 1.597 ms; lookup p95 exact 0.035 / domain-descendant 0.135 / miss 0.030 ms; refresh publish 1,444.627 ms; first request on the new generation 200 `Malicious` in 166.214 ms; removal publish 1,446.354 ms; failed-refresh retain publish 1,382.492 ms; expiry returned 0 matches and readiness `no_usable_required_source`; reader restart open 188.887 ms / first lookup 22.368 ms; pinned old generation open 0.763 ms / lookup 22.797 ms, 4 generations retained; fresh Uvicorn health 1.429 s, first request 200 `Malicious` in 32.412 ms; benchmark process peak RSS 207.883 MiB, service peak 60.691 MiB. Report `.local/final2/bench-http-final.json`, SHA-256 `E5B8E53C6D8ABA599BC2220EC390FA28210F8D3AC870C7F9D41A44486D4D7928`. Historical, preserved. |
| Historical d948 HTTP-enabled 100k/40k benchmark, source fingerprint `d94899ad…713be` over 94 files | **14/14 checks, exit 0**. 100,000 domain + 40,000 exact-URL rows, 13,271,040-byte database. Initial publish 1,070.473 ms; first validated open 137.512 ms; 200 cached opens p50 1.141 / p95 1.470 ms; lookup p95 exact 0.044 / domain-descendant 0.119 / miss 0.038 ms; refresh publish 1,448.176 ms; first request on the new generation 200 `Malicious` in 177.313 ms; removal publish 1,501.916 ms; failed-refresh retain publish 1,381.507 ms; expiry returned 0 matches and readiness `no_usable_required_source`; reader restart open 168.661 ms / first lookup 24.137 ms; pinned old generation open 0.763 ms / lookup 25.376 ms, 4 generations retained; fresh Uvicorn health 1.399 s, first request 200 `Malicious` in 49.062 ms; benchmark process peak RSS 211.172 MiB, service peak 60.918 MiB. Report `.local/final3/bench-http-final.json`, SHA-256 `456B8D378FEC79EEAEBF55D27E28E9FF58793242F92BCBA8F07A6242AA28AAF2`. Historical, preserved. |
| Historical 09274 HTTP-enabled 100k/40k benchmark, source fingerprint `09274b95…2b225` over 109 files | **14/14 checks, exit 0**. 100,000 domain + 40,000 exact-URL rows, 13,271,040-byte database. Initial publish 1,122.028 ms; first validated open 138.138 ms; 200 cached opens p50 1.185 / p95 1.438 ms; lookup p95 exact 0.060 / domain-descendant 0.133 / miss 0.034 ms; refresh publish 1,747.368 ms; first request on the new generation 200 `Malicious` in 244.704 ms; removal publish 1,524.785 ms; failed-refresh retain publish 1,628.367 ms; expiry returned 0 matches and readiness `no_usable_required_source`; reader restart open 150.112 ms / first lookup 17.474 ms; pinned old generation open 0.730 ms / lookup 20.878 ms, 4 generations retained; fresh Uvicorn health 1.415 s, first request 200 `Malicious` in 34.622 ms; benchmark process peak RSS 210.691 MiB, service peak 60.684 MiB. Report `.local/final4/bench-http-final.json`, SHA-256 `BAB463E8638C4A48ED5F1016B6A8315C88FA1EF627B984F85973D5A489BE7E95`. Historical, preserved. |
| **Final post-repair HTTP-enabled 100k/40k benchmark**, source fingerprint `910c2d88…c3f` over 109 files | **14/14 checks, exit 0, caller survived, no owned listener remained**. 100,000 domain + 40,000 exact-URL rows, 13,271,040-byte database. Initial publish 1,073.154 ms; first validated open 134.954 ms; 200 cached opens p50 1.147 / p95 1.478 ms; lookup p95 exact 0.039 / domain-descendant 0.111 / miss 0.031 ms; refresh publish 1,432.810 ms; first request on the new generation 200 `Malicious` in 162.033 ms; removal publish 1,481.213 ms; failed-refresh retain publish 1,394.437 ms; expiry returned 0 matches and readiness `no_usable_required_source`; reader restart open 120.236 ms / first lookup 16.118 ms; pinned old generation open 0.558 ms / lookup 15.444 ms, 4 generations retained; fresh Uvicorn health 1.363 s, first request 200 `Malicious` in 32.953 ms; benchmark process peak RSS 209.324 MiB, service peak 60.684 MiB. Report `.local/final5/bench-http-final.json`, SHA-256 `BA9FDCFCD6AB6B362DDB88EB64A1D8184D6BDA22BC67EC49E2657E2FCD611D0B`. |
| Expiry window | Passed: at `2026-11-21T16:00:00Z` both required sources were stale; `/readyz` 503 `no_usable_required_source`; enum `Unknown`/0; Boolean 409 with no Boolean. |
| Failed-refresh / retained-generation window | Passed: corrupt PhishTank fixture produced `retained_after_error`, entry count 5, original `checked_at`; the retained exact hit still matched. |
| Deletion propagation | Passed: after publishing a replacement without the previously confirmed exact URL, the enum result became `Unknown`/0; an unaffected two-source hit remained `Malicious`/2. |
| Restart recovery | Passed: restart to healthy 1.891 s, `/readyz` 200, exact hit restored `Malicious`/1. |
| Secret-marker log check | Passed: the credentials-bearing synthetic marker was absent from the 682-byte service log output. |
| Historical recovery script summary (version-1, ignored `.local` script) | `passed: true`, 16/16 checks, source fingerprint `94a5eea9…a0d1`. Report `.local/phase2/recovery-final.json`, SHA-256 `4562F5B73616AD9AA5B097FB79F9515D35F7941707D69EEE0FA8EA129FAB89BF`. Retained as historical evidence; the command is superseded by the committed runner below. |
| **Card-K committed recovery runner**, provisional rule-2 fingerprint `7f55e0a0…030d` over 88 files | `passed: true`, **17/17 checks**, exit 0, fresh state `.local/phase3/recovery-state`. Normal readiness and both routes passed; credential 422 passed and the synthetic marker was absent from the service logs; expiry returned readiness 503 `no_usable_required_source`, enum `Unknown`/0 and Boolean 409; failed refresh retained the original entry count, `retained_after_error` and the original `checked_at`, and the retained exact hit still matched; deletion made the removed exact URL `Unknown`/0 while the two-source hit stayed `Malicious`/2; restart was healthy and restored the `Malicious`/1 decision in 1.360 s; all four owned Uvicorn processes were stopped. Report `.local/phase3/recovery-final.json`, SHA-256 `4393087C5179AA41476301D8C0492AE513C16E20B38EF529501F8DC0A6594572`. |
| Historical 3bbd committed recovery run, source fingerprint `3bbd8dd7…d451` over 88 files | `passed: true`, **17/17 checks**, exit 0, fresh state `.local/final/recovery-state`. Normal readiness and both routes passed; credential 422 passed and the synthetic marker was absent from the service logs; expiry returned readiness 503 `no_usable_required_source`, enum `Unknown`/0 and Boolean 409; failed refresh retained the original entry count, `retained_after_error` and the original `checked_at`, and the retained exact hit still matched; deletion made the removed exact URL `Unknown`/0 while the two-source hit stayed `Malicious`/2; restart was healthy and restored the `Malicious`/1 decision in 1.359 s; all four owned Uvicorn processes were stopped. Report `.local/final/recovery-final.json`, SHA-256 `23A23F4DB509B7DA697243F20356FADB71FCD9284F9CB9E00A93607AAA6378DC`. Historical, preserved. |
| Historical c67a committed recovery run, source fingerprint `c67a986d…b90e9` over 90 files | `passed: true`, **17/17 checks**, exit 0, fresh state `.local/final2/recovery-state`. Normal readiness and both routes passed; credential 422 passed and the synthetic marker was absent from the service logs; expiry returned readiness 503 `no_usable_required_source`, enum `Unknown`/0 and Boolean 409; failed refresh retained the original entry count, `retained_after_error` and the original `checked_at`, and the retained exact hit still matched; deletion made the removed exact URL `Unknown`/0 while the two-source hit stayed `Malicious`/2; restart was healthy and restored the `Malicious`/1 decision in 1.391 s; all four owned Uvicorn processes were stopped. Report `.local/final2/recovery-final.json`, SHA-256 `94AAED6D5ED91893DA5FAC493B1026A0895E7EC4EEA34F952A2AD487ADCEDBD3`. Historical, preserved. |
| Historical d948 committed recovery run, source fingerprint `d94899ad…713be` over 94 files | `passed: true`, **17/17 checks**, exit 0, fresh state `.local/final3/recovery-state`. Normal readiness and both routes passed; credential 422 passed and the synthetic marker was absent from the service logs; expiry returned readiness 503 `no_usable_required_source`, enum `Unknown`/0 and Boolean 409; failed refresh retained the original entry count, `retained_after_error` and the original `checked_at`, and the retained exact hit still matched; deletion made the removed exact URL `Unknown`/0 while the two-source hit stayed `Malicious`/2; restart was healthy and restored the `Malicious`/1 decision in 1.391 s; all four owned Uvicorn processes were stopped. Report `.local/final3/recovery-final.json`, SHA-256 `432B77D0804F94442CA92311DF6EF41F21C0325525967A89DAD753CFBD9BD7ED`. Historical, preserved. |
| Historical 09274 committed recovery run, source fingerprint `09274b95…2b225` over 109 files | `passed: true`, **17/17 checks**, exit 0, fresh state `.local/final4/recovery-state`. Normal readiness and both routes passed; credential 422 passed and the synthetic marker was absent from the service logs; expiry returned readiness 503 `no_usable_required_source`, enum `Unknown`/0 and Boolean 409; failed refresh retained the original entry count, `retained_after_error` and the original `checked_at`, and the retained exact hit still matched; deletion made the removed exact URL `Unknown`/0 while the two-source hit stayed `Malicious`/2; restart was healthy and restored the `Malicious`/1 decision in 1.422 s; all four owned Uvicorn processes were stopped. Report `.local/final4/recovery-final.json`, SHA-256 `A7CCA94107BC812275B16B09A2B0E9B687E2B87D2CAB0F5FF0F10F74556A9B00`. Historical, preserved. |
| **Final post-repair committed recovery run**, source fingerprint `910c2d88…c3f` over 109 files | `passed: true`, **17/17 checks**, exit 0, fresh state `.local/final5/recovery-state`. Normal readiness and both routes passed; credential 422 passed and the synthetic marker was absent from the service logs; expiry returned readiness 503 `no_usable_required_source`, enum `Unknown`/0 and Boolean 409; failed refresh retained the original entry count, `retained_after_error` and the original `checked_at`, and the retained exact hit still matched; deletion made the removed exact URL `Unknown`/0 while the two-source hit stayed `Malicious`/2; restart was healthy and restored the `Malicious`/1 decision in 1.359 s; all four owned Uvicorn processes were stopped. Report `.local/final5/recovery-final.json`, SHA-256 `F3D03E232299E75143E218ABA99F37798BDC487AE42380EFAFCD6781F5B60C20`. |
| Docker image build and compose smoke test | **PENDING** — no Docker executable on the review host; `python -m deploy.check_static` passed **33/33** configuration checks, which is not a build or container run. |

Before the final measured window the fresh service returned `/readyz` 200 with
`status=ready`, `mode=demo`, `synthetic=true`; the enum probe returned
`Malicious`/1 and the Boolean probe returned 200 `{"safe":false}`.

The short smoke and 30-second check are not substitutes for the full run. The
first full run exposed a real defect: every request re-hashed the snapshot and
ran `PRAGMA integrity_check`, limiting sustained throughput to 356 req/s and
pushing warm p95 to 215 ms. The store now validates a generation once per
process and pointer identity, reuses the validated immutable metadata, and
opens a fresh read-only connection per decision. Any pointer replacement or
database-file identity change forces a new digest and integrity check. The
post-cache full rerun met the target at **123.988 ms warm p95**; the earlier
215.257 ms miss remains recorded above.

A target miss must stay recorded. Do not replace this table with a short or
different-mix result; add a new row with its own report and fingerprint.

**Historical rows.** The phase-1 benchmark/recovery rows (`af5d…`, `7f55…`)
were measured while cards G–J were editing the checkout. The 3bbd rows met the
target at 105.962 ms and the c67a rows at 129.831 ms. All remain historical
evidence; none is the binding revision. The final post-repair rows share
`910c2d88…c3f`; the final 600-second run met the target at **123.929 ms warm
p95** with zero correctness failures. The earlier 215.257 ms pre-cache miss,
the final4 attempt-1 miss and all version-1 rows remain recorded unchanged.

## Security and handling

- Submitted URLs are parsed once and never fetched. No request body, URL or
  query string is logged or persisted.
- Error bodies are fixed templates with stable reason codes; framework
  validation errors are overridden so they do not echo input.
- SQLite generations are immutable and opened read-only; the updater is the only
  writer and publication is atomic.
- Demo generations carry `synthetic:true`; production mode rejects synthetic
  evidence and a pinned clock. `demo`/`replay` require both and are never
  operational modes.
- Operational refresh publishes `synthetic:false`; a non-selected source is
  retained with its original check time and ages out. No feed key is baked into
  the image or compose YAML.
- The application bounds each request body at 8 KiB before JSON decoding; the
  reverse proxy should enforce 8 KiB or smaller.
- Public empirical reports are allowlisted aggregates. Reviewer-controlled
  diagnostics may contain case IDs, row identifiers and free text; keep them
  outside Git and never publish them.
- No wallet key, seed, full payment URL, restricted label, receipt or private
  diagnostics file is present in this repository.

## Operator-blocked work (W08)

These actions require explicit operator authorization and were not performed:

1. Recheck the live intent schema, watched Diamond, chain ID, floor and bond;
   confirm the candidate id/slug are still free.
2. Deploy the service at a public HTTPS base, terminate TLS at the reverse proxy
   and leave the pinned clock unset.
3. Replace the loopback `base_url` in the manifest, re-hash the exact bytes and
   sandbox-validate the endpoint.
4. Confirm CERT recurring transport and permission, and a PhishTank
   application key or other permitted access, before making either a launch
   dependency. Use the CERT-only operational command until then and label the
   coverage.
5. Register only against the current authorized deployment, then record the
   registration ID, activation status and the node's rejection reason if any.
6. Send a canonical targeted ask and an ordinary routed ask; save the result
   shape, typed fields (including `false` and `0`), serving miner, signal hash,
   receipt hash, cost, network, UTC time and buyer action.
7. Test the Boolean inconclusive branch end to end. If the buyer releases an
   unresolved link or the transport invents a Boolean, withhold that integration
   and verify the enum route instead.
8. Ask a registered app team for an independent reproduction if outreach is
   authorized; otherwise submit a reviewer-runnable mission test with candid
   attribution.
9. Assemble the submission packet: offline and live quickstarts, cost note,
   sanitized fixture, error walkthrough, release revision, evaluation and load
   reports, a 2-5 minute demo, limitations and dated technical updates.
10. Submit through the official site before 1 December 2026, 23:59 UTC and keep
    the service available through the planned verification window.

### Independent-evaluation blockers (card L)

These are not engineering failures; they require an independent reviewer,
buyer and operator:

1. Name an independent custodian and adjudication rule. Create reviewer-held
   labels and a `label-custody/1` attestation outside Git.
2. Collect the predeclared 200 benign / 200 dangerous / 50 ambiguous blind
   target with grouped, chronological splits and no future evidence.
3. Freeze the policy, artifacts, thresholds, evaluation code and protocol; fit
   only on train and calibrate only on validation.
4. Produce frozen decisions for every labelled case and run
   `tools.label_intake.py`; publish only its aggregate report.
5. Obtain buyer-side final actions separately; keep Provider-projected HOLD
   distinct from a buyer-issued HOLD.
6. For routed/targeted evidence, the W08 operator must deploy, register and
   capture attributable requests. No external action is authorized here.

## Unresolved claims

- No real Telegraph request served by this Provider exists.
- No public base, registration, activation, routed receipt or targeted receipt
  exists.
- No independent app has consumed the Provider; no external buyer run exists.
- No independent labels, reviewer-held blind set or blind quality gate has been
  measured on real data.
- No fitted model, calibration result or validated favourable operating point
  exists.
- No buyer-issued HOLD or buyer-final-action set exists; the 6 HOLD values above
  are Provider projections from a synthetic fixture.
- No live CET recurring refresh or PhishTank permission/transport is verified;
  the single CERT observation is not a schedule or permission.
- No external load, TLS or hosting evidence exists.
- Docker image build and container smoke test remain unexecuted; the 33 static
  checks are configuration evidence only.
- No Git commit exists; the checkout is identified by the rule-2 fingerprint and
  report hashes, not by a cloneable release revision.
