# Telegraph Provider implementation review and repair assignments

## Private release review and live-data check · 24 November 2026

**Production-mode HTTP check.** A one-shot operational refresh downloaded 126,865 CERT domains with zero invalid rows. The local Uvicorn service declared production mode, non-synthetic evidence and an unpinned clock. The six admitted prospective processor candidates returned HTTP 200 and `Unknown`. One additional input selected from the downloaded feed returned `Malicious`. None of the submitted hosts was visited. The run establishes live-data service behavior on loopback. A public Telegraph request, independent labels and a buyer decision remain outstanding.

| Evidence | Identity or result |
| --- | --- |
| CERT-only snapshot, created 02:06:58 UTC | `snap-20261124T020658Z-3a517e0dbc`, database SHA-256 `5351e42e3a41640f96e3b8aa25c3bfbb09da4003559e40c6225961875580c0d4` |
| Six prospective HTTP probes at 02:07:35 UTC | All response URLs matched the submitted identity. The six verdicts matched a separately generated freeze over the same snapshot and per-request decision times. The unassigned probes have file SHA-256 `15827338048efc9c6d215b7ddee49ceb2d236106572c1e1a4c6556c753bb1f5c`. |
| Thirty historical CERT-selected cases | The prior freeze still has file SHA-256 `aefaa70a2174a3228a660e498ca3cda99776d906c4f127055bfc0c0de844746b`. There are zero independently adjudicated labels across both cohorts. |
| Six-case cohort provenance | Public processor documentation supplied the candidates. Five of the six URLs are root paths. These verify service handling. Buyer adoption and invoice-specific approval require separate evidence. |
| Synthetic material | Offline feed fixtures, toy models, demo invoices, wire examples and performance workloads exercise development behavior. Production refuses a synthetic generation or pinned clock. The [production run instructions](README.md#production-with-current-cert-evidence) use a fresh operational state. |

The agents corrected the custodian handoff, added the freeze digest to the historical packet, and carried timing provenance into label intake. This review also corrected the shared artifact reader, which still inferred prospective timing when verifying legacy files. The verifier, comparator and report now share the same unrecorded timing for older files. The six-case inputs, local snapshots, frozen case-level results and private receipts belong outside Git.

**Submission dependencies.** Ops needs a Linux container host, public HTTPS and permission for continuing feed refreshes. The network operator needs an authorized wallet and test budget. The independent reviewer needs permitted ground truth. The app owner needs to supply an authorized buyer checkout and a fresh invoice for an adoption claim. The miner manifest currently targets loopback. An independently repeatable mission-specific test is another route to demonstrating Provider impact. The official deadline is **1 December 2026 at 23:59 UTC**. [Official rules](https://hackathon.telegraphprotocol.com/rules)

## Independent pilot-freeze review · 24 November 2026

**The 30-case pilot freeze is reproducible. Preserve the sealed bytes for human adjudication.** I reran the freeze CLI against the pinned SQLite generation in a temporary destination and obtained the same file SHA-256, `aefaa70a2174a3228a660e498ca3cda99776d906c4f127055bfc0c0de844746b`. Independently joining source, admission roster, manifest and sealed cases confirmed 30 distinct identities, matching canonical URL digests, blind splits, discovery before decision, and a snapshot fresh at the replay instant. All 16 later leads were excluded. The counts-only packet had no literal case IDs, campaign names or candidate URLs from either input batch.

Ten focused regression tests passed. The full offline suite returned **965 passed, 5 skipped, 1 warning** in 93.03 seconds. Two live CERT tests were opt-in and three symlink checks skipped on this host. Dependency verification and all 33 static deployment checks passed. The 109-file source fingerprint matches `6229e81fbd86a5ea77e426ecaeaaead31b61c4cf98920d2e64d48b9eb612dfec`.

The recorded predictions are 30 Malicious on 30 CERT-selected, CERT-covered cases from one campaign. Independent labels remain **0/450**. This cohort can test whether external evidence corroborates those specific feed hits. The [evaluation protocol](docs/evaluation-protocol.md) defines novel dangerous cases as absent from the serving feed. **Zero of these 30 can evidence that stratum.** Preserve the original discovery tags for traceability and report the cohort as known feed hits. Count novelty, benign coverage and buyer outcomes only when the corresponding evidence exists.

| Follow-up | What I verified | Acceptance |
| --- | --- | --- |
| IE-3 · Preserve replay provenance through intake | In a separate synthetic CLI run, a sealed `historical_replay` artifact produced a valid blind-scope report with `freeze_binding.evidence_mode=operational` and no replay marker. Also, loading the retained final5 baseline supplies `prospective` even though its bytes contain no decision mode. Snapshot origin and decision timing answer different questions. | Carry the verified decision mode into the aggregate report. Indicate that the mode was unrecorded for legacy artifacts lacking the field. Keep their checksums verifiable and avoid silently pairing an unrecorded mode as explicitly prospective. Test a replay through the public intake command and a legacy artifact through verification. Preserve the pilot digest above. |
| IE-2 liaison · Make the reviewer instructions consistent | The [reviewer guide](docs/ie2-reviewer-handoff.md) opens with the right digest, but its status table and numbered procedure still say there is no freeze and direct readers to the old batch-001 packet. The new pilot packet's custody template lacks the `freeze_sha256` key that intake requires for a sealed file. The verifier also prints verdict counts. | Point the current procedure to the pilot packet and provide the correct freeze digest in its custody template. Give the custodian a digest-only check and the adjudicator a restricted roster and independent evidence. Withhold predictions from the adjudicator until labels are sealed. Keep old packets as historical records. |

The next external deliverable is a named independent human custodian, substantiated adjudications outside Git, and an aggregate intake report bound to the labels and freeze digests. Record unsupported and unresolved cases explicitly. In parallel, source a prospective cohort with documented invoice/processor relationships and independently sourced off-feed cases, a fresh permitted snapshot and actual decision times. For an app trial, the operator needs an authorized buyer checkout and one fresh invoice. Container smoke needs a capable Linux host. Existing performance measurements are tied to the earlier source revision.

## Pilot verification and next assignment · 24 November 2026 (before freeze)

The two IE-3 intake findings below are closed. Eight targeted tests passed through the repaired paths, including flat-row substitution, sibling URLs, equivalent URLs, unparseable URLs and legacy intake. The source fingerprint matches `c2eb16f068f3e06ca1daf3b638ec7d9c61fc6bf673fe6a1c57898c16ecae91c1` over 109 files. The next engineering deliverable is a **label-free, independently reproducible pilot freeze** ready for a human reviewer.

The independent full offline rerun returned **960 passed, 5 skipped, 1 warning** in 102.26 seconds. Two opt-in CERT checks and three platform-specific symlink checks skipped. Dependency verification and all 33 static deployment checks passed. This review used local evidence and synthetic regression inputs.

| Check | Verified result | Assignment |
| --- | --- | --- |
| Operational snapshot | The SQLite bytes match the published SHA-256. SQLite's read-only quick check passed. The generation is non-synthetic, CERT-only, with 126,849 entries. All 30 earlier CERT-discovered hostnames still occur in it. Its CERT evidence expires at 01:08:32.643117 UTC on 24 November under the 1,800-second freshness policy. | IE-3 can pin this snapshot for a clearly identified historical replay at a defensible decision instant. The 00:40 UTC probe verified one lookup. For a current pilot use a permitted fresh snapshot and record the actual decision times. |
| Candidate identity and chronology | The two restricted candidate files match their recorded hashes. There are 46 distinct IDs and URLs, 43 groups, seven campaigns and zero labels. All 16 new input rows say 00:45:00 UTC. The writer generated their batch at 00:41:56.103538 UTC. A temporary synthetic CLI input dated one day into the future also exited 0 and wrote a batch. | IE-1 should reject a row observed after batch generation before writing any output, with a CLI regression and a valid historical-time control. Preserve the originals. Document a verifiable correction in a successor batch, prospectively re-observe under the permitted collection workflow, or exclude unresolved rows with a count. Count a replacement once. Never apply the 00:40 probe time to these rows. |
| Stratum eligibility | Fifteen of the 16 new records have root paths. The two proposed domain-sharing merchant records have different hosts and different recorded tenant groups. These records establish discovery leads. They do not establish different merchants sharing a domain or that a buyer delegated payment to a processor. The historical-removal stratum is empty. | IE-1 and the reviewer should distinguish leads from admitted cases. Require evidence specific to each stratum, such as two tenants on the same platform or the buyer's documented processor relationship. Keep earlier public demo cases identifiable as such in restricted records. Publish aggregate admissions, exclusions and gaps. |
| Reviewer packet | The retained batch-001 status and its packet copy still contain the legacy named-campaign list. The current collector uses the count-only representation. The older guide describes the retained packet as counts-only. Both copies inspected here are in the ignored local tree. | Keep the originals private. Generate a separate allowlisted aggregate from the original restricted batch, check the serialized output for identifiers, and point the public-safe handoff to that copy. |

IE-3 should seal predictions for admitted cases with frozen split, policy, snapshot and decision instants before the custodian reveals labels. Record the exact artifact-file SHA-256 separately, along with replay versus prospective evidence mode. A replay proves reproducibility and never supplies a live buyer receipt. IE-2 owns independent adjudication and both custody digests. An exploratory pilot can proceed with fewer than 450 labels if actual class denominators and shortfalls are explicit.

W07 and APP-3 can proceed independently with a capable Linux host and an authorized buyer checkout and fresh invoice, respectively. The earlier 600-second demo load applies to its recorded source fingerprint. This checkout still lacks a Git commit, independent blind results, a fresh buyer action and serving receipts. Use [the evaluation protocol](docs/evaluation-protocol.md), [the collection record](docs/label-collection-status.md) and [the app pilot evidence](docs/app3-pilot-evidence.md) for the handoffs.

## Lead pilot freeze — 24 November 2026

**The first reviewer-ready pilot freeze is delivered for the eligible 30-case subset.** No labels were read or assigned, and the 16 inconsistent/later pilot rows were excluded as leads.

**Current source fingerprint:** rule 2,
`6229e81fbd86a5ea77e426ecaeaaead31b61c4cf98920d2e64d48b9eb612dfec`
over **109 files**. The `.local/final5` load/cold/benchmark/recovery evidence belongs to the earlier `910c2d88…c3f` serving revision; the current tree has not rerun the 600-second window. No commit/tag.

### Collector and admission results

- **Future-time guard:** a candidate observed after the batch clock/generation instant is rejected with `CandidateTimeError` before any output directory exists; a valid historical-time control still writes. Both original restricted batches are unchanged.
- **Admitted:** **30** batch-001 CERT/unfamiliar-threat cases, split `blind`, no labels. Private contract: `.local/pilot/2026-11-24/freeze/admitted-cases.jsonl` (SHA-256 `3ab26aa5349d514873a3b26e708d76cd8134f63b79de48db433be2e042a8cec8`).
- **Excluded/leads:** **16** pilot rows (common processors 5, same-host siblings 2, domain-sharing 2, historical removals 0, multilingual 3, delegated processors 3, hard benign 1). Reasons include future observation vs batch/decision, root paths only, no invoice/payment context, differing hosts not domain-sharing, and no buyer-processor binding. No lead was labelled, admitted or padded.
- Counts-only reviewer packet: `.local/pilot/2026-11-24/reviewer-packet/` (README, admission summary, labels/custody templates; no candidate URLs or named campaigns). Public status/sampling frame reflect **30 admitted unlabeled, 16 excluded/leads, 0/450 labels**.

### Pilot freeze artifact

| Item | Value |
| --- | --- |
| Restricted artifact | `.local/pilot/2026-11-24/freeze/pilot-feed-only-freeze.json` |
| **File SHA-256** | **`aefaa70a2174a3228a660e498ca3cda99776d906c4f127055bfc0c0de844746b`** |
| Content checksum | `sha256:ad68d1237450fddd6e0a8592e75762fd5c1ac87ba84323b65b230aebb34f56c7` |
| Schema / decision mode | `evaluation-freeze/1`, **`historical_replay`** |
| Evidence / labels | operational; `labels_included=false` |
| Cases / split | **30**, `blind` |
| Policy / model | `baseline-feed-only-v1`, none |
| Decision instant | `2026-11-24T00:40:00Z` (after discovery, within snapshot freshness) |
| Snapshot | `snap-20261124T003837Z-6e83d37bd0`, checksum `e49360cb28eea357f925cfe043fc42cb2338df8c0bb26d178bc7347d34b70e65` |
| Verdicts | Malicious 30, others 0 |

All 30 admitted cases are CERT-covered, so the 30 Malicious projections are a consequence of the admitted roster, **not recall/precision/false-hold evidence**. The artifact contains no URLs or labels and verifies checksum/tamper; re-freezing produced byte-identical bytes. The 16 later leads are excluded and must not use the 00:40 instant.

### Lead verification and pilot status

- Focused collector/sampling/freeze rerun: **4/4 passed**; freeze `verify` exit 0.
- Full offline suite: **965 passed, 5 skipped**, one upstream Starlette TestClient warning. `pip check` clean; static deployment **33/33**.
- W07/APP-3: local/static preflights pass; container and authorized-buyer rows remain **blocked** (no Docker/Podman/WSL, no buyer checkout). Source identity is blocked only on Git commit/tag. See `docs/app3-pilot-evidence.md`.

### Exact outstanding owner/inputs

| Input | Owner | Exact need |
| --- | --- | --- |
| **Candidate collection completion** | IE-1 sampling engineer + feed operator | Admitted set is single-stratum (30 CERT/unfamiliar-threat); 16 pilot rows are leads. Fill the seven strata with permitted, prospectively observed cases and valid discovery times; keep URLs private. |
| **Reviewer custody/labels** | IE-2 independent human reviewer/custodian | Label the 30 admitted cases outside Git; record provenance/label times; put `labels_sha256` and `freeze_sha256` = `aefaa70a…746b` in a `label-custody/1` attestation; return aggregate only. Current **0/450**. |
| **Prospective operational snapshot** | Feed operator / W08 operator | The 00:38 snapshot is valid for the identified historical replay. A prospective pilot or the 16 later leads need a permitted **fresh** snapshot and actual per-case decision times; recurring CERT/PhishTank permission remains unconfirmed. |
| **Buyer integration** | APP-3 + authorized buyer app owner | Actual authorized checkout/integration point, one fresh invoice through its real decision path, preserved other findings, actual final action and sanitized receipt/reference. |
| **Container/Linux pilot** | W07 ops / W08 operator | Docker Engine or Podman on a capable host (or usable WSL2); local build/non-root/read-only/restart smoke. |
| **Deployment/registration/receipts** | W08 operator | Public HTTPS/TLS, registration/activation, funded targeted and routed requests with serving-miner/receipt fields. |
| **Current-revision load evidence** | K/release owner | Rerun the 600 s/cold/benchmark/recovery set on `6229e81f…dfec` before citing performance for this tree. |
| **Git revision** | Release operator | Authorize commit/tag; no HEAD exists. |
| **Model/calibration** | Evaluation/model owner after IE-2 | Independent labels, fitted artifact, frozen thresholds/calibration and a fresh blind run. |

**Unsupported claims:** no real labels, blind quality, buyer-issued HOLD, independent app adoption, routed/targeted receipt, registration/activation, Docker/public deployment, recurring feed permission or current-revision load result. The freeze is a reviewer-ready prediction artifact, not evidence of accuracy.

## Lead delivery — reviewer-ready freeze and prospective cohort · 24 November 2026

**The 30-case historical freeze is unchanged and reviewer-ready; a separate prospective cohort was advanced.** The lead verified the artifact digest, ran the timing-mode regressions and the full suite. No labels were read or assigned.

**Current source fingerprint:** rule 2,
`a74331f9413d3d1748e0d88c2ac8133cd15d22c3d280ed60e047f141cf6b27b1`
over **109 files**. The `.local/final5` 600-second/benchmark/recovery evidence belongs to the earlier `910c2d88…c3f` serving revision; this tree has not rerun the 600-second window. No commit/tag.

### Historical freeze — unchanged

| Item | Value |
| --- | --- |
| Artifact | `.local/pilot/2026-11-24/freeze/pilot-feed-only-freeze.json` |
| **File SHA-256** | **`aefaa70a2174a3228a660e498ca3cda99776d906c4f127055bfc0c0de844746b`** |
| Content checksum | `sha256:ad68d1237450fddd6e0a8592e75762fd5c1ac87ba84323b65b230aebb34f56c7` |
| Timing / evidence | `historical_replay`, operational, labels none |
| Cases / split | 30, blind |
| Snapshot / policy | `snap-20261124T003837Z-6e83d37bd0` / `baseline-feed-only-v1` |
| Decision instant | `2026-11-24T00:40:00Z` |

Blind intake now carries **`historical_replay`** into the public aggregate/CLI; a legacy sealed artifact with no timing field reports **`unrecorded`**, never inferred. Artifact/custody digest verification is unchanged. The packet/handoff omit predictions and verdict counts until labels are sealed. Custody template `.local/pilot/2026-11-24/reviewer-packet/custody-attestation-template.json` already contains `freeze_sha256` and a placeholder `labels_sha256`; the digest-only OS command prints only the hash.

**The 30 Malicious projections are a single feed-selected CERT cohort, not quality evidence.**

### Prospective cohort — separate from the freeze

- Historical frozen cohort: **30 admitted unlabeled** CERT/unfamiliar-threat cases.
- Prospective cohort: **6 admitted unlabeled** common-processor cases with documented public hosted-checkout/processor context; **2 leads** excluded (documentation page / archived test page without payment context). Restricted path `.local/collection/prospective-2026-11-24/`; no labels, no URLs public.
- Prior pilot: **16 excluded/leads**.
- Public frame: **36 admitted unlabeled / 18 leads or exclusions / 0 labeled / 450 target**, three batches. The prospective 6 are **not** in the historical freeze and do not reuse the 00:40 decision instant; they need their own freshness/decision rows.
- Buyer: **blocked**; no authorized checkout/integration point or fresh invoice exists. No buyer decision or local mock was used as buyer evidence.

### Verification

- Focused timing-mode tests: **2/2 passed**; existing freeze `verify` passes; file SHA-256 matches `aefaa70a…746b`.
- Full offline suite: **967 passed, 5 skipped**, one upstream Starlette warning. `pip check` clean; static deployment **33/33**.
- Artifact re-verification shows `decision_mode=historical_replay`, 30 cases, no labels; the freeze contains no raw URLs.

### Exact outstanding inputs and owners

| Input | Owner | Exact need |
| --- | --- | --- |
| **Independent labels/custody for the frozen 30** | IE-2 independent human reviewer | Label the 30 admitted cases using evidence separate from CERT; keep mapping outside Git; complete custody with `labels_sha256` and `freeze_sha256 = aefaa70a…746b`; current **0/450**. |
| **Prospective cohort adjudication and freeze** | IE-1/APP-3 + IE-2/IE-3 | The 6 prospective common-processor admissions need independent labels and their own prospective decision rows/fresh snapshot; the 2 leads and 16 prior rows remain non-evidence. |
| **Candidate stratum completion** | IE-1 + feed operator | Fill same-host sibling, domain-sharing, historical-removal, multilingual, delegated-processor and hard-benign admitted cases with permitted, documented payment context. Current admitted set is two strata only; 0/450 labels. |
| **Fresh operational snapshot/decision rows** | Feed operator / W08 operator | The 00:38 snapshot supports the historical replay only. Prospective cases need a permitted fresh snapshot and actual per-case decision times; recurring CERT/PhishTank permission remains unconfirmed. |
| **Buyer integration** | APP-2/APP-3 with authorized buyer app owner | Authorized checkout/integration point, named owner, fresh invoice, written permission, preserved supplier/processor/sanctions/adverse-media findings, actual final action and sanitized receipt/reference. |
| **Container/Linux** | W07 ops / W08 operator | Docker or Podman on a capable host (or usable WSL2); local build/non-root/read-only/restart smoke. |
| **Deployment/registration/receipts** | W08 operator | Public HTTPS/TLS, registration/activation, funded targeted/routed requests with serving-miner/receipt fields. |
| **Current-revision load evidence** | K/release owner | Rerun 600 s/cold/benchmark/recovery on `a74331f9…b27b1` before citing performance for this tree. |
| **Git revision** | Release operator | Authorize commit/tag; no HEAD exists. |
| **Model/calibration** | Evaluation/model owner after labels | Independent labels, fitted artifact, frozen thresholds/calibration and a fresh blind run. |

**Unsupported claims:** no real labels, blind quality, buyer-issued HOLD, independent app adoption, routed/targeted receipt, registration/activation, Docker/public deployment, recurring feed permission or current-revision load result. The freeze is a reviewer-ready prediction artifact, not accuracy evidence.

## Intake review before repairs · 24 November 2026 (historical)

The five repairs described in the 22 November lead integration section pass their original acceptance cases. A fresh selection of 20 regressions passed, including buyer response validation and privacy, paired URL identity, sealed prediction intake and first-publication recovery. The checkout matches the recorded 109-file source fingerprint `910c2d881ab2ff1972ace759a3c776a2d0ecb82055689a0acd3ec4544b07cc3f`. The retained 600-second demo load report's file hash also matches the release record. Two additional reviewer-input cases need attention before independent blind scoring.

The full offline suite returned **953 passed, 5 skipped, 1 warning** in 98.15 seconds. Two live-source checks were opt-in and three symlink checks skipped on this host. Dependency and static deployment checks passed. The retained load, cold-start, benchmark and recovery report hashes matched `RELEASE.md`. Those performance runs were not repeated during this review. Git still has no commit and no Docker or Podman executable was on PATH.

| Owner | Reproduction through the blind intake CLI using temporary synthetic data | Required outcome |
| --- | --- | --- |
| IE-3 · Enforce the custodian's prediction-file choice | Seal a one-case operational-format test freeze with a Malicious prediction. Bind its file digest and the label-file digest in custody. Supply the same custody and labels with a flat decision row for the same ID predicting Safe. Intake exits 0 and writes a blind-scope report. The report correctly says the freeze is unbound, but the command has ignored the custodian's explicit file choice. | When custody supplies `freeze_sha256`, require the matching verified freeze or an export verifiably bound to it. A row file with a substituted verdict must fail before publishing either output. Keep ordinary legacy row intake working when custody specifies no freeze. |
| IE-3 · Bind a supplied label URL to the scored URL | Keep a valid sealed freeze for a reserved URL ending in `/a`. Supply the same case ID and split with a reviewer label explicitly naming `/b` on the same host. Bind both actual files in custody. Intake exits 0, counts one blind case and reports zero freeze-case mismatches. The parser discards the optional label URL before joining. Both file digests are valid for a mistaken pairing. | When the reviewer supplies a URL on a sealed-artifact join, use the serving canonicalizer and compare its digest with the frozen case. Reject mismatches or unparseable supplied URLs before output. Test the sibling-path negative and a canonical-equivalent positive. Preserve ID-only intake where the reviewer omits the URL. Keep URL values and per-case digests out of public output and errors. |

Implement both acceptance cases in [label intake](tools/label_intake.py) and its [CLI tests](tests/test_label_intake.py). In parallel, IE-1 can admit permitted new candidates, the feed operator can capture operational evidence, and ops and APP-3 can use an available Linux host and authorized buyer checkout. The next quality milestone requires an independent human reviewer. The current public frame records **46 unlabeled candidates** (30 batch-001 CERT plus 16 pilot candidates) and **zero of 450 blind labels**. The feed-only enum baseline can proceed to a buyer trial independently of model fitting.

## Lead closure — 24 November 2026 (blind intake + pilot)

**Both current-standing findings are fixed and the first pilot inputs were advanced.** The two intake failures were reproduced first, then repaired; the lead independently reran the focused cases and the full suite.

**Current source fingerprint:** rule 2,
`c2eb16f068f3e06ca1daf3b638ec7d9c61fc6bf673fe6a1c57898c16ecae91c1`
over **109 files**. The `.local/final5` 600-second/benchmark/recovery evidence was measured on the earlier `910c2d88…c3f` serving revision; the new tree has not rerun the 600-second window. No commit/tag.

### Blind-intake findings — actual results

| Finding | Repair | Verification |
| --- | --- | --- |
| **Custodian freeze choice ignored** | When custody supplies `freeze_sha256`, `--decisions` must be the matching verified sealed `evaluation-freeze/1` artifact. Flat row substitution is rejected before either output; missing/mismatched digest rejects. Legacy rows remain valid when custody supplies no freeze digest. | Flat substituted Safe row vs sealed Malicious freeze exits 2 with `freeze_binding`; both outputs remain byte-for-byte unchanged; correct sealed freeze succeeds; legacy row intake still succeeds. |
| **Label URL discarded** | Optional label URL is retained only as the canonical digest. On sealed joins it is parsed with the serving parser and compared to the frozen `canonical_url_sha256`; mismatch/unparseable rejects before output. ID-only labels skip the comparison. | Sibling `/b` vs frozen `/a` rejects; canonical-equivalent case/default-port form passes; unparseable URL rejects; ID-only passes; legacy row intake ignores label URLs; public output/errors contain no URL or per-case digest. |

**Lead focused rerun:** 7/7 passed. **Full offline suite:** **960 passed, 5 skipped**, one upstream Starlette TestClient warning. `pip check` clean; static deployment **33/33**.

### Pilot inputs advanced — actual results

- **Operational snapshot:** `snap-20261124T003837Z-6e83d37bd0`, checksum `e49360cb28eea357f925cfe043fc42cb2338df8c0bb26d178bc7347d34b70e65`, created `2026-11-24T00:38:37.880417Z`, `synthetic=false`, coverage `cert-only`, CERT **126,849** entries, policy `baseline-feed-only-v1`, verification decision instant `2026-11-24T00:40:00Z`. Reader verification returned Malicious/1 at the pinned snapshot; no PhishTank or recurring permission claimed.
- **Candidates:** **46 unlabeled / 450 target**, 0 labeled. Strata: unfamiliar threats 30, common processors 5, same-host siblings 2, domain-sharing merchants 2, historical removals 0, multilingual merchants 3, delegated processors 3, hard benign 1. The 16 pilot candidates are in a private `.local` batch; no candidate URL is public. `historical_removal` remains 0 because all 30 batch-001 hosts were still present in the new feed; it was not padded.
- **W07/APP-3 pilot status:** 11 pass, 1 transient source-identity fail (caused by concurrent IE-3 edits; now resolved by the new fingerprint), 5 blocked, 1 not_run. Local static/readiness/enum/Boolean/manifest checks pass. Container smoke is blocked (no Docker, Podman or usable WSL); authorized buyer checkout/run is blocked (no checkout or authorization). See `docs/app3-pilot-evidence.md`.

### Consolidated outstanding inputs and owners

| Input | Owner | Exact need |
| --- | --- | --- |
| **Candidate collection completion** | IE-1 sampling engineer + feed operator | Fill the remaining authorized strata, especially `historical_removal`, with permitted sources; keep candidate URLs private. Current: 46 unlabeled, 0 labeled, 450 target. |
| **Reviewer custody/labels** | IE-2 independent human reviewer/custodian | Adjudicate the 46 candidates outside Git; record provenance/label times/groups; provide `labels_sha256`, `freeze_sha256`, custody attestation and disjoint blind split. Current: 0/450. |
| **Operational snapshot freeze** | Feed operator / W08 operator | The one CERT-only snapshot exists; freeze its exact policy/per-case decision rows for the pilot and decide whether recurring CERT/PhishTank coverage is authorized. |
| **Buyer integration** | APP-3 + authorized buyer app owner | Provide the actual authorized checkout/integration point, one fresh invoice through its real decision path, preserved other findings, actual final action and sanitized receipt/reference. |
| **Container/Linux pilot** | W07 ops / W08 operator | Docker Engine or Podman on a capable local host (or usable WSL2), local build/compose/non-root/read-only/restart smoke. |
| **Deployment/registration/receipts** | W08 operator | Public HTTPS/TLS, registration/activation authorization, funded targeted and routed asks, serving-miner/receipt fields. |
| **Model/calibration** | Evaluation/model owner after IE-2 | Independent labels, fitted artifact, frozen thresholds/calibration and a fresh blind run. |
| **Current-revision load evidence** | K/release owner | Rerun the 600 s/cold/bench/recovery set on `c2eb16f0…91c1` before citing performance for the new tree; final5 remains historical `910c2d88…c3f`. |
| **Git revision** | Release operator | Authorize commit/tag; no HEAD exists. |

**Unsupported claims:** no real blind labels, buyer-issued HOLD, independent app adoption, targeted/routed receipt, registration/activation, Docker/public deployment, model/calibration, recurring feed permission or current-revision load result. All pilot candidates are unlabeled; feed discovery is not a label.

## Independent re-review · 22 November 2026 (historical findings)

The original Q and R regressions pass. Three workstreams still have locally reproducible gaps. Repair the buyer interface before giving it to an app owner, and repair the evaluation handoff before consuming any blind labels. The lead verification below records the earlier run. This section supersedes its claim that all executable work is complete.

### Findings and assignments

| Priority and owner | Reproduction and impact | Acceptance check |
| --- | --- | --- |
| **P1 · APP-2 · Enum record validation** | The documented library entry point `app_decision_from_adapter` accepts output from either projection. I used the real `run_case` with the genuine-processor fixture and a mock Boolean HTTP 200 `{"safe": true}`. The app reported `projection=enum`, `answer_binding=exact_url`, a null verdict and **RELEASE**. The Boolean child supplies no URL echo. In a second test, changing a valid enum record’s verdict to `Malicious` while retaining its `pass` finding also produced **RELEASE**. The ordinary `integrate_case` path explicitly selects enum and its sibling-URL regression passes. | At the documented library entry point, validate the supported adapter contract and enum projection. Require consistent answered HTTP status, verdict, error and finding using the existing enum mapping. Reject a genuine Boolean adapter record and contradictory enum records before they yield an action. Exercise the comparison side too. Keep valid bound Safe, wrong-URL, Unknown, outage and malformed-response behavior covered. |
| **P2 · APP-2 · Public output values** | Through that same library entry point a synthetic free-text marker supplied in `case_id` or an other-finding `name` appeared verbatim in the output. The reference adapter normally generates opaque IDs and positional finding names. The independently callable interface accepts arbitrary strings for both. This matters when real invoices reach the integration. | Validate or safely project those two fields at the app boundary. Pass markers through the library and its public formatter for primary and comparison inputs. Verify valid adapter records retain their intended public identity and no private marker appears in public output or errors. Coordinate both buyer fixes under one writer. |
| **P1 · IE-3 · Paired case identity** | I froze two separate valid one-row fixture manifests. They had identical case ID, blind split, decision instant and snapshot, but different canonical URL digests. The first URL was a confirmed fixture hit and the second was Unknown. The public `freeze_predictions compare` CLI exited **0** and wrote a paired comparison. A change of invoice link can therefore masquerade as an improvement on the same case. | Compare the existing per-case `canonical_url_sha256` values for every pair. A sibling-path substitution with the same case ID must exit 2 and leave the comparison destination untouched. The same canonical input across separately serialized manifests must still pair. Preserve the existing time, snapshot, split and policy checks. |
| **P1 · IE-3 with IE-2 · Freeze-to-intake handoff** | I supplied the retained `baseline-freeze.json` to `tools.label_intake --decisions` with private copies of synthetic label rows. It exited **2** with `input_read`. Freeze writes a checksummed object containing cases. Intake expects row-oriented data and treats JSON as an array. The reviewer guide asks someone to create another decision file from the freeze. Intake hashes that file, with no check connecting its verdicts or case set to the pre-unblinding artifact. A transcription or substitution could change the blind result. | Provide a supported path from a verified freeze to blind intake. Accept the sealed artifact or verify a deterministic export against it. Bind the report to the independently recorded pre-unblinding digest. Check case identity, split, time, snapshot and policy wherever both sides supply them. Prove end-to-end success on synthetic data plus rejection of a changed verdict, wrong freeze, split mismatch and fixture evidence presented as operational. Preserve ordinary row intake for its existing callers. Keep per-case output private. Update the reviewer commands. |
| **P2 · Q/ops · Interrupted initial publication** | On an empty temporary store, I injected a write failure specifically at the first `current.json` publication through `sync_operational` with a fake vendor. Two immutable generation files survived. The next ordinary refresh returned `refresh_plan_previous_missing`. The documented remedy requires restoring known-good pointer bytes, but this store never had a pointer. The original guard correctly protects previously published data. | Provide a documented, verifiable recovery for a never-published store. A simple operator procedure using a separate clean state directory is sufficient if ambiguous evidence stays intact and the replacement is verified before use. Test a failure between immutable-file publication and first pointer publication, recovery, and a reader lookup. Retain the post-publication pointer-loss tests, including refusal on unattended retries. |

Code locations for the reproductions are [paired comparison](evaluation/freeze.py), [prediction freeze CLI](tools/freeze_predictions.py), [label intake](tools/label_intake.py), [buyer integration](tools/buyer_enum_integration.py), [reference adapter](tools/invoice_app_demo.py), [generation publisher](threat_provider/store.py) and [feed recovery procedure](docs/feed-operations.md).

### Verification and limits

- Independently reran the Q/R acceptance and campaign privacy cases, **11 passed**. The full offline suite returned **909 passed, 5 skipped, 1 warning** in 100.14 seconds. Two live CERT tests were opt-in and three symlink tests skipped on this host. Dependency check was clean. All 33 static deployment checks passed.
- Recomputed the rule-2 source fingerprint over 109 files and matched `09274b95c4848d1e9e6d4ae52ed50e67062a1dba45de075492783d1787f2b225`. The 600-second load result below is the agents’ retained run. This review did not repeat it. A changed source tree needs its own release evidence.
- Confirmed the sampling frame records 30 unlabeled candidates in one of eight strata and zero adjudicated labels. The app exercises the local reference adapter and an archived/synthetic case contract. Both are useful deliverables. Neither establishes a measured blind operating point or an independent buyer decision. The reproductions above used reserved test inputs, mock transport and temporary storage.

### Which reported blockers require action?

| Reported item | Next action and owner |
| --- | --- |
| **0/450 blind labels** | IE-1 sources authorized candidates across the seven empty strata. IE-2 independently adjudicates outside Git, records provenance and group/campaign, and attests to the actual label file. A feed that nominated a candidate cannot be its sole ground truth. The blind target is 200 benign, 200 dangerous and 50 ambiguous. Reserve separate training and validation data for model work. |
| **Operational snapshot/policy** | The feed operator freezes permitted real evidence locally with snapshot ID/checksum, policy and decision instants before scoring or unblinding. Capture evidence prospectively where historical snapshots are unavailable. This step can precede deployment and wallet access. |
| **Model/calibration** | Keep the feed-only baseline runnable. Its abstentions count against coverage. If pursuing the model, fit on training data, choose thresholds on validation, freeze both policies, then measure them once on the same blind cases. A fitted model is a dependency of a model-quality claim. The baseline can ship independently. |
| **Buyer-issued outcome/adoption** | APP-3 needs access to the actual buyer integration point and an authorized fresh invoice. Preserve the buyer’s other findings and record the action it actually takes. Claim a buyer-issued HOLD only if one occurs. A local mock or replay can demonstrate wiring. |
| **Targeted/routed receipts** | W08 needs action-specific deployment, registration and funding authorization. After activation, record one targeted request and one ordinary routed request, including serving identity, fallback and receipts. Attribute the ordinary call to whichever miner actually served it. |
| **Boolean uncertainty** | Proceed with enum for the enum integration. A Boolean buyer remains gated on an authorized end-to-end 409/inconclusive test including the buyer action. |
| **Docker/Linux** | Ops needs a capable host. Neither Docker nor Podman was on PATH here. A local image build, non-root runtime, volume permissions, expiry and restart smoke can run before tagging or public deployment. Bind its results to the tested revision or fingerprint. |
| **Recurring feeds** | The feed owner must confirm permitted source, transport and cadence. Keep PhishTank disabled until its access is confirmed. Record single-source coverage explicitly. The one-off CERT discovery supplies candidates only. |
| **Git release** | Git has no HEAD. The operator can authorize a reviewed commit and release tag after the repairs, preserving the existing staged IDE files. The fingerprint supports local evidence correlation. A commit supplies a revision others can check out. |

The lead should assign APP-2, IE-3 and Q/ops in parallel with one writer per file. IE-2 retains blind labels. Merge the three results, rerun the narrow reproductions and full offline suite, and update the reviewer handoff and release evidence for the repaired tree. Pursue real candidate acquisition, reviewer custody, an authorized feed snapshot and buyer access in parallel so the next cycle can produce evidence beyond fixtures.

## Lead integration — five-finding re-review · 22 November 2026

**All five findings are repaired, independently reproduced as passing, and bound to a new release-evidence set.** The repairs are local/synthetic; the external evidence blockers remain exactly as listed below.

**Final repaired fingerprint:** rule 2,
`910c2d881ab2ff1972ace759a3c776a2d0ecb82055689a0acd3ec4544b07cc3f`
over **109 files**. Final reports are in `.local/final5`; `.local/final4`
(`09274b95…b225`) and all older evidence sets remain historical. No commit/tag.

### Five findings — actual results

| Finding | Repair | Independent verification |
| --- | --- | --- |
| **APP-2 · Enum record validation** | `app_decision_from_adapter` now requires `projection=enum`, validates answered HTTP status/verdict/error/finding against the enum mapping, rejects Boolean records and forged enum projections, and applies the same checks to the comparison provider. | Boolean/enum-projection/contradictory records no longer yield an action (`projection_not_supported`, `answered_verdict_missing`, `answered_finding_mismatch`); valid bound Safe still RELEASE; wrong URL, Unknown, outage and malformed behavior preserved. Focused tests: 74 passed. |
| **APP-2 · Public output values** | Arbitrary `case_id` and other-finding names are re-projected to opaque `case-<12 hex>` / positional `finding-N`; comparison identities are validated; raw markers stay out of public JSON, human output and errors. | Primary and comparison marker cases pass; valid opaque identities are retained; marker is absent from public output/errors. |
| **IE-3 · Paired case identity** | Paired comparison now requires per-case `canonical_url_sha256` equality in addition to case ID, decision time, snapshot, split and policy checks. | A sibling-path substitution with the same case ID exits 2 (`paired_url_mismatch`) and leaves the comparison destination untouched; separate manifests with the same canonical input pair; existing freeze/compare tests pass. |
| **IE-3 · Freeze-to-intake handoff** | Blind intake accepts a verified `evaluation-freeze/1` artifact, verifies its sealed bytes/checksum, binds the custody `freeze_sha256` and checks case/split/time/snapshot/policy agreement. Ordinary row intake is preserved. | Synthetic operational-format freeze → blind intake succeeds with digest binding; changed verdict, resealed verdict with old digest, wrong/missing digest, split mismatch, time mismatch and fixture-as-operational are rejected without a public report. Focused freeze/intake tests: 94 passed, 1 skipped. |
| **Q/ops · Interrupted first publication** | Never-published ambiguous state is distinguished from post-publication pointer loss. The recovery result adds `recovery_if_never_published: initialize_clean_state`; documented procedure preserves the old directory and initializes/verifies a separate clean state. | Failure between immutable-file and first-pointer publication leaves no pointer/staging but two immutable files; next refresh refuses with the recovery hint; clean-state recovery verifies pointer, inventory, readiness and reader lookups; existing two-retry pointer-loss guard and immutable preservation still pass. |

### Lead verification

- Independent five-finding rerun: **18/18 passed**.
- Full offline suite: **953 passed, 5 skipped**, one upstream Starlette TestClient warning.
- `pip check`: clean; `deploy.check_static`: **33/33**.
- Final 600 s load: **344,479 completed, 574.079 req/s, warm p95 123.929 ms**, zero wrong/malformed/5xx/timeouts; cold first request 60.442 ms; HTTP 100k/40k benchmark 14/14; recovery 17/17.
- Final empirical aggregate: 10/10 admitted, 6 Malicious / 4 Unknown, 6 HOLD / 4 REVIEW; sampling frame **0 labeled / 450 target, 30 unlabeled**; freeze→intake public aggregate is digest-bound.
- Final reports: `.local/final5/load-600s-final.json` (`8CF0FD…90D0`), cold-start (`247EF8…0331`), benchmark (`BA9FDC…1D0B`), recovery (`F3D03E…0C20`), empirical public (`F6AB12…B607`), freeze comparison (`10916F…5073`), intake aggregate (`BC450D…432F`). Full hashes are in `RELEASE.md`.

### Exact outstanding inputs and owners

| Area | Owner | Exact input/action still needed |
| --- | --- | --- |
| **Candidate collection** | IE-1 sampling engineer with the feed operator | Authorized sources for the seven empty strata (common processors, same-host siblings, domain-sharing merchants, historical removals, multilingual merchants, delegated processors, hard benign); batch 001 remains **30 unlabeled** CERT-discovered candidates; candidate URLs stay restricted. |
| **Reviewer custody** | IE-2 independent reviewer/custodian | Reviewer-held case-to-label mapping outside Git, independent adjudication/provenance/label times, disjoint train/validation/blind groups and a `label-custody/1` attestation bound to the labels-file SHA-256 and the frozen artifact digest. Current labels: **0 / 450**. |
| **Operational snapshot** | Feed operator / W08 operator | A permitted, non-synthetic operational snapshot with pinned snapshot ID/checksum, policy ID and per-case decision instants; no synthetic demo snapshot and no pinned clock. |
| **Buyer integration** | APP-2/APP-3 with the authorized app owner/partner | The actual buyer integration checkout and a fresh invoice through it, with supplier/processor/sanctions/adverse-media findings preserved and a sanitized final-action record; then targeted/routed receipts from the operator and an independent rerun. Local HOLD values remain projections. |
| **Model/calibration** | Evaluation/model owner after IE-2 | Independent train/validation labels, fitted artifact, frozen thresholds/calibration and a fresh blind run; feed-only baseline remains the shipped policy. |
| **Deployment/Docker/Git** | Operator/ops/release owner | Docker-capable host and release revision; public HTTPS/TLS deployment; registration/activation and funded authorization; Git commit/tag. |

**Unsupported claims:** no real blind quality, buyer-issued HOLD, independent app
consumption, targeted/routed receipt, registration/activation, Docker/public
deployment, real model/calibration or recurring feed permission. The five fixes
are locally verified; they do not close those external evidence requirements.

## Lead verification — 22 November 2026 (Q/R, IE-1/IE-2/IE-3, APP-1/APP-2/APP-3) — historical, superseded by the five-finding section above

**Lead disposition:** every locally executable task in the current Q/R and IE/APP assignment is complete and verified. The submission is still blocked on independent labels, a frozen operational snapshot, buyer-issued evidence, external deployment/registration and a Git release revision. No blocker was converted into a claim.

**Final frozen revision:** rule-2 fingerprint
`09274b95c4848d1e9e6d4ae52ed50e67062a1dba45de075492783d1787f2b225`
over **109 files**. Final local reports are in `.local/final4` (Git-ignored); the
`d94899ad…13be`, `c67a986d…b90e9`, `3bbd8dd7…d451` and version-1 `94a5eea9…a0d1`
sets remain preserved. There is no Git commit or tag.

### What passed

| Workstream | Acceptance | Result |
| --- | --- | --- |
| **Q** | Fresh-process pointer loss; two retries before restoration; explicit restore + retry; empty initialization | **Passed.** Pointer-loss refresh and both retries exit 2 with `refresh_plan_previous_missing`; pointer absent, moved-pointer bytes and immutable generation hashes unchanged, no staging file; after exact pointer restoration both CERT and PhishTank lookups return; a genuinely empty store initializes. Lead reran the fresh-process tests independently. |
| **R** | Either output is an ancestor of the other; both argument orders; intake and evaluation; rejection before any directory/file | **Passed.** All eight subprocess cases (2 CLIs × 2 ancestor directions × 2 flag orders) exit 2 with `output_layout`; no output directory, report, diagnostics or `.tmp` is created; inputs and existing siblings unchanged. Lead reran 10/10 Q/R acceptance tests. |
| **IE-1** | Public campaign privacy and sampling frame | **Passed offline.** Public output contains no campaign/group/case locators; sampling frame reports **0 labeled / 450 target**, **30 unlabeled** batch-001 candidates, eight strata and exact shortfalls. Synthetic aggregate only; no candidate URL is public. |
| **IE-2** | Independent reviewer handoff | **Prepared.** `docs/ie2-reviewer-handoff.md` documents custody, 0/450 and 30 unlabeled, freeze requirements, reviewer steps and aggregate-only return. |
| **IE-3** | Frozen predictions and same-case baseline comparison | **Passed offline.** Label-free `evaluation-freeze/1` artifact, checksum/tamper verification, pinned snapshot-by-id only, operational mode rejects synthetic snapshots, fixture mode explicit; same-case baseline comparison rejects mismatched IDs/scopes. No operational snapshot exists, so no real freeze was run. |
| **APP-1** | Response URL binding, case-file protection, public privacy | **Passed.** Enum answer accepted only with an exact canonical URL echo; a Safe answer echoed for a sibling URL with every other check passing yields `unanswered`/REVIEW, never RELEASE; missing/malformed/mismatch abstain. `--out` rejects case-file/ancestor/alias before any Provider call; default output has opaque IDs and no URL/notes. |
| **APP-2** | Buyer-side enum integration flows | **Passed offline.** Exact hit → HOLD; bound Safe genuine processor → RELEASE; sibling/wrong-echo Safe → REVIEW; uncertainty → REVIEW; outage/422/503 → REVIEW; malformed success → no action; other-finding fail/unanswered → HOLD/REVIEW. |
| **APP-3** | Operator handoff | **Prepared.** `docs/app3-operator-handoff.md` contains 23 `not_run`/`blocked` evidence rows, authorization gates, preconditions, exact receipt fields and the submission checklist. |
| **K** | Evidence bound to the frozen revision | **Passed locally.** Suite **909 passed, 5 skipped**; `pip check` clean; static deployment **33/33**; final 600 s load **314,344 completed, 523.862 req/s, warm p95 134.763 ms**, zero wrong/malformed/5xx/timeouts; cold first request 72.320 ms; benchmark 14/14; recovery 17/17; enum/Boolean manifest baseline pass; replay privacy pass. A first final load attempt missed at 197.146 ms and is preserved as `load-600s-attempt1-missed.json`. |

**Final report set:** `.local/final4/load-600s-final.json`
(`D892EF…A5BF`), cold-start (`3FDFED…EFAF`), benchmark (`BAB463…7E95`),
recovery (`A7CCA9…9B00`), empirical public (`0833CC…E65A`), freeze comparison
(`DD70F2…D1BB`). Full paths/hashes and commands are in `RELEASE.md`.

### Remaining blockers and exact owner/input

| Blocker | Owner | Exact input or action needed |
| --- | --- | --- |
| **0 / 450 real labels; no blind set or custody** | Independent reviewer/custodian (IE-2) | Adjudicate batch-001 candidates and fill the seven empty strata outside Git; record reviewer, provenance, label time, group/campaign; provide a `label-custody/1` attestation bound to the labels-file SHA-256. |
| **No operational snapshot/policy frozen for real scoring** | W08 operator | Publish and freeze a non-synthetic operational state with pinned snapshot/policy ids and decision instants. Do not score real candidates against the demo snapshot. |
| **No fitted model, calibration or favorable operating point** | Evaluation/model owner after IE-2 | Independent train/validation labels, fitted artifact, frozen thresholds, calibration and a fresh blind run. Keep the feed-only baseline until then. |
| **No buyer-issued HOLD or independent app adoption** | APP-3 / authorized partner | The actual app integration point and a fresh invoice through it, with supplier/processor/sanctions/adverse-media findings preserved and a sanitized final-action record. Local HOLD values are projections only. |
| **No targeted/routed receipt or serving-miner identity** | W08 operator | Authorized public HTTPS deployment, current child-schema/manifest check, registration/activation, funded authorization, one targeted and one ordinary routed request with receipt/serving-miner fields. |
| **No Boolean uncertainty end-to-end evidence** | W08 operator + app owner | Separate sandbox/staged test of the 409/inconclusive path through node and buyer; otherwise use the enum route. |
| **No Docker/Linux container evidence** | Operator/ops | Docker-capable host, release revision, build/smoke with non-root user, read-only/read-write volumes, restart and expiry checks. |
| **No live recurring CERT or PhishTank permission** | Operator/feed owner | Authorized recurring CERT transport; PhishTank app key or explicit permitted access. The single dated CERT observation is not a schedule. |
| **No Git commit/tag** | Operator/release owner | Create the release revision/tag from the frozen tree. Fingerprint/report hashes identify contents but do not replace a cloneable revision. |

### Lead verification commands

```text
.\.venv\Scripts\python.exe -m pytest -q -rs
  -> 909 passed, 5 skipped (two opt-in live CERT, two Windows symlink, one invoice symlink)
.\.venv\Scripts\python.exe -m pip check                -> no broken requirements
.\.venv\Scripts\python.exe -m deploy.check_static      -> 33/33
.\.venv\Scripts\python.exe -m tools.load_test --fingerprint-only
  -> 09274b95c4848d1e9e6d4ae52ed50e67062a1dba45de075492783d1787f2b225, 109 files, rule 2
# independent Q/R rerun
  -> 10 passed (Q fresh-process loss/empty init + R nested outputs, both orders/CLIs)
```

**Unsupported claims:** no real blind quality, buyer-issued HOLD, independent app
consumption, routed/targeted receipt, registration/activation, Docker/public
deployment, real model/calibration or recurring feed permission. All local
evidence is synthetic or loopback; the final load is not Telegraph round-trip
performance.

## 22 November 2026 · Q/R verification and next assignments

**Both original Q/R reproductions now pass.** Q protects the refresh already in flight. R preserves the custody input that used to collide with its staging file. Two related cases still need fixes before unattended operation or restricted-data export. On the buyer side, the reference adapter also accepted a verdict for the wrong URL. Start independent sampling and app-adapter work in parallel.

### What I verified

| Check | Result on this checkout |
| --- | --- |
| Q · Known pointer disappears during a CERT-only refresh | Seeded one CERT record and one PhishTank record using a fake vendor. Moved the pointer aside during the fetch. The updater returned `refresh_plan_previous_missing`, left the pointer absent, and preserved the exact saved pointer and immutable-file hashes. Restoring the pointer and retrying retained both records and the PhishTank lookup. The focused suite also exercises the CLI exit and first publication. |
| R · Custody file named `public.json.tmp` | The real intake CLI exited 0 with separate public and private reports. Hashes of labels, decisions, custody and an unrelated sibling stayed identical. A second run with a missing decision exited 2, kept the previous public report intact and placed the reserved marker only in explicitly requested private diagnostics. |
| Current test and release evidence | **808 passed, 4 skipped, 1 warning in 85.45 s** in the full offline suite. The skips cover two opt-in live CERT tests and two Windows symlink tests. The warning came from Starlette TestClient. The Q/R selection passed 18 with one skip. A separate reference-adapter and collector selection passed 15. `pip check` passed. Rule-2 fingerprint **`d94899ada27926631decd64d9bf6623abe852b335d9f7e7ea8ce51e5647713be`**, 94 files. I checked the saved load, recovery and enum-verifier digests against the release table. [Release evidence](RELEASE.md) |
| Starting point for the next owners | The saved discovery batch has **30 candidates, one campaign, zero labels**. Its restricted file digest matches the aggregate status. There is already an unlabeled candidate collector and a local HTTP invoice adapter. The 30 cases have no frozen operational decision run. The checkout contains no independent buyer-issued final action or candidate-attributed routed receipt. [Collection status](docs/label-collection-status.md) · [Invoice integration guide](docs/invoice-app-integration.md) |

### Remaining Q/R work

**Q follow-up · Store/updater owner · P1 before enabling a recurring job.** I repeated the pointer-loss case in a second disposable store and left the pointer absent after the expected abort. The next ordinary CERT-only invocation exited successfully, installed a one-source generation, and the PhishTank lookup disappeared from current results. The old immutable generation survived. The second invocation constructs a new plan with no remembered prior. A periodic scheduler can therefore undo Q's protection before an operator restores the pointer. Preserve enough state across invocations to distinguish recovery-required state from a genuinely new store. Return an actionable failure throughout that window. Do not automatically pick the newest snapshot as authoritative. **Accept when** a new process retries twice before restoration and creates no pointer or replacement generation, then an explicit restore and retry retains both hits. Also cover an empty first publication and recovery from an interrupted first publication. [Publisher](threat_provider/store.py) · [Updater](tools/sync_feeds.py) · [Operations guide](docs/feed-operations.md)

**R follow-up · Shared output-layout owner · P1 before distributing reviewer reports.** With two initially absent targets, I requested a public file at `report.json` and private diagnostics at `report.json/detail.json`. Validation accepted the layout. Intake exited 1, created a directory at the advertised public filename and left a private diagnostic file beneath it. A reviewer copying that directory could share private data. Reject an ancestor/descendant relationship between file destinations in either order during read-only layout validation, before staging or emitting private errors. **Accept when** both orderings return an output-layout error, create no directories or files, and preserve existing siblings. Cover both CLIs that use the shared helper, ordinary sibling outputs, and the original custody-name regression. [Layout validator](evaluation/output.py) · [Intake](tools/label_intake.py) · [Evaluator](tools/evaluate.py)

### Independent evaluation assignments

**IE-1 · Sampling engineer — deliver a private, reproducible sampling frame.** Start with the existing batch inventory and collector. Add permitted sources for genuine processors, shared-host siblings, routine merchant payments, ambiguous referrals and dangerous cases discovered independently of the Provider's feeds. Retain discovery source, time, tenant, campaign and sampling rule privately. Deduplicate across batches, check group and campaign separation, and document the difference between a sampled domain and an observed payment URL. Treat batch 001 as a feed-discovered stratum. The blind target is **200 benign, 200 dangerous and 50 ambiguous**, in addition to any development and validation data.

One export issue belongs to this owner. A reserved URL-shaped value supplied as a campaign name appeared verbatim in both the supposedly URL-free aggregate status and the reviewer's packet copy. Make public campaign reporting counts-only or use controlled opaque identifiers. Test the status and copied packet with a private marker. **Handoff to IE-2:** restricted candidate manifest and hash, plus a shareable counts-only inventory showing source strata, duplicates, exclusions and remaining shortfall. The candidate file contains no adjudicated outcomes. [Collector](tools/collect_candidates.py) · [Collection protocol](docs/label-collection-status.md)

**IE-2 · Independent reviewer/custodian — establish ground truth.** A human reviewer with independent evidence owns the labels. Use permitted archived evidence or supplied business records, keep the reference label independent of the feed hit and model output, and record provenance, observation time, label time and unresolved disagreements. Keep blind labels outside Git under reviewer control. Supply only opaque case IDs and the inputs needed to freeze predictions to IE-3. Agree on split boundaries, adjudication and exclusions before unblinding. **Done when** custody attests to the labels-file digest, train/validation/blind groups and campaigns are disjoint, and every admitted row and exclusion reconciles with the inventory. Report actual shortfalls if the target cannot be reached. [Reviewer templates](fixtures/evaluation/collection-template/README.md) · [Evaluation protocol](docs/evaluation-protocol.md)

**IE-3 · Evaluation engineer — freeze predictions and run the paired study.** Use timestamped operational snapshots that existed at each decision. Obtain authorized operational evidence from the operator. If only a later snapshot exists, record that historical case as missing usable evidence or begin a prospective case at a new decision time. Fit any optional candidate on development data and choose thresholds on validation data. Freeze the evaluator revision, policy/model and snapshot digests, case roster, and both prediction files before IE-2 reveals blind labels. Use the same primary cases for both policies. Make the claim rule explicit before scoring: the candidate must satisfy the four primary targets to support the broader triage claim, and the feed-only baseline supplies the comparison. Its benign conclusive decisions are all holds, so it cannot meet the benign coverage and false-hold targets simultaneously.

**Acceptance and handoff:** reviewer-run intake on the blind scope after R's layout fix. Report false holds ≤2%, dangerous releases ≤5%, benign and dangerous conclusive coverage each ≥80% as targets, with actual numerators, denominators, intervals, abstentions, unanswered responses and paired wins/losses. Report ambiguous cases separately. Report workflow outcomes only when supplied by the app owner. Deliver sanitized aggregates to the release owner and retain case-level diagnostics with IE-2. [Evaluator](tools/evaluate.py) · [Intake](tools/label_intake.py) · [Quality work order](IMPLEMENTATION.md)

### Invoice app assignments

**APP-1 · Buyer-adapter engineer — bind answers to the invoice and protect its artifacts.** Extend the existing HTTP reference adapter. I sent a reserved invoice URL and returned a mock 200 `Safe` with the echo set to a different reserved URL. With all other checks passing, the adapter exited 0 and returned local **RELEASE**. Compare the echoed URL with the submitted URL using the serving parser's canonical exact-URL identity, including path and query. Treat a mismatch as malformed and produce no actionable release. In separate disposable checks, `--out` pointing to the case file replaced the input, and URL-shaped markers in free-text case IDs and finding names appeared in the default record. Reuse the shared output guard for the case/output boundary. Use safe public identifiers and finding categories, keeping raw names and locators in restricted diagnostics.

**Acceptance:** equivalent canonical forms succeed; a different URL, including a sibling path, cannot produce RELEASE. A zero detection count and native Boolean false retain their meanings. A 409 inconclusive result reaches review, a 503 is unanswered, and malformed success produces no final action. Other adverse findings still force HOLD on a usable answer. A public-output marker check must include human, JSON and file output. Output/input aliases must preserve the case bytes. Run the invoice-adapter suite through the loopback service as well as controlled malformed-response tests. [Reference adapter](tools/invoice_app_demo.py) · [Integration tests](tests/test_invoice_app_demo.py)

**APP-2 · Invoice-app integration owner — connect the actual buyer entry point.** Start from APP-1's contract and the buyer's current authorized checkout. The pinned Supplier Mind investigator asks for the Boolean child `URL_SCAN_VERDICT`; this Provider's primary manifest serves the enum child `URL_SAFE_GENERAL`. Implement the explicit enum mapping in the app's existing website-check path. Preserve the supplier/processor approval checks, other invoice findings and final buyer decision rule. Exercise the node's actual response envelope and fallback. Where the node does not carry the local HTTP echo, bind the result to its actual request/receipt using evidence the node supplies. Capture a fresh invoice through the app without inventing an archived result just to satisfy a replay fixture. [Pinned buyer investigator](https://github.com/shreshth006/supplier-mind/blob/e77ba9e4cc379c1ce6832f365bafd4583f03080b/src/investigate.mjs) · [Integration guide](docs/invoice-app-integration.md)

**Acceptance:** run an exact adverse hit, a genuine approved processor, same-host siblings, an ambiguous referral and an outage. For each, record the Provider verdict or failure, website finding, other findings held fixed, and the actual app decision. A feed-only miss on a genuine processor can legitimately remain in REVIEW; record that cost. Before partner access, deliver an offline contract test and a patch prepared for the authorized app owner. Independent adoption remains open until another party runs it.

**APP-3 · Operator and independent app runner — prove attribution.** The operator owns authorized deployment, manifest validation, registration and spending. Make one targeted request and one ordinary routed request. Record the actual server for each, intent, network, UTC time, version, cost and receipt or accounting reference in restricted evidence. If ordinary routing selects another miner, credit that miner for the response. Have an independent app runner repeat a fresh invoice and a reasonable failure case, then approve a sanitized record linking the website finding to the app decision. Keep the local demo, staging results, routed requests and independent outcomes separately attributable. [Operator checklist](RELEASE.md)

**Dispatch order.** Q and R return to their existing owners. IE-1 and APP-1 can start immediately; IE-2 can define adjudication concurrently. IE-3 can prepare the scoring harness now and needs frozen operational inputs for predictions. APP-2 can start its offline integration now. APP-3 needs a runnable candidate, app access and the relevant operator authorizations. Each owner should return the revision or digest, command and outcome, evidence mode, remaining dependency, and the next recipient.

## 22 November 2026 · Review after M–P

**The local Provider foundation works. All four original M–P failures are fixed on the reviewed revision.** The next milestone is a reviewer who can run an invoice through the Provider and inspect a better, attributable decision. Two narrower data-loss cases still need repairs. They have bounded acceptance tests below. Label collection, buyer integration work and Linux packaging can proceed alongside them.

### What the retest established

| Assignment | Current behavior at the original failure point |
| --- | --- |
| M · Snapshot retention | Seeded CERT and PhishTank in a temporary store using a fake transport, then injected a read failure under the publication lock. The refresh returned `prior_generation_unreadable`, preserved the exact pointer bytes, and a retry published with the PhishTank entry intact. The targeted CLI regression also checks the failed exit, lookup and source digests. |
| N · Empirical output protection | Tried the alternate spelling `sub/../public.json` for diagnostics and the input manifest as the report destination. Both commands exited 2. The existing public sentinel and manifest bytes survived both attempts. Separate destinations succeeded and the reserved case ID appeared only in private diagnostics. |
| O · Chronology and comparator | A November 22 training observation followed by a November 21 blind observation, with empty validation, now exits 2. The correctly ordered two-row run scored **one blind case for each policy** and reported two separately in the all-admitted baseline. Equal boundaries and class denominators are covered by the focused chronology tests. |
| P · Reviewer privacy and gate summaries | A label missing its decision exited 2 with a category, count and safe location. The reserved private marker was absent from stdout and stderr. The three-case benign/Safe, dangerous/Malicious, ambiguous/Unknown regression passes with four successful primary estimates and one separately reported exploratory miss. Sample-size and custody caveats remain visible. |

**Verification record.** The focused M–P selection passed **16/16**. The full offline suite passed **680 tests in 72.95 s**, with two skips and one upstream Starlette TestClient warning. The skips concern the opt-in live CERT check and Windows symlink creation. The dependency check and static deployment check passed. The current fingerprint is **`c67a986ddc963ab13d80577a0d381f41841697341b54d902c0ea51c53c5b90e9`** over 90 files. Thirteen saved JSON artifacts in the final release directory and its empirical-output subdirectory matched their documented SHA-256 values. The retained 600-second test records 324,453 completions and warm p95 **129.831 ms**. This review verified its digest and used the saved measurement. Docker execution, public deployment and paid routing remain unverified. [Release evidence](RELEASE.md)

### Q · Store agent · P1 before unattended refreshes

**A refresh can silently drop evidence if its known pointer disappears after preflight.** I seeded one CERT record and one PhishTank record, then started a CERT-only refresh. In the scripted vendor callback I moved the temporary store's `current.json` aside, after the updater had captured the previous generation and before it acquired the publication lock. The publisher saw an absent pointer, reported `published=True`, and installed a generation with **zero PhishTank entries**. The original immutable generation remained on disk. This requires an external change or loss of the pointer during the fetch. Ordinary concurrent successful writers and the M exception case are already covered. [Locked publication](threat_provider/store.py) · [Refresh plan](tools/sync_feeds.py)

**Repair and acceptance.** Under the writer lock, distinguish an empty initial store from a refresh whose plan names a previous generation that has disappeared. For the latter, return an explicit stale-plan or unavailable-prior result before creating a replacement generation. Leave restoration of an externally removed pointer to the recovery path. Re-run the two-source scenario through the updater. Check the failed exit, absence of a replacement pointer, unchanged immutable files, and both sources after restoring the original pointer and retrying. A genuinely empty first publication must still succeed. [Feed regressions](tests/test_feed_sync.py)

### R · Intake agent · P1 before using reviewer-held originals

**The intake writer can consume an unrelated file or an input while successfully writing a report.** The empirical evaluator now uses unique temporary siblings. The separate label-intake writer still uses a deterministic sibling named `<destination>.tmp`. In a disposable directory I supplied valid, digest-bound synthetic inputs, including a custody file named `public.json.tmp`, and requested `public.json`. Intake exited 0 and created the report. The original custody file was gone. The destination checks compare the final paths but never reserve or validate the staging filename. This affects evidence preservation even if nobody reads the private output. [Intake writer](tools/label_intake.py) · [Existing output helper](evaluation/output.py)

**Repair and acceptance.** Use uniquely created temporary siblings for success and private failure output. Reuse the existing output validator and publisher where their semantics apply. Keep private diagnostics outside Git, validate all final output/input identities before writing, and publish the public success artifact last when both outputs are requested. With the exact collision above, verify that custody, labels, decisions and any unrelated sibling keep their original hashes. Cover staging failure, an already existing public report, and the private error path. Retain P's marker and gate tests. [Intake regressions](tests/test_label_intake.py)

### From a local baseline to a complete submission

1. **Close Q/R and make a reproducible release.** The release owner should assemble the intended public source and fixtures into a cloneable revision, build the Linux image, then run seeding, readiness, restart and feed-expiry checks using the actual container user and volumes. Record the revision, image digest, source scope and measured results. Demonstrate recurring CERT refresh and outage recovery in the operational environment. PhishTank coverage depends on permitted access.
2. **Start the independent evaluation now.** The reviewer controls the labels. Use time-separated, campaign- and tenant-disjoint development, validation and blind sets. Include unfamiliar threats, genuine processors and same-host siblings. The W05 blind target is **200 benign, 200 dangerous and 50 ambiguous**. Freeze the policy, comparator and prediction identities before opening blind labels. The four primary candidate targets are benign holds ≤2%, dangerous releases ≤5%, and conclusive coverage ≥80% separately for benign and dangerous cases. Publish counts, uncertainty, sample shortfall and review burden. [Quality work order](IMPLEMENTATION.md) · [Evaluation protocol](docs/evaluation-protocol.md)
3. **Give the buyer a useful operating point.** In a fresh replay the synthetic swap triggered HOLD, the historical swap stayed in REVIEW, and the genuine invoice moved from RELEASE to REVIEW. On the ten synthetic evaluation rows the baseline produced six Malicious and four Unknown. On benign cases this baseline can only hold or refer, so its benign conclusive coverage equals its false-hold rate. It cannot meet both benign targets. Before the blind run, clarify that the candidate is assessed against the four targets and the baseline supplies the same-case comparison. If a broader triage claim is intended, develop and validate an improvement on development data; keep the buyer's supplier-ownership and payment checks in the app. The shipped server entry point currently selects the feed-only baseline. Any released optional model must be exercised through the deployed entry point as well as evaluation. If the data supports only confirmed-feed detection, scope the claim to that capability. [Serving entry point](threat_provider/api.py) · [Buyer replay](tools/replay.py)
4. **Prove delivery through Telegraph.** With operator authorization, deploy the production service over HTTPS and verify the live child schema, manifest bytes, registration parameters and sandbox result. Activate the single enum candidate. Capture a targeted request and an ordinary routed request, including the actual serving miner, returned fields, time, cost and receipt. Show how the consuming app handles a hit, an abstention and an unavailable answer. A Boolean integration needs separate end-to-end evidence for uncertainty. [Activation work order](IMPLEMENTATION.md) · [Operator checklist](RELEASE.md)
5. **Demonstrate the invoice decision and submit.** Have an independent app team or reviewer run the workflow on fresh inputs, preserving the other invoice findings and recording its final action. Publish the cloneable quickstart, a sanitized receipt or verifiable reference, the baseline comparison, a failure example and a short demo. The official main deadline is **1 December 2026 at 23:59 UTC**. A reviewer-runnable mission test is a useful deliverable if partner access is delayed. Claim independent app consumption only with evidence of it. [Official rules](https://hackathon.telegraphprotocol.com/rules) · [Timeline](https://hackathon.telegraphprotocol.com/timeline)

The earlier audits below describe the revisions they examined.

## 22 November 2026 review after the G–L changes

**Keep the enum Provider as the demo candidate. Fix snapshot retention before running unattended refreshes, and fix evaluation and export handling before scoring or sharing blind results.** The agents fixed the original overlapping-writer case, isolated the demo volume, and repaired the Windows benchmark. The most serious remaining serving issue can remove a previously valid threat match from the active generation while the updater reports success.

### Findings and new agent assignments

#### M · P1 · Store agent — preserve evidence when publication cannot read the current generation

**Observed with injected storage failure.** I seeded a temporary operational-format generation through the fake vendor with one CERT entry and one PhishTank entry. A later CERT-only refresh read that generation successfully before fetching. I made the single locked call to `_open_snapshot` raise `SnapshotError` during publication. The refresh returned `published=True`. The new current snapshot reported CERT 1 and PhishTank 0/unavailable. A transient read failure was sufficient. The immutable prior generation still existed on disk. The publisher catches the exception and assigns `previous=None`, so the unrelated source loses the entries the refresh was supposed to retain. The earlier G tests cover concurrent valid publications. [Publisher](threat_provider/store.py) · [Operational refresh](tools/sync_feeds.py) · [Feed tests](tests/test_feed_sync.py)

**Fix and prove.** Distinguish a genuinely absent pointer from failure to read or validate an existing one while holding the writer lock. Abort this refresh with a clear error and preserve the pointer on failure. Honor any established explicit recovery path separately. Cover both a transient read failure after preflight and a normal empty first publication. Check the pointer bytes, both digests and counts, the PhishTank lookup, the CLI result, and a subsequent successful retry. Run the store and feed suites.

#### N · P1 · Export agent — prevent private output replacing the public artifact or its inputs

**Reproduced in a disposable directory.** The empirical CLI compares the two output arguments as lexical paths. With an existing subdirectory, `--report public.json` and `--diagnostics-out sub/../public.json` passed that check, exited 0, and left private case IDs at the public destination. The public report was written first and the private report second. A separate run using the same disposable manifest for `--manifest` and `--report` also exited 0 and replaced the input rows with report JSON. The normal two-file success path does generate an aggregate without those row IDs. [CLI destination checks](tools/evaluate.py) · [Report writer](evaluation/report.py) · [Reporting tests](tests/test_evaluation_reporting.py)

**Fix and prove.** Validate all report destinations against one another and the manifest, model artifact and protected state inputs before opening a writer. Compare resolved paths and existing file identity where aliases are supported. Publish complete outputs from unique temporary siblings followed by atomic replacement. A rejected layout must leave every pre-existing input and output byte-for-byte intact. Exercise alternate path spellings, input/output collision, an existing file alias where supported, and normal independent destinations. Verify that only the private file contains the reserved marker. Keep N the sole owner of output handling in `tools/evaluate.py`.

#### O · P1 · Evaluation agent — enforce chronological splits and compare the same blind cases

**Chronology.** I submitted two eligible cases from separate groups and campaigns: a November 22 training observation and a November 21 blind observation, with no validation rows. The empirical CLI admitted both and exited 0. The chronology helper compares train with validation and validation with blind. An empty middle split skips both comparisons. The original cross-split *duplicate* case is now rejected in both orders. This new case uses different URLs and requires a time-order check. [Split validation](evaluation/splits.py) · [Admission tests](tests/test_evaluation_integrity.py)

**Comparison.** I also ran a correctly ordered two-row manifest with one train and one blind case, the shipped toy model, and frozen thresholds 0.35 and 0.65. The public report reported candidate metrics on **1 blind case** and comparator metrics on **2 all-admitted cases**. Both runs saw the same input file, but their primary gate denominators differed. The report builder explicitly computes the baseline metrics from all of its cases. The standard ten-row fixture masks the defect because every row is assigned to blind. [Empirical report builder](evaluation/report.py) · [Evaluation protocol](docs/evaluation-protocol.md)

**Fix and prove.** Compare consecutive populated splits and retain the strict observation-time ordering already used when all splits exist. Select the primary case IDs once and apply them to both policies, in the same class denominators. Label all-admitted statistics separately wherever retained. Test reversed, equal and valid train/blind boundaries with empty validation, then run a model comparison with deliberately different train and blind class mixes. Inspect the public JSON and comparator gate numerators, denominators and scope. Keep the earlier canonical-alias and per-decision regressions green. O owns metrics/scope in the report builder. Coordinate the file with N if both agents edit it.

#### P · P1 for reviewer privacy, P2 for gate interpretation · Label intake agent

**Privacy on rejection.** With valid custody over a synthetic labels file and a missing matching decision, `tools.label_intake --public-report ...` exited 2 and printed the full URL-shaped case ID to stderr. The missing-decision exception includes example IDs, and the CLI prints the exception text verbatim. Other schema exceptions can include values or reviewer-controlled IDs. Captured terminal output is therefore a disclosure path even when private diagnostics are disabled. [Label intake CLI](tools/label_intake.py) · [Intake tests](tests/test_label_intake.py)

**Gate interpretation.** For a three-case synthetic check with benign/Safe, dangerous/Malicious and ambiguous/Unknown, the four primary gates passed their point estimates. The terminal and JSON gate summary reported four passed and one failed because they also count exploratory ambiguous coverage. The individual gate is labeled exploratory, but the protocol later requires “every gate” to pass. That can penalize a deliberate referral of an ambiguous payment link. No real performance inference is warranted from these three cases. [Protocol and claim criteria](docs/evaluation-protocol.md)

**Fix and prove.** Emit a bounded category, count and safe location for public CLI failures. Keep case IDs, arbitrary field names, paths, label values and free text in explicitly private diagnostics. Check stdout, stderr and the public file for reserved markers on schema, custody, missing-join and write-error branches. Separate the four primary gate counts from the exploratory result in JSON, terminal output and the claim criteria. Keep sample shortfall and custody requirements visible even if all four primary estimates pass. Keep unanswered and unmeasured buyer actions distinct. P owns the intake CLI, its tests and evaluation protocol.

### Verification and disposition

| Work | Result on this checkout |
| --- | --- |
| Revision and full suite | Current rule-2 fingerprint **`3bbd8dd75d51ebfd19f29165548a4c1e3e1475bb93032c8cd166094b5124d451`**, 88 files. Seventeen files in the older 68-file manifest have different bytes today. New paths and expanded input coverage also contribute to the new fingerprint. There is no Git commit for a branch diff. `python -m pytest -q` gave **642 passed, 1 skipped, 1 warning in 73.60 s**. The skip was the opt-in CERT test. The warning came from Starlette TestClient. `python -m pip check` passed. |
| G · Updater | The offline suite now exercises overlapping first publications, overlap on an existing generation, same-source replacement during a conditional request, and unsolicited/mismatched 304 responses. These original cases pass. M covers the distinct failure reading the current generation at commit time. |
| H · Deployment | The demo override selects its own named volume for both the seeding updater and the service. Tests cover a newer synthetic fixture directed at operational state. All 33 static deployment checks passed. Docker and Podman were unavailable on this host, so merged runtime configuration, container permissions and restart in the actual image remain unverified. |
| I and J · Admission and reporting | Original duplicate-order, invalid-row displacement, mixed-origin and public marker regressions pass. Two fresh synthetic generations reproduced the standard empirical aggregate of 10 cases, 6 Malicious and 4 Unknown, including one false hold among four benign cases. O covers sparse splits and comparator scope. N covers output identity. |
| K · Performance and recovery | Independently ran the normal HTTP-enabled Windows benchmark at 100,000 domains, 40,000 URLs and 200 samples. **14/14** checks passed, including fresh-process HTTP and cleanup. Cached-open p95 was 2.343 ms. The first request after refresh took 223.722 ms. The portable recovery CLI passed **17/17** in fresh temporary state, with restart to healthy in 1.375 s. |
| Saved release evidence | The nine report digests in the final evidence table match their local files, including the two verifier reports and the load, cold-start, scale and recovery reports. The saved 600-second run records **369,465 completions, concurrency 50, warm p95 105.962 ms**. The 600-second and cold-start figures are retained measurements. This review reran the scale and recovery commands. [Release evidence](RELEASE.md) |
| L · Buyer outcome | Independent label intake and custody templates exist. In a fresh local replay the synthetic swapped link produced HOLD against archived REVIEW. The genuine invoice moved from archived RELEASE to REVIEW, and the historical swap stayed at REVIEW. Independent labels, a buyer-issued outcome attributable to this Provider, and a routed receipt remain open. The current evidence supports a local demonstration. |

**Handoff.** Start M and N first. O can work independently on split validation and coordinate its report edit with N. P can harden intake while the reviewer prepares inputs outside Git. Close the relevant cards before using the tools on restricted data or publishing comparative results. The older assignments below are historical records of the revisions they examined.

## Earlier 22 November 2026 re-audit

**Keep the single enum Provider. It is ready for a local buyer demonstration. Its current evidence falls short of a winning submission.** The strongest improvement is observable end to end. The operational updater published a real CERT snapshot, both candidate manifests passed their local baseline checks, and the archived performance report met the latency target. The biggest gap is buyer value. On the replay, the historical swapped invoice still goes to review, and the genuine invoice loses its release. The synthetic evaluation also surfaced a benign hold. Adding another miner would leave all three outcomes unresolved.

The main submission deadline is **1 December 2026 at 23:59 UTC**. The official rules require working, independently testable integration. The checkout supplies no candidate-attributed routed receipt or independent buyer run. Registry listings measure supply. They do not establish demand, paid routing or a judging score. [Official rules](https://hackathon.telegraphprotocol.com/rules) · [Official timeline](https://hackathon.telegraphprotocol.com/timeline)

### Verification record

| What I checked on 22 November | Result and interpretation |
| --- | --- |
| Installed project environment | Full offline suite **520 passed, 1 skipped, 1 warning in 83.98 s**. The skip was the opt-in live CERT transport test. The warning came from Starlette's TestClient dependency. `pip check` passed. `python -m deploy.check_static` passed all 17 checks. Docker was unavailable. |
| Actual operational updater | A single run of `python -m tools.sync_feeds --mode operational --source cert --allow-network --state-dir <new-temp-directory>` exited 0. It published **126,590 CERT domain entries**, `synthetic=false`, at 01:35:56 UTC. The temporary state was discarded. This exercises download, parsing, validation and publication. Recurring freshness, PhishTank access and hosted availability still need evidence. |
| Current protocol contracts | Read both devnode child records. Both were active. The request name, type, required flag, schema version and serving parent agree with the local fixtures. The entire response and on-chain blocks matched. The local request objects include derived byte-limit annotations. The node reported 18 miners for the enum child and 21 for the Boolean child. [Enum child](https://devnode.telegraphprotocol.com/engine/v1/intents/URL_SAFE_GENERAL) · [Boolean child](https://devnode.telegraphprotocol.com/engine/v1/intents/URL_SCAN_VERDICT) |
| Fresh-state HTTP verification | Started two real loopback Uvicorn listeners, one with the demo generation and one with empty production state. Both manifests returned `baseline_pass`. The enum passed 2 success cases and 2 applicable branch checks, skipping 2 model-only cases. The Boolean passed 1 success case and 3 branch checks, skipping 1 model-only case. The externally served URL, Telegraph fallback and node handling of Boolean uncertainty remain unverified. |
| All six buyer fixture files | The synthetic swapped URL produced **HOLD** against archived **REVIEW**. The historical swap produced **REVIEW → REVIEW**. The genuine and processor cases each produced **RELEASE → REVIEW**. The sibling fixture produced HOLD for the exact match and REVIEW for its sibling. The unknown case went to REVIEW. Arrows compare archived with local final action, with other invoice findings held fixed. |
| Evaluation from two freshly published generations | Ran the empirical CLI against `fixtures/evaluation/empirical.jsonl`. All 10 rows were admitted. Five of five dangerous cases produced a hold, one of four benign cases produced a hold, three benign cases went to review, and the ambiguous case went to review. Zero releases. The entire set is synthetic, including rows named blind. These are website-action projections. The buyer replay above evaluates final invoice actions. |
| Serving performance | I verified the saved 600-second report's SHA-256 against RELEASE.md. It records 295,282 completions, concurrency 50, warm p95 **123.988 ms**, zero counted correctness failures. I separately ran an 8-second HTTP smoke test with 8 clients against a freshly seeded service. It completed 2,887 requests with warm p95 **31.905 ms**, 433 expected 409s, 578 expected 422s and zero counted failures. The new smoke uses a different workload. The 600-second figure comes from the saved run. |
| Revision and records | Current tooling fingerprint matches the recorded **94a5eea90e139773ebe06c67af0021c73cbebb5790158e3131a14d97eef2a0d1** over 68 files. I independently hashed the saved final load, preliminary load, cold-start, scale, recovery, empirical, replay and two verifier JSON reports. All nine hashes appear in RELEASE.md. The saved empirical report also contains the current dataset's separate SHA-256. The checkout still has no Git commit. The scope of the fingerprint and recovery harness need repair under K. |

**Scale rerun.** On this Windows host, `python -m tools.bench_snapshot --domains 100000 --urls 40000 --samples 200` exited 1 with `KeyboardInterrupt` inside `_stop_process_tree` during HTTP child cleanup. The same command with `--no-http` completed **13/13** checks. The database was 13,271,040 bytes, cached-open p95 was 1.508 ms, and the first request after publication took 188.984 ms. That request is a different measurement from warm p95. The archived full 14-check result still has a matching digest. This audit independently reproduced the storage checks and the separate loopback smoke. The fresh-process benchmark as a whole remains unconfirmed on this rerun.

### Disposition of the November 21 assignments

| Prior owner | Verified improvement | Remaining work |
| --- | --- | --- |
| A · Feed operations | CERT-only operation works with a real public source. Tests cover real urllib 304 exception handling, bounded compression, permission controls and failed refresh retention. | G covers overlapping jobs and conditional freshness. A recurring vendor run and PhishTank permission remain open. |
| B · Store | Named snapshot reads, half-open freshness intervals, future-source handling, atomic generation publication and OS-owned writer locking have regression coverage. | G covers the interval between reading a generation and committing its successor. H covers the fixture writer pointed at operational state. |
| C · Service and policy | The normal app rejects synthetic evidence in production and rejects a production clock pin. Tests cover negative, oversized and non-finite probability scores, exceptions and fresh-hit precedence. | Keep the feed-only policy as the shipping baseline until a model has independent evidence. |
| D · Protocol and buyer replay | The verifier uses manifest-declared paths and methods. The replay public view omits the feed lookup key. Both local projections and the archived buyer counterfactuals ran successfully. | W08 remains a real network integration task. J addresses a different export in the evaluation package. |
| E · Evaluation | Cases now bind their own decision time and generation. Future snapshots are rejected. Canonical grouping and separate coverage/error counts exist. | I and J cover false assurances from deduplication, mixed provenance and report exports. L covers the independent buyer result. |
| F · Performance and release | The full post-cache local benchmark now meets its stated target. A cold-process report, a scale report and a 16-check recovery report exist. | H and K address deployment isolation and reproducibility. A Linux container run and public/independent evidence are outstanding. |

### Next repair assignments

The following cards supersede the old A–F queue below. Each owner should read AGENTS.md and the referenced work order, add the indicated failing regression at the normal entry point, make the smallest correction, then run the full suite. Preserve the historical evidence and record new results against the revised source.

#### G · Updater and store agent · P1 before unattended refreshes

**Two reproduced failures.** In an empty temporary state directory a CERT job read the current state and began fetching. Before it returned, a PhishTank job published one exact match through a fake transport. The CERT job then published successfully. The new current generation contained only CERT. Both jobs had succeeded. The updater builds the list of retained sources from the *pre-fetch* snapshot, and the publisher finalizes just the supplied list under its lock. Separate per-source schedules make this relevant even on one host. In a second test, a valid 200 carried neither ETag nor Last-Modified. The next outgoing request had no conditional headers. A simulated 304 still advanced the source's check time by five minutes and counted as successful. Old indicators can acquire a fresh lifetime without validation of the retained representation. [Updater](tools/sync_feeds.py) · [Publication](threat_provider/store.py) · [Transport](threat_provider/feeds.py)

**Own** W03 updater, store and their tests. Bind an operational refresh to the generation or source identities it read. Under the publication lock, preserve unrelated sources from the latest generation or reject the stale plan with an actionable retry result. Validate a 304 against a condition actually sent and the representation still being retained. An unchanged response applies to that specific source version. A failed fetch keeps the old check and fetch times. Preserve existing removal semantics for a successful full-source replacement and the fixture publisher's documented behavior.

**Acceptance.** Use synchronization barriers or a scripted fake opener. Arrange first publication and overlapping updates on an existing state. Both source records and their lookup results must survive, or the stale writer must receive an explicit retry and subsequently converge. Exercise same-source replacement while a conditional request is in flight. Check 200-without-validators followed by 304, a legitimate conditional 304, and timeout at expiry. Assert the current pointer, source digest, ETag, count, times and lookup behavior after each. Run the feed and store suites. G owns the shared publication API. Coordinate H's fixture guard at the caller boundary.

The protocol meaning of a 304 depends on a conditional request. Preserve both standard-library response shapes already covered by the feed tests. [RFC 9110 §15.4.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4.5)

#### H · Deployment and mode-isolation agent · P1 before sharing a host

**Reproduced at the publisher, traced through Compose.** The base file explicitly names `telegraph-provider-state`. The demo override changes only the provider environment. The demo seeding example invokes the base updater against that same named volume. A project-name flag alone cannot distinguish an explicitly named volume. In a disposable state with an earlier operational check, publishing the newer full demo fixture succeeded and changed the current generation from operational to synthetic. Production rejects the new generation. The reverse direction is guarded by the operational updater. A retest with today's older fixture can instead encounter the timestamp guard, so use controlled timestamps in the regression. [Base Compose](deploy/docker-compose.yml) · [Demo override](deploy/docker-compose.demo.yml) · [Operator instructions](deploy/README.md)

**Own** deployment configs, their documentation and static check. Coordinate the fixture-mode guard and one dedicated regression with G. Give demo and production different volume identities for both provider and updater, and use the same demo stack for seeding and serving. Protect an existing operational pointer when fixture mode is invoked on its directory, including with newer fixture times. Retain recovery from an empty state. Keep the two writers' file ownership explicit.

**Acceptance.** Resolve both Compose configurations, compare actual volume names for reader and writer, seed the demo, and prove the production pointer and its readiness have the same values before and after. A fixture sync aimed directly at operational state must fail without a pointer change. On a Docker-capable host also build the image and exercise non-root read/write permissions, normal startup and restart. Return configuration evidence separately from container execution.

#### I · Evaluation integrity agent · P1 before blind scoring

**Reproduced using the empirical loader's default collapse policy.** Two rows with the same canonical URL, label and observation timestamp differed only in case ID and train/blind assignment. Each ordering was accepted. One ordering kept the blind example and the other kept the train example. Both reported zero leakage. A second pair with different pinned generations and decision instants also collapsed to one case. The current implementation chooses the first row before checking split leakage or the admissibility of the surviving decision context. [Manifest admission](evaluation/dataset.py) · [Split checks](evaluation/splits.py)

**Own** empirical admission, split validation and new focused dataset tests. Validate conflicting split/campaign assignments on the eligible input before selecting representatives. Define a scored event with its decision time, snapshot and applicable policy. Preserve genuinely distinct decisions, or reject their ambiguity with a reason the dataset owner can resolve. Use deterministic accounting for invalid rows and exact duplicates. Retain canonical URL handling. Avoid implementing a second parser.

**Acceptance.** Run each input pair in both orders. A cross-split duplicate must always raise a named error. Identical same-context aliases must still collapse. Distinct dated decisions must both be present when the manifest is admissible. Add a pair with one invalid row and one valid row and verify the invalid one cannot displace the valid one. Check original, excluded, collapsed and admitted counts. Keep the existing 10-case result reproducible.

#### J · Evaluation reporting agent · P1 before sharing restricted results

**Two reproduced reporting errors.** An empirical run with one synthetic and one operational-format generation reported `data_origin=operational`. The fixtures were controlled in this audit. The classifier computes whether *all* snapshots are synthetic and reports the other outcome as operational. Separately, a reserved test URL placed in the free-text case ID appeared verbatim in the report even with `--group-privacy omitted`. On the ordinary success path this marker did not appear in the terminal. The export also contains row identifiers and can associate duplicate groups with their labels. These are concrete boundaries for sharing reviewer-held data. [Run provenance](evaluation/scorer.py) · [Report builder](evaluation/report.py) · [Evaluation CLI](tools/evaluate.py)

**Own** empirical report/scorer, CLI and dedicated export tests. Coordinate metadata fields with I. Represent all-synthetic, all-operational and mixed inputs explicitly or reject mixes for the chosen evaluation mode. Describe snapshot origin independently of label custody. Provide a shareable aggregate report whose allowlisted fields include counts, denominators, uncertainty, policy and release identities. Keep detailed row diagnostics in a reviewer-controlled output. Apply the same privacy rule to errors, the CLI summary and saved JSON. Treat arbitrary IDs, filenames and free-text fields as possible locators.

**Acceptance.** Verify origin for each of the three input combinations. Send distinct harmless markers through identifiers and error metadata, including one duplicate and one rejected row. Check the public report and CLI outputs for all markers. Counts must reconcile with the private results, and no case-to-label mapping may survive in the public output. Preserve detailed synthetic fixtures for development.

#### K · Reproduction and release agent · P2 before handing evidence to judges

**Verified packaging gaps.** The fingerprint enumerates selected suffixes and omits the evaluation `.jsonl` manifests and both `cert_domains.txt` inputs. The release reproduction command invokes `.local/phase2/recovery_check.py`, which exists here but is under a Git-ignored directory. A new checkout containing all intended project sources would still lack that runner. The separately recorded dataset/report digests remain useful. The fingerprint alone cannot identify every input. [Fingerprint builder](tools/load_test.py) · [Release commands](RELEASE.md) · [Ignore rules](.gitignore)

**Own** the fingerprint specification, portable recovery runner, release commands and corresponding tooling tests. Move the sanitized recovery logic to a normal source location, take a fresh state/output directory as input, and keep generated evidence outside tracked source. Bind the permitted synthetic inputs to measurements using explicit dataset/feed hashes or a versioned fingerprint rule. Exclude private corpora and operational snapshots. Preserve the existing digest as a historical revision. Add a fresh-state empirical example that publishes the demo generation **and** the T2 generation into the same temporary store before evaluation.

**Acceptance.** In a temporary copy containing only the intended source and public fixtures, run the documented recovery and two-generation evaluation commands. Change one copied JSONL row and one copied feed text input separately. Each must change the appropriate evidence identity. Confirm that unrelated generated output does not affect it. After G–J settle, repeat the affected performance and release checks. Record the actual release revision when the operator creates it.

**Windows benchmark cleanup.** Also own the failed scale reproduction above. The cleanup loop calls `os.kill(pid, 0)` to test process existence. On Windows zero is the console Ctrl+C event value. Use OS process handles or subprocess wait/poll semantics appropriate to the spawned child, retaining the existing Unix behavior. Run the normal HTTP-enabled command from the documented Windows shell, verify that the caller survives and the owned listener exits, and record the exit code and all 14 checks. [Benchmark implementation](tools/bench_snapshot.py) · [Python process signal semantics](https://docs.python.org/3.11/library/os.html#os.kill)

#### L · Independent evaluator and buyer evidence owner · P1 for an award claim

**The decision that still needs proving:** can the service help an invoice reviewer stop an unsafe payment link while keeping routine supplier payments moving? The historical pair provides no improvement in final action for the swap and one extra review for the genuine invoice. The current baseline has no route to a Safe verdict for a benign miss. Report both the risk of a wrong release and the burden of abstention. Five synthetic dangerous matches cannot establish recall on unfamiliar links. [Quality work order](IMPLEMENTATION.md) · [Buyer research](RESEARCH.md)

**Begin label collection independently of G–K.** A reviewer retains the case-to-label mapping outside the repo. Predeclare the W05 200 benign / 200 dangerous / 50 ambiguous target, class-specific gates, time split, grouped sampling and paired comparator. Capture input evidence as of each decision. Include common processors, domain-sharing merchants, historical removals and novel dangerous cases. Record how the reviewer established the label independently of the feed. Freeze policy and evaluation code before revealing the blind results. If fewer admissible cases arrive, report the actual denominators and unresolved gates. Keep model fitting and threshold selection on the development and validation sets.

**Acceptance.** After I/J, produce shareable aggregate counts, class-wise coverage and uncertainty, paired differences against the comparator, and the workflow's actual final actions. Separate a provider-only projected HOLD from a buyer-issued HOLD. For W08 the authorized operator owns deployment and registration. A targeted request must identify this provider, an ordinary routed request must identify its actual server, and an independent buyer run needs its own attributable evidence. Capture an inconclusive outcome through the node and buyer. Use the enum candidate unless end-to-end evidence supports the Boolean projection. Record which of these milestones were reached before the deadline.

**Handoff order.** G and I can start immediately. H owns Compose and coordinates the fixture guard with G. J owns reporting and agrees on the admission interface with I. L can collect labels during engineering. K can build the portable runner now and freeze measurements after the code changes. The operator owns external actions. Each agent should hand back the failing case, changed files, actual command results and the evidence still missing.

---

## Historical review of 21 November 2026

The findings and assignments below describe the earlier checkout. Use the dated disposition and new assignments above for current work.

**21 November 2026 · decision: continue local trials with the enum Provider. Public registration and award-quality claims remain premature.** The agents implemented a useful, tested offline service. It can distinguish a confirmed feed hit from an uncertain link and reproduce what that means for an invoice reviewer. The two largest product gaps are an operational feed updater and evidence that the service makes better decisions on unfamiliar links. Several local verification tools also need corrections before their output can be shared with a partner.

## What was actually reviewed

The checkout had no Git commits. The application, tests and release documents were untracked; the IDE files were already staged. Another process updated the snapshot reader during this review. To give the findings a stable reference, I inspected a copy of 76 implementation, fixture, configuration and documentation files including the revised reader. The aggregate SHA-256 was **6cd83094f93a2da41bb93ebdbaec09a72c861fed1a05bdd73a6ff47d336ac172** (sorted repository-relative UTF-8 path, NUL, binary SHA-256 of each file). Local generated load reports are separate evidence and can change independently. Recheck a finding against current source before making a repair.

| Check | Result | What it establishes |
| --- | --- | --- |
| Project virtual environment, `python -m pytest -q` | 377 passed in the workspace; 377 passed in 63.70 s on the copied source. One upstream TestClient deprecation warning on each run. `pip check` passed. | Installed Windows environment and offline suite are internally consistent. A fresh Linux image and a public deployment still need their own checks. |
| Publish demo into a new temporary directory | Exit 0. Snapshot `snap-20261121T120000Z-01d6f6e9d9`, DB digest `43ec9193253bffe6eda931036cdaeb09ba0aafff05d274f49cef7c0b754ef3cc`. Both candidate YAML byte digests matched RELEASE.md. | Fixture ingestion and byte identity reproduced independently of the existing local state. |
| Run the actual replay CLI | Synthetic swapped link → **HOLD**. Genuine archived case → **REVIEW** instead of its recorded RELEASE. Historical swapped case → **REVIEW**, same final action as the archive. | The synthetic hit demonstrates integration. On the historical pair the current policy incurs an extra review for the legitimate invoice and adds no final-action improvement to the swapped one. |
| Policy-backed evaluation on `demo-policy.jsonl` | 19 admitted, 10 Malicious, 9 Unknown. On the six-case synthetic blind subset, one of two benign cases was held, zero of two dangerous cases passed and conclusive coverage was one of two in each labeled class. | Pipeline behavior and two real failure modes in the fixtures. Sample size, provenance and construction preclude a general quality estimate. |
| Existing local 600 s load report, inspected rather than independently rerun | 50 concurrent clients, 213,629 completions, 356.0/s, zero counted correctness failures, warm p95 **215.257 ms** against a 150 ms target, exit **3**. | Correctness under the recorded synthetic mix; missed latency target on that run. Reader optimization landed during the audit. This result must be tied to its original revision. |
| Independent synthetic reader microcheck after the cache change | 100,000 domain rows: first open 124.08 ms, median of eight subsequent opens 1.30 ms, median lookup 0.10 ms. Ten rows: 12.49 / 1.46 / 0.11 ms respectively. | Full verification moved off repeated opens in this sample. This single-process component measurement cannot predict routed or concurrent HTTP p95. |
| Other boundaries | No Docker executable on the review host. Node activation, paid requests, external deployment, independent consumption and genuine blind testing were outside this audit's evidence. | Distinguish missing evidence from a failed test. An internal receipt from a different miner cannot close W08. |

**Changes observed after the copy.** Another agent added `test_snapshot_validation_is_cached_until_identity_changes`; the updated `tests/test_store.py` passed all 20 tests in 3.97 s. RELEASE.md now records the pre-cache latency miss and lists the post-cache full run and recovery windows as pending. The retained pre-cache report is `.local/load-600s-before-cache.json`, SHA-256 `bc366137f5dab9b574f5988342c7db8015ef45c433d38702314376b04fdb108b`. F should finish the post-cache evidence rather than repeat the pre-cache documentation change.

## What the agents got right

| Work order | Evidence worth keeping | Remaining boundary |
| --- | --- | --- |
| W01 · foundation | [Package](pyproject.toml), [captured child schemas](fixtures/protocol) and [contract tests](tests/test_contract.py) separate process health from inference readiness and give the two child intents explicit native types. The package installs into a dedicated Python 3.11 environment. | The captured protocol contracts have dates. Recheck against the child, sandbox and actual node before publishing. |
| W02 · input | [URL parser](threat_provider/urls.py) uses Ada URL serialization for lookup and a bundled public/private suffix list with network fetch disabled. The test suite exercises scheme, host, IDN, path and tenant boundaries. | Carry those canonical keys and tenant groups into evaluation deduplication. An independently supplied group string is insufficient for blind evidence. |
| W03 · snapshots | [Store](threat_provider/store.py) stages SQLite files, verifies their content and publishes an atomic pointer. Current code caches generation validation, leases a read-only connection for a decision, and reevaluates freshness at decision time. [Feed adapters](threat_provider/feeds.py) have bounded reads, explicit endpoint matching and source-specific scope. | Fixture-only CLI, timestamp and provenance issues below. A cached generation is useful only while these invariants hold. |
| W04 · policy and HTTP | [Decision function](threat_provider/policy.py) preserves fresh adverse evidence even if another source is stale, deduplicates matching sources, and keeps an unconfirmed miss inconclusive. [Adapters](threat_provider/api.py) preserve native false and zero, sanitize validation errors and avoid visiting submitted URLs. | The baseline cannot issue Safe. Deploying the toy model to make the demo pass would invalidate the quality claim. |
| W05 · evaluation | [Split checks](evaluation/splits.py), [metrics](evaluation/metrics.py) and [scorer](evaluation/scorer.py) provide useful foundations: chronology and group checks, separate abstentions and paired comparisons using the same policy as serving. | Existing fixture and policy modes answer different questions. Real labels, observation-time evidence, fitting, calibration and an independent holdout remain open. |
| W06 · buyer and manifest | [Replay](tools/replay.py) preserves unrelated invoice findings and calls the production policy. [Verifier](tools/verify_manifest.py) checks actual field values and types, distinguishes missing/null/false, marks skipped model branches, and exercises the 503 case using a separate empty-state service. | Fix public report privacy and the verifier's incorrect endpoint selection before using either artifact for registration evidence. |
| W07 · operations | [Compose file](deploy/docker-compose.yml) separates a read-only service from a writer, binds loopback and drops capabilities. The [load driver](tools/load_test.py) separates expected 409/422 responses from failures and reports counts with durations. | Validate the built image and recovery windows. The first measured requests after warmup are labeled cold; that is an early-window measurement, not evidence of a cold process start. |
| W08 · release | [Release notes](RELEASE.md) distinguish a local manifest pass, an archived replay and an independent live use. The [enum manifest](miners/url-reputation/miner.yaml) explicitly labels its loopback candidate. | No deployable public candidate or evidence of an attributable mission-app request was verified. Several engineering fixes can proceed without a wallet. |

## Findings and fix assignments

One writer owns each listed file group. Each card below can be copied into an agent session together with [AGENTS.md](AGENTS.md). A finding marked **reproduced** was exercised during review. **Source inspection** identifies a concrete code path or missing capability. **Evidence gap** means an outcome still needs measurement. Priority P1 blocks the relevant release claim. P2 should close before routine operations or before enabling the affected optional feature.

### A · Feed operations agent — P1 · build the operational refresh path

**Source inspection.** [Sync CLI](tools/sync_feeds.py), `main`, requires `--fixture-dir` and calls only `sync_from_fixtures`. Compose launches that same command. Vendor configuration and downloader functions exist, but the shipped operator entry point cannot publish a fresh operational generation. A local demo can run indefinitely with a pinned clock while real intelligence ages out.

**Reproduced defect.** In [download_source](threat_provider/feeds.py), a response object with status 304 is processed correctly. Python's normal urllib opener instead signals 304 via `HTTPError`; the exception branch translates it to `http_status`. Injecting that documented exception shape with an existing ETag returned `http_status: unexpected HTTP status 304`. A healthy unchanged feed could therefore age out.

**Own** `tools/sync_feeds.py`, `threat_provider/feeds.py`, and new updater-specific tests. Coordinate store calls with B. Implement an explicit operational mode with per-source permissions, retrieval/check times, conditional GET, source-specific cadence and recovery after partial failure. Validate the actual vendor transport, MIME, allowed redirect destinations and compression before enabling a source. The adapter handles plain JSON/gzip; the research snapshot used bzip2. One successful public download does not grant recurring access. If only CERT can run, support that narrowed configuration and report the source coverage. Inspect the current batch-abort behavior for unsupported individual URLs and define measured rejection limits that preserve the last good generation on partial or corrupt downloads.

**Done when** a fake-vendor integration through the same CLI proves 200 → real urllib-style 304 → timeout → recovery → removal; 304 advances the check only for a previously verified corresponding source; failures preserve the previous check time. No demo data can enter an operational refresh. Document how to invoke the approved recurring job. Keep network tests opt-in and report actual operational access separately.

### B · Snapshot correctness agent — P1 · enforce time and provenance

**Reproduced.** [SourceRecord.status_at and _age_seconds](threat_provider/store.py) clamp negative age to zero. A demo generation checked at Nov 21 noon reported ready and classified its synthetic exact hit as Malicious at **Nov 20 noon**. That result uses evidence that did not yet exist.

**Reproduced.** Publish the normal synthetic generation, then call `publish_generation` for the same state directory with `synthetic=False` and failed updates for both sources at the fixture clock. The new snapshot reported **synthetic false** and still matched the synthetic checkout row. Carry-forward reuses prior records without a provenance boundary. The public updater does not yet offer this transition, which makes it especially important to close before A adds operational mode.

**Source inspection, P2.** The file-based writer lock removes an existing lock on age alone, and the prior writer unlinks the same pathname on exit. A long-running refresh can outlive its threshold. In addition, prior counts are read before publication locks are acquired, so slower, older fetches can race with newer updates. Replacement of a pointer is atomic but source-time order also needs a guarantee.

**Own** `threat_provider/store.py` and `tests/test_store.py`. Require decision evidence to exist by the decision time. Define explicit handling for future timestamps and exact TTL boundaries. Reject incompatible generation modes before any retain or 304. Keep per-source provenance, require an appropriate prior source for reuse, and ensure stale/out-of-order writers cannot reverse newer observations. Use process-safe lock ownership.

**Done when** tests cover an instant immediately before, exactly at and just after a check; expiry; a future generation; failed/304 mixed-mode transitions; two processes with a delayed writer; crash and restart. Verify the reader keeps one generation throughout a request. Preserve its new validation cache and repeat the scaled microcheck.

### C · Service and model agent — P1 for operating mode, P2 before model release

**Source inspection.** [App entry point](threat_provider/api.py) defaults to a demo path and accepts a pinned environment clock without checking whether the loaded snapshot or deployment is intended for demonstration. [Compose](deploy/docker-compose.yml) forwards that variable. The enum response carries no synthetic flag. A configuration slip could expose plausible fixture answers or indefinitely freeze operational freshness.

**Reproduced at the model interface.** [Policy model branch](threat_provider/policy.py) checks finiteness and numeric type but never checks the score interval. A test scorer returning **−0.1** with low/high thresholds 0.35/0.65 produced **Safe**. The bundled logistic scorer returns a sigmoid and the deployed baseline has no model. This is a contract defect at the optional adapter boundary, not a claim of incorrect current baseline positives.

**Own** `threat_provider/api.py`, `policy.py`, `model.py`, `tests/test_api.py` and `tests/test_policy.py`. Agree on mode metadata with B and the deploy setting with F. Keep explicit demo/replay operation. Operational startup/readiness and inference must both reject synthetic evidence and pinned clocks. Enforce a finite probability in [0,1]; invalid scores abstain. Before shipping any real model, load only an identified released artifact with frozen thresholds, feature ordering and validated scope; expose its identity to replay and evaluation. Verify a bounded request body at the selected ingress, since field-level URL limits are applied after body decoding.

**Done when** normal-production, demo and misconfigured startup tests prove consistent readiness and request behavior. Valid true/false and zero survive serialization. Invalid model output, missing artifact and unknown evidence never produce a favorable verdict. Confirm deployment and local replay agree for a released candidate.

### D · Integration and privacy agent — P1 · correct two false assurances

**Reproduced.** [Manifest verifier](tools/verify_manifest.py), `run_success_fixture` and `run_branch_fixture`, construct HTTP calls from fixture endpoint/method/body. In an isolated copy, changing just the enum manifest's `external_path` to an absent local route left the verifier reporting **baseline_pass, exit 0** against the integration test servers. The current candidate happens to use equal logical and external paths. A future manifest can point Telegraph at the wrong route while the check stays green. The protocol documents the distinction. [Official manifest reference](https://anjoman.ai/docs/miners/yaml-config)

**Reproduced.** [Replay record and printer](tools/replay.py) include the full serialized URL and optional comparison URL; free-text fields also flow through. Passing a reserved-domain fixture with a harmless query marker caused that marker to appear in `--json`. The CLI describes this output as sanitized. This matters as soon as a reviewer uses realistic inputs. The enum endpoint's intentional echo to its caller is a different contract from a persistent shareable replay record.

**Own** `tools/verify_manifest.py`, `tools/replay.py`, candidate manifests and `tests/test_integration.py`. Derive the outbound request from the manifest, and use the fixture for canonical input and expected output. Implement the supported subset of request mappings explicitly and fail verification for unsupported transforms. Keep test base overrides explicit. Make default evidence exports allowlist-based, using case IDs and reason codes. Exclude raw paths, queries, fragments, comparison URLs and arbitrary supplied notes from public reports. Preserve restricted local inputs separately for replay.

**Done when** a wrong external path fails, a deliberately different but correct one passes, and a wrong method or body mapping fails. A synthetic marker placed in main/comparison URLs and notes must be absent from human output, JSON, report files and error text. Confirm false, zero, missing and null still exercise distinct cases. The actual deployment must pass with its declared base before submitting.

### E · Evaluation and buyer evidence agent — P1 · measure decisions at the right time

**Source inspection.** [Policy scorer](evaluation/scorer.py), `run_policy`, evaluates every row against one current snapshot and one run-wide `as_of`. [Dataset loader](evaluation/dataset.py) records observation and label times but exact duplicate keys contain the supplied URL, label and observation time. [Split checks](evaluation/splits.py) rely on supplied group/campaign identifiers. A September observation can currently be scored against November evidence. Labels or noncanonical URLs can conceal duplicate cases. The present reports label this as synthetic regression, which is appropriate. It would give misleading generalization results if reused unchanged for blind historical scoring.

**Evidence gap.** The primary entry point serves the feed-only baseline; model tooling and a handwritten artifact demonstrate mechanics. No independent dataset, fitted candidate, validated favorable operating point or external consumption is established. The actual historical phishing fixture ended in REVIEW and the genuine case regressed to REVIEW. The current provider cannot claim to preserve legitimate releases.

**Own** `evaluation/`, `tools/evaluate.py`, evaluation fixtures and `tests/test_evaluation.py`. Preserve the fast oracle-based regression mode. Add a distinct empirical mode with a frozen decision instant per case, snapshot/policy identity covering that instant, and auditable label time. Select historical snapshots by identity, or run a prospective shadow study that freezes predictions first and obtains labels later. Derive canonical URL and tenant group with the serving parser. Detect conflicting labels and repeat campaigns across splits. Keep the blind labels with an independent reviewer, and separate the comparison baseline from the truth source.

**Done when** a future feed hit demonstrably cannot change an earlier prediction, aliases spanning train/blind are rejected or grouped, exclusions reconcile to original counts, and an all-abstaining classifier fails the coverage gate. Publish counts and uncertainty for each true class, fresh hits versus unseen threats, and matched buyer actions for genuine, swapped, unknown and delegated-processor cases. Measure the proposed 2% / 5% / 80% gates only on admissible evidence. If labels or model gains are unavailable, ship the scoped enum result and record the shortfall.

### F · Performance and release agent — P1 · bind evidence to an executable revision

**Artifact inspection.** The completed 600 s synthetic load result missed the target by about 65 ms while preserving expected decisions. The reviewed [README](README.md) marked local W07 evidence done while [RELEASE](RELEASE.md) still had pending full-run and recovery entries. During the audit a generation-validation cache landed. The cached open microcheck is encouraging; it does not replace the 50-client rerun. Compare before/after using content digests since the tree has no commit yet. Check for newer reports before scheduling another run.

**Own** `tools/load_test.py`, `deploy/`, `tests/test_load.py`, README and RELEASE. Coordinate production-mode interface with C. Record the miss as well as any subsequent improvement. Use a separate freshly started-process test for cold performance; keep the existing warmup and measured-window metrics clearly named. Include a realistic synthetic database size and measure refresh, removal, outage, restart and first request on a new generation. Report timestamps, revision/digest, row count, load parameters, hardware and service RSS. Reconcile all status tables with durable, sanitized evidence. Review included files before the operator creates a release revision; Git currently cannot reproduce the application from a clone.

**Done when** the release table links a reproducible before/after result and shows the actual outcome against p95 ≤150 ms; the safety and recovery windows have evidence; the container builds and passes smoke tests with the documented read-only volume and non-root user on a Docker-capable host. Clearly label any external gap. An approved operator can then validate public HTTPS, register the single selected child, and collect a canonical targeted receipt plus an ordinary routed response attributed to its actual server. An independent buyer rerun remains a separate milestone.

## Repair sequence and review commands

1. **Start A, B, D and E independently.** A can exercise vendor responses with a fake opener while B owns publication. D's two fixes need no external access. E can define prospective collection and audit labels immediately.
2. **Start C with B's mode interface.** B owns the store and its concurrency tests. C owns policy and HTTP behavior. F owns deployment config and recording conventions. Avoid simultaneous edits to the same tests.
3. **F retests once the implementation is frozen.** Record an updated source fingerprint or commit when available, retain the earlier performance result, and rerun the full offline suite. The operator-dependent actions are the final release step.
4. **Each assignee returns** the changed files, the regression that failed before the change, actual passing checks, evidence mode, remaining risks and the next owner. Keep fixture success, blind quality, routed use and independent adoption as four separate claims.

Useful PowerShell checks from the repository root:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m pip check
git diff --check
git diff --cached --check
git status --short --branch
```

For a clean offline replay, publish to a fresh temporary directory, then use that same directory for replay and policy evaluation. These commands make no paid request.

```powershell
$reviewState = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/feeds/demo --state-dir $reviewState
.\.venv\Scripts\python.exe -m tools.replay --case fixtures/workflows/historical-swapped.json --state-dir $reviewState
.\.venv\Scripts\python.exe -m tools.evaluate --scorer policy --manifest fixtures/evaluation/demo-policy.jsonl --state-dir $reviewState --report (Join-Path $reviewState 'evaluation.json')
```
