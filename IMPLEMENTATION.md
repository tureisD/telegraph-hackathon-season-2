# Implementation guide for the Telegraph URL reputation Provider

A coding agent can implement this project one work order at a time. The deliverable is a callable Provider, a repeatable decision test for an invoice-review app, and evidence that connects a real Telegraph request to the miner that served it. [RESEARCH.md](RESEARCH.md) contains the buyer evidence, competitor survey, source terms, targets and submission calendar. [AGENTS.md](AGENTS.md) defines how agents share the checkout.

**Starting state, 21 November 2026.** The repository contains planning documents and IntelliJ project metadata. Every work order below starts pending. The paths, commands and examples under a work order describe its required end state. Run its verification commands after creating its deliverables. Recorded Supplier Mind requests belong to other Providers.

## Build sequence

| Order | Assignment | Depends on | The next agent receives |
| --- | --- | --- | --- |
| W01 | Foundation and offline protocol fixtures | None | Installable Python environment, health route, captured child schemas |
| W02 | URL input and matching keys | W01 | One parser shared by ingestion, replay and inference |
| W03 | Feed ingestion and snapshot publication | W02 | A small synthetic generation, indexed reader and refresh CLI |
| W04 | Decision policy and HTTP adapters | W03 | One service with two tested projections and explicit abstention |
| W05 | Independent labels, model comparison and blind evaluation | W04 for scoring; label collection can begin on day one | Frozen baseline, candidate and release decision |
| W06 | Buyer replay and manifest verification | W04 | One-command offline reproduction and a locally verified manifest candidate |
| W07 | Load, failure recovery and deployment | W04 and W06 | Accessible staging service, restart evidence and latency report |
| W08 | Activation, partner trial and submission | W05–W07 and operator access | Real receipts, independent rerun or documented coverage, submission packet |

Start W06 as soon as W04 works. A second live intent, speculative feed, dashboard, scanner that visits submitted URLs, TLS miner and IP miner are outside the first release. If time runs short, keep the enum adapter, offline replay, honest blind results and one working registration. Drop model complexity and the second workflow before cutting evidence.

## Contracts used by all work orders

### Local HTTP surface

Use one FastAPI app. The following routes and HTTP status choices are our implementation decisions. Telegraph compatibility must be verified in W06 and W08. Public endpoint bodies use JSON. Avoid raw request body logging and URL query parameters in the route itself.

| Route | Request | Successful response | Failure behavior |
| --- | --- | --- | --- |
| `GET /healthz` | None | 200 with `{"status":"ok"}` when the process can answer | Liveness stays independent of feed freshness. |
| `GET /readyz` | None | 200 when policy and usable snapshot are loaded | 503 on missing or invalid generation or no usable required sources. Report source age and degraded status without URLs. |
| `POST /v1/url-verdict` | `{"url":"https://merchant.test/pay"}` | 200 with exactly `{"safe":true}` or `{"safe":false}` when conclusive | Trial contract: 422 for malformed or unsupported input, 409 for valid but inconclusive assessment, 503 for unavailable evidence infrastructure. Return an error object with a reason code and no fabricated Boolean. |
| `POST /v1/url-reputation` | Same input | 200 with `url`, `verdict`, `detections` and `summary`. Use `Safe`, `Suspicious`, `Malicious` or `Unknown` exactly. | 422 for invalid input. For a loaded generation with insufficient evidence use `Unknown`. With no readable generation return 503. |

Example of a **synthetic** enum response:

```json
{"url":"https://merchant.test/pay","verdict":"Unknown","detections":0,"summary":"No fresh match and insufficient evidence for a conclusive verdict."}
```

The wire response is intentionally smaller than the internal decision record. An internal decision contains the verdict, sorted reason codes, distinct fresh matching source IDs, matched scope, source check times, snapshot ID, policy ID, optional model ID and the evaluation instant in UTC. `detections` counts the distinct fresh matching sources even when multiple rows or heuristics fired. The enum schema caps it at 1,000. Expose internal metadata through local replay; do not assume the node preserves extra fields. Keep the request URL in memory for lookup and for the caller’s enum result. Never persist a secret-bearing invoice URL for an example.

### Decision procedure

Take one immutable snapshot, one immutable policy and one injected UTC clock value per decision. Use this order, including if several signals apply.

1. Reject an invalid or unsupported request before classification. Signal infrastructure failure when no verified snapshot can be opened.
2. A fresh, scope-correct, verified abuse match yields `Malicious` with its source and scope. An exact URL match applies to that URL. A CERT domain covers itself and descendants on a label boundary. It does not cover a parent, sibling or string suffix without a dot boundary.
3. Expired sources contribute zero matches. If any source required for issuing a favorable decision is stale or absent, return `Unknown` on a miss. Preserve a fresh adverse hit from another source. Use server-confirmed unchanged checks to refresh last-checked time; failed downloads never advance freshness.
4. With fresh required sources and no match, the baseline returns `Unknown`. A released model may produce `Safe` below its frozen low threshold, `Suspicious` at or above its frozen high threshold, and `Unknown` between them. Inputs outside validated scope always abstain on a miss. At the low threshold itself abstain. Enforce `0 ≤ low < high ≤ 1`. Strong model suspicion alone does not assert confirmed abuse.
5. Map `Safe` to `true`, `Malicious` to `false`, and both `Unknown` and `Suspicious` to an inconclusive Boolean response. The consumer can send both enum states to review. Supplier identity, delegated processor approval and permission to pay are buyer-side checks. A favorable URL verdict alone never authorizes funds movement.

**Important baseline consequence.** The feed-only baseline has no rule that emits `Safe`. Test the true-wire path by injecting a test-only decision into the adapter. Until held-out results support a favorable policy, report the missing benign coverage and prioritize the enum workflow. Never add an exception for a demo hostname, a judge fixture, or a popular domain to make the Boolean demo green.

## W01 Foundation and protocol fixtures

**Owner:** foundation agent. Create `pyproject.toml`, `threat_provider/__init__.py`, `threat_provider/api.py`, `tests/test_contract.py`, `fixtures/protocol/` and a minimal `.gitignore` for generated outputs. Use the installed Python 3.11 baseline, FastAPI, Uvicorn, pytest and an HTTPX test client. Install the local package in editable mode. Pin the versions actually tested in a reproducible dependency file and document how to install it. Keep training dependencies optional. Keep the existing IDE files intact.

1. Inspect the current branch and files. Implement `create_app(...)` with injected dependencies and expose `app` as the Uvicorn entry point. W01 only needs health and the empty-store readiness case.
2. Read the child schemas from the two public GET endpoints below. Commit a small projection with request params, response fields, format versions, serving intent, lifecycle, retrieval time and source URL. Limit the capture to public contract metadata. If offline, use the dated shapes in this guide as **provisional** fixtures and record that a live comparison is pending. Include a test that changing the required key, Boolean type or enum spelling fails verification.
3. Exclude `.venv/`, caches, local snapshots, keys and operational evidence from version control. Keep intentional synthetic fixtures under `fixtures/`. All default tests must work without a wallet, live feeds or network access.

[Boolean schema](https://devnode.telegraphprotocol.com/engine/v1/intents/URL_SCAN_VERDICT) · [Enum schema](https://devnode.telegraphprotocol.com/engine/v1/intents/URL_SAFE_GENERAL)

From the repository root in PowerShell, after writing the package and declaring its `dev` extra:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest -q tests/test_contract.py
.\.venv\Scripts\python.exe -m uvicorn threat_provider.api:app --host 127.0.0.1 --port 8000
```

In a second terminal, `Invoke-RestMethod http://127.0.0.1:8000/healthz` must return status `ok`. A fresh checkout must report not-ready for inference until a snapshot exists. For commands below, `python` means the same virtual-environment interpreter. On Linux use `.venv/bin/python`.

## W02 URL parsing and matching keys

**Owner:** input agent. Create `threat_provider/urls.py` and `tests/test_urls.py`. Use one WHATWG-compatible parser, such as Python’s `ada_url.parse_url`. Construct a typed parsed value with normalized ASCII hostname and an exact URL key. Require a string, absolute HTTP(S), a hostname, and a bounded size. For the local service use a configurable 4,096-byte UTF-8 limit. Validate the actual protocol path’s size constraints separately and reject oversize values without truncation. Reject credentials, control characters, bare hosts, surrounding whitespace and ambiguous backslash inputs. Support IDNs and ordinary HTTP. Treat IP literals as outside model scope on misses. Request parsing does no DNS, network access or source refresh. [Parser interface](https://pypi.org/project/ada-url/) · [URL Standard](https://url.spec.whatwg.org/)

Use the parser’s serialized URL for exact matching on both feed and request. Preserve path case, duplicate query keys, their order and encoding distinctions the parser preserves. Keep fragments for exact URL matching unless a particular source explicitly specifies a different scope. For domain matching only, strip a terminal DNS root dot and compare the parsed hostname’s labels. Keep the private section of the pinned Public Suffix List for tenant grouping. Do not broaden a confirmed path-level entry to a host-level accusation. Keep normalization, source-specific scope and model feature extraction distinct.

**Acceptance.** Test exact path and sibling path, parent and subdomain, suffix without label boundary, legitimate IDN, duplicate query parameters in opposite orders, unsupported scheme, embedded credentials, bare host and a byte-length boundary. Use reserved `.test` domains. Add fixtures for two tenants on one private suffix. Verify results in memory with `python -m pytest -q tests/test_urls.py`.

## W03 Source adapters and immutable snapshots

**Owner:** data agent. Create `threat_provider/feeds.py`, `threat_provider/store.py`, `tools/sync_feeds.py`, `fixtures/feeds/demo/` and `tests/test_store.py`. Package `tools` so documented `python -m tools.…` commands work from the root. Add more modules only if this materially improves clarity.

| Source | Match scope | Refresh and freshness policy |
| --- | --- | --- |
| CERT Polska active domains | Listed hostname or child label | Check every 5 min. Initial stale limit 30 min. A successful replacement removes entries absent from the new list. |
| PhishTank verified online | Exact URL key | Check hourly under permitted automated access. Initial stale limit 3 h. Read only verified, online records and deduplicate by matching key. A one-time successful public download establishes feasibility only. |
| Demo adapter | Synthetic local files | Use a fixed reference instant and synthetic source metadata. Expose synthetic mode in every report. Keep demo generations out of production configuration. |

[Source policy and deletion semantics](https://cert.pl/en/warning-list/) · [PhishTank automation instructions](https://phishtank.org/developer_info.php) · [PhishTank terms](https://phishtank.org/terms.php)

1. Use downloader functions that accept only configured vendor endpoints. Use bounded timeouts, compressed and decompressed size limits and conditional requests where supported. Separate retrieval, parsing, validation and publication. Reject corrupt, unexpectedly empty or incomplete downloads. Measure normal sizes before configuring anomaly thresholds. A parsing exception must leave the published generation intact.
2. In SQLite, store indexed domain and URL keys with source ID, source timestamps and scope. Use uniqueness across source plus key. Keep per-source fetch/check time, last successful result, raw content digest, count and generation metadata. Separate a newly confirmed unchanged source from an old copy retained after an error. Carry that old copy’s original freshness forward.
3. Serialize writers. Build the DB in a unique staging file on the same filesystem. Commit, integrity-check and close it before hashing final bytes. Use a unique immutable filename and atomically replace a small `current.json` pointer only after verifying the referenced DB. Publish immutable per-generation metadata with its checksum and the applicable time fields. On startup validate the pointer and the digest. Preserve a last-known-good generation. On Windows, never replace an open SQLite file. Open per-request or leased read-only connections to the pinned generation. Keep old generations until no readers need them. Repeat sync must be safe after interruption.
4. For v1 omit the response cache unless load measurements justify it. If introduced, key by normalized input, snapshot and policy/model version, and expire at the earliest source freshness boundary. The same database can become stale while a process stays up.
5. Implement offline setup as `python -m tools.sync_feeds --fixture-dir fixtures/feeds/demo --state-dir .local/demo`. Write synthetic timestamps explicitly and report the fixture clock to use for replay. Keep operational state separate from the repository fixtures.

**Acceptance.** Tests simulate removal, 304 unchanged, corrupt compression, partial failure, stale miss, stale hit, two refresh attempts and a reader spanning publication. Verify concurrent requests observe either the old or new generation in full. Use temporary directories and injected time. Run `python -m pytest -q tests/test_store.py`. In the handoff state which sources have actual permission and connectivity for recurring refresh.

## W04 Decision policy and HTTP service

**Owner:** service agent. Create `threat_provider/policy.py`, extend `threat_provider/api.py`, and add `tests/test_policy.py` and `tests/test_api.py`. Implement a pure decision function consuming parsed input, pinned evidence, policy and clock. HTTP adapters only validate input, call the function and project fields. Build the baseline first. Add an injectable model interface only when needed to test the policy branch or deliver W05.

Use small JSON request bodies and strict Pydantic types. Return sanitized errors by overriding framework defaults that echo input values. Neither access logs, traces nor error detail may expose input URLs, query strings or credentials. Keep metrics low-cardinality: route, verdict, reason category and source status are sufficient. Prefer constant, readable summary templates based on actual evidence. A summary may state that evidence is insufficient. Do not infer site ownership, actual theft or exact loss.

| Synthetic case | Enum result | Boolean projection |
| --- | --- | --- |
| Fresh PhishTank row for `https://checkout.test/a` | `Malicious`, detections 1 | 200 and `false` |
| Same host, different path, fresh sources, baseline only | `Unknown`, detections 0 | 409 |
| Both sources independently flag the submitted URL at their respective scopes | `Malicious`, detections 2 | 200 and `false` |
| Fresh sources, validated in-scope favorable decision injected for adapter test | `Safe`, detections 0 | 200 and `true` |
| Expired required source, no fresh hit | `Unknown`, detections 0 | 409 |
| No readable generation | 503 | 503 |

**Acceptance.** FastAPI TestClient checks actual JSON Boolean types, enum case, integer zero, malformed input, both successful Boolean results, inconclusive cases and sanitized error bodies. Disable outbound networking in request-path tests. Run `python -m pytest -q tests/test_policy.py tests/test_api.py`. Commit no production policy exception for tests.

## W05 Quality evaluation and optional model

**Owner:** evaluation agent. Create `evaluation/` for the dataset manifest, metric definitions, splits and report. Add `tools/evaluate.py` and `tests/test_evaluation.py`. Keep training, threshold selection and blind scoring separate. The engineering agent can exercise the pipeline on synthetic data before independent labels arrive. Name such output a fixture test.

1. For each admissible item record case ID, label (dangerous, benign, ambiguous), observation time, label time, provenance, reviewer and campaign/group. Keep private URLs outside Git. Include baseline-covered and novel threats, multilingual merchants, shared-host siblings, legitimate delegated processors and hard benign cases. An operational feed must not be the only source of the reference label. Compute features as of the decision instant to avoid seeing the future.
2. Deduplicate before splitting. Use chronological train, calibration/validation and blind test periods with disjoint campaigns and registrable domains or private-suffix tenant groups. Group related paths and near duplicates. Fit feature transformations only on training data. Keep any merchant dictionaries fixed before the split. Have a separate reviewer retain blind labels. Report counts lost to exclusions.
3. Train a small regularized logistic model only with suitable training data. Begin with deterministic URL length, label lengths, script/category features, brand confusability and shared-host indicators as candidate features. Select thresholds on held-out validation data using the buyer error budget. Save a typed feature order, coefficients, intercept, transforms, cutoffs and checksums as a versioned artifact. Load trusted local data with schema/finite-value checks. Missing, corrupt or mismatched artifacts disable model decisions. Compare the same frozen cases with the model disabled.
4. Target a blind set of 200 benign, 200 dangerous and 50 ambiguous examples. A false hold is a benign case mapped to HOLD. A dangerous pass is a dangerous case mapped to RELEASE. Report review rate and conclusive coverage per true class. At the Provider level measure the projected website action independently of other app checks; at the workflow level report actual final actions separately. Use original class counts as denominators. Publish counts, paired differences, abstentions, error examples and intervals grouped by domain/campaign. Test metrics with a hand-computed toy confusion matrix.
5. Proposed point-estimate gates: false holds ≤2%, dangerous passes ≤5%, conclusive coverage ≥80% in **each** labeled class. At 200 per class this permits at most 4 benign holds, 10 dangerous passes, and requires at least 160 conclusive cases per class. Include uncertainty even when point estimates pass. Evaluate ambiguous cases separately. A feed-only all-unknown-on-miss policy can have few dangerous passes and still fail coverage. For probabilities, report calibration under the sampled prevalence. If blind results miss, record that run, revise on development data, then obtain a fresh holdout.
6. Implement `python -m tools.evaluate --manifest fixtures/evaluation/toy.jsonl --state-dir .local/demo --report .local/toy-report.json`. The toy manifest pins clock and snapshot provenance. Define a separate command using the **actual** restricted manifest for blind evaluation. Publish counts and hash without publishing restricted rows. A competitive claim needs blind results and a comparison against a real alternative.

**Acceptance.** Run `python -m pytest -q tests/test_evaluation.py` and the toy command. Confirm train/test leakage is detected, ambiguous cases stay separate, and the report identifies synthetic versus independently evaluated data. Record whether any real quality gates passed, failed or remain unmeasured.

## W06 Buyer replay and miner manifest

**Owner:** integration agent. Create `tools/replay.py`, `tools/verify_manifest.py`, `miners/url-reputation/`, `fixtures/workflows/` and `tests/test_integration.py`. Use the same policy and API serialization as production. Pin the upstream Supplier Mind revision linked in RESEARCH.md. Use a minimal attributed reconstruction of its decision semantics for offline tests. Preserve the difference between archived data, a local counterfactual and a new live call.

**Buyer replay.** Accept `--case` and `--state-dir`; get fixed `as_of` and expected snapshot identity from the fixture. Package a safe synthetic `fixtures/workflows/swapped.json` with a matching exact URL in the demo generation. Implement `python -m tools.replay --case fixtures/workflows/swapped.json --state-dir .local/demo`. Print case ID, actual source/scope, policy/snapshot IDs, website finding, final action and evidence mode. Under the buyer rule any fail leads to HOLD, any unanswered or review leads to REVIEW, otherwise RELEASE. Rerun the genuine, swapped, third-party processor, same-host sibling and unknown cases. Compare bad-site and legitimate-payment outcomes against the archived findings with all non-website evidence fixed. If the actual detector abstains on the historical phishing test, report that observed abstention. Do not substitute the synthetic demo as the historical case.

**Manifest.** Build a single public deployable manifest for the selected canonical child, with its actual upstream HTTPS URL and discovered unique slug and ID. Keep an offline candidate clearly labeled until live details are known. Set HTTP POST, JSON body, required `url` string, endpoint intent and top-level supported intent consistently. Verify names and current schema against the dated capture. Example mapping fragment for a conclusive Boolean response:

```yaml
intent_mapping:
  URL_SCAN_VERDICT:
    endpoint: /v1/url-verdict
    input:
      url: {from: url}
    output:
      safe: {path: safe}
```

For the enum variant use `/v1/url-reputation` and map each captured response field from its actual path. Check that the output paths resolve **and** that types, enums and expected values match for all successful fixtures. A false Boolean or zero count is a legitimate value. Keep missing, null and type mismatch distinct. Exercise the declared request method and body against the server. Test invalid and inconclusive paths for their expected status and absence of a favorable verdict. A local pass proves the local mapping only. [Manifest reference](https://anjoman.ai/docs/miners/yaml-config)

**Acceptance.** Run `python -m pytest -q tests/test_integration.py`. With staging or local Uvicorn running, use `python -m tools.verify_manifest --manifest miners/url-reputation/miner.yaml --base-url http://127.0.0.1:8000`. The explicit local base override is a test facility; verify the pinned public base unchanged before registration. Save sanitized verification results and the exact YAML byte digest. If a public base, unique ID, or live node mapping is unresolved, label that artifact a local candidate. Demonstrate local enum flow even if the Boolean probe is pending.

## W07 Serving tests and deployment

**Owner:** operations agent. Add `tools/load_test.py`, a minimal deployment configuration suitable for the chosen host, and startup/rollback instructions in the project README. Bootstrap from a validated operational snapshot before enabling readiness. The HTTP service account reads the store; the updater alone writes it. The request service needs no target-host network access. Terminate TLS on the public endpoint. Load health plus a direct inference request after a clean restart. Keep a versioned prior app, policy and known-good snapshot for rollback.

Implement a local-only load driver. Default to loopback, a fixed mix of fresh hits, unique misses, repeated inputs and invalid cases, with expected outcomes per fixture. Count planned 409/422 separately from service failures. Run `python -m tools.load_test --base-url http://127.0.0.1:8000 --concurrency 50 --seconds 600`. Report throughput, latency p50/p95/p99 for warm and cold samples, number completed, wrong decisions, 5xx, timeouts, review rate, peak RSS, host spec and tool versions. Exercise expired data, failed refresh and restart in separately marked windows. Measure recovery time. Local p95 ≤150 ms and zero malformed successes are proposed targets. Measure Telegraph round-trip latency independently.

**Acceptance.** Record results from the real run. Demonstrate that refresh failure serves a consistent snapshot and that expiry changes the decision at the correct time, even under cache hits. Verify removal appears after publication. Test that proxy/application logs omit the secret marker used in a synthetic input. An external deployment or billable service requires operator access for that action. Continue local testing meanwhile.

## W08 Activation and submission

**Owner:** release agent and operator. Collect dated external evidence. Sensitive records stay in restricted storage. A live action that needs a wallet, budget, public post or partner contact uses the operator's authorized account and scope.

1. Recheck current child intent, watched Diamond, chain ID, minimum floor and bond against current official sources. Watch for drift between old examples and the current deployment. Test the candidate in the official sandbox. Simulate the call before spending. Hash the exact hosted YAML bytes using `Get-FileHash -Algorithm SHA256 -LiteralPath miners/url-reputation/miner.yaml` and use the protocol’s required hash representation. Record CID, digest and code revision together. The registration interface can pin the actual YAML. [Registration](https://anjoman.ai/docs/miners/miner-registration) · [Current deployment](https://anjoman.ai/docs/protocol/addresses-and-params)
2. Check registration receipt and node activation. For a rejection, read its specific reason and follow the supported update path. Use a canonical targeted ask and then an ordinary routed ask. Only send public-safe fixtures. Preserve result shape, field status, actual serving miner ID, signal hash, registration ID, per-call receipt hash, cost, network, UTC timestamp and buyer action. A router fallback is credited to the miner that actually answered. A transaction hash alone can cover multiple calls. [Ask semantics](https://anjoman.ai/docs/using/engine-ask) · [Receipt fields](https://anjoman.ai/docs/using/x402-inference)
3. Test the Boolean uncertainty branch end-to-end with an eligible sandbox or authorized staged activation. Record node response, any fallback and buyer action. The pass condition for an unresolved URL is review or explicit attributable fallback with its own evidence and consumer handling. If the buyer releases an unresolved link or the transport silently invents a Boolean, withhold that integration and verify the enum route. For the enum consumer map Safe → pass, Malicious → fail, Suspicious/Unknown → review, and missing/error → unanswered. Keep independently checked merchant identity in the consumer.
4. Ask an independent registered app team to run a new safe fixture using its real workflow when outreach is authorized. Record what they did, the actual receipt and resulting action. If unavailable, submit a reviewer-runnable mission test with candid attribution. Report offline replay, your live test and external usage in separate rows.
5. Provide an offline quickstart, live quickstart with cost, sanitized fixture, error-case walkthrough, release revision, evaluation and load reports, and a 2–5 minute demo. Include limitations, independent usage where earned and links to three meaningful technical updates on separate dates. Follow the registration, bounties-repo star, submission fields and deadline in RESEARCH.md. Complete final submission through the official H2 site by 1 December 2026, 23:59 UTC. [Official competition rules](https://hackathon.telegraphprotocol.com/rules)

**Acceptance.** A reviewer can run the offline example from a fresh checkout, explain a correct decision and a miss, then identify which Provider served a real request and what the buyer did. Keep score predictions, live ranking and judging results distinct.

## First agent assignment

Start with W01 only. Read the contracts above, inspect the existing files, implement install/health/readiness and the two small child schema fixtures, and run the W01 tests. In your handoff give the exact install and test commands, files changed, real results and the next ready order. W02 can then begin from the committed or shared W01 tree.
