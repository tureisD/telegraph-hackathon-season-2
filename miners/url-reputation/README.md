# URL reputation miner manifest - offline candidate

`miner.yaml` is an **offline candidate** for the canonical enum child
`URL_SAFE_GENERAL`. It is not registered, not deployed and not node-reachable
as written. `miner.boolean-candidate.yaml` is a secondary research artifact for
`URL_SCAN_VERDICT`; the enum manifest is the primary W06 deliverable.

## Candidate identity

| Field | Primary `miner.yaml` | Secondary `miner.boolean-candidate.yaml` |
| --- | --- | --- |
| Intent | `URL_SAFE_GENERAL` | `URL_SCAN_VERDICT` |
| Endpoint | `POST /v1/url-reputation` | `POST /v1/url-verdict` |
| `id` | `7310061` | `7310062` |
| `slug` | `telegraph-url-reputation-provider` | `telegraph-url-reputation-boolean-candidate` |
| Base URL | `http://127.0.0.1:8000` | `http://127.0.0.1:8000` |

### id and slug check

On **2026-11-21T18:27+01:00 (17:27 UTC)** a read-only, unauthenticated
`GET https://devnode.telegraphprotocol.com/api/miners` returned **2,188**
entries. Filtering that snapshot for the four candidate values above found
**zero** matches. The manifest reference's uniqueness rule is therefore
satisfied for this snapshot:

```powershell
$miners = Invoke-RestMethod -Uri 'https://devnode.telegraphprotocol.com/api/miners'
$miners | Where-Object {
  $_.id -eq 7310061 -or
  $_.slug -eq 'telegraph-url-reputation-provider' -or
  $_.id -eq 7310062 -or
  $_.slug -eq 'telegraph-url-reputation-boolean-candidate'
} | Select-Object id, slug
```

Uniqueness is a dated observation, not a reservation. Recheck immediately
before any registration. The candidate artifacts are not registered and do not
hold the ids or slugs.

## Base URL is unresolved

Both manifests use `http://127.0.0.1:8000` so local Uvicorn work can be
described in the same format. **A Telegraph node cannot reach a loopback
base.** The verifier marks this base as `loopback: true`,
`node_reachable: false` and `public_base_verified: false`. A public HTTPS base
must replace it before registration; until then this is an offline candidate
only.

## Contract

The enum endpoint accepts a small JSON body with a required `url` string and
returns exactly `url`, `verdict`, `detections` and `summary`. `verdict` is one
of `Safe`, `Suspicious`, `Malicious` or `Unknown`; `detections` counts distinct
fresh matching sources and may be `0`. The Provider never visits the submitted
URL.

The local service accepts at most **4,096 UTF-8 bytes** for `url`. The on-chain
`URL_SAFE_GENERAL` request contract caps `url` at **256 bytes**, so a manifest
description that mentions only the local limit would be inaccurate. The
Boolean secondary candidate uses the same local limit; the
`URL_SCAN_VERDICT` HTTP request schema does not declare a separate cap.

Expected failure behavior: `422` for malformed or unsupported input, `503`
when no readable evidence generation exists, and `409` on the Boolean route
for valid but inconclusive input. A failure response must not carry a
fabricated verdict or Boolean. `Unknown` on the enum route is a successful
`200` response, not a failure.

## Verify the exact YAML bytes

Registration hashes the raw YAML bytes. Recompute after any edit:

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath miners\url-reputation\miner.yaml
Get-FileHash -Algorithm SHA256 -LiteralPath miners\url-reputation\miner.boolean-candidate.yaml
```

The verifier prints the same lowercase SHA-256 under `manifest_sha256` and
records it in its JSON result. The digests observed on 2026-11-21 were:

```text
primary  4a76c8a5b24a7b3ccaaab484b688a5fd41cb3145bc291f9cd91792bfa12ffb81
Boolean  db28a852a1084ad3af45d550957d3f07712be09fbc3306ec40b4e85edd6bd477
```

The card D verifier and replay repair did not edit either YAML file, so these
byte digests are unchanged. Recompute them again before any registration.

## Verify against a local base

The W04 classification routes are implemented. Start the synthetic demo
service in explicit `demo` mode with its fixture clock pinned so the generation
stays fresh during the run. Production is the default mode and rejects
synthetic evidence and pinned clocks; these settings are for local review only:

```powershell
$env:THREAT_PROVIDER_MODE = "demo"
$env:THREAT_PROVIDER_STATE_DIR = ".local\demo"
$env:THREAT_PROVIDER_AS_OF = "2026-11-21T12:00:00Z"
.\.venv\Scripts\python.exe -m uvicorn threat_provider.api:app `
  --host 127.0.0.1 --port 18012
```

The `503` branch must come from a **separate** service with no readable
generation. Create an empty state directory that has no `current.json` and
start it on port 18013 in the same explicit demo mode:

```powershell
New-Item -ItemType Directory -Force .local\empty
Remove-Item -Force -ErrorAction SilentlyContinue .local\empty\current.json
$env:THREAT_PROVIDER_MODE = "demo"
$env:THREAT_PROVIDER_STATE_DIR = ".local\empty"
$env:THREAT_PROVIDER_AS_OF = "2026-11-21T12:00:00Z"
.\.venv\Scripts\python.exe -m uvicorn threat_provider.api:app `
  --host 127.0.0.1 --port 18013
```

In a third terminal run the verifier. `--base-url` and
`--no-evidence-base-url` are explicitly **local test facilities**; they do not
verify the declared public base. The verifier never fabricates a 503 by
changing policy or state on the main base:

```powershell
.\.venv\Scripts\python.exe -m tools.verify_manifest `
  --manifest miners\url-reputation\miner.yaml `
  --base-url http://127.0.0.1:18012 `
  --no-evidence-base-url http://127.0.0.1:18013 `
  --out .local\verify-real-enum.json

.\.venv\Scripts\python.exe -m tools.verify_manifest `
  --manifest miners\url-reputation\miner.boolean-candidate.yaml `
  --base-url http://127.0.0.1:18012 `
  --no-evidence-base-url http://127.0.0.1:18013 `
  --out .local\verify-real-boolean.json
```

The verifier validates the closed schema and derives each outbound call from
the manifest, not from the fixture: it calls the endpoint's declared
`external_path` (the logical `path` stays referenced by `intent_mapping`), uses
the endpoint's declared `method`, and builds the body from
`intent_mapping.<INTENT>.input` using the fixture's canonical input. The fixture
supplies only that canonical input and the expected output. `--base-url`
replaces the base host, never the declared path or method. If the declared
`external_path` returns 404 while the logical `path` is served, the check fails
as `external_path_not_served`; if neither route is served, the run is
incomplete, never a pass.

The supported input subset is a direct copy (`url: {from: url}`) and a constant
(`from: const` with `value`). A time source, `vars`, multiple sources, a `how`
hint or another transform fails verification with the stable
`unsupported_mapping` error; it is never skipped to a pass. Output `formula`,
`unit` conversion and `reduce` are also rejected because the verifier compares
resolved values and cannot compute them. The mapped body must satisfy the
endpoint `params` required list, and the referenced endpoint must be declared.
Every `intent_mapping` output path is then resolved and checked for the captured
type, enum, range and expected value.

Profile and exit semantics (`--help` repeats them):

- The default **baseline** profile does not send fixtures marked
  `requires: model_injection`. It reports them `not_exercised`
  (`model_not_injected`), counts them under `model_skipped`, and never counts
  them as passes. If every executed check and branch passes, the summary status
  is `baseline_pass` and the exit code is `0`.
- `--include-model-only` selects the **full** profile. It sends those fixtures
  and requires them to pass; a full run that passes has status `pass`.
- The `503` branch is sent only to `--no-evidence-base-url`. Without it the
  branch is `not_exercised` and the run is incomplete.
- Exit `0` = pass or baseline_pass; `1` = failed check or invalid input;
  `2` = incomplete (connection error, absent route, missing fixture or an
  unexercised branch). A missing route or branch is never reported as a pass.

### Observed local result, 2026-11-21

After the card D repair, both verifier commands were rerun against the real
local service in explicit `THREAT_PROVIDER_MODE=demo` on ports 18012/18013,
with separate temporary state directories and the empty no-evidence server.
Both exited `0` with summary status `baseline_pass`. Every executed check
reported the declared outbound route and method
(`external_path=/v1/url-reputation`, `method=POST`; Boolean:
`external_path=/v1/url-verdict`, `method=POST`). The `--out` paths in the
commands above are local suggestions; `.local/` is ignored by Git. This remains
a loopback mapping result: the public base, node reachability and registration
are unverified.

| Manifest | Executed success checks | Model-only skipped | Branches | Result |
| --- | --- | --- | --- | --- |
| enum | 2 passed: `enum-malicious`, `enum-unknown` | `enum-safe`, `enum-suspicious` | `422` pass, `409` not_applicable, `503` pass | baseline_pass, exit 0 |
| Boolean | 1 passed: `boolean-safe-false` | `boolean-safe-true` | `422` pass, `409` pass, `503` pass | baseline_pass, exit 0 |

Actual demo responses (sanitized, reserved `.test` input):

```text
POST /v1/url-reputation {"url":"https://checkout.test/a"}
  -> 200 {"url":"https://checkout.test/a","verdict":"Malicious","detections":1,
          "summary":"A fresh verified abuse entry matches this exact URL."}

POST /v1/url-reputation {"url":"https://unknown-merchant.test/pay"}
  -> 200 {"url":"https://unknown-merchant.test/pay","verdict":"Unknown",
          "detections":0,
          "summary":"No fresh match and insufficient evidence for a conclusive verdict."}

POST /v1/url-verdict {"url":"https://checkout.test/a"}
  -> 200 {"safe":false}

POST /v1/url-reputation {"url":"merchant.test/no-scheme"}
  -> 422 {"error":"invalid_request","reason_codes":["missing_scheme"]}

POST /v1/url-verdict {"url":"https://review.test/checkout"}
  -> 409 {"error":"inconclusive","reason_codes":["no_fresh_match"]}

POST /v1/url-reputation {"url":"https://offline.test/pay"}   # empty server 18013
  -> 503 {"error":"service_unavailable","reason_codes":["no_generation"]}

POST /v1/url-verdict {"url":"https://offline.test/pay"}      # empty server 18013
  -> 503 {"error":"service_unavailable","reason_codes":["no_generation"]}
```

**Safe, Suspicious and the Boolean true branch are model-only.** The real
feed-only baseline cannot produce them, and the real run above does not count
them as passes. They remain exercised by the in-process fixture app with
`--include-model-only` and by the W04 tests. The local enum flow is
demonstrated; no hostname exception was added.

The offline integration tests use in-process Uvicorn fixture apps, so they
exercise both profiles, the empty no-evidence base and the expected failure
branches without a separate deployment:

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_integration.py
```

## Buyer replay

`tools/replay.py` reproduces the buyer decision against one pinned local
snapshot. It uses the production `parse_url`, `GenerationStore.open_snapshot`
and `policy.decide`, never fetches the submitted URL and never calls a live
Provider. A run is a **local counterfactual**, not an archived capture and not
a new live call. The fixture schema, evidence modes and default allowlist are
documented in [fixtures/workflows/README.md](../../fixtures/workflows/README.md).

```powershell
.\.venv\Scripts\python.exe -m tools.replay `
  --case fixtures\workflows\swapped.json --state-dir .local\demo
```

The default human output and `--json`/`--out` record omit the submitted URL,
comparison URL and free-text notes/provenance. Add `--include-restricted` only
for local debugging; it prints a warning and must not be shared or committed.

Observed 2026-11-21 against the demo generation
`snap-20261121T120000Z-01d6f6e9d9` with policy `baseline-feed-only-v1`:

| Case | Actual verdict -> finding | Final action | Archived action | Changed |
| --- | --- | --- | --- | --- |
| `swapped` | Malicious -> fail | HOLD | REVIEW | yes |
| `genuine` | Unknown -> review | REVIEW | RELEASE | yes |
| `historical-swapped` | Unknown -> review | REVIEW | REVIEW | no |
| `processor` | Unknown -> review | REVIEW | RELEASE | yes |
| `sibling` `/a` | Malicious -> fail | HOLD | RELEASE | yes |
| `sibling` `/b` | Unknown -> review | REVIEW | RELEASE | yes |
| `unknown` | Unknown -> review | REVIEW | RELEASE | yes |

The historical archived case is a documented false negative: the archived URL
miner returned `safe: true` on Google Safe Browsing's public phishing test
page. Our baseline has no fresh match and abstains `Unknown`; the archived and
local final action are both `REVIEW`. This is an observed abstention, not a
detection or a fix.

## Fixtures

`fixtures/protocol/responses/` contains 11 synthetic fixtures:

- enum success: `Safe`, `Suspicious`, `Malicious` and `Unknown`, with `0` and
  positive detection counts;
- Boolean success: `{"safe": true}` and `{"safe": false}` as separate fixtures;
- expected failures: enum and Boolean `422`, Boolean `409`, enum and Boolean
  `503`.

`enum-malicious` uses the exact demo entry `https://checkout.test/a`.
`enum-safe`, `enum-suspicious` and `boolean-safe-true` carry
`"requires": "model_injection"`. The default baseline profile reports those
three `not_exercised (model_not_injected)`; they are not baseline passes.
The `503` fixtures are sent only to the explicit empty-state base.

Every request uses a reserved `.test` host and every response is synthetic.
`false` is a legitimate Boolean value and `0` is a legitimate detection count;
neither is treated as a missing field. No fixture contains a real phishing URL,
wallet material, receipt or private evaluation label.

## Status warning

- The public base is unresolved; loopback is not node-reachable.
- The id and slug are only observed free in the 2026-11-21 registry snapshot.
- The real local baseline run on 2026-11-21 exited `0` with status
  `baseline_pass`: both executable enum checks and the Boolean `false` check
  passed, and `422`/`503` (plus Boolean `409`) passed. Safe, Suspicious and the
  Boolean true branch were **not exercised** on the real feed-only baseline.
- No live node call, registration, receipt, public deployment or paid request
  exists. A local pass proves the local HTTP mapping only.
- The real run used explicit `THREAT_PROVIDER_MODE=demo`; production is the
  default and rejects synthetic evidence or a pinned clock.
- The buyer replay is a local counterfactual over synthetic and archived
  evidence. Default replay exports are allowlisted and omit URLs and notes; the
  restricted opt-in is for local debugging only. The archived public test-page
  case remains an observed abstention.

The manifest reference used for the closed schema is
<https://anjoman.ai/docs/miners/yaml-config>, fetched 2026-11-21.
