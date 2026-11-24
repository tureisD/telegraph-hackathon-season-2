# APP-3 operator handoff: targeted, routed and independent buyer evidence

**Prepared:** 22 November 2026

**Work order:** APP-3 in [CODE_REVIEW.md](../CODE_REVIEW.md), implementing
submission steps 4-5 of the 22 November review and the W08 operator sequence in
[RELEASE.md](../RELEASE.md).

**Status:** Docs-only handoff and evidence register. **No APP-3 evidence row is
complete.** No deployment, TLS, registration, wallet use, paid call, partner
contact or publication is authorized by this document.

**Pilot status (24 November 2026):** [app3-pilot-evidence.md](app3-pilot-evidence.md)
records local and static preflights only. No APP-3 row below is upgraded;
container build/smoke, authorized-buyer and release-tag evidence remain
`blocked`.

> **Evidence boundary.** A local demo, a staging deployment, a targeted ask, an
> ordinary routed ask and an independent buyer run are five different claims.
> A local manifest pass, a replay, a synthetic fixture or an internal targeted
> call is not an independent buyer result. A Provider-projected `HOLD` is not a
> buyer-issued `HOLD`. A transaction hash alone does not attribute one call.

## 1. Owners, authorization and required inputs

### 1.1 Role split

| Role | Owns | Must not decide |
| --- | --- | --- |
| **W08 operator / release owner** | Public host, DNS, TLS, production state, deployment, image pinning, registration transaction, wallet, spend cap, paid asks, availability window, final publication approval. | An independent buyer's action, an independent reviewer's identity, or private labels. |
| **Provider engineering owner** | Source revision, manifest candidate, schema fixtures, exact-byte digests, local demo, verification commands, sanitized packet draft. | Deployment, registration, spend, partner outreach or a public claim without operator approval. |
| **Independent app/reviewer** | Their own environment, invoice, supplier and processor findings, final action, and written approval of the sanitized record they release. | Provider policy, the Provider's result, or a claim that the Provider caught something it did not. |
| **Independent label custodian (IE-2)** | Blind labels and custody, separately from APP-3. | APP-3 evidence. Blind labels are not used or exposed here. |

Only the W08 operator may authorize an external action. The engineering owner
may prepare and verify artifacts. The independent app/reviewer runs their own
workflow and is not directed by the Provider team.

### 1.2 Action-specific authorization gates

A general statement that the team may participate is not sufficient. Record an
approval for each action, with scope, environment, maximum spend, date and
approver. Absence of an approval is `blocked`, never implied consent.

| ID | Action requiring approval | Scope to record | Blocks |
| --- | --- | --- | --- |
| `A1` | Public host, DNS, certificate and deployment window | Hostname, host owner, certificate renewal owner, proxy configuration, start/end time | P1, P2, P5, P9, P11, E01, E03, E04, E18 |
| `A2` | Production state and feed permissions | State path, updater schedule, CERT permission, PhishTank decision or explicit CERT-only coverage | P2, P8 |
| `A3` | Wallet, network, registration budget and spend cap | Public wallet address, chain, maximum registration and gas spend, testnet-only confirmation | P7, E06-E08 |
| `A4` | Registration and paid targeted/routed asks | Candidate id/slug, maximum number of paid calls, per-call and total cap, who may send them | E08-E13 |
| `A5` | Independent app outreach and publication of a sanitized partner record | Partner name or role, contact method, what may be published, who approves the record | E14-E16 |
| `A6` | Final public claims and service availability commitment | Packet contents, allowed claims, exact availability window, spokesperson | E17-E19, E21 |
| `A7` | Incident and rollback contact | On-call owner, rollback authority, maintenance policy | P11, E18 |

**Required operator inputs.** Prepare these before requesting deployment or
registration approval:

- approved public HTTPS base and certificate path; private key material is
  never shared with the engineering owner or placed in Git;
- host, OS, container runtime or process supervisor, immutable image tag and
  image digest, service UID, state volume or absolute state path;
- absolute `THREAT_PROVIDER_STATE_DIR`, updater schedule, feed permissions and
  the exact coverage claim allowed (CERT-only or two-source);
- chain ID, current watched Diamond address, floor, bond, settlement currency,
  wallet address, funding source and spend cap;
- registration metadata and the exact manifest bytes to register;
- ask credentials or console access for one targeted and one ordinary routed
  call;
- independent partner identity or role, their environment, the fresh case, and
  their written approval of the sanitized record;
- publication approver and the exact service availability window.

## 2. Preconditions

Record every precondition result with its UTC time and a sanitized artifact.
Do not proceed to registration or a paid ask while any required precondition is
`not_run`, `fail` or `blocked`.

| ID | Precondition | Pass evidence | Owner | Status |
| --- | --- | --- | --- | --- |
| `P1` | Public HTTPS base | `https://<approved-host>` resolves publicly; certificate chain is valid and not expired; TLS terminates at the proxy; the app port stays on loopback; `/healthz` and `/readyz` answer from a network outside the host; no authentication challenge; proxy body limit is 8 KiB or smaller; access logging is off or redacted. Record external probe status, certificate subject/issuer/expiry, source network and UTC time. | W08 operator | `blocked` (`A1`) |
| `P2` | Production mode and explicit state | `THREAT_PROVIDER_MODE` is unset or `production`; `THREAT_PROVIDER_AS_OF` is absent; `THREAT_PROVIDER_STATE_DIR` is an explicit absolute path; the service user has read-only state access; the updater is the only writer. `/readyz` returns HTTP 200 with `status=ready`, the reported `mode`, `snapshot_id`, `policy_id` and source ages. No `synthetic_evidence_forbidden`, `misconfigured_pinned_clock`, `no_store`, `no_generation`, `no_policy`, `no_usable_required_source` or `required_evidence_future` reason. | W08 operator | `blocked` (`A1`, `A2`) |
| `P3` | Live child schema rechecked from the devnode | On the day of registration, `GET https://devnode.telegraphprotocol.com/engine/v1/intents/URL_SAFE_GENERAL` (and `URL_SCAN_VERDICT` if Boolean is attempted) returns the live record. Save retrieval UTC, lifecycle state, contract and format versions, request parameter name/type/required/`max_bytes`, response fields/types/enum spellings/range and on-chain slots. Compare with [`fixtures/protocol/url_safe_general.json`](../fixtures/protocol/url_safe_general.json) and [`url_scan_verdict.json`](../fixtures/protocol/url_scan_verdict.json). The expected enum request cap is 256 bytes; `verdict` is `Safe`, `Suspicious`, `Malicious` or `Unknown`; `detections` is an integer in `[0,1000]`; the Boolean field is a native JSON Boolean. Any drift stops the run and updates fixture, adapter, manifest and tests together. The node is authoritative. | Engineering owner | `not_run` |
| `P4` | Manifest bytes and digest rehashed | Replace the loopback `base_url` with the approved public HTTPS base; keep the declared `external_path` and method; validate the YAML. Compute SHA-256 over the exact bytes to be registered and record path, digest, the protocol's required hash representation and UTC. The recorded `4a76c8a5...f81` is the **loopback** candidate; changing `base_url` changes the bytes and digest. Do not register the old digest for new bytes. | Engineering owner with operator approval | `blocked` (`P1`) |
| `P5` | Sandbox validation | Validate the public HTTPS endpoint, intent, request/response mapping, `422`, `503` and, only if Boolean is attempted, `409` in the official sandbox. Capture the sandbox result or reference. A sandbox pass is not registration, activation or a public receipt. | W08 operator | `blocked` (`A1`, `A2`) |
| `P6` | Candidate id and slug still free | Read-only `GET https://devnode.telegraphprotocol.com/api/miners`, filter the candidate `id` and `slug` and the Boolean equivalents if used (`7310062` / `telegraph-url-reputation-boolean-candidate`). Record total entries, matches, retrieval UTC and the exact query. The 21 November snapshot found 2,188 entries and zero matches; that is a dated observation, not a reservation. Recheck immediately before registration and again after activation. | Engineering owner | `not_run` |
| `P7` | Chain, Diamond, floor and bond | Read the current official addresses/parameters page and the live chain. Expected: Ethereum Sepolia, chain ID `11155111`; the currently watched Diamond; USDC settlement; documented signal floor `0.01 USDC`; live bond/minimum settings. Older examples may reference a superseded deployment, and the November 19 reference reports no MACHINA token set. Record block number, UTC time and source. Simulate the registration before signing. Mainnet is not authorized. | W08 operator with engineering check | `not_run` |
| `P8` | Source coverage and freshness | Production snapshot is `synthetic=false`; record each source's count, `checked_at`, `stale_after` and readiness age. CERT-only coverage is labelled; PhishTank requires explicit permission and a key file or permission statement. A non-selected source is retained with its original check time and is not fresh. Required sources must be fresh at each ask. | W08 operator | `blocked` (`A2`) |
| `P9` | Release identity | A Git commit and tag, image tag and digest, `policy_id`, `snapshot_id` and a stable source fingerprint. No Git commit exists. The stated 24 November baseline was `c2eb16f0...ae91c1` over 109 files; the current recheck value is `6229e81f...612dfec` at `2026-11-24T01:19Z`, with earlier values `f109cd18...e83f3d4`, `14faad83...c62736`, `7d7cc86d...625c34`, `5a2f0cd7...1ed785` and `81ee9e5e...cd1019a8` while IE-1/IE-3 edited evaluation/collection and label-intake files. Provider runtime and manifest files matched the 22 November set. The Git-binding portion is blocked only on the commit/tag; deployment still needs `A1`/`A3`. Do not claim a release identity without a commit. | W08 operator | `blocked` (`A1`, `A3`) |
| `P10` | Input safety | Only public-safe fixtures. No live payment URL, credentials, query secret, private label, reviewer identity or wallet material. The on-chain `URL_SAFE_GENERAL` request caps `url` at 256 UTF-8 bytes; the local parser accepts 4,096, so use at most 256 bytes for a live ask. Keep the raw input in restricted storage and publish only an opaque reference and digest. | W08 operator and app runner | `not_run` |
| `P11` | Monitoring, rollback and availability | `/healthz` and `/readyz` monitoring, certificate-expiry alert, updater schedule, on-call contact, previous image and `current.json` pointer retained, rollback drill and maintenance policy. The planned judging window is 2-8 December 2026; the operator must approve the exact commitment. | W08 operator | `blocked` (`A1`, `A6`) |

### 2.1 Stop conditions

- P1, P2, P4, P5 or P9 fails: do not register.
- P3 shows schema drift: stop and update fixture, adapter, manifest and tests
  together; never edit only the live manifest.
- P6 finds the id or slug taken: choose a new candidate and repeat P4-P7; do not
  overwrite another miner's identity.
- P7 differs from this document: the current official source wins. Record the
  difference and stop before signing.
- `/readyz` is not 200, reports synthetic evidence, or reports a pinned clock:
  do not send a paid ask.
- No permitted confirmed-hit fixture exists: do not fabricate a hit. Keep that
  row `blocked` and rely on the enum abstention branch plus local demo evidence,
  clearly labelled.
- No independent Boolean evidence exists: withhold the Boolean integration and
  make the enum route the only claim.
- No independent buyer exists: do not describe any local or internal run as
  independent.

## 3. Evidence capture contract

### 3.1 Row classes and attribution

| Row class | Definition | Attribution rule |
| --- | --- | --- |
| `targeted` | An ask explicitly addressed to this Provider's registration or miner identity. Record `actor=internal` for our test; a partner's targeted call is still targeted, not independent. | Credit this Provider only when the receipt's actual serving miner is the registered identity. A targeted ask served elsewhere is an anomaly, not our delivery. |
| `routed` | An ordinary ask with no miner selected. The router chooses the server. | Credit the **actual** serving miner. If the router selects another miner, record `attribution=other_miner`, credit that miner and retain the comparison. Do not call a router fallback ours. |
| `independent` | An external app team or reviewer runs their own workflow on a fresh input in their own environment. `topology` may be direct, targeted or routed; record which. | Credit the actual server and the external actor's action. Independence is the actor and control of the input, not the transport. |
| `staging` | A pre-registration public HTTPS check. | Not registration, targeted, routed or independent evidence. |
| `local` | Demo, replay, synthetic fixture or `.test` data. | Reference only. Never upgrade a local row to a live claim. |

### 3.2 Restricted per-call record

Copy this template to the operator's private evidence store, not into Git. It is
deliberately larger than the public row. Replace every placeholder; a field that
does not apply is `null`, never omitted without a reason.

```json
{
  "evidence_id": "app3-targeted-001",
  "evidence_mode": "targeted",
  "actor": "internal",
  "topology": "targeted",
  "case_ref": "case-<opaque>",
  "input_sha256": "<64 lowercase hex>",
  "input_class": "confirmed_hit",
  "fresh_declared_at_utc": "2026-11-22T00:00:00Z",
  "intent": "URL_SAFE_GENERAL",
  "projection": "enum",
  "registered_miner_id": "<registered miner id>",
  "registration_id": "<receipt.miner registration id>",
  "manifest_sha256": "<64 lowercase hex>",
  "provider_revision": "<git commit/tag or source fingerprint>",
  "image_digest": "<sha256:...>",
  "policy_id": "<from /readyz>",
  "snapshot_id": "<from /readyz>",
  "requested_at_utc": "2026-11-22T00:00:00Z",
  "response_at_utc": "2026-11-22T00:00:00Z",
  "http_status": 200,
  "result_envelope_keys": ["result"],
  "result_shape": {
    "result": "object",
    "result.url": "string",
    "result.verdict": "string",
    "result.detections": "integer",
    "result.summary": "string"
  },
  "field_status": {
    "result.url": "present_correct_type",
    "result.verdict": "present_correct_type",
    "result.detections": "present_correct_type",
    "result.summary": "present_correct_type"
  },
  "typed_result": {"verdict": "Malicious", "detections": 1},
  "url_echo": "exact_match",
  "malformed_success": false,
  "serving_miner_id": "<actual>",
  "serving_miner_slug": "<actual or null>",
  "fallback": {"used": false, "serving_miner_id": null},
  "signal_hash": "<signal hash>",
  "receipt_hash": "<per-call receipt hash>",
  "tx_hash": "<settlement transaction; may cover several calls>",
  "amount": "<decimal>",
  "currency": "USDC",
  "gas_amount": "<decimal or null>",
  "network": "ethereum-sepolia/11155111",
  "provider_projected_action": "HOLD",
  "buyer_action": null,
  "buyer_rule_revision": null,
  "other_findings": [{"name": "supplier_identity", "status": "pass"}],
  "attribution": "this_provider",
  "sanitized_record_approved_by": null,
  "restricted_ref": "<private store locator, not a URL>",
  "notes_public_safe": "<no URL, label, secret or partner identity>"
}
```

The `result` wrapper in the example is illustrative; use the actual envelope
keys returned by the node. For a Boolean row, set `projection` to `boolean`, use
`typed_result: {"safe": false}`, keep `verdict` and `detections` out of the typed
result, and record the `409` branch as `http_status: 409` with no `safe` key.

### 3.3 Field rules

- **`result_shape` is observed, not expected.** Record the actual envelope and
  JSON type at each dotted path. If the node wraps the answer, record the
  wrapper and the nested fields.
- **`field_status` uses a fixed vocabulary:** `present_correct_type`,
  `present_wrong_type`, `absent`, `null`, `not_applicable` or `unverified`.
  Preserve any `field_status` the node itself returns, but add the independent
  check; do not substitute one for the other.
- **`false` is a Boolean value, not a missing field.** Record
  `{"safe": false}` only when the key is present and the JSON type is Boolean.
  Do not accept the strings `"false"` or `"0"`.
- **`0` is a valid detection count.** Record `detections: 0` as an integer.
  Do not treat it as absent, null or a missing answer.
- **Enum spelling is exact.** `Safe`, `Suspicious`, `Malicious` and `Unknown`
  are the only values. A wrong case or synonym is malformed.
- **`url` echo is checked canonically.** If the node returns `url`, compare it
  with the submitted URL using the serving parser's canonical exact identity,
  including path and query. `mismatch` or `absent` means no actionable release;
  brief the app to treat it as malformed.
- **Missing, null and wrong type are distinct.** Record which one occurred.
  A malformed success produces no final action, not a guessed verdict or
  Boolean.
- **The receipt is per call.** `receipt_hash` identifies the served call;
  `signal_hash` is preserved for answer lookup; `tx_hash` is settlement and may
  cover several calls. If only a transaction hash exists, set
  `attribution: unverified`; do not use it as per-call proof.
- **`receipt.miner` is the registration ID.** Reconcile it with the discovery
  id and the node listing. The manifest `id` is a candidate identity; it is not
  proof of registration.
- **Cost is actual.** Record the charged amount and currency, and gas
  separately. Label testnet spend as testnet. Do not infer production revenue.
- **Buyer action is app-issued.** Record it only when the app actually ran on
  that response. Otherwise leave it `null` and record the Provider projection
  separately. A projected `HOLD` is not a buyer-issued `HOLD`.
- **Other findings are preserved.** Record their names and statuses, not raw
  values. A website `pass` never overrides a supplier, processor, sanctions or
  adverse-media failure.

### 3.4 Public versus restricted

| Public packet may contain | Restricted store only |
| --- | --- |
| Opaque `evidence_id`, row class, UTC date, intent, actual serving miner, verdict or Boolean/`409`, detection count, receipt/signal reference, cost, network, app action and scope | Raw submitted URL, full invoice, full request/response body, full receipt, payer or wallet identity, partner identity unless consented, private label, reviewer identity, private diagnostics |
| A sanitized receipt hash or keyed reference when it does not reveal a payer | Wallet seed, private key, API key, feed key, session cookie, full payment link or query string |

Never place a full payment URL, a private label or a secret in Git, logs,
fixtures, screenshots, chat handoffs or the public packet.

## 4. Evidence steps

### Step 1 - Freeze the run

1. Record the Git revision, image digest, manifest digest, `policy_id`,
   `snapshot_id` and source fingerprint.
2. Complete P1-P11 and record each result with UTC time.
3. Create a restricted evidence root outside Git, for example
   `C:\private-evidence\app3-<date>`; never inside the repository.
4. Freeze the exact input bytes before the first call and compute SHA-256. If
   the input changes, start a new `evidence_id`.
5. Prepare these cases:
   - `C1` clean miss: a public-safe URL expected to produce enum `Unknown` with
     `0` fresh detections. This exercises the typed zero and abstention path.
   - `C2` confirmed hit: a permitted public-safe exact match. If no permitted
     match exists, do not invent one; keep the confirmed-hit row `blocked`.
   - `R1` ordinary routed input: public-safe; it may equal `C1`, but record it
     as a separate routed row.
   - `B1` unresolved input for the Boolean branch: a clean miss or equivalent
     valid but inconclusive input.
   - `I1` fresh safe invoice for the independent app runner: created by that
     runner after registration, never used in a fixture, demo, replay or prior
     screenshot.
   - `I2` reasonable failure case for the independent runner: `422`, `409`,
     `503`, timeout or malformed success. Use a controlled staging outage if
     production availability must be preserved.
6. Declare `fresh` explicitly: the input was created after registration, is not
   in the repository, has not been shown in a demo and is not a replayed case.
7. Do not visit a submitted payment link to decide its label.

### Step 2 - Registration and activation

1. Use the exact manifest bytes and digest from P4 and the chain parameters from
   P7. Simulate the registration before signing.
2. Sign only with the operator's authorized wallet and within the approved spend
   cap. Record the transaction hash, block number, chain, registration ID,
   registered miner id/slug, owner address or role, amount, gas, UTC time and
   activation status.
3. Read the receipt's `miner` field as the on-chain registration ID. Reconcile it
   with the discovery id `7310061` and the node listing. Record both values if
   they differ; do not silently substitute one for the other.
4. Check activation by registration ID. Record the node's activation status and,
   for a rejection, its specific reason and the supported update path.
5. Confirm the public endpoint serves the manifest's declared `external_path`
   and method. An optional `tools.verify_manifest` run against the public base
   is a pre-check; a sandbox pass is still not registration or activation.
6. If registration fails, record `fail` with the specific reason. Do not retry
   with an unapproved manifest change; update the bytes, rehash, re-simulate and
   start a new evidence row.

### Step 3 - Canonical targeted ask

Send the ask through the current documented Telegraph ask path. Address this
Provider's registration or miner identity; do not call the Provider's local
`POST /v1/url-reputation` and present it as a Telegraph ask.

```text
target: registration_id=<REGISTRATION_ID> (or the documented miner target)
intent: URL_SAFE_GENERAL
body:   {"url":"<PUBLIC_SAFE_INPUT>"}
```

Read the current ask documentation for the exact command and targeting field;
do not guess a CLI flag. If the interface accepts only a miner id, use the
registered miner id from the receipt, not the unregistered discovery id. The
local HTTP surface cannot produce `signal_hash`, `receipt_hash` or a
serving-miner ID.

Record the full per-call record from section 3.2. Then check:

- the actual `serving_miner_id` equals the registered identity; a mismatch is a
  targeted-attribution failure, not a pass;
- `result_shape` and `field_status` match the live child schema from P3;
- `verdict` is an exact allowed enum value and `detections` is an integer,
  including `0`;
- the `url` echo is an exact canonical match, or record why it is absent;
- the `signal_hash` is preserved for answer lookup and the `receipt_hash` is
  call-specific;
- cost, currency, network and UTC time are recorded;
- a buyer action is recorded only if the app consumed this exact response.

Pass condition for the clean-miss row (`E09`): HTTP 200, serving miner is this
Provider, shape and types match the live schema, verdict is `Unknown`,
`detections` is integer `0`, URL echo is exact and the receipt/registration
identities reconcile.

Pass condition for the confirmed-hit row (`E10`): the same shape, type, URL
echo and attribution checks plus `Malicious` and `detections >= 1` on the
permitted match. If no permitted match exists, the row stays `blocked`; a
synthetic fixture is not a substitute.

### Step 4 - Ordinary routed ask

Send the same kind of public-safe input through the documented ask path without
selecting a miner. Record `topology=routed`.

- If the actual server is this Provider, credit this Provider and record the
  receipt normally.
- If the actual server is another miner, credit that miner, record
  `attribution=other_miner`, retain the comparison and do not claim routed
  delivery for this Provider.
- If the node exposes a fallback chain, record the fallback and credit the final
  server. Never credit the first candidate when another miner answered.
- One routed call is an observation, not a reliability or demand claim.

Keep two separate rows if needed: `E11` records that ordinary routing produced
an attributable answer (whichever miner), and `E12` records whether this
Provider was actually selected. E11 can pass while E12 is `fail`; that is not a
contradiction.

### Step 5 - Boolean uncertainty branch (conditional)

The enum route is primary. Do not register or activate the Boolean candidate
merely to fill this row. A Boolean integration needs its own authorization,
live schema check, manifest and end-to-end evidence.

Use the unresolved input `B1` and record the node's actual response:

- **Pass:** the node returns `409` or the documented inconclusive equivalent
  with no `safe` key, and the app maps it to `REVIEW`; or the node returns an
  explicit attributable fallback whose own evidence and consumer handling are
  recorded. A confirmed malicious input may return `200 {"safe": false}`; that
  is a conclusive false, not the uncertainty branch.
- **Fail and withhold:** the node returns `200` with an invented `true` or
  `false` for an unresolved input; a missing key is treated as a Boolean; the
  buyer releases an unresolved link; or a silent fallback has no attribution or
  consumer handling. Record the failure, withhold the Boolean integration and
  verify the enum route instead.
- `409` is a valid completed answer for review, not a fabricated `true`. Do not
  coerce `false`, `0`, `null` or an absent key into a Boolean.

### Step 6 - Independent buyer run

Follow section 5. The Provider team may supply the runbook and the sanitized
record template, but must not operate the partner's environment, choose their
final action or edit their evidence.

## 5. Independent buyer evidence

### 5.1 Who runs it

The runner is an external app team or an independent reviewer with their own
authorized workflow and environment. A Provider engineer operating the local
`tools.invoice_app_demo.py` is not independent. A partner's targeted call is
still a targeted call; independence requires the external actor to control the
invoice, the other findings and the final action.

### 5.2 What to run

1. **One fresh safe invoice.** "Safe" means expected benign, not a guaranteed
   `Safe` verdict. The feed-only baseline may return `Unknown` and the app may
   return `REVIEW`; record that as the actual cost. Do not force `RELEASE`.
2. **One reasonable failure case.** Use `422`, `409`, `503`, a timeout or a
   malformed success. The app must not release on an unanswered or malformed
   answer. If an outage is simulated, label it `staging`; do not take down the
   production service during the judging window.
3. Keep the supplier identity, approved processor, sanctions, adverse-media and
   other invoice findings in the app. The Provider supplies only the website
   finding.
4. Capture the website finding, every other finding's name and status, the app's
   final action and whether it changed from the app's normal action.
5. Record the actual provider status, verdict or Boolean/`409`, serving miner,
   receipt/signal reference, per-call cost, network and UTC time. Record the
   review/retry cost across the whole app workflow, including a second opinion,
   separately from the per-call fee.
6. Use the app's own published rule. A Provider `Malicious` may become a local
   `HOLD`, but that is the app's action. A Provider `Safe` may support a local
   `RELEASE` only when all other findings pass.

### 5.3 Freshness and minimum record

A case is fresh only when:

- it was created after registration for this run;
- it is not in `fixtures/`, a prior demo, a screenshot, a replay or a published
  example;
- the independent runner holds the raw input and can attest to its creation;
- it has not been used to tune the Provider or the app.

Minimum independent record:

```text
evidence_id, evidence_mode=independent, actor=<partner/reviewer>,
topology=<direct|targeted|routed>, case_ref=<opaque>,
input_sha256=<digest>, fresh_declared_at_utc=<time>,
provider_revision, image_digest, policy_id, snapshot_id,
intent, http_status, verdict or safe/409,
serving_miner_id, signal_hash, receipt_hash, amount, currency, network,
website_finding, other_findings[<name,status>], buyer_action,
buyer_rule_revision, changed_from_normal, sanitized_record_approved_by
```

### 5.4 Acceptance and no-claim rule

- **Pass:** an external actor ran a fresh input in their own environment, the
  other findings are preserved, the final action and receipt/reference are
  recorded, and the actor approved the sanitized record in writing.
- **Pass for the failure row:** the app did not release; it recorded `REVIEW`,
  `UNANSWERED`, a queued retry or an explicitly attributable fallback, with the
  failure handling visible.
- **Blocked:** no external actor is available. Prepare a reviewer-runnable
  mission test with a fresh sanitized fixture and label it
  `reviewer-runnable`, not independent. Candid attribution is better than an
  unsupported claim.
- **No claim without evidence.** A verbal report, a chat message, a screenshot
  without a receipt or a local replay does not become independent evidence.
- If the app returns `REVIEW` because the Provider abstained, report that review
  burden honestly. Do not describe an abstention as a detection.

### 5.5 Sanitized public row

Publish only a row of this shape, with the partner's approval:

| Ref | Class | UTC | Intent | Serving miner | Result | Receipt/signal ref | Cost | Network | App action | Approved |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `app3-independent-001` | `independent` | `<UTC>` | `URL_SAFE_GENERAL` | `<actual>` | `<verdict>/<detections>` or `safe:<bool>` or `409` | `<hash or keyed ref>` | `<amount> USDC` | Sepolia `11155111` | `<HOLD/REVIEW/RELEASE>` | `<role/date>` |

This table is a template, not evidence. Do not fill a row until the
corresponding restricted record exists.

## 6. Submission packet, deadline and availability

### 6.1 Submission packet checklist

| Item | Required content | Owner | Status |
| --- | --- | --- | --- |
| Team and contact | Team name, contact, intent, reviewer access, bounties-repository star username and public summary | W08 operator | `blocked` |
| Offline quickstart | Install, tests, demo snapshot, replay and invoice adapter commands that work from a fresh checkout | Engineering owner | `not_run` |
| Live quickstart and cost | Public base, ask shape, expected response, per-call cost, testnet label and no secrets | W08 operator | `blocked` |
| Sanitized fixture | Reserved `.test` or approved public-safe case; no full payment URL | Engineering owner | `not_run` |
| Error walkthrough | `422`, `409`, `503`, timeout and malformed-success handling; no invented answer | App owner (buyer side) | `not_run` |
| Release revision | Git commit/tag, image digest, manifest digest, `policy_id`, `snapshot_id`, source fingerprint | W08 operator | `blocked` |
| Evaluation report | Synthetic or blind status stated honestly; no quality claim without labels | Evaluation owner (IE-3) | `not_run` |
| Load report | Local load, cold-start, benchmark and recovery results; external load not claimed | Engineering owner | `not_run` |
| Delivery evidence | Targeted, routed and independent rows from this register | W08 operator | `blocked` |
| Demo | 2-5 minute recording or live script: a correct decision, an abstention or miss, a legitimate sibling and the actual serving miner | W08 operator | `not_run` |
| Limitations | CERT-only coverage, no blind labels, baseline cannot emit `Safe`, Boolean conditional, local-only load, testnet economics and any missing independent run | Engineering owner | `not_run` |
| Three dated updates | Three meaningful public technical updates on separate dates, with links | W08 operator | `blocked` |
| Availability | Exact service window, maintenance policy and rollback contact | W08 operator | `blocked` |
| Submission | Official site fields, bounties-repository star, reviewer access, showcase choices and confirmation | W08 operator | `blocked` |

### 6.2 Deadline

The official main deadline is **1 December 2026 at 23:59 UTC**. Plan backwards
from it; do not reserve the final hours for a first registration or a first
partner contact. The official rules and timeline are authoritative:

- [Official rules](https://hackathon.telegraphprotocol.com/rules)
- [Official timeline](https://hackathon.telegraphprotocol.com/timeline)

| Date | Milestone |
| --- | --- |
| 22 November 2026 | This handoff; authorization requests; read-only schema, registry and chain checks |
| 23-24 November 2026 | P1-P10, manifest edit/rehash, sandbox validation, independent partner request |
| 25 November 2026 | Target activation (delivery target, not a guarantee) |
| 26-28 November 2026 | Targeted and routed asks, Boolean decision, independent fresh invoice and failure case |
| 29-30 November 2026 | Freeze revision and packet; reviewer dry run from a fresh checkout |
| 1 December 2026, 23:59 UTC | Submit through the official site |
| 2-8 December 2026 | Keep the approved service window available for verification; monitor and retain rollback |

### 6.3 Service availability window

The planning calendar keeps the service available through the planned
2-8 December 2026 verification period. The operator must approve the exact
dates, hours and maintenance policy and must publish that exact commitment in
the packet. Keep the TLS certificate, updater schedule, readiness probes,
on-call contact and rollback artifacts in place. Do not claim continuous
availability that was not actually provided. Record incidents and downtime
after the window rather than editing the claim.

### 6.4 Limitations to state plainly

- CERT-only coverage is not two-source coverage; PhishTank permission is still
  unverified.
- No independent labels or reviewer-held blind set exists; no blind quality
  claim is available.
- The feed-only baseline cannot emit `Safe`; its benign coverage is limited.
- The Boolean branch is conditional and must be withheld if the uncertainty
  evidence fails.
- The load, cold-start, benchmark and recovery results are local, not external
  or Telegraph round-trip evidence.
- Docker was not built or smoke-tested on the review host unless the operator
  actually does so.
- Testnet receipts establish integration and measured test spend, not production
  revenue.
- Independent adoption is claimed only with the independent record from
  section 5.
- No URL verdict authorizes payment; supplier identity, processor approval and
  permission to pay remain buyer-side.

## 7. Evidence register

Existing local reference evidence (manifest baseline, replay and invoice
adapter) is context only. It is recorded in [RELEASE.md](../RELEASE.md) and
[invoice-app-integration.md](invoice-app-integration.md), is not an APP-3 row
and cannot be upgraded to `pass` here.

Allowed status values are exactly `not_run`, `pass`, `fail` and `blocked`:

| Status | Meaning | Required action |
| --- | --- | --- |
| `not_run` | No blocker beyond the authorization gate has been identified; the evidence item has not been attempted. | Run it and attach the named artifact before changing the status. |
| `pass` | The named artifact exists and meets the row's pass condition at the stated scope. | Link the sanitized or restricted reference and keep the scope label. |
| `fail` | The attempt exists and did not meet the pass condition. | Keep the failure, state the cause, and start a new suffixed row for a retry. |
| `blocked` | A named input, approval or external actor is absent. | Name the missing item and owner; do not hide it as `not_run`. |

At preparation and after the 24 November pilot, **no APP-3 row is `pass` or
`fail`**. A `pass` requires the recorded evidence named in the row, not an
assertion. A `fail` stays recorded; a later retry gets a new suffix and does not
erase the failure. A `blocked` row names the missing input or approval; do not
relabel it `not_run` to hide the blocker.

| ID | Evidence item | Status | Owner | Exact input or approval needed | Pass condition and recorded reference |
| --- | --- | --- | --- | --- | --- |
| `E01` | Public HTTPS base and production readiness | `blocked` | W08 operator | `A1`; approved host, DNS, certificate, proxy; P1/P2 | External probe shows `/healthz` 200 and `/readyz` 200 `ready` in production with explicit state and no pinned clock; sanitized probe linked. |
| `E02` | Live child schema recheck | `not_run` | Engineering owner | Read-only devnode access; date of check | P3 artifact shows current request/response contract and matches the fixtures, or drift is recorded and fixed everywhere. |
| `E03` | Manifest bytes and digest after public base | `blocked` | Engineering owner + operator | P1 approved base; authority to edit the manifest | New exact SHA-256, valid YAML, public HTTPS `base_url`, declared `external_path`/method unchanged; old digest retained as historical. |
| `E04` | Official sandbox validation | `blocked` | W08 operator | `A1`, `A2`; sandbox access | Sandbox validates endpoint, intent and `422`/`503` (and `409` if Boolean); reference captured; not described as registration. |
| `E05` | Candidate id and slug uniqueness | `not_run` | Engineering owner | Read-only `/api/miners`; current candidate values | Dated snapshot with total entries and zero matches, rechecked immediately before registration and after activation. |
| `E06` | Chain, Diamond, floor and bond | `not_run` | W08 operator + engineering | Current official addresses/params page; read-only chain access; `A3` before signing | Sepolia `11155111`, current watched Diamond, USDC, `0.01 USDC` floor and live bond recorded with block/time; simulation passes. |
| `E07` | Release revision, image digest and rollback | `blocked` | W08 operator | `A1`, `A3`; Git commit/tag authority; a capable Docker/Podman host or WSL2 distribution (none on the 24 November host); static check 33/33 already passes | Immutable commit/tag, image build/smoke digest, `policy_id`, `snapshot_id`, stable fingerprint and previous pointer/image retained. |
| `E08` | Registration and activation | `blocked` | W08 operator | `A3`, `A4`; funded wallet, spend cap, signed authorization; E03-E06 | Registration tx/receipt, registration ID, activation status, node listing; `receipt.miner` reconciled with the discovery id; no unexplained rejection. |
| `E09` | Targeted enum ask, clean miss | `blocked` | W08 operator | E08; `A4`; public-safe `C1`; ask access | HTTP 200, serving miner is this Provider, shape/types match P3, `Unknown` verdict, integer `0`, exact URL echo, signal/receipt/cost/network/time recorded. |
| `E10` | Targeted enum ask, confirmed hit | `blocked` | W08 operator | E08; `A4`; permitted public-safe `C2` (not fabricated) | Shape/type/echo/attribution checks as E09 plus `Malicious` and `detections >= 1`; if no permitted hit exists, remains `blocked`. |
| `E11` | Ordinary routed ask observed | `blocked` | W08 operator | E08; `A4`; public-safe `R1`; ask access | Attributable answer with actual serving miner, receipt/signal, cost, network and time; if another miner, credited there and comparison retained. |
| `E12` | This Provider selected by ordinary routing | `blocked` | W08 operator | E11 result | `serving_miner_id` equals this Provider's registered identity. If another miner answered, mark `fail` for this claim while keeping E11's routing observation. |
| `E13` | Boolean unresolved branch | `blocked` | W08 operator + app owner | E08; Boolean registration/activation; `A4`; unresolved `B1`; separate authorization | `409`/documented inconclusive with no `safe` and app `REVIEW`, or attributable fallback with evidence; no invented Boolean and no buyer release. |
| `E14` | Independent fresh safe invoice | `blocked` | Independent app/reviewer | `A5`; named partner; authorized buyer checkout or integration point; fresh `I1`; their own environment | External actor, fresh input, other findings preserved, final action and receipt/reference recorded; raw record complete for E16 approval. |
| `E15` | Independent failure case | `blocked` | Independent app/reviewer | `A5`; named partner; authorized buyer checkout; controlled `I2`; their own environment | App does not release on `422`/`409`/`503`/timeout/malformed success; handling and action recorded. |
| `E16` | Independent sanitized record approval | `blocked` | Independent app/reviewer | E14 and E15; written approval | Record contains no URL, label, secret or unconsented identity; partner approves the exact public row. |
| `E17` | Submission packet assembled | `blocked` | W08 operator | E01-E16, E20-E22; `A6`; packet checklist | Checklist complete; reviewer can run the quickstart and explain a correct decision, a miss and the serving miner; claims match evidence. |
| `E18` | Service availability window served | `blocked` | W08 operator | E01; `A6`; on-call and rollback | Approved window served with probes, monitoring and rollback ready; incidents and downtime recorded. |
| `E19` | Final submission | `blocked` | W08 operator | E17; official site access; before 1 December 2026 23:59 UTC | Submission confirmation and receipt retained. |
| `E20` | Quickstarts, demo script and limitations drafted | `not_run` | Engineering owner | Local repository only | Commands run offline from a fresh checkout; demo and limitations are accurate; no external claim. |
| `E21` | Three dated technical updates | `blocked` | W08 operator | `A6`; three separate dates | Three public updates with links, no secrets or private labels. |
| `E22` | Reviewer dry run | `not_run` | Reviewer, not the author | Fresh checkout; no repository write | Reviewer installs, runs the offline example, explains a correct decision and a miss, and identifies the serving miner; date and role recorded. |
| `E23` | Cost note and testnet economics | `blocked` | W08 operator | E08-E11 and E14 receipt amounts, gas, network and any host invoice | Per-call cost and test spend recorded separately from production revenue; any host invoice kept separate; no revenue claim from testnet. |

## 8. Blockers and next actions

| Blocker | Owner | What unblocks it |
| --- | --- | --- |
| `B1` No public host/TLS approval | W08 operator | Written `A1` with hostname, certificate owner and deployment window. |
| `B2` No wallet/funds/spend cap | W08 operator | Written `A3` with public address, network, cap and testnet confirmation. |
| `B3` No registration or paid-call authorization | W08 operator | Written `A4` with candidate identity and call budget. |
| `B4` No independent partner | W08 operator | Written `A5` and a named external app/reviewer; otherwise use a reviewer-runnable mission test and drop the independent claim. |
| `B5` No permitted confirmed-hit fixture | W08 operator | An authorized public-safe exact match; never fabricate one. |
| `B6` Boolean activation undecided | W08 operator | Separate registration/activation approval plus E13 evidence; otherwise keep the enum-only claim. |
| `B7` Feed permission incomplete | W08 operator | CERT recurring permission and a PhishTank decision; label CERT-only coverage until both exist. |
| `B8` No release commit/tag | W08 operator | Git commit/tag, image digest and rollback artifacts. |
| `B9` No publication/availability approval | W08 operator | Written `A6` and `A7` with exact claims and window. |

### Ordered next actions

1. The operator records `A1`-`A7`. Until then, only local preparation and the
   read-only P3/P6 checks plus the read-only part of P7 are allowed.
2. The engineering owner runs the P3 and P6 checks and the read-only part of P7,
   then records their UTC times. If P3 drifts, fix fixture, adapter, manifest
   and tests together before any deployment.
3. The operator deploys production, completes P1, P2, P8, P9 and P11, and
   retains a rollback path.
4. The engineering owner replaces `base_url`, rehashes the exact manifest and
   hands the digest to the operator, who runs the sandbox. The operator
   registers, checks activation and reconciles the registration ID.
5. The operator sends the targeted ask, then the ordinary routed ask, then the
   Boolean uncertainty ask only if separately authorized. Record every row in
   the restricted store before changing any status.
6. The independent app/reviewer runs the fresh invoice and failure case, then
   approves the sanitized rows.
7. The operator assembles the packet, has a reviewer dry-run it, confirms the
   availability window and submits before the deadline.

## 9. Cross-links

- [APP-3 pilot evidence, 24 November 2026](app3-pilot-evidence.md)
- [Release evidence and operator checklist](../RELEASE.md)
- [URL reputation miner manifest and verification](../miners/url-reputation/README.md)
- [Invoice-app integration guide](invoice-app-integration.md)
- [Implementation guide, W08](../IMPLEMENTATION.md)
- [Research: registration, receipts and delivery calendar](../RESEARCH.md)
- [Review assignments, including APP-3](../CODE_REVIEW.md)
- [Deployment and rollback notes](../deploy/README.md)
- [Feed operations](feed-operations.md)
- [Evaluation protocol](evaluation-protocol.md)
- [Label collection status](label-collection-status.md)
- [Public-safe collection template](../fixtures/evaluation/collection-template/README.md)
- [Official rules](https://hackathon.telegraphprotocol.com/rules)
- [Official timeline](https://hackathon.telegraphprotocol.com/timeline)
- [Ask protocol](https://anjoman.ai/docs/using/engine-ask)
- [Receipt semantics](https://anjoman.ai/docs/using/x402-inference)
- [Miner registration](https://anjoman.ai/docs/miners/miner-registration)
- [Current deployment parameters](https://anjoman.ai/docs/protocol/addresses-and-params)
- [Enum child schema](https://devnode.telegraphprotocol.com/engine/v1/intents/URL_SAFE_GENERAL)
- [Boolean child schema](https://devnode.telegraphprotocol.com/engine/v1/intents/URL_SCAN_VERDICT)

## 10. Handoff summary

This document prepares the APP-3 evidence path; it does not produce APP-3
evidence. The operator must supply authorization `A1`-`A7`, a public HTTPS
deployment, a funded testnet wallet and registration approval. The independent
app/reviewer must supply the fresh invoice, the failure case and written
approval of the sanitized record. Until those exist, every APP-3 row remains
`not_run` or `blocked`. The submission cannot claim targeted, routed or
independent delivery; it may cite only the local reference evidence and other
clearly labelled local results recorded in [RELEASE.md](../RELEASE.md). The
24 November pilot adds local/static preflights only; see
[app3-pilot-evidence.md](app3-pilot-evidence.md).
