# Invoice-app integration

This guide defines the **Invoice-app integration owner** role and the reference
buyer adapter in [`tools/invoice_app_demo.py`](../tools/invoice_app_demo.py). The
adapter shows how an invoice-review app can consume the Provider's HTTP wire
contract, keep its own supplier and payment checks, and report a final action.

> **Evidence boundary.** This is a local reference integration. It is not
> independent buyer consumption, not a routed Telegraph request, not a
> buyer-issued `HOLD` and not payment authorization. The W08 release
> agent/operator owns external evidence. See
> [What this does not prove](#what-this-does-not-prove).

## Owner role and boundaries

The **Invoice-app integration owner** is accountable for the buyer-side adapter
and the app's final-action mapping.

| The owner owns | The owner does not own |
| --- | --- |
| The buyer adapter that calls the Provider, binds an enum answer to the requested URL and maps it to a website finding | Provider policy, the verdict definition or the HTTP wire contract |
| Preserving the workflow's supplier, processor, sanctions, adverse-media and other non-website findings | Supplier identity, beneficial ownership, processor approval or the truth of those findings |
| The published buyer rule and the app's final action (`HOLD` / `REVIEW` / `RELEASE`) | Payment authorization, fund movement or a buyer-issued `HOLD` |
| Error, timeout, unbound-response, `422`, `503` and malformed-success handling | Feed refresh, snapshot publication, model release or Provider deployment |
| Default output privacy, case-file overwrite protection and the `--include-restricted` boundary | Independent labels, blind evaluation or the evidence claim |
| Local reference runs and their tests | Registration, live node calls, targeted or routed requests, external app trials |

A Provider `Malicious` answer is a website `fail`. The app may turn that into a
local `HOLD`, but that is the app's action under its published rule. It is not a
Provider hold and it never moves money. A real payment approval remains a
separate buyer-side decision.

## Interface

The adapter accepts one workflow case and one running Provider base URL:

```text
POST {base_url}/v1/url-reputation
{"url": "<the case's submitted URL>"}
```

The case is loaded with the same strict fixture schema and URL parser used by
[`tools/replay.py`](../tools/replay.py). The adapter sends the canonical URL in
the request body only. It never fetches, resolves or visits that URL. All
requests go to the configured Provider base; redirects are not followed and
ambient proxy environment variables are ignored, so the configured base is the
only default network destination.

The advised projection is the **enum** route. `Suspicious` and `Unknown` are
different Provider answers, and both map to a website `review`; keeping the
distinction is useful for audit and for deciding whether the Provider abstained
or expressed suspicion. Use the Boolean route only when a separate
end-to-end uncertainty check supports it.

### Enum mapping (`--projection enum`, default)

| HTTP result | Provider body | Website finding | Adapter exit | App action with all other findings passing |
| --- | --- | --- | --- | --- |
| `200` | `verdict: Safe` | `pass` | `0` | `RELEASE` |
| `200` | `verdict: Malicious` | `fail` | `0` | `HOLD` |
| `200` | `verdict: Suspicious` | `review` | `0` | `REVIEW` |
| `200` | `verdict: Unknown` | `review` | `0` | `REVIEW` |
| `422` | invalid or unsupported input | `unanswered` | `2` | `REVIEW` |
| `503` | unavailable evidence infrastructure | `unanswered` | `2` | `REVIEW` |
| connection error | no response | `unanswered` | `2` | `REVIEW` |
| any other status | unexpected | `unanswered` | `2` | `REVIEW` |
| `200` | response `url` missing, invalid or different | `unanswered` | `2` | `REVIEW` |
| `200` | malformed field-level body | none | `3` | no final action |

A malformed field-level success is a wrong type, an unknown verdict, a missing
summary or an out-of-range `detections` value, or a non-JSON body. The adapter
never invents a verdict, a finding or a Boolean.

#### Response-to-request binding

Every enum `200` must carry a `url` field. The adapter parses it with the same
serving URL parser used by replay and compares the canonical serialized value
with the canonical URL that was sent, including path and query. The verdict is
accepted only on an exact canonical match. Equivalent spellings that normalize
to the same serialized URL (for example a default port or host case) are
accepted; a different path, query or host is not.

A missing, non-string, unparseable or different `url` discards the verdict and
produces `provider.status = "unbound_response"` with website finding
`unanswered`. The buyer rule then produces `REVIEW` when the other findings
pass, never `RELEASE`. A mock `Safe` response whose `url` echoes the sibling
path is therefore a review case, not a release. This binding is a security
check, not a Provider verdict: a mismatched answer is never treated as a pass or
a hit.

### Boolean projection (`--projection boolean`, optional)

| HTTP result | Provider body | Website finding | Adapter exit | App action with all other findings passing |
| --- | --- | --- | --- | --- |
| `200` | exactly `{"safe": true}` | `pass` | `0` | `RELEASE` |
| `200` | exactly `{"safe": false}` | `fail` | `0` | `HOLD` |
| `409` | inconclusive | `review` | `0` | `REVIEW` |
| `422` | invalid input | `unanswered` | `2` | `REVIEW` |
| `503` | unavailable | `unanswered` | `2` | `REVIEW` |
| connection error | no response | `unanswered` | `2` | `REVIEW` |
| `200` | malformed Boolean | none | `3` | no final action |

The Boolean route collapses `Suspicious` and `Unknown` into one `409`. A
`409` is a valid completed answer for review, not a fabricated `true`.

**Binding limitation.** The Boolean response is exactly `{"safe": true}` or
`{"safe": false}` and carries no response URL. An extra `url` field makes the
Boolean success shape malformed; the adapter does not treat it as a binding
claim. The adapter therefore cannot prove that a Boolean answers the submitted
invoice link rather than a sibling or a different request. Do not claim Safe
sibling detection or response-to-request binding on the Boolean route. Use the
enum route when the answer must be attributable to the invoice URL. A Boolean
integration needs separate end-to-end evidence for both its uncertainty branch
and its request binding before it is described as supported.

### Buyer rule

The adapter reuses the published rule in `tools.replay.buyer_action` so replay
and this reference adapter cannot drift:

1. any `fail` -> `HOLD`;
2. otherwise any `review` or `unanswered` -> `REVIEW`;
3. otherwise `RELEASE`.

The website finding is combined with the case's other findings, which are held
fixed and reported unchanged by name and status. A supplier or sanctions `fail`
therefore produces `HOLD` even when the website passes. An `unanswered` adverse
media or processor check produces `REVIEW` even when the website passes.

### Workflow cases and siblings

The adapter accepts the existing [workflow cases](../fixtures/workflows/README.md).
`swapped.json`, `genuine.json`, `processor.json`, `sibling.json` and
`unknown.json` cover an exact hit, a genuine archived invoice, a clean
processor, a same-host sibling pair and a clean unknown link. The historical
swap is included as an archived false-negative observation.

If a case has `comparison_url`, the adapter runs both URLs against the Provider
with the **same other findings** and reports both Provider results and both
final actions. The comparison output has the same allowlist as the primary. A
sibling exact hit can be `HOLD` while the clean sibling is `REVIEW`; this is the
intended exact-scope behaviour and is not a host-wide accusation.

### Stable interface for the app layer

APP-2's [`tools/buyer_enum_integration.py`](../tools/buyer_enum_integration.py)
consumes the reference adapter and owns the app-facing decision. The adapter's
stable importable surface is:

- `run_case(case_path, base_url, *, projection="enum", transport=None, timeout=10.0, include_restricted=False) -> AdapterOutcome`
- `final_action_for(website_finding, other_findings) -> str | None`
- `AdapterError`, `AdapterOutcome`
- `validate_output_path(out_path, case_path)`
- `public_case_id(raw)`, `public_finding_name(index)`
- `PROJECTION_ENUM`, `STATUS_UNBOUND`, `DEFAULT_TIMEOUT_SECONDS`

`AdapterOutcome` keeps `record` and `exit_code`. A signature or record-schema
change is an APP-1 interface change and must be reported to APP-2 and APP-3.
See the [buyer enum integration](buyer-enum-integration.md) for the app layer.

## Run the reference integration

Publish the deterministic demo generation and start the Provider in
`mode=demo`:

```powershell
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/feeds/demo --state-dir .local/demo
$env:THREAT_PROVIDER_MODE = "demo"
$env:THREAT_PROVIDER_STATE_DIR = ".local/demo"
$env:THREAT_PROVIDER_AS_OF = "2026-11-21T12:00:00Z"
.\.venv\Scripts\python.exe -m uvicorn threat_provider.api:app --host 127.0.0.1 --port 8000
```

In a second terminal:

```powershell
.\.venv\Scripts\python.exe -m tools.invoice_app_demo --case fixtures/workflows/swapped.json --base-url http://127.0.0.1:8000
.\.venv\Scripts\python.exe -m tools.invoice_app_demo --case fixtures/workflows/genuine.json --base-url http://127.0.0.1:8000
.\.venv\Scripts\python.exe -m tools.invoice_app_demo --case fixtures/workflows/processor.json --base-url http://127.0.0.1:8000
.\.venv\Scripts\python.exe -m tools.invoice_app_demo --case fixtures/workflows/sibling.json --base-url http://127.0.0.1:8000
```

Print or save the allowlisted record:

```powershell
.\.venv\Scripts\python.exe -m tools.invoice_app_demo --case fixtures/workflows/sibling.json --base-url http://127.0.0.1:8000 --json --out .local/invoice-sibling.json
```

Exercise the optional Boolean projection:

```powershell
.\.venv\Scripts\python.exe -m tools.invoice_app_demo --case fixtures/workflows/swapped.json --base-url http://127.0.0.1:8000 --projection boolean
```

`production` is the Provider default. It rejects a pinned clock and a synthetic
generation with `503`; `demo` and `replay` require both. Keep demo and
operational state in separate directories. The service [Run
section](../README.md#run) and [feed operations](feed-operations.md) are the
operational reference.

Run the focused tests:

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_invoice_app_demo.py
```

The mapping, failure and privacy tests use `httpx.MockTransport` and make no
network call. The local integration tests publish the demo generation and start
the real FastAPI app in `mode=demo` on a loopback Uvicorn listener.

## Output and privacy

The default human summary, `--json` output and `--out` file are
allowlist-based:

- an opaque case identifier (a hash of the fixture ID) and evidence mode;
- run mode and the explicit "not independent buyer evidence" label;
- projection, Provider status, HTTP status, verdict, website finding and
  `detections` when available;
- positional finding categories (`finding-1`, `finding-2`, ...) and statuses;
- final action;
- archived website finding and action, plus `changed_from_archived`;
- the same fields for the optional comparison.

They do **not** contain the submitted URL, comparison URL, request body, the
Provider response `url` or `summary` field, raw case IDs, raw finding names,
free-text notes/provenance, `case_sha256` or any private label. Error categories
are fixed strings; exception text is never included because it can carry a URL.
The default record is therefore safe to attach to a public report even when the
case ID or a finding name was written as free text or a URL-shaped marker.

`--include-restricted` is a warned local-debugging opt-in. It adds the raw case
ID, submitted URL, comparison URL, raw finding names, notes and provenance and
must not be shared, published or committed. Keep the case JSON itself
restricted when it contains a private payment link.

### Case-file overwrite protection

`--out` is not a general-purpose destination. Before any Provider request or
write, the adapter runs the shared `evaluation.output.validate_output_layout`
guard with the case file as a protected input. It rejects:

- the case file itself, including a relative, `..`, case-insensitive, symlink or
  hardlink alias;
- an existing directory, including an ancestor of the case file;
- an output that aliases the case through the shared guard's resolved identity.

The guard performs no write. The record is then published atomically with
`evaluation.output.publish_outputs_atomically`, so a staging or replacement
failure leaves the case bytes unchanged. `--json` without `--out` only writes to
stdout and does not touch the case file. The same guard is re-run immediately
before publication to narrow a validate-then-write race.

## How the label-collection owner should sample app scenarios

The label-collection owner owns the case-to-label mapping and keeps it outside
the repository. The adapter output is safe to hand back for scenario
classification, but the label, raw URL and reviewer identity remain separate.
Sample at least these app scenarios, with fresh and genuinely independent cases
where possible:

| Scenario | Existing local reference | What to record | Why |
| --- | --- | --- | --- |
| Supplier or exact-link hit | `swapped.json` (synthetic), a reviewer-held dangerous case | Provider verdict, website finding, app action, whether any other finding changed | Tests that a confirmed hit reaches `HOLD` without the app ignoring the other checks |
| Clean approved processor | `processor.json` (synthetic), a real approved-processor invoice | Provider answer and app action; whether the app adds an unnecessary review | Measures review burden on routine legitimate payments |
| Same-host sibling | `sibling.json` (synthetic), a real merchant with a hit path and a clean path | Both actions, same other findings, exact-scope result | Tests that a path hit does not become a host-wide release or accusation |
| Provider unavailable | `503`/connection branch; a maintained outage drill | Website `unanswered`, app action, queue/retry behaviour, time observed | A release must never be inferred from missing evidence |
| Ambiguous referral | A Provider `Unknown`/`Suspicious` case, `unknown.json` (synthetic) | Provider verdict, app action, reviewer disposition | Measures abstention and keeps ambiguous cases out of benign/dangerous denominators |
| Other-finding fail or unanswered | A supplier mismatch or unanswered adverse-media case | That the non-website finding survived and drove `HOLD`/`REVIEW` | Proves the app did not let a website pass override its own checks |

For each sampled scenario, record the opaque public case ID, the fixture
evidence mode (`synthetic` or `archived`) or a separately labelled independent
run, scenario class, Provider status and verdict, website finding, other-finding
statuses, app action, adapter/Provider version and the observation time. The
adapter's default record uses positional finding categories and an opaque case
hash; keep the raw case ID, raw finding names, full payment URL, private notes
and provenance in the reviewer-controlled case file or a restricted diagnostic
record. A synthetic or archived case is labelled as such; it is not an
independent buyer result.

## What this does not prove

- **No independent app consumption.** No external app team has run a fresh
  input through this adapter. The local tests and demo are reference evidence.
- **No routed request or receipt.** The adapter calls a local or configured base
  URL directly. It does not call a Telegraph node, identify a serving miner,
  produce a registration receipt or prove paid routing.
- **No buyer-issued `HOLD`.** The adapter's `HOLD` is a local reference action
  under the published rule. It is not evidence that a buyer, reviewer or
  payment system issued a hold.
- **No payment authorization.** The adapter never authorizes funds movement.
  Supplier identity, processor approval and authority to pay remain buyer-side.
- **No Provider quality claim.** The fixtures are synthetic or archived. They
  are evidence for integration behaviour, not a recall, precision or blind
  quality estimate.
- **No Boolean binding or uncertainty claim.** The Boolean response has no URL
  echo, so it cannot prove request binding. The Boolean projection is
  implemented and tested locally only; separate end-to-end evidence is still
  required for both its uncertainty branch and its binding before describing
  that branch as supported.

The W08 operator/partner owns deployment, current child-schema verification,
registration, a targeted and an ordinary routed request, the serving miner and
receipt fields, and an authorized independent app trial. The reviewer owns the
blind labels. The [22 November review](../CODE_REVIEW.md) sets the external
sequence: step 3 develops the buyer operating point, step 4 proves delivery
through Telegraph and step 5 obtains an independent invoice decision; card L
owns the independent labels and buyer evidence. This guide does not satisfy any
of those steps. See [W08](../IMPLEMENTATION.md) and [release
evidence](../RELEASE.md) for the operator checklist.

## Integration checklist

1. Use the enum route for the first deployment; keep the Boolean route
   conditional on separate uncertainty evidence.
2. Keep supplier identity, approved processor, sanctions, adverse media and
   payment authorization in the app. Only the website finding comes from this
   Provider.
3. Bind every enum `200` to the requested canonical URL; a missing, malformed
   or different echo is `unanswered` -> `REVIEW`, never a pass or release.
4. Treat `422`, `503`, timeouts, connection errors and unexpected statuses as
   `unanswered` -> `REVIEW`; never turn missing evidence into a release.
5. Reject malformed `200` bodies instead of guessing a verdict or Boolean. Do
   not use the Boolean route to claim response-to-request binding.
6. Preserve the other findings byte-for-byte in the app's private audit record;
   report only positional categories and statuses publicly. Raw case IDs,
   names and locators belong in restricted diagnostics.
7. Keep URLs, request bodies and free-text notes out of default logs, reports
   and handoffs. Use `--include-restricted` only for local debugging.
8. Protect the case file: `--out` must not alias it or an ancestor; publish
   atomically and verify the input bytes are unchanged.
9. Record the app action, the exact input identity, the Provider version and
   the observation time. Run at least one fresh input end to end before making
   an external claim.
