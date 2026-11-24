# Buyer enum integration

This guide defines the APP-2 buyer-side enum integration in
[`tools/buyer_enum_integration.py`](../tools/buyer_enum_integration.py). The
layer consumes the reference adapter in
[`tools/invoice_app_demo.py`](../tools/invoice_app_demo.py), preserves the
workflow's other invoice findings and returns the app's final action with a
strict public allowlist.

> **Evidence boundary.** This is a local reference integration over synthetic
> fixtures. It is not independent app consumption, not a buyer-issued `HOLD`,
> not a routed Telegraph request or receipt and not payment authorization. The
> operator/APP-3 owner supplies external evidence. See
> [What this does not prove](#what-this-does-not-prove).

## Owner boundaries

| Owner | Owns | Does not own |
| --- | --- | --- |
| **APP-2 · this integration** | The app-facing enum mapping into the website-check decision, adapter-record contract validation, safe public identity projection, preserving other findings, the `HOLD`/`REVIEW`/`RELEASE` projection, error and uncertainty handling, fixtures, tests and the public allowlist | The Provider decision, the enum wire contract, response-URL binding, supplier/processor ownership, payment authorization or external evidence |
| **APP-1 · reference adapter** | The case loader, HTTP client and transport, canonical response-URL binding, enum result validation, safe public case IDs and finding categories, the case/output alias guard and restricted diagnostics | The app's final buyer rule, the Provider's feed/policy decision or the live deployment |
| **Operator / APP-3** | Deployment, manifest validation, registration, targeted and ordinary routed requests, serving-miner and receipt fields, a fresh invoice through the authorized app, independent rerun and the external evidence record | The local reference tests or the definition of the Provider verdict |

The Provider receives a URL. The buyer knows the supplier, approved processors,
sanctions, adverse media and the authority to pay. Those findings stay in the
buyer workflow. A website `Malicious` answer can become a local `HOLD` under the
published buyer rule; it is not a Provider-issued hold and never moves money.

## Interface

### Library

```python
from tools.buyer_enum_integration import (
    app_decision_from_adapter,
    integrate_case,
)

outcome = integrate_case(
    "fixtures/buyer_enum/genuine-processor.json",
    "http://127.0.0.1:8000",
    transport=None,   # or an httpx test transport / in-process ASGI bridge
    timeout=10.0,
)
record = outcome.record
exit_code = outcome.exit_code
```

`integrate_case(case_path, base_url, *, transport=None, timeout=10.0)` calls the
reference adapter's public `run_case(..., projection="enum")` and then
`app_decision_from_adapter(adapter_record)`. The adapter owns the HTTP client.
The integration layer accepts the adapter's public `transport` seam, so an
offline caller can pass `httpx.MockTransport` or a small in-process ASGI bridge
without the layer making its own request.

`app_decision_from_adapter(adapter_record)` is the pure seam for an app that
already has a sanitized adapter record. It ignores the adapter's own
`final_action`, `archived` fields, detections, response summary and free text,
and recomputes the app action from the bound website finding and the preserved
other-finding statuses.

The supplied record must declare `projection: enum`. A Boolean record from the
optional route is rejected with `projection_not_supported` before any action,
even when it carries `{"safe": true}` or `{"safe": false}`. An answered enum
record must also have HTTP 200, a known verdict, the matching enum website
finding and no error. The comparison side is validated with the same rules.

### Relationship to the pinned Supplier Mind investigator

The pinned Supplier Mind investigator requests a Boolean child,
`URL_SCAN_VERDICT`. This Provider's primary manifest serves the enum child
`URL_SAFE_GENERAL`. The app owner must adapt the existing website-check path to
the enum route and this mapping rather than silently inventing a Boolean for an
`Unknown` or `Suspicious` answer. The optional Boolean route remains separate
work and needs its own end-to-end uncertainty evidence.

The actual app checkout is not in this repository. This guide and the local
tests are the offline contract and patch prepared for the authorized app owner;
they are not evidence that the owner adopted it. Keep the supplier identity,
processor approval, sanctions, adverse-media and payment checks in the app.

### Reused reference behavior

| Concern | Owner | How this layer reuses it |
| --- | --- | --- |
| Workflow case schema and validation | APP-1 | `integrate_case` calls `run_case`; no second case parser |
| Provider base URL, timeout, redirect and proxy handling | APP-1 | Passed through to `run_case` |
| Response-URL binding | APP-1 | The adapter rejects an echoed URL that does not canonically match; this layer maps its `unbound_response` result to `REVIEW` |
| Enum mapping | APP-1 | `Safe`/`Malicious`/`Suspicious`/`Unknown` to `pass`/`fail`/`review`/`review` |
| Buyer rule | APP-1 / shared replay rule | `final_action_for`, which calls the published `buyer_action` |
| Case/output alias guard | APP-1 | The CLI calls `validate_output_path` before running |

The integration layer does not duplicate the Provider policy or the buyer rule.
It maps the adapter's binding result to the app's `unanswered` finding and uses
the same `final_action_for` for the final decision.

### Adapter record contract and rejection codes

The library entry is enum-only. It validates the record before computing any
website finding or action, and applies the same validation to the primary and
comparison sides.

| Record part | Accepted contract |
| --- | --- |
| `projection` | exactly `enum`; `boolean` is rejected |
| answered | `http_status` 200, a verdict in `ENUM_TO_FINDING`, the exact matching `website_finding`, no `error` |
| `unbound_response` | `http_status` 200, `verdict` null, `website_finding` `unanswered`, error `url_missing`, `url_invalid`, `url_unparseable` or `url_mismatch` |
| `invalid_input` | `http_status` 422, `verdict` null, `website_finding` `unanswered`, error `invalid_input` |
| `unavailable` | `http_status` 503, `verdict` null, `website_finding` `unanswered`, error `service_unavailable` |
| `unreachable` | `http_status` null, `verdict` null, `website_finding` `unanswered`, error `request_error` |
| `unexpected_status` | an integer HTTP status other than 200, 422 or 503; `verdict` null, `website_finding` `unanswered`, error `unexpected_http_status` |
| `malformed` | `http_status` 200, `verdict` null, `website_finding` null, an enum malformed-error category |
| `detections` | when present, a native integer from 0 through 1,000; zero is valid |

The comparison's raw other-finding names and statuses must match the primary
before public projection. The comparison Provider result is validated with the
same rules as the primary. The comparison block has no separate public case ID;
an extra `case_id`, `case_id_restricted` or free-text field is ignored.

`IntegrationError.code` carries one of these fixed rejection categories. The
CLI writes `integration_error: adapter_contract:<code>`; neither the code nor
the human/message text contains a supplied value.

| Code | Meaning |
| --- | --- |
| `projection_not_supported` | the record is not the enum projection |
| `provider_status_not_supported` | status is missing, Boolean-only or unknown |
| `provider_http_status_invalid` | HTTP status is not an integer or null |
| `provider_verdict_invalid` | verdict is not a known enum verdict |
| `provider_finding_invalid` | website finding is not a known finding |
| `provider_error_invalid` | error is not a known adapter category |
| `provider_detections_invalid` | present detections are not a native integer in range |
| `provider_contract_invalid` | the provider block is not an object |
| `provider_contract_inconsistent` | an answered record also reports `url_match: false` |
| `answered_http_status_invalid` | an answered record is not HTTP 200 |
| `answered_verdict_missing` | an answered record has no verdict |
| `answered_finding_mismatch` | the finding does not match the enum verdict |
| `answered_error_present` | an answered record carries an error |
| `non_answered_verdict_present` | a non-answered record carries a verdict |
| `non_answered_http_status_mismatch` | status and HTTP status disagree |
| `non_answered_finding_mismatch` | status and website finding disagree |
| `non_answered_error_mismatch` | status and error category disagree |
| `case_id_invalid` | the case ID is missing, empty or not a string |
| `finding_name_invalid` | a finding name is missing, empty or not a string |
| `evidence_mode_invalid` | evidence mode is not `synthetic` or `archived` |
| `other_findings_invalid` | the finding list or a status is invalid |
| `comparison_contract_invalid` | the comparison block is not an object |
| `comparison_findings_mismatch` | comparison findings differ from the primary |
| `adapter_record_invalid` | the supplied record is not an object |

### Command line

```powershell
.\.venv\Scripts\python.exe -m tools.buyer_enum_integration --help
.\.venv\Scripts\python.exe -m tools.buyer_enum_integration --case fixtures/buyer_enum/exact-hit.json --base-url http://127.0.0.1:8000
.\.venv\Scripts\python.exe -m tools.buyer_enum_integration --case fixtures/buyer_enum/sibling.json --base-url http://127.0.0.1:8000 --json --out .local/buyer-enum-sibling.json
```

The command never fetches, resolves or visits the submitted URL. It contacts
only the configured Provider base. `--out` is validated against the case input
and published atomically; an alias is rejected before the Provider is called.
The CLI does not inject a fake transport: it prints the running Provider's
answer for that URL. The buyer-enum fixture URLs are not in the standard demo
generation, so an ordinary demo service usually answers `Unknown` -> `REVIEW`.
The deterministic `HOLD`/`RELEASE` flows are exercised by the tests and their
fake transports; the CLI is for inspecting a Provider whose generation actually
contains the fixture URL.

## Enum mapping and app action

The advised route is `POST /v1/url-reputation` with `{"url": "..."}`.

| Provider result | Website finding | App action with all other findings passing | CLI exit |
| --- | --- | --- | --- |
| Bound `Safe` | `pass` | `RELEASE` | `0` |
| Bound `Malicious` | `fail` | `HOLD` | `0` |
| Bound `Suspicious` | `review` | `REVIEW` | `0` |
| Bound `Unknown` | `review` | `REVIEW` | `0` |
| Unbound success (echoed URL missing, invalid, unparseable or a different URL) | `unanswered` | `REVIEW`; never `RELEASE` | `2` |
| `422` invalid input | `unanswered` | `REVIEW` | `2` |
| `503` unavailable | `unanswered` | `REVIEW` | `2` |
| Connection error | `unanswered` | `REVIEW` | `2` |
| Other unexpected status | `unanswered` | `REVIEW` | `2` |
| `200` malformed success | none | no final action | `2` |

The buyer rule is unchanged: any `fail` -> `HOLD`; otherwise any `review` or
`unanswered` -> `REVIEW`; otherwise `RELEASE`. Other findings are held fixed:

- a processor or supplier `fail` produces `HOLD` even when the website passes;
- an `unanswered` adverse-media or processor check produces `REVIEW` even when
  the website passes;
- a malformed website success produces no final action, regardless of the
  other findings.

### Response-URL binding

APP-1 owns the binding check. The adapter compares the echoed response URL with
the submitted URL using the serving parser's canonical exact-URL identity,
including path and query. A zero detection count and a native Boolean `false`
retain their meanings; they are not treated as missing.

The current adapter reports an unbound answer as:

```text
provider.status = "unbound_response"
provider.website_finding = "unanswered"
provider.error = "url_missing" | "url_invalid" | "url_unparseable" | "url_mismatch"
```

This layer maps any of those to `answer_binding = "response_url_mismatch"`,
`website_finding = "unanswered"` and `final_action = "REVIEW"`. It nulls
`provider.verdict` and `provider.website_finding` for an unbound answer so the
mismatched verdict is never presented as usable. The adapter's `unbound_response`
status is the supported unbound contract. An answered record that also carries
`url_match: false` is contradictory and is rejected as
`provider_contract_inconsistent`; an extra hint never overrides a validated
enum answer.

If the adapter lacks the binding check, the sibling-path acceptance test fails:
the requested `/a` would otherwise receive a `RELEASE` from a `Safe` answer
echoed for `/b`. That failure is the required alarm, not a test to relax.

## Exact offline flows

The fixtures are in [`fixtures/buyer_enum`](../fixtures/buyer_enum/README.md).
They use reserved `.test` hosts and synthetic other findings. The Provider is a
fake `httpx.MockTransport` or an in-process ASGI bridge; no test uses the public
network.

| Flow | Fixture | Fake Provider result | Binding | App finding | Invoice action |
| --- | --- | --- | --- | --- | --- |
| Exact hit | `exact-hit.json` | `Malicious`, echo matches | exact | `fail` | `HOLD` |
| Genuine processor | `genuine-processor.json` | `Safe`, echo matches, all other checks pass | exact | `pass` | `RELEASE` |
| Genuine processor, wrong echo | `genuine-processor.json` | `Safe`, echo is a sibling URL | mismatch | `unanswered` | `REVIEW` |
| Same-host siblings | `sibling.json` | `/a` `Malicious`, `/b` `Unknown` | exact | `fail` / `review` | `/a` `HOLD`; `/b` comparison `REVIEW` |
| Sibling-path echo | `sibling.json` | `/a` request returns `Safe` echoed for `/b` | primary mismatch | `unanswered` | primary `REVIEW`; never `RELEASE` for `/a` |
| Ambiguous referral | `unknown.json` or `suspicious.json` | `Unknown` or `Suspicious`, echo matches | exact | `review` | `REVIEW` |
| Provider unavailable or invalid input | `genuine-processor.json` | `503`, `422`, `500`, timeout or connection error | not answered | `unanswered` | `REVIEW`; no invented verdict |
| Malformed success | `genuine-processor.json` | `200` with an unknown verdict, wrong type, missing summary or non-JSON body | malformed | none | no action; exit `2` |
| Other finding fails | `other-finding-fail.json` | bound `Safe` | exact | `pass` | `HOLD` (processor `fail` preserved) |
| Other finding unanswered | `other-finding-unanswered.json` | bound `Safe` | exact | `pass` | `REVIEW` (adverse media preserved) |

For a sibling case, the adapter runs both URLs with the same other findings. The
top-level `final_action` is the invoice action for the primary URL. The
`comparison` block applies to the comparison URL only and never changes the
primary invoice action. In the sibling-path echo flow, the `Safe` answer bound
to `/b` is not usable for `/a`; the invoice action remains `REVIEW`. This is
exact-scope behavior, not a host-wide accusation or release.

## Error and uncertainty handling

- **Bound `Unknown`/`Suspicious`** is a completed answer that maps to `review`
  -> `REVIEW`. It is not an outage and not a release.
- **`422`, `503`, connection error and unexpected status** produce
  `unanswered` -> `REVIEW` and exit `2`. The record carries a fixed Provider
  status and error category, never a guessed verdict. `decision_basis` keeps an
  unsupported input (`provider_invalid_input`) separate from an outage or
  transport failure (`provider_unavailable`).
- **Unbound success** produces `unanswered` -> `REVIEW` and exit `2`. The
  mismatched verdict is discarded, not shown as a usable answer.
- **Unsupported or contradictory adapter records** are rejected before any
  action. Examples are a Boolean projection, an answered record with a verdict
  that does not match its website finding, an answered record without HTTP 200
  or with an error, and a non-answered record that carries a verdict or the
  wrong status-specific finding/error. The CLI exits `2` with
  `integration_error: adapter_contract:<code>`. The comparison side is checked
  the same way.
- **Malformed `200`** produces no final action and exit `2`. Examples are a
  non-JSON body, a non-object body, a missing or unknown verdict, a wrong
  `detections` type, an out-of-range `detections` value or a missing summary.
  `detections = 0` and a native Boolean `false` are valid values, not missing
  fields.
- **Other findings are preserved.** The layer never drops a supplier,
  processor, sanctions or adverse-media status. The public record carries the
  adapter's positional `finding-N` categories and the statuses; raw names stay
  in restricted diagnostics.
- **Exit `0`** means every requested Provider answer was bound and an app action
  exists. It includes `Unknown`/`Suspicious` -> `REVIEW`. Exit `2` means the
  answer was unavailable or unbound, a malformed success had no action, or a
  local input/output error occurred.

## Public output allowlist

The human summary, `--json` record and `--out` file are allowlist-based.

Top level:

- `tool`, `record_version`;
- `integration_mode` (`buyer_enum_integration`) and a fixed
  `integration_mode_label` that says this is not independent app consumption,
  not a buyer-issued `HOLD`, not a routed receipt and not payment authorization;
- `case_id`: the adapter's opaque `case-<digest>` public label. A conforming
  value is retained; anything else is re-projected through the adapter's
  `public_case_id`, so the raw case ID is never output;
- `evidence_mode` (`synthetic` or `archived`);
- `projection` (`enum`);
- `answer_binding` (`exact_url`, `response_url_mismatch`, `not_answered` or
  `malformed_success`);
- `provider` with `status`, `http_status`, `verdict`, `website_finding` and an
  optional fixed `error` category;
- `website_finding` (the app's finding, including `unanswered`);
- `other_findings` as `{name, status}` pairs using the adapter's positional
  public categories. A conforming `finding-<index+1>` name is retained; any
  other non-empty name is re-projected to that positional category, preserving
  the status and order;
- `final_action` (`HOLD`, `REVIEW`, `RELEASE` or `null`);
- `decision_basis` (`provider_answer`, `response_url_mismatch`,
  `provider_invalid_input`, `provider_unavailable` or `malformed_success`);
- `comparison`, with the same side fields, or `null`.

The record does **not** contain the submitted URL, comparison URL, request body,
Provider response `url` or `summary`, detections, free-text notes/provenance,
`case_sha256`, archived fixture fields, campaign/group locators or arbitrary
adapter extras. Error categories are fixed strings; exception text is never
included because it can carry a URL. The adapter's raw case ID and finding names
remain restricted; the public record uses its opaque/positional labels.

A raw case ID or finding name never reaches the public JSON record, human
summary, `--out` file or rejection path. The CLI rejection is
`integration_error: adapter_contract:<fixed-code>`; the code contains no
supplied value. This layer has no restricted-output mode; raw adapter fields
remain with the adapter's restricted diagnostics.

The targeted tests place reserved markers in the URL query, notes, provenance,
finding provenance and Provider summary and assert that they are absent from the
JSON record, the human summary and a `--out` file. They also assert that no
`http://` or `https://` string appears.

## Verification

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_buyer_enum_integration.py
.\.venv\Scripts\python.exe -m tools.buyer_enum_integration --help
```

The focused suite covers the exact hit, genuine processor, sibling binding and
mismatch, uncertainty, outage, malformed success, other-finding preservation,
the public allowlist, the case/output alias guard and the real FastAPI envelope
through an in-process ASGI bridge. It also covers the adapter-record boundary:
real Boolean records with `safe: true` and `safe: false`, a Boolean record
forged to the enum projection, contradictory verdict/finding pairs, answered
records with a non-200 status or an error, non-answered records with inconsistent
status/finding/error, comparison-side contradictions, and marker case IDs or
finding names through JSON, human and CLI error output. The last check publishes
the deterministic demo generation and runs the real `mode=demo` app without a
loopback listener or public network call.

## What this does not prove

- **No independent app consumption.** No external app team has adopted this
  layer or run a fresh invoice through its own website-check path. The local
  tests and synthetic fixtures are reference evidence.
- **No buyer-issued `HOLD`.** A `HOLD` in this record is the app's local action
  under the published rule. It is not evidence that a buyer, reviewer or
  payment system issued a hold.
- **No routed request or receipt.** The CLI calls a local or configured base
  URL directly. It does not call a Telegraph node, identify a serving miner,
  produce a registration receipt or prove paid routing.
- **No payment authorization.** The layer never authorizes funds movement.
  Supplier identity, processor approval and the authority to pay remain
  buyer-side decisions.
- **No real labels or quality claim.** Every fixture is synthetic or an
  adapter-contract example. There are no real labels, blind outcomes or
  precision/recall estimates here.
- **No Boolean uncertainty claim.** This layer is enum-only. The Boolean route
  and its uncertainty branch remain APP-1/operator work with separate evidence.

## What APP-3 needs

APP-3 (operator and independent app runner) must supply the external evidence
this local integration cannot:

1. **Authorized app access.** The actual buyer checkout or website-check path,
   the app owner's integration point and a fresh invoice captured through the
   app. Do not invent an archived result to satisfy a replay fixture.
2. **Provider delivery.** Authorized deployment, manifest validation,
   registration and the current enum child schema. Record the actual serving
   miner, network, UTC time, version, cost and receipt or accounting reference
   for a targeted request and an ordinary routed request.
3. **Result binding.** If the node does not carry the local HTTP echo, bind the
   result to the actual request/receipt using evidence the node supplies. Do not
   treat a routed receipt as a response-URL echo unless the evidence supports
   that identity.
4. **Failure and uncertainty runs.** A reasonable outage or malformed-response
   case, and the app owner's handling of `Unknown`/`Suspicious`. Keep the
   default enum path; the Boolean route needs separate end-to-end evidence.
5. **Independent rerun.** A second party runs a fresh invoice and a reasonable
   failure case, then approves a sanitized record linking the website finding to
   the app decision. Keep local demo, staging, targeted and routed evidence
   separately attributable.

See [Invoice-app integration](invoice-app-integration.md),
[the APP-1/APP-2/APP-3 assignments](../CODE_REVIEW.md) and
[release evidence](../RELEASE.md) for the surrounding contracts.
