# Buyer enum integration fixtures

These are synthetic workflow cases for
[`tools/buyer_enum_integration.py`](../../tools/buyer_enum_integration.py). They
use the same version-1 case schema as
[`fixtures/workflows`](../workflows/README.md), but they are intentionally
separate from the replay fixtures: this directory exercises the buyer-side enum
integration and its final app action, not the local replay counterfactual.

**Evidence boundary.** Every URL uses a reserved `.test` host. Every finding,
archived value and note is synthetic. There are no real invoice URLs, private
labels, campaign identities or reviewer records here. The fixtures are not an
independent app run, not a routed Telegraph request and not payment
authorization.

## Cases

| File | Case | Provider answer exercised | Expected app action |
| --- | --- | --- | --- |
| `exact-hit.json` | `buyer-enum-exact-hit` | Bound `Malicious` | `HOLD` |
| `genuine-processor.json` | `buyer-enum-genuine-processor` | Bound `Safe`, every other check passing | `RELEASE`; any unbound/outage/malformed answer must not release |
| `sibling.json` | `buyer-enum-sibling` | `/a` and `/b` with identical other findings | Bound `/a` `Malicious` -> `HOLD`; bound `/b` `Unknown` -> `REVIEW`; a `Safe` echo for `/b` when `/a` was requested -> `REVIEW`, never `RELEASE` for `/a` |
| `unknown.json` | `buyer-enum-unknown` | Bound `Unknown` | `REVIEW` |
| `suspicious.json` | `buyer-enum-suspicious` | Bound `Suspicious` | `REVIEW` |
| `other-finding-fail.json` | `buyer-enum-other-finding-fail` | Bound `Safe`, processor check `fail` | `HOLD` |
| `other-finding-unanswered.json` | `buyer-enum-other-finding-unanswered` | Bound `Safe`, adverse media `unanswered` | `REVIEW` |

The outage and malformed-success branches use the genuine-processor case with a
fake transport that returns `503`, a connection error or a malformed `200`.
They are transport conditions, not separate case files.

## How the fixtures are used

The integration layer passes the case to the reference adapter
([`tools/invoice_app_demo.py`](../../tools/invoice_app_demo.py)) with the enum
projection and an injected transport. The adapter owns the case loader, the
canonical URL binding, the enum mapping and the buyer rule. Tests use
`httpx.MockTransport` or an in-process ASGI bridge; no test needs the public
network.

The adapter's public record deliberately replaces free-text case IDs with an
opaque `case-<digest>` label and finding names with positional `finding-N`
categories. The statuses and their order are preserved. Raw IDs and finding
names remain restricted fixture input. See the
[integration guide](../../docs/buyer-enum-integration.md#public-output-allowlist).

## Privacy markers

Several fixtures carry reserved markers in the URL query, notes, provenance or
finding provenance. The public output must not contain them. The targeted tests
check the JSON record, the human summary and a `--out` file for the markers and
for any `http://` or `https://` string.

## Run the focused tests

From the repository root:

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_buyer_enum_integration.py
```

Run the CLI against a running Provider:

```powershell
.\.venv\Scripts\python.exe -m tools.buyer_enum_integration --case fixtures/buyer_enum/exact-hit.json --base-url http://127.0.0.1:8000
```

The CLI does not inject a fake transport. The action it prints is the running
Provider's answer for that URL. These reserved URLs are not in the standard
demo generation, so an ordinary demo service will usually answer `Unknown` ->
`REVIEW`; the deterministic `HOLD`/`RELEASE` flows are exercised by the tests
and their fake transports. Use the CLI to inspect a Provider whose generation
actually contains the fixture URL.

Print or save the allowlisted record:

```powershell
.\.venv\Scripts\python.exe -m tools.buyer_enum_integration --case fixtures/buyer_enum/sibling.json --base-url http://127.0.0.1:8000 --json --out .local/buyer-enum-sibling.json
```

The `--out` guard reuses the reference adapter's public case/output boundary. It
rejects a destination that aliases the case file and publishes through a
temporary sibling.

See [Buyer enum integration](../../docs/buyer-enum-integration.md) for the
interface, flow matrix, error handling and evidence limits.
