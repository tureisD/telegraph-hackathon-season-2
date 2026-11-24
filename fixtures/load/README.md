# Synthetic load fixtures

`tools/load_test.py` declares its mix in code; this file documents the
synthetic inputs and expected outcomes. Every hostname is reserved for
documentation or testing (`.test`). No live payment URL, credential, query
secret or feed row belongs here.

The measured schedule is a 20-request cycle. Weights are expanded into a
deterministic interleaved cycle. The first three assignments are a fresh hit,
a planned 409 and a malformed 422 so a short or heavily loaded smoke still
exercises those categories; this does not change the weights.

| Fixture id | Category | Route | Input | Expected | Cycle weight |
| --- | --- | --- | --- | --- | --- |
| `fresh_hit_boolean` | fresh exact hit | `POST /v1/url-verdict` | reserved demo exact hit | 200, `safe` is native `false` | 2 |
| `fresh_hit_both_enum` | fresh exact hit | `POST /v1/url-reputation` | source overlap | 200, `Malicious`, `detections` 2 | 1 |
| `fresh_hit_shop_enum` | fresh exact hit | `POST /v1/url-reputation` | reserved demo exact hit | 200, `Malicious`, `detections` 1 | 1 |
| `unique_miss_enum` | distinct miss | `POST /v1/url-reputation` | one fresh `.load.test` host and case value per request | 200, `Unknown`, `detections` 0 | 6 |
| `repeated_miss_boolean` | repeated input | `POST /v1/url-verdict` | same clean miss | 409, no `safe` field | 2 |
| `repeated_miss_enum` | repeated input | `POST /v1/url-reputation` | same clean miss | 200, `Unknown`, `detections` 0 | 3 |
| `invalid_url_text` | malformed input | `POST /v1/url-verdict` | bare text | 422 | 1 |
| `invalid_scheme` | malformed input | `POST /v1/url-verdict` | non-HTTP(S) scheme | 422 | 1 |
| `invalid_missing_field` | malformed input | `POST /v1/url-reputation` | empty object | 422 | 1 |
| `invalid_wrong_type` | malformed input | `POST /v1/url-reputation` | numeric `url` | 422 | 1 |
| `planned_inconclusive_boolean` | planned inconclusive | `POST /v1/url-verdict` | clean miss on fresh sources | 409, no `safe` field | 1 |

Per 20-request cycle: 13 expected 200, 3 expected 409 and 4 expected 422.

These expectations are tied to `fixtures/feeds/demo` at its fixture clock. A
different snapshot needs the declared fixtures and expected outcomes updated
together in `tools/load_test.py`; do not waive wrong-decision detection to
make a run green.

The unique-miss host is `m<12-digit sequence>.load.test` with a matching
`case` value. Values are generated in memory, are unique per request and are
never written to the report. The demo fixture clock is
`2026-11-21T12:00:00Z`; a service must be started with a snapshot that is
fresh at its decision clock or the expected hits become `Unknown` after
expiry. That is a correct abstention, not a load-driver failure to hide.

Planned 409/422 responses are expected outcomes. A 5xx, timeout, connection
error, unexpected status, malformed 2xx schema or wrong verdict is a failure
category in the report.
