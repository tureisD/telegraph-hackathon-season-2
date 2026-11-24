# Buyer replay workflow fixtures

Each JSON file is one buyer-workflow case for `tools/replay.py`. The replay reads
one pinned local evidence generation, applies the production URL parser and the
default baseline policy at the fixture's `as_of` instant, maps the Provider
verdict to a website finding and applies the published Supplier Mind buyer rule.

The replay is a **local counterfactual**. It is not an archived capture and it
is not a new live call. It never fetches the submitted URL, never resolves a
host, and never calls a live Provider or Telegraph node.

## Evidence modes

| `evidence_mode` | Meaning |
| --- | --- |
| `synthetic` | The case, the URL and the archived fields are constructed for offline testing. Synthetic URLs use reserved `.test` hosts and appear in `fixtures/feeds/demo` or are clean misses there. |
| `archived` | The archived website finding and fixed other findings come from a public Supplier Mind run linked from `RESEARCH.md`. The URL is public. The run is reproduced offline against the local demo snapshot, not fetched. |

Archived and public test-page cases are **evidence, not tuning data**. They are
not used to fit features, choose thresholds or add hostname rules. A local
replay may differ from the archived action; that difference is reported as
evidence, not hidden.

Every run record is labelled:

- `run_mode = "local_counterfactual"` — this run;
- `evidence_mode` — where the archived fields came from;
- `archived.*` — the fixture's archived website finding, other findings and
  final action.

Do not describe a replay as archived or live.

## Case schema (version 1)

```json
{
  "version": 1,
  "case_id": "swapped",
  "evidence_mode": "synthetic",
  "as_of": "2026-11-21T12:00:00Z",
  "snapshot_id": "snap-20261121T120000Z-01d6f6e9d9",
  "url": "https://checkout.test/a",
  "comparison_url": "https://shop.test/b",
  "archived_website_finding": "safe",
  "other_findings": [
    {
      "name": "Adverse media",
      "status": "unanswered",
      "provenance": "Where this fixed finding came from."
    }
  ],
  "archived_final_action": "REVIEW",
  "provenance": "Public or synthetic source of this case.",
  "notes": "What the case demonstrates."
}
```

Required fields: `version`, `case_id`, `evidence_mode`, `as_of`, `url`,
`archived_website_finding`, `other_findings`, `provenance`, `notes`.
Optional fields: `snapshot_id` (pinned expected generation id),
`archived_final_action`, `comparison_url` (a same-host sibling or comparison
URL replayed with the identical fixed findings).

Value domains:

- `evidence_mode`: `synthetic` or `archived`.
- `archived_website_finding`: `safe`, `fail`, `review` or `unanswered`.
- `other_findings[].status`: `pass`, `fail`, `review` or `unanswered`; each item
  has exactly `name`, `status` and `provenance`.
- `archived_final_action`: `HOLD`, `REVIEW` or `RELEASE` when present.
- `as_of`: an ISO-8601 instant with an explicit UTC offset.

Unknown fields are rejected. A synthetic case must use a reserved `.test` host.
If `snapshot_id` is present and the opened generation differs, the replay fails
clearly. A missing state directory also fails clearly: the replay could not run
at all. An existing state directory with no readable generation maps the
website finding to `unanswered`, matching the production HTTP 503 path. An
`archived_final_action` that the archived website finding plus the fixed
findings do not reproduce is a fixture error.

## Mapping and buyer rule

Provider verdict to website finding:

| Verdict | Website finding |
| --- | --- |
| `Safe` | `pass` |
| `Malicious` | `fail` |
| `Suspicious` | `review` |
| `Unknown` | `review` |
| no readable generation | `unanswered` |

Buyer rule, attributed to Supplier Mind's published decision code
(`src/investigate.mjs` at the revision linked in `RESEARCH.md`):

1. any `fail` -> `HOLD`;
2. otherwise any `review` or `unanswered` -> `REVIEW`;
3. otherwise `RELEASE`.

`other_findings` are held at their archived or synthetic values. Only the
website finding changes between the archive and the local replay.

## Cases

| File | Mode | URL | Archived website | Archived action | Local expected |
| --- | --- | --- | --- | --- | --- |
| `swapped.json` | synthetic | `https://checkout.test/a` (exact demo hit) | safe | REVIEW | Malicious -> fail -> HOLD |
| `genuine.json` | archived | `https://www.siemens.com` | safe | RELEASE | Unknown -> review -> REVIEW |
| `historical-swapped.json` | archived | Google Safe Browsing public phishing test page | safe | REVIEW | Unknown -> review -> REVIEW |
| `processor.json` | synthetic | `https://processor.test/pay` (clean) | safe | RELEASE | Unknown -> review -> REVIEW |
| `sibling.json` | synthetic | `https://shop.test/a` (hit) and `https://shop.test/b` (clean) | safe | RELEASE | `/a`: HOLD; `/b`: REVIEW |
| `unknown.json` | synthetic | `https://unknown.test/pay` (clean) | safe | RELEASE | Unknown -> review -> REVIEW |

`genuine.json` and `historical-swapped.json` carry public provenance links from
`RESEARCH.md`:

- genuine run: <https://github.com/shreshth006/supplier-mind/blob/e77ba9e4cc379c1ce6832f365bafd4583f03080b/runs/2026-11-20T18-30-35-860Z-siemens.json>
- swapped run: <https://github.com/shreshth006/supplier-mind/blob/e77ba9e4cc379c1ce6832f365bafd4583f03080b/runs/2026-11-20T18-38-11-811Z-siemens-swapped-link.json>
- decision code: <https://github.com/shreshth006/supplier-mind/blob/e77ba9e4cc379c1ce6832f365bafd4583f03080b/src/investigate.mjs>

The historical swapped case records an archived false negative: the URL miner
returned `safe: true` for a known public phishing test page while adverse media
was unanswered, so the archived final action was `REVIEW`. Our baseline has no
fresh match in the demo snapshot and abstains `Unknown` -> `review` -> `REVIEW`.
The final action is unchanged; the website finding changes from `pass` to
`review`. No detection, fix or live claim is made.

## Run

Publish the deterministic demo generation once:

```powershell
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/feeds/demo --state-dir .local/demo
```

Then replay a case:

```powershell
.\.venv\Scripts\python.exe -m tools.replay --case fixtures/workflows/swapped.json --state-dir .local/demo
```

Replay reads the state directory directly and does not start the HTTP service.
If you start the local service for related HTTP checks, set
`THREAT_PROVIDER_MODE=demo` with an explicit `THREAT_PROVIDER_STATE_DIR` and
`THREAT_PROVIDER_AS_OF`; production is the default and rejects synthetic
evidence or a pinned clock.

Print or save the default allowlisted JSON record:

```powershell
.\.venv\Scripts\python.exe -m tools.replay --case fixtures/workflows/swapped.json --state-dir .local/demo --json --out .local/replay-swapped.json
```

Exit codes: `0` when the replay produced a valid record even if it differs from
the archived action; `1` when the case, state directory or snapshot could not
be replayed; `2` when `--fail-on-diff` was supplied and the actions differ.

## Default record (allowlist)

The default human summary, `--json` output and `--out` file contain only:

- `tool`, `record_version`, `case_id`, `case_sha256`;
- `evidence_mode`, `run_mode`, `run_mode_label`, `as_of`;
- `snapshot` (`expected_id`, `actual_id`, `synthetic`, `fixture_clock`,
  `checksum`, `error`) and `policy.id`;
- `actual` (`verdict`, `website_finding`, matching `source_id`/`scope`/
  `checked_at` pairs, `matched_scope`, `detections`, `reason_codes`,
  `model_id`);
- `findings` as `name`, `status`, `origin` and `website_finding` only;
- `final_action`, `changed_from_archived`;
- `archived` (`website_finding`, other finding `name`/`status`,
  `counterfactual_action`, `final_action`, `action_matches_reconstruction`,
  `source`);
- optional `comparison` with the same actual/finding/action fields.

The default record does **not** contain the submitted URL (host, path, query
or fragment), the comparison URL, free-text `provenance`/`notes`/`limitations`
or any submitted input. Error text never echoes those values. The case JSON
remains the restricted local input source; a report never copies it. The
record also never contains a feed entry key, wallet material, a receipt or a
private evaluation label.

For local debugging only, `--include-restricted` adds the submitted URL,
comparison URL, full finding provenance and free-text notes/provenance/
limitations. It prints a warning:

```powershell
.\.venv\Scripts\python.exe -m tools.replay --case fixtures/workflows/swapped.json --state-dir .local/demo --json --include-restricted
```

Do not share, publish or commit restricted output. The default commands and
tests are safe to run and inspect.
