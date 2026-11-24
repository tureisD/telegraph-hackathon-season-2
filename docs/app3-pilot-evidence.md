# APP-3 pilot evidence - 24 November 2026

> **24 November lead freeze.** The current rule-2 fingerprint after the collector,
> freeze, timing-mode and prospective-cohort work is
> `a74331f9413d3d1748e0d88c2ac8133cd15d22c3d280ed60e047f141cf6b27b1` over 109
> files. The source-identity `fail` below was transient concurrent-edit drift;
> Git binding is now **blocked only on a Git commit/tag** (owner: release
> operator), and no release identity is claimed. The reviewer-ready historical
> freeze is `aefaa70a2174a3228a660e498ca3cda99776d906c4f127055bfc0c0de844746b`.
> Provider runtime/manifest probes remain local demo evidence. The container and
> authorized-buyer rows remain blocked exactly as listed below; a separate
> prospective cohort was added but no buyer evidence exists.

**Prepared:** 24 November 2026

**Work order:** W07/APP-3 pilot verification within existing authorization.

**Scope:** local and static preflight only. No deployment, TLS, registration,
spend, partner contact, public endpoint, targeted/routed ask or buyer evidence
was produced.

> **Evidence boundary.** The local HTTP results in this file are synthetic
> `demo`-mode evidence on loopback. They are not production, staging, targeted,
> routed, independent or buyer evidence. The container and authorized-buyer
> checks are blocked, not passed.

## 1. Outcome

| Area | Result |
| --- | --- |
| Container capability probe | `pass` - the probe completed; no Docker or Podman executable was on PATH or in the common install paths, and `wsl.exe` had no usable distribution/status. |
| Container build and smoke | `blocked` - cannot build `deploy/Dockerfile`, run the compose stack, verify non-root/read-only runtime or restart without a capable host. |
| Static deployment configuration | `pass` - `deploy.check_static` 33/33, exit 0. This is configuration evidence, not a container run. |
| Dependency check | `pass` - `pip check` reports no broken requirements. |
| Authorized buyer checkout | `blocked` - no authorized buyer/invoice checkout or configured external integration path was found; repository docs state the actual app checkout is not present. |
| Local Provider readiness | `pass` - demo mode on loopback, `/readyz` 200, both required sources fresh. |
| Local enum and Boolean probes | `pass` - typed `Malicious`/1, `Unknown`/0, Boolean `false`, Boolean 409, 422 and 503 branches observed. |
| Local manifest baseline | `pass` - enum and Boolean manifests both `baseline_pass`, exit 0. |
| Source identity binding | `blocked` - the current value is `6229e81f...612dfec` over 109 files at `2026-11-24T01:19Z`; no Git commit/tag exists. Earlier values moved while IE-1/IE-3 edited. Git binding is blocked on the commit/tag, not a failed probe. |
| External deployment, registration, paid asks | `not_run` - no authorization; out of scope for this pilot. |

**Evidence modes used:** static configuration (`S1`), local dependency check
(`S2`), local synthetic demo HTTP (`P1`-`P7`) and local fingerprint comparison
(`I1`). No operational, container, targeted, routed, independent or buyer mode
was available. `X1` was not attempted.

## 2. Status table

Allowed status values are `pass`, `fail`, `blocked` and `not_run`. Every
`blocked` or `fail` row names the missing input and owner.

| ID | Check | Status | Evidence mode | Exact result | Owner and exact missing input |
| --- | --- | --- | --- | --- | --- |
| `C1` | Container capability probe | `pass` | static host probe | `docker --version` and `podman --version` were not found; common Docker/Podman paths were absent; WSL had no usable distribution. | W07/APP-3 pilot verifier; probe completed on this host. |
| `C2` | Build `deploy/Dockerfile` | `blocked` | none | No image build was attempted. | W07 ops / W08 operator; Docker Engine or Podman on a capable local host, or a working WSL2 Linux distribution with a container engine; permission to build locally; no registry push. |
| `C3` | Compose demo smoke | `blocked` | none | Could not run the documented demo stack. | W07 ops / W08 operator; same capable host as `C2`; local image and Compose files. |
| `C4` | Non-root, read-only volume, readiness and restart | `blocked` | none | Could not inspect container UID, read-only provider mount, `/readyz` or restart. | W07 ops / W08 operator; same capable host and a local demo volume. |
| `S1` | Static deployment check | `pass` | static configuration | `deploy.check_static` exit 0; 33/33 checks passed; final line `static deployment check: passed`. Saved output `.local/app3-pilot-20261124-recheck/check-static.txt`, SHA-256 `798BF41379937C73982D860A1F781AA55408DFD80C3D14BC678EA84C108D93F8`. | Engineering owner; configuration evidence only. |
| `S2` | Dependency check | `pass` | local environment | `python -m pip check` exit 0; `No broken requirements found.` Saved output `.local/app3-pilot-20261124-recheck/pip-check.txt`, SHA-256 `672AEC65A45BED50E70229C70934A7EEBF0462595C459B83023027645D57CCCF`. | Engineering owner. |
| `B1` | Authorized buyer checkout discovery | `pass` | read-only filesystem/docs search | Rechecked on 24 November. Environment filter returned no invoice/buyer/supplier/Telegraph/APP-2/APP-3 variables. Adjacent project, Desktop, Documents and Downloads searches found no authorized buyer/invoice checkout. | APP-3 pilot verifier; discovery completed; buyer app owner is the next owner for the run. |
| `B2` | Fresh invoice through the authorized buyer path | `blocked` | none | No authorized checkout or integration path exists on this host, so no fresh invoice was run. | APP-2/APP-3 buyer app owner; authorized app checkout or integration point, named app owner, fresh invoice, written permission to run it. |
| `B3` | Preserve other findings, final action and sanitized record | `blocked` | none | Depends on `B2`; no buyer action or sanitized receipt exists. | Independent app/reviewer and buyer app owner; fresh invoice, preserved supplier/processor/sanctions/adverse-media findings, actual app action, receipt/reference and written approval of the sanitized record. |
| `P1` | Publish local demo generation | `pass` | local synthetic | `tools.sync_feeds` exit 0; `published=true`; snapshot `snap-20261121T120000Z-01d6f6e9d9`; checksum `43ec9193...f3cc`; `synthetic=true`; CERT 3 entries, PhishTank 5 entries. | Engineering owner; local fixture only. |
| `P2` | Local readiness | `pass` | local synthetic HTTP | `GET /readyz` 200; `status=ready`, `mode=demo`, `synthetic=true`, `pinned_clock=true`, `snapshot_id=snap-20261121T120000Z-01d6f6e9d9`, `policy_id=baseline-feed-only-v1`, both sources `fresh`. | Engineering owner; loopback only. |
| `P3` | Local enum typed probes | `pass` | local synthetic HTTP | Exact hit 200 `Malicious`/1; clean miss 200 `Unknown`/0; credentials input 422 `invalid_request`/`credentials`; empty state 503 `service_unavailable`/`no_generation`. | Engineering owner; not a live Provider. |
| `P4` | Local Boolean typed probes | `pass` | local synthetic HTTP | Exact hit 200 `{"safe":false}`; clean miss 409 `inconclusive`/`no_fresh_match` with no `safe` key. | Engineering owner; uncertainty branch is local only. |
| `P5` | Enum manifest baseline | `pass` | local synthetic HTTP | `tools.verify_manifest` exit 0; `baseline_pass`; 2 success + 2 branch passes, 2 model-only skipped; manifest SHA-256 `4a76c8a5...2ffb81`; report `.local/app3-pilot-20261124-recheck/verify-enum.json`, SHA-256 `48DBE3B0...A5A6D124`. | Engineering owner; loopback base was explicitly overridden. |
| `P6` | Boolean manifest baseline | `pass` | local synthetic HTTP | `tools.verify_manifest` exit 0; `baseline_pass`; 1 success + 3 branch passes, 1 model-only skipped; manifest SHA-256 `db28a852...6bd477`; report `.local/app3-pilot-20261124-recheck/verify-boolean.json`, SHA-256 `C81264C0...6182D6`. | Engineering owner; loopback base was explicitly overridden. |
| `P7` | Cleanup | `pass` | local process check | No listener remained on ports 18084 or 18085 after the recheck; `Get-NetTCPConnection` returned zero rows. The earlier 18080-18083 pass also ended clean. | Engineering owner. |
| `I1` | Bind local evidence to a Git revision | `blocked` | local fingerprint check | Stated 24 November baseline `c2eb16f0...ae91c1` over 109 files. The current value is `6229e81f...612dfec` over 109 files at `2026-11-24T01:19Z`; earlier captures `f109cd18...e83f3d4`, `14faad83...c62736`, `7d7cc86d...625c34`, `5a2f0cd7...1ed785` and `81ee9e5e...cd1019a8` appeared while IE-1/IE-3 edited evaluation and label-intake files. Provider runtime and manifest files matched the 22 November set. No Git commit/tag exists. | W08 operator / release operator; create a commit and tag for the current tree and record the fingerprint from that revision. The binding is blocked only on the missing commit/tag, not on a failed Provider probe. |
| `X1` | External deployment, registration and paid asks | `not_run` | none | Not attempted; no authorization for `A1`-`A4`. | W08 operator; public host/TLS, production state and feed permission, wallet/spend cap, registration and paid-call authorization. |

## 3. Linux and container check

### 3.1 Commands and results

```powershell
docker --version
podman --version
Get-Command docker
Get-Command podman
wsl --list --verbose
wsl --status
wsl --list --quiet
wsl --version
```

| Probe | Result |
| --- | --- |
| `docker --version` | `CommandNotFoundException`; no Docker executable. |
| `podman --version` | `CommandNotFoundException`; no Podman executable. |
| Common install paths | `C:\Program Files\Docker\...`, `C:\Program Files\RedHat\Podman\...`, `C:\Program Files\Podman\...`, `C:\ProgramData\DockerDesktop` and Chocolatey paths were all absent. |
| `wsl --list --verbose` | Exit 1 with `wsl.exe` usage/help output; no distribution listing. |
| `wsl --status` | Exit 50; no usable WSL status. |
| `wsl --list --quiet`, `wsl --version` | Exit 1 with usage/help output. |

**Conclusion:** this host has no capable Linux/container runtime for the W07
smoke. The Docker and Compose checks remain `blocked`; no image was built and no
container was started.

### 3.2 Static configuration evidence

The already documented static check was rerun after the container probe:

```powershell
.\.venv\Scripts\python.exe -m deploy.check_static
```

Result: exit 0; 34 lines of output = 33 `PASS` checks plus
`static deployment check: passed`. This covers configuration only. It does not
prove that the image builds, that UID 10001 can run it, that the provider volume
is read-only at runtime, or that a restart recovers readiness. Those remain
blocked under `C2`-`C4`.

The dependency check was rerun with:

```powershell
.\.venv\Scripts\python.exe -m pip check
```

Result: exit 0; `No broken requirements found.`

## 4. Authorized buyer checkout search

### 4.1 Search performed

```powershell
Get-ChildItem Env: | Where-Object {
  $_.Name -match 'INVOICE|BUYER|SUPPLIER|TELEGRAPH|APP2|APP3|W07'
}
Get-ChildItem -Path C:\Users\dima2\IdeaProjects -Directory -Recurse -Depth 4 |
  Where-Object { $_.Name -match '(?i)invoice|buyer|supplier|mind|app' }
Get-ChildItem -Path C:\Users\dima2\Documents,C:\Users\dima2\Desktop,C:\Users\dima2\Downloads `
  -Directory -Recurse -Depth 4 -ErrorAction SilentlyContinue |
  Where-Object { $_.Name -match '(?i)invoice|buyer|supplier|mind|telegraph' }
Get-ChildItem -Path C:\Users\dima2\IdeaProjects -Directory -Recurse -Depth 5 |
  Where-Object { $_.Name -match '(?i)supplier[-_ ]?mind|invoice[-_ ]?app|buyer[-_ ]?app' }
```

Results:

- The environment filter returned no matching variables.
- Adjacent project directories contained unrelated apps (`SkyBlink`,
  `SkyBlink-NASA`, `tokamak-flower-berlin-2026`) and the local
  `Telegraph/fixtures/buyer_enum` fixture directory. No buyer/invoice checkout
  was found.
- `Documents`, `Desktop` and `Downloads` returned no matching directories.
- The exact `supplier-mind`, `invoice-app` and `buyer-app` directory search
  returned no matches.
- [Buyer enum integration](buyer-enum-integration.md) states that the actual
  app checkout is not in this repository and that its tools and fixtures are
  the offline contract prepared for the authorized app owner.
- [Invoice-app integration](invoice-app-integration.md) states that its adapter
  is a local reference integration, not independent app consumption.

The search covered environment variables, adjacent `IdeaProjects` directories,
Desktop/Documents/Downloads and repository docs; it was not a full-disk scan. A
checkout outside those locations, or a configured remote integration unknown to
this host, still needs the app owner's input.

### 4.2 Local reference is not buyer evidence

`tools/invoice_app_demo.py`, `tools/buyer_enum_integration.py` and
`fixtures/buyer_enum/` are useful local reference artifacts. They were not run
as a substitute for the buyer's real decision path, and no local mock, replay or
prior `.local/final*` output is counted as buyer evidence.

**Blocked evidence.** A fresh invoice through the authorized app, the actual app
action, preserved other findings and a sanitized receipt/reference require the
buyer app owner's checkout, a named owner, a fresh invoice and written
permission. That input is absent; `B2` and `B3` remain `blocked`.

## 5. Local Provider preflight

### 5.1 Commands and state

The local smoke used a fresh ignored state directory and loopback listeners only.
It was orchestrated with an inline Python subprocess harness; the underlying
commands were:

```powershell
.\.venv\Scripts\python.exe -m tools.sync_feeds `
  --fixture-dir fixtures/feeds/demo `
  --state-dir .local/app3-pilot-20261124-recheck/demo-state

$env:THREAT_PROVIDER_MODE = "demo"
$env:THREAT_PROVIDER_STATE_DIR = ".local/app3-pilot-20261124-recheck/demo-state"
$env:THREAT_PROVIDER_AS_OF = "2026-11-21T12:00:00Z"
.\.venv\Scripts\python.exe -m uvicorn threat_provider.api:app `
  --host 127.0.0.1 --port 18084 --log-level warning --no-access-log
```

A second Uvicorn listener used the empty
`.local/app3-pilot-20261124-recheck/empty-state` directory on port 18085 to
exercise the 503 branch:

```powershell
$env:THREAT_PROVIDER_STATE_DIR = ".local/app3-pilot-20261124-recheck/empty-state"
.\.venv\Scripts\python.exe -m uvicorn threat_provider.api:app `
  --host 127.0.0.1 --port 18085 --log-level warning --no-access-log
```

Both listeners bound to `127.0.0.1` only. This recheck used ports 18084/18085;
the earlier 18080-18083 artifacts remain under `.local/app3-pilot-20261124`.

`tools.sync_feeds` returned `published: true` with:

- snapshot `snap-20261121T120000Z-01d6f6e9d9`;
- checksum `43ec9193253bffe6eda931036cdaeb09ba0aafff05d274f49cef7c0b754ef3cc`;
- `synthetic: true`;
- CERT 3 entries and PhishTank 5 entries, both `fresh`.

### 5.2 Readiness and typed probes

`GET http://127.0.0.1:18084/readyz` returned 200:

```json
{"status":"ready","mode":"demo","synthetic":true,"pinned_clock":true,
 "snapshot_id":"snap-20261121T120000Z-01d6f6e9d9",
 "policy_id":"baseline-feed-only-v1","degraded":false,
 "sources":[{"source_id":"cert","status":"fresh","required":true,"age_seconds":0},
            {"source_id":"phishtank","status":"fresh","required":true,"age_seconds":0}],
 "reasons":[]}
```

| Probe | HTTP | Body |
| --- | --- | --- |
| Enum exact hit `https://checkout.test/a` | 200 | `Malicious`, `detections: 1` |
| Enum clean miss `https://merchant.test/pay` | 200 | `Unknown`, `detections: 0` |
| Enum credential-bearing input | 422 | `invalid_request`, `credentials` |
| Enum empty state | 503 | `service_unavailable`, `no_generation` |
| Boolean exact hit | 200 | `{"safe":false}` |
| Boolean clean miss | 409 | `inconclusive`, `no_fresh_match`, no `safe` key |

The durable probe record is
`.local/app3-pilot-20261124-recheck/http-probes.json`, SHA-256
`D3A4FC7F80B96B676653BD09844E96E3C9444738F1782660D62452C8DFC41A81`.
It was captured at `2026-11-24T01:10:46Z`.

### 5.3 Manifest baselines

```powershell
.\.venv\Scripts\python.exe -m tools.verify_manifest `
  --manifest miners/url-reputation/miner.yaml `
  --base-url http://127.0.0.1:18084 `
  --no-evidence-base-url http://127.0.0.1:18085 `
  --out .local/app3-pilot-20261124-recheck/verify-enum.json

.\.venv\Scripts\python.exe -m tools.verify_manifest `
  --manifest miners/url-reputation/miner.boolean-candidate.yaml `
  --base-url http://127.0.0.1:18084 `
  --no-evidence-base-url http://127.0.0.1:18085 `
  --out .local/app3-pilot-20261124-recheck/verify-boolean.json
```

| Manifest | Result | Manifest SHA-256 | Report SHA-256 |
| --- | --- | --- | --- |
| Enum | `baseline_pass`, exit 0; 2 success checks + 2 branch passes; 2 model-only skipped | `4a76c8a5b24a7b3ccaaab484b688a5fd41cb3145bc291f9cd91792bfa12ffb81` | `48DBE3B09B7C29926570FF6FFBBA00F059336A37340BBBB283034926A5A6D124` |
| Boolean | `baseline_pass`, exit 0; 1 success check + 3 branch passes; 1 model-only skipped | `db28a852a1084ad3af45d550957d3f07712be09fbc3306ec40b4e85edd6bd477` | `C81264C05FDA1DC6FCC19BA5B8037A8E6E085C70B7D47B4770421D65686182D6` |

The verifier explicitly reported that the declared loopback `base_url` was
overridden for the local test and that the public base was not verified. The
reports are local baseline evidence, not registration or node activation.

### 5.4 Cleanup

After both runs, `Get-NetTCPConnection -LocalPort 18084,18085 -State Listen`
returned zero rows. No Provider process remained.

## 6. Source identity recheck

`tools.load_test --fingerprint-only` was rerun through `2026-11-24T01:19Z`.

- Stated 24 November baseline: `c2eb16f0...ae91c1` over 109 files.
- Current value: `6229e81f...612dfec` over 109 files at
  `2026-11-24T01:19Z`.
- Earlier captures observed while IE-1/IE-3 edited evaluation and label-intake
  files: `f109cd18...e83f3d4`, `14faad83...c62736`, `7d7cc86d...625c34`,
  `5a2f0cd7...1ed785`, `92840456...35363d` and `81ee9e5e...cd1019a8`.
- Saved snapshot: `.local/app3-pilot-20261124-recheck/fingerprint-last-observed.json`
  (`6229e81f...`, SHA-256
  `A1AA37823A6D967B9E82276F9E637C05930722BFA882C15FA0B1ABC6DD296794`).
  Earlier recheck snapshots `fingerprint.json`, `fingerprint-current.json`,
  `fingerprint-latest.json` and `fingerprint-final-capture.json` record the
  intermediate values.

Comparing the saved snapshot's file-level entries with
`.local/fingerprint-final5.json` showed nine changed files, all in the
IE-1/IE-3 evaluation and collection area:

| File | Area |
| --- | --- |
| `evaluation/freeze.py` | IE-3 |
| `fixtures/evaluation/sampling-frame.json` | IE-1 |
| `tests/test_collect_candidates.py` | IE-1 |
| `tests/test_evaluation_freeze.py` | IE-3 |
| `tests/test_evaluation_sampling.py` | IE-1 |
| `tests/test_label_intake.py` | IE-3 |
| `tools/collect_candidates.py` | IE-1 |
| `tools/freeze_predictions.py` | IE-3 |
| `tools/label_intake.py` | IE-3 |

Provider runtime files, the manifests, deploy configuration and feed fixtures
matched the 22 November set. The concurrent changes are not part of this pilot.
Because the tree was still moving, no fingerprint value is a stable release
identity. No Git commit or tag exists.

The `I1` row is therefore `blocked` on the release operator's commit/tag, not
on a failed Provider probe. Recompute the fingerprint after the final edit,
record the commit and image digest, then bind the pilot evidence to that
revision. Do not claim a release identity before the commit exists.

## 7. 24 November prospective-cohort buyer recheck

Rechecked at `2026-11-24T01:35Z` for an authorized buyer checkout/integration
path and a fresh invoice.

```powershell
Get-ChildItem Env: | Where-Object {
  $_.Name -match 'INVOICE|BUYER|SUPPLIER|TELEGRAPH|APP2|APP3|W07'
}
Get-ChildItem -Path C:\Users\dima2\IdeaProjects -Directory -Recurse -Depth 4 |
  Where-Object { $_.Name -match '(?i)supplier[-_ ]?mind|invoice[-_ ]?app|buyer[-_ ]?app|invoice|buyer' }
```

Results:

- No matching environment variables were present.
- The repository search returned only the local `fixtures/buyer_enum`
  directory. No external buyer checkout or integration project was found.
- [Buyer enum integration](buyer-enum-integration.md) still states that the
  actual app checkout is not in this repository.
- [Invoice-app integration](invoice-app-integration.md) still describes the
  local adapter as a reference integration, not independent app consumption.
- [APP-3 operator handoff](app3-operator-handoff.md) rows `E14` and `E15`
  remain `blocked` on the authorized buyer checkout.

No fresh invoice was run. No enum Provider decision was made through a buyer
path. No other findings, final action or receipt were captured. The local
`tools.invoice_app_demo.py` adapter and `fixtures/buyer_enum/` fixtures were
**not** used as buyer evidence.

Status: `B1` remains a completed discovery check; `B2` and `B3` remain
`blocked`. No buyer row was promoted.

Exact owner/input still needed: **APP-2/APP-3 with the buyer app owner** —
authorized buyer checkout or integration point, named app owner, fresh invoice,
written permission to run it, enum Provider endpoint/access, preserved
supplier/processor/sanctions/adverse-media findings, actual final action,
receipt/reference, and independent app/reviewer approval of the sanitized
record.

## 8. Handoff updates

Only [app3-operator-handoff.md](app3-operator-handoff.md) was updated for
status, and only where the pilot directly verified the change:

- a 24 November pilot note linking this file;
- `P9` now records the recheck fingerprint and that Git binding is blocked only
  on the commit/tag, not on a failed probe;
- `I1` in this record was reclassified from `fail` to `blocked` on the missing
  commit/tag after the recheck;
- `E07` names the missing Docker/Podman/WSL capability and the already-passing
  33/33 static check;
- `E14` and `E15` name the authorized buyer checkout as a missing input;
- the cross-link list now includes this pilot record.

No APP-3 row was promoted to `pass`. Container, buyer, targeted, routed and
independent evidence remain blocked or not run.

## 9. Cross-links

- [APP-3 operator handoff](app3-operator-handoff.md)
- [Release evidence and operator checklist](../RELEASE.md)
- [Review assignments and current standing](../CODE_REVIEW.md)
- [Deployment and rollback notes](../deploy/README.md)
- [Buyer enum integration](buyer-enum-integration.md)
- [Invoice-app integration](invoice-app-integration.md)
- [Feed operations](feed-operations.md)
- [URL reputation miner manifest](../miners/url-reputation/README.md)
- [Official rules](https://hackathon.telegraphprotocol.com/rules)
- [Official timeline](https://hackathon.telegraphprotocol.com/timeline)
