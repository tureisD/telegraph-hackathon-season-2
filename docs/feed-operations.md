# Feed operations

This guide describes the offline demo refresh and the scheduled operational
refresh for the Telegraph URL reputation Provider. It is an operations document,
not evidence of vendor permission or live connectivity. As of **22 November
2026**, one operational CERT run has completed; recurring CERT transport and
PhishTank permission remain unverified.

## Scope and current permission status

| Source | Allowed in operational mode | Current evidence |
| --- | --- | --- |
| CERT Polska active domains | Yes, with `--source cert --allow-network` | The public data policy permits use. One dated 22 November 2026 operational run published 126,590 domain entries with `synthetic=false`; recurring access and transport are still **unverified**. The source may run alone. |
| PhishTank verified online | Only with explicit opt-in and a configured app key or explicit permission statement | One public download established feasibility only. It does not grant recurring automated access. Key registration returned sign-ups disabled during the November 2026 check. |

`--allow-network` is a safety interlock, not a permission grant. It only allows
the selected configured source to be contacted. Operational mode requires at
least one explicit `--source`; there is no implicit all-sources default. Neither
source is a launch dependency in code: a CERT-only refresh is supported, and a
disabled or failed PhishTank attempt does not erase a CERT update.

Operational mode always publishes `synthetic=false`. It refuses a state
directory whose current generation is synthetic. Fixture mode is guarded in the
other direction: it refuses a directory whose current generation is operational
with `operational_state_rejected`, even when the fixture clock is newer, and
leaves `current.json` unchanged. Keep demo and operational state in separate
directories. An empty directory remains the supported demo start.

## Offline demo (unchanged)

The existing demo command remains valid and makes no network request:

```powershell
.\.venv\Scripts\python.exe -m tools.sync_feeds --fixture-dir fixtures/feeds/demo --state-dir .local/demo
```

The explicit form is equivalent:

```powershell
.\.venv\Scripts\python.exe -m tools.sync_feeds --mode fixture --fixture-dir fixtures/feeds/demo --state-dir .local/demo
```

Fixture mode publishes a synthetic generation and rejects network-access and
PhishTank permission flags. It also exits 2 with
`operational_state_rejected` when `--state-dir` already holds an operational
generation; it does not rely on the fixture timestamp being older.

## CERT-only operational command

Linux:

```bash
cd /opt/telegraph
.venv/bin/python -m tools.sync_feeds \
  --mode operational \
  --state-dir /var/lib/telegraph \
  --source cert \
  --allow-network
```

Windows PowerShell:

```powershell
Set-Location C:\telegraph
.\.venv\Scripts\python.exe -m tools.sync_feeds `
  --mode operational `
  --state-dir C:\ProgramData\Telegraph\state `
  --source cert `
  --allow-network
```

The summary states `"coverage": "cert-only"` and
`"coverage_note": "CERT-only coverage; PhishTank not selected"`. This is the
supported configuration while CERT recurring transport remains unverified.

## Permitted PhishTank command

PhishTank is contacted only when **all** of these are true:

1. `--source phishtank` is selected.
2. `--allow-phishtank` is present.
3. A key is configured with `--phishtank-key-file` or
   `TELEGRAPH_PHISHTANK_KEY`, **or** the operator states that permitted
   recurring access exists with `--phishtank-access-confirmed`.

Use a mode-`0600` key file rather than a command-line value:

```bash
cd /opt/telegraph
.venv/bin/python -m tools.sync_feeds \
  --mode operational \
  --state-dir /var/lib/telegraph \
  --source phishtank \
  --allow-network \
  --allow-phishtank \
  --phishtank-key-file /etc/telegraph/phishtank.key
```

Windows PowerShell equivalent:

```powershell
Set-Location C:\telegraph
.\.venv\Scripts\python.exe -m tools.sync_feeds `
  --mode operational `
  --state-dir C:\ProgramData\Telegraph\state `
  --source phishtank `
  --allow-network `
  --allow-phishtank `
  --phishtank-key-file C:\ProgramData\Telegraph\secrets\phishtank.key
```

Without the opt-in or without a key/permission statement, the summary reports:

```json
{
  "source_state": {"phishtank": "disabled"},
  "disabled_sources": [
    {"source_id": "phishtank", "reason": "explicit_opt_in_required"}
  ],
  "coverage_note": "No source coverage; PhishTank disabled: explicit_opt_in_required"
}
```

The reason is `no_configured_key_or_permission` when opt-in is present but no
key or permission statement is configured. No request is attempted in either
case. Never commit the key, paste it into a shell command, or include it in an
issue or report. A service manager may set `TELEGRAPH_PHISHTANK_KEY` in the
updater's environment instead of using a key file.

To refresh both sources in one invocation:

```bash
.venv/bin/python -m tools.sync_feeds \
  --mode operational \
  --state-dir /var/lib/telegraph \
  --source cert --source phishtank \
  --allow-network \
  --allow-phishtank \
  --phishtank-key-file /etc/telegraph/phishtank.key
```

Prefer the separate schedules below. Running this combined command on the
five-minute CERT cadence would contact PhishTank more often than its intended
hourly cadence.

## Cadence

| Source | Cadence | Why |
| --- | --- | --- |
| CERT Polska | Every 5 minutes | Vendor guidance and the Provider's 30-minute stale limit. |
| PhishTank | Hourly | The vendor updates hourly; the Provider's stale limit is 3 hours. |

A source that is not selected in a run is carried forward with its latest
published check time (including a newer state published by an overlapping
job). It keeps aging and is never presented as freshly checked. The summary
reports such a source as `"attempt": "not_selected"` with
`"last_result": "retained_after_error"` and
`"error_category": "source_not_selected"`.

Each request uses a bounded timeout. The default is 15 seconds; override it with
`--timeout <seconds>` only when the vendor transport has been measured. A
timeout is a failed retrieval that retains the prior source and its original
check time.

### Overlapping refreshes

Separate CERT and PhishTank schedules may run at the same time. Each operational
run therefore captures the current snapshot id plus every source's
`checked_at`, content digest, count, ETag and Last-Modified before fetching. The
chosen policy is **merge unrelated sources, retry only a stale conditional
check**: unrelated evidence is never dropped, and the one case that cannot be
merged safely receives an explicit retry. The publisher repeats the comparison
under its writer lock:

- Sources that appeared in a newer generation but are not part of the supplied
  refresh plan are **merged unchanged**. Their entries, digest, count, ETag and
  original fetch/check times survive. The summary reports
  `refresh_plan.status` as `current` or `merged` and lists
  `refresh_plan.merged_sources`.
- A source that this run did not select is carried from the **latest**
  generation, not from the pre-fetch snapshot. It is reported with
  `attempt: "not_selected"` and its usual `source_not_selected` marker, while
  its newer content and times remain.
- A successful `200` replacement still removes entries absent from that
  source's new list. It affects only that source. Sources merged from the latest
  generation are copied exactly and are never dropped by another job's plan.
- A `304` is accepted only when it confirms the representation still retained
  under the lock. If another job replaced that source while the conditional
  request was in flight, the publisher rejects the stale plan with
  `refresh_plan_stale` (exit 2) and publishes nothing. Rerun that source's
  refresh; the retry reads the replacement generation and converges. This is
  the only case that requires an explicit retry.

The existing guards remain: a delayed writer whose check time is older than the
published source is rejected, and a generation-mode change may not carry prior
records. The OS writer lock still serializes publication.

### Unreadable prior generation

A missing `current.json` with **no retained generation files** means first
publication. An **existing pointer that cannot be read or validated under the
writer lock** is different: the updater must not treat it as an empty state and
replace evidence it could not inspect.
In that case publication aborts with `prior_generation_unreadable`:

- the `current.json` bytes, generation inventory, database digests, source
  counts and existing lookups are left unchanged;
- the CLI exits 2 with a sanitized summary containing `published: false`,
  `publication: "aborted"` and `retry: "rerun_refresh"`;
- no new generation is written.

A later retry that can read the generation publishes normally. The same rule is
exercised by the CLI and fixture-mode tests. If the pointer remains unreadable,
stop and repair storage permissions or the pointer rather than deleting state.

### Plan expected a prior generation but the pointer is absent

A refresh plan can legitimately expect a prior generation (for example, a
CERT-only update merged onto an already published CERT+PhishTank state). If
`current.json` is **absent** under the writer lock in that case, the updater
must not treat the plan as a first publication. It aborts with
`refresh_plan_previous_missing`:

- no replacement `current.json` and no staging generation are created;
- every immutable generation file is left in place;
- the CLI exits 2 with a sanitized summary containing `published: false`,
  `prior_generation: "missing"`, `publication: "aborted"`,
  `retry: "restore_current_pointer"`, `recovery: "explicit_pointer_restoration"`
  and `refresh_plan.status: "previous_missing"`.

`retry` and `recovery` describe the published-pointer path. When the failed
refresh had no pre-fetch snapshot id (the usual case for a fresh scheduled
process), the summary also reports
`recovery_if_never_published: "initialize_clean_state"`. A store that never
published a pointer has no bytes to restore; use the clean-state procedure under
[Interrupted first publication](#interrupted-first-publication). Use that
alternative only when the change record or backup history proves no pointer was
ever published; otherwise restore the known-good bytes.

The updater must not pick the newest retained snapshot as authoritative, even
when only one snapshot looks plausible. A fresh process sees the same retained
generation files and makes the same refusal. Two scheduled retries may run
before an operator intervenes; each must exit 2 with
`refresh_plan_previous_missing`, leave the pointer absent and leave the
immutable files unchanged. Only a genuinely empty store (no current pointer and
no retained `snap-*.sqlite`/`snap-*.json` evidence) initializes as a first
publication.

Recovery depends on whether this store ever published a pointer. The error
summary cannot distinguish the cases because no pointer exists, so use the
change record, backups or service history.

#### Pointer loss after a published generation

If `current.json` was previously present, restore its exact known-good bytes to
`current.json` atomically, confirm the retained generation opens and both source
lookups are answerable, then rerun the refresh. The retry converges and must
retain both sources; it must not silently drop the non-selected one. Do not
delete the retained snapshot or start a fresh state for this case.

#### Interrupted first publication

If the initial operational refresh failed after writing `snap-*.sqlite` and
`snap-*.json` but before the first `current.json`, the store never had a pointer.
There are no known-good pointer bytes to restore. Do **not** invent a pointer or
copy an arbitrary snapshot id into `current.json`. Preserve the ambiguous
directory untouched and initialize a separate clean state:

1. Stop the service and disable the scheduled refresh that targets the old
   directory. Do not run a repair write against the old directory.
2. Create a new state directory with the permissions in
   [State directory permissions](#state-directory-permissions). Keep the old
   directory intact for incident review.
3. Run a real operational refresh into the new directory. Do not copy or
   hard-link the old snapshot files. For example:

   ```bash
   sudo install -d -m 0750 -o telegraph-updater -g telegraph-readers \
     /var/lib/telegraph-recovered-20261122
   sudo -u telegraph-updater /opt/telegraph/.venv/bin/python -m tools.sync_feeds \
     --mode operational \
     --state-dir /var/lib/telegraph-recovered-20261122 \
     --source cert --allow-network
   ```

   Repeat the permitted PhishTank command from this guide if that coverage is
   required.
4. Verify the new pointer, generation, readiness and a reader lookup before
   switching the service. At minimum inspect the pointer and readiness as shown
   under [Verify a published generation](#verify-a-published-generation), and
   run one approved reader lookup through the service or replay tool against
   the new state. A missing generation, a non-empty `reasons` list or a reader
   error means the new state is not ready for use.
5. Point the updater and service at the new directory only after those checks
   pass. Retain the old ambiguous directory read-only until the incident is
   reviewed; do not merge it into the replacement or delete it as part of the
   switch.

The same tests cover both paths: interrupted first publication, refusal of an
ordinary retry, clean-state initialization, readiness and CERT/PhishTank reader
lookups.

### Conditional requests

The downloader records whether a conditional request was actually sent and
which ETag or Last-Modified value it used:

| Response | Published result |
| --- | --- |
| `304` after a request with a validator, and the retained digest/count and validator still match | Advance only `checked_at`. Keep entries, digest, count, ETag/Last-Modified and the original `fetched_at`. |
| `304` after a `200` that supplied no ETag or Last-Modified | Failed retrieval `unconditional_not_modified`. Do not advance either time. The next request is unconditional, so a later `304` is not evidence. |
| `304` whose returned validator contradicts the one sent | Failed retrieval `unverified_not_modified`. Publish a retained generation with the prior check and fetch times. |
| `304` whose retained representation changed under an overlapping publication | Reject the publication with `refresh_plan_stale`; retry the source. |

Both urllib shapes are covered: a normal response object with status 304 and
`urllib.error.HTTPError` with `code=304`. A failed retrieval always keeps the
old `checked_at` and `fetched_at`; only a confirmed `200` or a legitimate
conditional `304` advances freshness.

## Scheduler examples

### cron

Run separate jobs so each source keeps its own cadence. Replace
`/opt/telegraph` and the state path with the deployment paths.

```cron
*/5 * * * * cd /opt/telegraph && .venv/bin/python -m tools.sync_feeds --mode operational --state-dir /var/lib/telegraph --source cert --allow-network >> /var/log/telegraph/cert-refresh.log 2>&1
7 * * * *   cd /opt/telegraph && .venv/bin/python -m tools.sync_feeds --mode operational --state-dir /var/lib/telegraph --source phishtank --allow-network --allow-phishtank --phishtank-key-file /etc/telegraph/phishtank.key >> /var/log/telegraph/phishtank-refresh.log 2>&1
```

The PhishTank line may be installed only after the operator confirms permitted
access. The CERT line may be installed alone.

### systemd timer

`/etc/systemd/system/telegraph-cert-refresh.service`:

```ini
[Unit]
Description=Telegraph CERT feed refresh
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=telegraph-updater
Group=telegraph-readers
WorkingDirectory=/opt/telegraph
UMask=0027
ExecStart=/opt/telegraph/.venv/bin/python -m tools.sync_feeds --mode operational --state-dir /var/lib/telegraph --source cert --allow-network
```

`/etc/systemd/system/telegraph-cert-refresh.timer`:

```ini
[Unit]
Description=Refresh CERT every five minutes

[Timer]
OnCalendar=*:0/5
Persistent=true
RandomizedDelaySec=15

[Install]
WantedBy=timers.target
```

`/etc/systemd/system/telegraph-phishtank-refresh.service` uses the same shape
with `--source phishtank --allow-phishtank --phishtank-key-file
/etc/telegraph/phishtank.key`. Its timer should use `OnCalendar=hourly` and a
small randomized delay. Install only after permitted access is confirmed.

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now telegraph-cert-refresh.timer
# Only after permission is confirmed:
# sudo systemctl enable --now telegraph-phishtank-refresh.timer
```

### Windows Task Scheduler

Run the updater as a dedicated service account. The example creates a
five-minute CERT task; create a separate hourly task for PhishTank only after
permission is confirmed.

```powershell
$python = 'C:\telegraph\.venv\Scripts\python.exe'
$arguments = '-m tools.sync_feeds --mode operational --state-dir C:\ProgramData\Telegraph\state --source cert --allow-network'
schtasks /Create /TN "Telegraph CERT refresh" /SC MINUTE /MO 5 `
  /RU "TelegraphUpdater" `
  /TR "`"$python`" $arguments" /F
```

Supply the service-account password through the scheduler prompt or a managed
service account; do not store it in the task action or a script. For PhishTank,
add `--source phishtank --allow-phishtank
--phishtank-key-file C:\ProgramData\Telegraph\secrets\phishtank.key
--allow-network` and schedule `/SC HOURLY`. Do not put the key in the task
action.

## State directory permissions

The request service reads the state directory. The updater alone writes it.

Linux example:

```bash
sudo install -d -m 0750 -o telegraph-updater -g telegraph-readers /var/lib/telegraph
sudo install -d -m 0700 -o telegraph-updater -g telegraph-updater /etc/telegraph
sudo touch /etc/telegraph/phishtank.key
sudo chown telegraph-updater:telegraph-updater /etc/telegraph/phishtank.key
sudo chmod 0600 /etc/telegraph/phishtank.key
# Write the key with the operator's approved secret-management step.
```

- `current.json`, `snapshots/` and the `.sync.lock` file are written by the
  updater. The service account needs read and traverse permission only.
- Keep `--keep-generations` at a value that retains enough rollback copies
  without unbounded disk growth. The default is 5.
- On Windows, remove inherited permissions and grant Modify to the updater and
  Read to the service account:

```powershell
icacls C:\ProgramData\Telegraph\state /inheritance:r
icacls C:\ProgramData\Telegraph\state /grant "TelegraphUpdater:(OI)(CI)M"
icacls C:\ProgramData\Telegraph\state /grant "TelegraphService:(OI)(CI)RX"
```

- Never place the state directory, key file, raw feed downloads or refresh logs
  containing feed entries in Git. The provider does not need the vendor feed
  entries in any log.

## Verify a published generation

A successful operational command prints a JSON summary to stdout and exits 0.
Partial success (one source replaced, another retained) also exits 0. A run in
which every attempted source failed but a prior generation was retained also
publishes and exits 0: inspect `successful_sources` and `warnings` before
treating that as a healthy refresh. A semantic configuration error, a total
failure without a prior generation, a rejected generation or a network attempt
without `--allow-network` exits 2 and prints a sanitized JSON error to stderr.
Unknown flags and missing required arguments are reported by the argument
parser instead.

Check these fields in the summary:

| Field | Expected after a real refresh |
| --- | --- |
| `published` | `true` |
| `synthetic` | `false` |
| `mode` | `"operational"` |
| `coverage` | `"cert-only"`, `"phishtank-only"` or `"cert+phishtank"` |
| `source_state` | `"enabled"` or `"disabled"` for each selected source |
| `snapshot_id` | A new immutable generation name |
| `refresh_plan.status` | `"current"` or `"merged"`; an overlapping source is listed in `refresh_plan.merged_sources` |
| `sources[].attempt` | `"downloaded"`, `"unchanged"`, `"failed"`, `"not_selected"`, `"disabled"` or `"merged"` |
| `sources[].last_result` | `"downloaded"`, `"unchanged"` or `"retained_after_error"` |
| `sources[].checked_at` | Advanced only after a successful 200/304 check |
| `sources[].fetched_at` | Original successful content time; unchanged by a 304 |
| `sources[].count` | Replaced by a 200, retained by a 304 or failure |
| `sources[].invalid_rows` | PhishTank invalid-row count, whether skipped under the allowance or part of a rejected download |

Inspect the pointer without opening the SQLite file:

```bash
python -c "import json; p=json.load(open('/var/lib/telegraph/current.json')); print({k: p[k] for k in ('snapshot_id','synthetic','fixture_clock','database_sha256')})"
```

`fixture_clock` must be `null` and `synthetic` must be `false`.

Check readiness and source ages using only non-secret metadata:

```bash
python -c "from threat_provider.store import GenerationStore; r=GenerationStore('/var/lib/telegraph').readiness(); print({'snapshot_id': r.snapshot_id, 'reasons': r.reasons, 'sources': [(s.source_id, s.status, s.age_seconds) for s in r.sources]})"
```

If a local service is running, use the existing readiness probe:

```bash
python -m deploy.probe --url http://127.0.0.1:8000 --path /readyz
```

Do not paste feed entry keys or submitted URLs into a ticket when verifying.
Counts, statuses, timestamps and the snapshot identity are sufficient for
operations triage.

## Refresh semantics

| Vendor response | Published result |
| --- | --- |
| `200` with a valid feed | Replace that source's entries. Advance `checked_at` and `fetched_at`. Remove entries absent from the new list. |
| `304 Not Modified` after a request that actually sent ETag/Last-Modified, with the retained digest/count/validator still matching | Advance only `checked_at`. Retain entries, digest, count, validators and the original `fetched_at`. |
| `304` without a preceding conditional request, or with a conflicting returned validator | Failed retrieval (`unconditional_not_modified` or `unverified_not_modified`). Keep the prior check and fetch times. |
| `304` whose retained source was replaced by an overlapping publication | Reject with `refresh_plan_stale`; rerun this source. No pointer change. |
| Timeout, connection error, wrong MIME type, corrupt gzip/bzip2, empty/truncated feed or validation failure | Retain the prior source and its original `checked_at`. Record the error category and attempt time. |
| PhishTank disabled by policy or missing key/permission | Do not contact the vendor. Report the reason. Retain any prior PhishTank entries. |
| A source not selected in this run | Carry the latest published entries and original `checked_at`; report `source_not_selected`. |
| A source added by an overlapping job but absent from this plan | Merge it unchanged; report `attempt: "merged"`. |
| Plan expected a prior generation but `current.json` is absent under the writer lock | Abort `refresh_plan_previous_missing`; write no pointer or staging generation; restore the known-good pointer, verify both source lookups, then retry. |

urllib reports a normal `304` as `urllib.error.HTTPError` rather than a
successful response object. Both shapes are accepted only when the outgoing
request carried a validator. A prior source that was fetched with `200` and no
ETag or Last-Modified cannot justify a later `304`: the next request is
unconditional, so that response is treated as a failed retrieval rather than a
fresh confirmation. A 304 also cannot refresh a different source version than
the one the conditional request referenced.

A download is accepted only when it is within both the compressed and
decompressed byte limits, uses an accepted content type, and decodes as gzip,
bzip2 or plain content as configured. Redirects are restricted to the
configured HTTPS vendor host. A redirect outside that host is rejected before
content is read.

The store independently rejects a delayed writer whose check time is older than
the currently published source. That run exits 2 with a rejected-generation
error and the newer generation remains current. It also merges sources that a
newer generation gained while this refresh was fetching, and rejects an
unchanged conditional check whose retained representation changed.
`refresh_plan_stale` is the retry signal for that case.

### PhishTank invalid-row allowance

The PhishTank feed may contain a small number of individual malformed records
or URLs that the Provider's parser does not support. The measured allowance is:

```text
max(10, floor(0.01 * total_rows)) invalid rows
```

Rows within the allowance are skipped and reported as `invalid_rows` in the
summary. Above the allowance the entire download is rejected with
`too_many_invalid_rows`, and the previous generation remains current. This
keeps a mostly usable download while preventing a corrupt or partial file from
silently shrinking coverage.

### Partial failure

Each selected source is fetched independently. One source's failure does not
erase another source's successful replacement. A generation is written with
successful replacements and retained prior records for failures. If every
attempted source fails and there is no prior generation, the command exits 2
and does not publish. If a prior generation exists, a retained generation is
published so the failure metadata and original freshness times are explicit.

### Demo and operational state

Never point operational mode at `.local/demo` or any directory whose current
generation is synthetic. Operational mode exits 2 with
`synthetic_state_rejected` before contacting a vendor. The reverse check is
equally explicit: fixture mode exits 2 with `operational_state_rejected` when
the target directory holds an operational generation, including when the
fixture clock is newer, and does not change the pointer. Use a fresh state
directory for each mode; keep the demo pointer in a separate location.

## Live access status (22 November 2026)

- This document describes the commands required to operate the refresh.
- The default offline suite uses a fake vendor transport and makes no live
  request.
- **Dated single observation.** On 22 November 2026, one real `CERT` run
  (`python -m tools.sync_feeds --mode operational --source cert --allow-network
  --state-dir <new-temporary-directory>`) exited 0. It published 126,590 domain
  entries with `synthetic=false`; the generation timestamp was
  `2026-11-22T01:35:56Z`. The temporary state was discarded. This observation
  demonstrates download, parsing, validation and publication against the live
  vendor. It does not establish a recurring schedule.
- CERT recurring transport is unverified. Confirm the endpoint and response
  format with an authorized operator before enabling the five-minute timer.
- PhishTank recurring access is unverified. A single public download is not
  permission. Confirm an app key or other permitted access before enabling the
  hourly timer.
- The optional live test is skipped by default and performs one read-only CERT
  request only when explicitly enabled:

```bash
TELEGRAPH_LIVE_FEED_TESTS=1 .venv/bin/python -m pytest -q tests/test_feed_sync.py::test_live_cert_download_is_opt_in_only
```

PowerShell equivalent:

```powershell
$env:TELEGRAPH_LIVE_FEED_TESTS = '1'
.\.venv\Scripts\python.exe -m pytest -q tests/test_feed_sync.py::test_live_cert_download_is_opt_in_only
```

Never run that opt-in test as part of a default offline suite.
