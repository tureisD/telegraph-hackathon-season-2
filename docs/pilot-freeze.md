# Pilot freeze — 30-case batch-001 historical replay

**Status date: 24 November 2026. This is a tool-validation freeze, not a quality
claim.** No labels were read or assigned. The admitted roster contains **0 / 450
labels**, and the checkout has no real reviewer-held blind set or buyer-issued
action set.

This document is public-safe. Candidate URLs, case IDs and per-case digests are
not published. The restricted freeze manifest, admitted roster, artifact and
source-provenance record stay under `.local/` (Git-ignored) and are not part of
a public release.

## Artifact identity

| Item | Value |
| --- | --- |
| Artifact path | `.local/pilot/2026-11-24/freeze/pilot-feed-only-freeze.json` |
| Artifact file SHA-256 | `aefaa70a2174a3228a660e498ca3cda99776d906c4f127055bfc0c0de844746b` |
| Artifact content checksum | `sha256:ad68d1237450fddd6e0a8592e75762fd5c1ac87ba84323b65b230aebb34f56c7` |
| Schema | `evaluation-freeze/1` |
| Evidence mode | `operational` |
| Decision mode | `historical_replay` |
| Fixture-only | `false` |
| Labels included | `false` |
| Admitted cases | **30** |
| Split | **blind** |
| Policy | `baseline-feed-only-v1` |
| Model | none |
| Decision instant | `2026-11-24T00:40:00Z` |
| Artifact generated at | `2026-11-24T00:41:00Z` |
| Verdict counts | `Safe 0`, `Suspicious 0`, `Malicious 30`, `Unknown 0` |

The artifact was verified with:

```powershell
.\.venv\Scripts\python.exe -m tools.freeze_predictions verify `
  --artifact .local\pilot\2026-11-24\freeze\pilot-feed-only-freeze.json
```

`verify` reported the schema, `decision mode: historical_replay`, `evidence:
operational`, 30 cases, policy `baseline-feed-only-v1`, no model, no labels, and
the content checksum above.

## Pinned snapshot and replay evidence

| Item | Value |
| --- | --- |
| Snapshot id | `snap-20261124T003837Z-6e83d37bd0` |
| Snapshot checksum | `e49360cb28eea357f925cfe043fc42cb2338df8c0bb26d178bc7347d34b70e65` |
| Snapshot created | `2026-11-24T00:38:37.880417Z` |
| Source | CERT-only |
| Source entries | 126,849 |
| Source checked | `2026-11-24T00:38:32.643117Z` |
| CERT freshness expires | `2026-11-24T01:08:32.643117Z` |
| Synthetic | `false` |
| Fixture clock | none |

Each admitted case was discovered on **22 November 2026**, before both the
snapshot creation and the `2026-11-24T00:40:00Z` decision instant. The decision
instant is after the snapshot's source check and before CERT freshness expiry,
so the pinned generation existed and was fresh at the decision time.

This is **historical replay**: the decision instant is reconstructed from a
snapshot that existed at that time. It is not a prospective live run. The
artifact records `decision_mode=historical_replay`; `evidence_mode` remains
`operational` because every opened generation is `synthetic=false` with no
fixture clock.

The 16 later pilot rows observed at `2026-11-24T00:45:00Z` are excluded. They
occurred after the pilot batch generation and the historical decision instant
and are leads, not admitted cases. They are not in this freeze.

## Admitted roster and fallback status

IE-1's admitted roster was present and used; **no fallback to the preserved
batch-001 candidates file was needed**. It contains exactly the 30 batch-001
CERT-discovered cases, all with `split=blind`, no labels, no duplicate case IDs,
and no later pilot rows.

| Input | Digest |
| --- | --- |
| Admitted cases file raw SHA-256 | `3ab26aa5349d514873a3b26e708d76cd8134f63b79de48db433be2e042a8cec8` |
| Admitted cases canonical-row SHA-256 | `3ab26aa5349d514873a3b26e708d76cd8134f63b79de48db433be2e042a8cec8` |
| Admission summary SHA-256 | `e1b31fdf9141ce7f98c0c2c8efe9c41132c15f17af0255f4ea0ad46edbf0d837` |
| Restricted freeze manifest SHA-256 | `ebf03410401b8fb1aaf458aeaefc098e28afa15dca652ed32a9191cb959b87b2` |
| Restricted freeze manifest bytes | 6,677 |

IE-1 normalized the admitted JSONL after the initial read. The final raw-file
and canonical-row digests now agree at `3ab26aa5…`; the row content was
unchanged, and the restricted manifest and artifact were not re-frozen. The
initial raw file observed `dd78a712…` before normalization; that value is
retained in the private source-provenance record for reconciliation. The content
matches the preserved batch-001 30-case set exactly.

The 30 admitted rows are all CERT domain candidates from one campaign and one
stratum (`unfamiliar_threat`). They are **sampled candidates, not labels**.
They are not evidence of dangerousness or benignness.

## Interpretation limits

- The feed-only baseline matches every admitted CERT domain, so all 30 frozen
  verdicts are `Malicious`. This follows from selecting CERT-listed roots; it is
  not recall, precision or a dangerous-pass result.
- No labels exist. False-hold, dangerous-pass, coverage, review burden and
  buyer-action metrics cannot be computed.
- This is a historical replay against a CERT-only snapshot. It is not a
  prospective operational run and not a buyer trial.
- The freeze file digest proves exact file identity when the custodian records
  it. It does not prove label independence, a real operational run or quality.
- The 16 later pilot rows remain excluded leads; do not add them to this freeze
  or reuse the `00:40Z` decision time for them.

## Exact reviewer/custodian next steps

1. Independently verify the artifact and compute its raw file SHA-256 before
   unblinding:
   ```powershell
   .\.venv\Scripts\python.exe -m tools.freeze_predictions verify `
     --artifact .local\pilot\2026-11-24\freeze\pilot-feed-only-freeze.json
   (Get-FileHash -Algorithm SHA256 `
     -LiteralPath .local\pilot\2026-11-24\freeze\pilot-feed-only-freeze.json).Hash.ToLower()
   ```
   The expected file SHA-256 is
   `aefaa70a2174a3228a660e498ca3cda99776d906c4f127055bfc0c0de844746b`.
2. Record that value as `freeze_sha256` in the independent
   `label-custody/1` attestation, outside Git, before opening blind labels.
   Record the labels-file SHA-256 as `labels_sha256` after the labels file is
   final.
3. Keep the 30 case-to-label mappings outside Git. Current labels: **0 / 450**.
   Do not assign labels from the feed hit; use independent evidence.
4. After labels are frozen and attested, run blind intake with the sealed
   artifact. Do **not** substitute a flat decisions row while custody names a
   freeze digest:
   ```powershell
   .\.venv\Scripts\python.exe -m tools.label_intake `
     --labels <PRIVATE_LABELS_JSONL> `
     --decisions .local\pilot\2026-11-24\freeze\pilot-feed-only-freeze.json `
     --custody <CUSTODY_ATTESTATION_JSON> `
     --scope blind `
     --public-report <PUBLIC_AGGREGATE_REPORT_JSON> `
     --private-diagnostics <PRIVATE_DIAGNOSTICS_JSON>
   ```
5. Label rows may omit `url`; ID-only rows are valid. If a row supplies `url`,
   it must canonicalize to the same URL as the frozen case. Do not copy a
   sibling-path or search-result URL.
6. Return only the allowlisted aggregate report. Keep case IDs, URLs,
   provenance, reviewer identity and private diagnostics outside public output.

No real reviewer labels, operational prospective run, buyer-issued action or
network call is represented by this pilot freeze.
