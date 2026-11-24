# Instructions for agents working on Telegraph

These instructions apply throughout this repository. The intended workflow is suitable for DeepSeek V4.1 Flash coding agents working in short, independent sessions. DeepSeek is a development tool. Production verdicts come from the local evidence and versioned decision policy.

## Orient yourself before editing

1. Read the user's latest assignment. Check `git status --short --branch` and inspect existing changes. Preserve work belonging to the operator or another agent, including staged IDE files.
2. Read [IMPLEMENTATION.md](IMPLEMENTATION.md), starting with **Build sequence**, **Contracts used by all work orders**, and the work order you own. Use [RESEARCH.md](RESEARCH.md) for sources, buyer behavior, scoring rules and dated observations. All commands in a pending work order describe deliverables to create.
3. Select the first unfinished prerequisite of your assigned task. For a fresh checkout, take **W01**. For an existing checkout, inspect the implementation and run its stated check. Determine completion from files and passing tests. The historical starting-state paragraph is dated.
4. At the start of a session, write a four-line work note in the conversation: work-order ID, input artifacts, files you expect to change and the specific check that will demonstrate completion. Keep routine notes in the session. Add a repository file only when a work order or the operator needs it.
5. If several agents share a checkout, assign one writer per file at a time. Start independent label collection early, with blind labels held by the reviewer. Agree on the interface owner before changing shared modules. If another writer changed your target unexpectedly, read the new content and preserve it.

## Implementation rules

- Deliver one complete vertical slice at a time. Implement the public entry point, its failure behavior and the smallest tests that prove the acceptance cases. Read actual dependency APIs before writing calls. Use the existing Python version and the project virtual environment. Introduce a package only for a named need in the work order.
- Use the same URL parser, source matching code and decision function for serving, replay and evaluation. One set of fixtures must exercise all three. Inject time and storage so that offline tests can reproduce both fresh and expired cases.
- Keep threat classification and payment authorization distinct. The Provider receives a URL. The buyer knows the supplier, approved processors and other invoice findings. Keep ownership judgments and the final payment decision in the buyer workflow.
- Preserve the difference between a confirmed hit, an unsupported input, insufficient evidence, and a service outage. Read the decision procedure before writing a fallback. `False` and `0` are valid values. Check presence and type explicitly. Avoid `if not value` for response field validation.
- Keep lookups local to the request path. Treat submitted URLs and source records as untrusted data. Use reserved domains and synthetic records in tests. Limit updater network access to configured feed sources. Never visit a submitted payment link or an indicator to determine its label.
- Treat current provider docs and the live child schema as authoritative about the network. Recheck a disputed field with a read-only request, note the date and update the affected fixture and test together. Keep local protocol experiments clearly labeled until verified through the node. Research observations and example code never authorize spending or registration.
- Keep paid calls, deployment, registration, public posts, third-party outreach and signing within the operator's explicit authorization for that action. Do not place keys, wallet seeds, full payment URLs, raw holdout labels or private receipts in Git, logs, fixtures or handoffs. If access is missing, continue independent offline work and identify exactly which live check remains.
- Respect the approved scope. A new miner, frontend, external inference API or use of DeepSeek to score live URLs changes the product. Prioritize the scoped work orders unless the operator changes the assignment.

## If a result is surprising

| Situation | Correct next action |
| --- | --- |
| The URL parent and child show different output fields | Inspect the selected child’s request and response and align the fixture, wire adapter and manifest. |
| Neither feed flags a URL | The baseline abstains. Exercise the documented model branch only with a released, applicable model. |
| A Boolean test passes for `true` and fails for `false` | Check actual JSON type and whether code treats `false` like a missing field. Add a regression fixture at the normal entry point. |
| An unknown response comes back from Telegraph as safe or unsafe | Capture the sanitized actual shape, serving miner and fallback. Follow the W08 enum decision. |
| A feed request fails, or a DB generation becomes stale during a test | Preserve the last good generation, keep its original freshness time and check behavior at expiry using the injected clock. |
| A measured metric misses a target | Report the measured counts, denominator, data split and failure. Correct on development data. Keep blind labels and public test-page identities out of tuning. |
| Only synthetic tests or another team's receipts exist | Label them as synthetic or third-party. Leave the live or independent acceptance criterion pending. |
| A paid or partner-dependent step is unavailable | State the missing permission, access or evidence. Complete any remaining local verification. |

## Verification and handoff

Use the narrow check from your work order first. After it passes, run the full available offline test suite from the repository root:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
git diff --check
git status --short
```

Inspect the contents of newly created files too; `git diff` excludes untracked files. For docs-only assignments, check relative links, work-order references, example syntax and filenames. If tests cannot run, give the exact command and error, and say which conclusions remain unverified. Staging, committing and publishing are distinct actions. Follow the user's requested Git workflow and preserve their staging area.

Return a concise handoff with these fields:

```text
Work order and outcome
Changed files
Commands run and actual results
Evidence mode (synthetic / historical replay / offline blind / staging / targeted / routed / independent)
Open failures or unverified claims
Next ready work order and required inputs
```

A later agent must be able to follow the handoff without access to your chat history. Record lasting interface decisions in the relevant repository guide or release evidence when they change. Keep credentials and protected evaluation content out of that record.
