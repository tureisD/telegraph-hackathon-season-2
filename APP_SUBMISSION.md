# Apps & Agents submission packet

## Entry

- **Working title:** Telegraph Invoice Guard
- **Track:** Apps & Agents
- **Primary mission:** Consumer Automation
- **Intent purchased:** `URL_SAFE_GENERAL`
- **Repository:** https://github.com/tureisD/telegraph-hackathon-season-2
- **Network:** Telegraph testnet / Ethereum Sepolia (`11155111`)
- **Working link:** repository plus reviewer-run instructions below
- **Demo link:** add the final 2-5 minute recording URL
- **Bounties star username:** add the GitHub username that starred
  https://github.com/telegraphprotocol/bounties

## Short public summary

Telegraph Invoice Guard is a buyer-side agent that reviews a supplier payment
URL before an automated invoice workflow releases funds. It purchases ranked
`URL_SAFE_GENERAL` intelligence through Telegraph, verifies the returned answer
and per-call receipt, combines the website finding with supplier identity,
processor approval, sanctions and adverse-media findings, and returns `HOLD`,
`REVIEW` or `RELEASE`. Unknown, malformed and unavailable answers fail closed
to review. The repository includes an offline Provider implementation, replay
and evaluation tooling, and a paid testnet consumer at
`apps/invoice-agent/telegraph_invoice_agent.mjs`.

## Five commercial questions

### Who is it for?

Invoice automation platforms, procurement teams and autonomous payment agents
that need to decide whether an unfamiliar supplier payment page is safe enough
to continue reviewing. The check runs once per new or changed payment URL.

### What does it improve?

The agent turns a raw URL-reputation answer into a documented invoice action.
It preserves uncertainty, verifies the URL binding and keeps other buyer-side
checks in the decision instead of allowing a favorable website result to
authorize payment by itself.

### What does it do today?

The repository contains a reproducible local Provider, buyer decision logic,
failure handling, offline replay, synthetic evaluation and measured local load
evidence. The Apps & Agents consumer can make one capped x402 purchase on
Sepolia and retain the serving miner, signal hash, cost, per-call receipt and
buyer action. **Replace this sentence with the actual receipt reference and
observed latency after the authorized paid run.**

### Why would someone adopt it?

The buyer gets a single `HOLD`, `REVIEW` or `RELEASE` outcome while retaining
the evidence that produced it. The agent fails closed on unknown or malformed
answers, limits each testnet payment explicitly and does not visit the submitted
payment URL to classify it.

### How can someone try it?

Follow `apps/invoice-agent/README.md` for the live testnet purchase or the root
README for the fully offline demo. The repository owner maintains the reference
implementation.

## Reproduction

### Offline path

Follow the root README to create the Python 3.11 environment, publish the demo
snapshot, start Uvicorn and run the local buyer integration. This path is
synthetic and does not count as a Telegraph purchase.

### Qualifying paid path

1. Install Node.js 20 or later.
2. Run `npm install` in `apps/invoice-agent`.
3. Create a fresh private case outside Git.
4. Use a funded Sepolia test wallet and set an explicit per-call cap.
5. Run `telegraph_invoice_agent.mjs` once.
6. Preserve the sanitized result and receipt in restricted storage.
7. Give reviewers the repository, exact revision and a public-safe evidence row.

## Evidence table

| Evidence | Current state | Submission reference |
| --- | --- | --- |
| Working local Provider and buyer rules | Complete, synthetic/local | Root README and `RELEASE.md` |
| Failure handling | Complete locally | `422`, `409`, `503`, malformed and unreachable paths in repository docs |
| Load and recovery evidence | Complete locally | 600-second result and recovery hashes in `RELEASE.md` |
| Autonomous Telegraph purchase | **Pending authorized run** | Add receipt hash |
| Actual serving miner and signal | **Pending authorized run** | Add miner ID and signal hash |
| Buyer action from paid response | **Pending authorized run** | Add `HOLD`, `REVIEW` or `RELEASE` |
| Reasonable live failure case | **Pending authorized run** | Add sanitized result |
| Independent developer test | Pending | Add tester and approved public-safe reference |
| Demo video | Pending | Add URL |

Do not submit until the four bold paid-run rows are complete. Apps & Agents
requires a working Telegraph purchase, and the offline evidence does not replace
it.

## Demo script (2-5 minutes)

1. **Problem (20 seconds):** an automated invoice workflow receives a supplier
   payment URL but needs evidence before continuing.
2. **Inputs (20 seconds):** show the private case structure with the URL hidden
   and the other finding statuses visible.
3. **Purchase (45 seconds):** run one capped testnet request and explain that
   Telegraph routes `URL_SAFE_GENERAL` to a ranked Provider.
4. **Evidence (45 seconds):** show the serving miner, result shape, field
   status, signal hash, cost and per-call receipt hash.
5. **Decision (30 seconds):** show how the website finding and other checks
   produce `HOLD`, `REVIEW` or `RELEASE`.
6. **Failure (30 seconds):** show that an unavailable or invalid response does
   not release payment.
7. **Reproduce (20 seconds):** show the two READMEs and state the testnet cost,
   requirements and limitations.

## Known limitations

- The paid flow is testnet economics, not production customer demand.
- The Provider baseline uses abuse-feed evidence and returns `Unknown` on an
  unconfirmed miss; it cannot claim a site is safe from absence alone.
- The committed evaluation material is synthetic; there is no 450-case blind
  quality result.
- CERT-only operation has incomplete coverage; recurring source permissions
  and PhishTank access are separate operational work.
- Local load results do not prove public deployment latency.
- A website verdict is one buyer finding and never overrides a failed supplier,
  processor, sanctions or adverse-media check.

## Final form checklist

- [ ] Team/contact information
- [ ] Apps & Agents track and Consumer Automation mission confirmed
- [ ] Working/reviewer link and exact revision
- [ ] GitHub username that starred the Telegraph bounties repository
- [ ] Successful paid purchase receipt and actual serving miner
- [ ] Testnet network, cost and spending limit disclosed
- [ ] 2-5 minute demo URL
- [ ] Beginner-friendly run instructions
- [ ] Reasonable failure case
- [ ] Short public summary
- [ ] Public update/tutorial links and independent testing evidence
- [ ] Showcase and buyer-introduction permissions selected
- [ ] Submitted through the official H2 website before 1 December 2026,
      23:59 UTC


