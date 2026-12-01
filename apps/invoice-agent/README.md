# Telegraph Invoice Agent

This is the Apps & Agents entry point. It reviews an invoice payment URL by
buying `URL_SAFE_GENERAL` intelligence through Telegraph, combines that answer
with the buyer's other invoice findings, and returns `HOLD`, `REVIEW` or
`RELEASE`.

The existing Python Provider and offline buyer references remain useful for
reproduction. This script supplies the missing paid, machine-to-machine
consumer path. A qualifying submission still needs one successful run and its
sanitized receipt.

## Safety and spending boundary

- Node.js 20 or later is required.
- The script makes at most one paid request per invocation.
- It refuses to run without an explicit `TELEGRAPH_MAX_PAYMENT_UUSDC` cap and
  refuses a cap above 100,000 micro-USDC ($0.10).
- It supports only Ethereum Sepolia (`eip155:11155111`) and Telegraph's current
  test USDC address.
- Keep `EVM_PRIVATE_KEY` and the raw case file outside Git. Use a test wallet.
- The output omits the private key, payer address and raw URL. It records an
  input digest, the returned miner, signal hash, cost and per-call receipt.

## Install

```powershell
cd apps/invoice-agent
npm install
```

Create a fresh case outside the repository. Do not reuse the committed
synthetic example as adoption evidence.

```json
{
  "case_id": "fresh-private-reference",
  "url": "https://example.com/payment-page",
  "other_findings": {
    "supplier_identity": "pass",
    "processor_approval": "pass",
    "sanctions": "pass",
    "adverse_media": "pass"
  }
}
```

Allowed finding statuses are `pass`, `fail`, `review` and `unanswered`.

## Run one paid testnet request

```powershell
$env:EVM_PRIVATE_KEY = "0x..."                  # test wallet only
$env:TELEGRAPH_MAX_PAYMENT_UUSDC = "10000"      # $0.01 maximum
node .\telegraph_invoice_agent.mjs `
  --case C:\private-evidence\invoice-case.json `
  --out C:\private-evidence\invoice-result.json
Remove-Item Env:EVM_PRIVATE_KEY
```

Keep the full result in restricted evidence storage. A public submission may
include the receipt hash, serving miner, intent, result, cost, network and buyer
action. Review the output before publishing it.

## Decision rule

| Telegraph result | Website finding |
| --- | --- |
| `Safe` | `pass` |
| `Malicious` | `fail` |
| `Suspicious` | `review` |
| `Unknown` | `review` |
| Invalid, unavailable or malformed | no release |

Any failed finding produces `HOLD`. Otherwise, any review or unanswered
finding produces `REVIEW`. Only an all-pass case produces `RELEASE`.

## Evidence required before submission

1. A successful response with `result_shape`, `field_status`, serving miner,
   signal hash and cost.
2. A valid `X-TELEGRAPH-RECEIPT` containing a per-call `receipt_hash`.
3. The final buyer action from this exact response.
4. A reasonable failure run showing that an unanswered request does not
   release payment.
5. A 2-5 minute recording showing the fresh input, purchase, result, receipt
   and buyer action without exposing the raw URL or wallet secret.


