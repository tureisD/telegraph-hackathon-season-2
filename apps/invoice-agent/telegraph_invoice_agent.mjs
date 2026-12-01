import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";

import { ExactEvmScheme } from "@x402/evm";
import { wrapFetchWithPaymentFromConfig } from "@x402/fetch";
import { privateKeyToAccount } from "viem/accounts";

const ENGINE_URL = "https://devnode.telegraphprotocol.com/engine/v1/ask";
const NETWORK = "eip155:11155111";
const TEST_USDC = "0xcc194e1a843B658526D0D5C431f670028582Ae17";
const INTENT = "URL_SAFE_GENERAL";
const ALLOWED_STATUSES = new Set(["pass", "fail", "review", "unanswered"]);
const REQUIRED_FINDINGS = [
  "supplier_identity",
  "processor_approval",
  "sanctions",
  "adverse_media",
];
const VERDICT_TO_FINDING = {
  Safe: "pass",
  Malicious: "fail",
  Suspicious: "review",
  Unknown: "review",
};

function usage() {
  return [
    "Usage:",
    "  node telegraph_invoice_agent.mjs --case <private-case.json> --out <sanitized-result.json>",
    "",
    "Required environment:",
    "  EVM_PRIVATE_KEY                 Sepolia test wallet key; never commit it",
    "  TELEGRAPH_MAX_PAYMENT_UUSDC    positive per-call cap, at most 100000 ($0.10)",
    "",
    "The command makes at most one paid Telegraph request.",
  ].join("\n");
}

function parseArgs(argv) {
  const parsed = {};
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (!["--case", "--out"].includes(flag) || !value) {
      throw new Error("invalid_arguments");
    }
    parsed[flag.slice(2)] = value;
  }
  if (!parsed.case || !parsed.out) throw new Error("invalid_arguments");
  return parsed;
}

function validateCase(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("invalid_case");
  }
  if (typeof value.case_id !== "string" || value.case_id.length === 0) {
    throw new Error("invalid_case_id");
  }
  if (typeof value.url !== "string" || value.url.length === 0) {
    throw new Error("invalid_url");
  }
  let canonical;
  try {
    canonical = new URL(value.url);
  } catch {
    throw new Error("invalid_url");
  }
  if (!["http:", "https:"].includes(canonical.protocol)) {
    throw new Error("invalid_url_scheme");
  }
  if (canonical.username || canonical.password || Buffer.byteLength(value.url, "utf8") > 256) {
    throw new Error("unsafe_or_oversize_url");
  }
  const findings = value.other_findings;
  if (!findings || typeof findings !== "object" || Array.isArray(findings)) {
    throw new Error("invalid_other_findings");
  }
  if (Object.keys(findings).sort().join("|") !== [...REQUIRED_FINDINGS].sort().join("|")) {
    throw new Error("invalid_other_findings");
  }
  for (const name of REQUIRED_FINDINGS) {
    if (!ALLOWED_STATUSES.has(findings[name])) throw new Error("invalid_finding_status");
  }
  return { ...value, canonicalUrl: canonical.href };
}

function paymentCap() {
  const raw = process.env.TELEGRAPH_MAX_PAYMENT_UUSDC;
  if (!/^[1-9][0-9]*$/.test(raw ?? "")) throw new Error("missing_payment_cap");
  const cap = BigInt(raw);
  if (cap > 100000n) throw new Error("payment_cap_too_high");
  return raw;
}

function decodeReceipt(header) {
  if (!header) throw new Error("receipt_missing");
  let receipt;
  try {
    receipt = JSON.parse(Buffer.from(header, "base64").toString("utf8"));
  } catch {
    throw new Error("receipt_invalid");
  }
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    throw new Error("receipt_invalid");
  }
  for (const key of ["receipt_hash", "miner", "intent", "amount_uusdc", "chain"]) {
    if (!(key in receipt)) throw new Error("receipt_invalid");
  }
  return receipt;
}

function classifyResult(payload, expectedUrl) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("invalid_engine_response");
  }
  const result = payload.result;
  if (!result || typeof result !== "object" || Array.isArray(result)) {
    throw new Error("invalid_result_shape");
  }
  if (!Object.hasOwn(VERDICT_TO_FINDING, result.verdict)) {
    throw new Error("invalid_verdict");
  }
  if (!Number.isInteger(result.detections) || result.detections < 0 || result.detections > 1000) {
    throw new Error("invalid_detections");
  }
  if (typeof result.url !== "string") throw new Error("result_url_missing");
  let returnedUrl;
  try {
    returnedUrl = new URL(result.url).href;
  } catch {
    throw new Error("result_url_invalid");
  }
  if (returnedUrl !== expectedUrl) throw new Error("result_url_mismatch");
  return {
    verdict: result.verdict,
    detections: result.detections,
    website_finding: VERDICT_TO_FINDING[result.verdict],
  };
}

function buyerAction(statuses) {
  if (statuses.includes("fail")) return "HOLD";
  if (statuses.some((status) => status === "review" || status === "unanswered")) {
    return "REVIEW";
  }
  return "RELEASE";
}

function safeReceipt(receipt) {
  return {
    receipt_hash: receipt.receipt_hash,
    rail: receipt.rail ?? null,
    miner: String(receipt.miner),
    intent: receipt.intent,
    amount_uusdc: String(receipt.amount_uusdc),
    epoch_id: receipt.epoch_id ?? null,
    settlement: receipt.settlement ?? null,
    chain: receipt.chain,
    tx_hash: receipt.tx_hash ?? null,
    timestamp: receipt.timestamp ?? null,
  };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const privateKey = process.env.EVM_PRIVATE_KEY;
  if (!privateKey) throw new Error("missing_private_key");
  const cap = paymentCap();
  const casePath = resolve(args.case);
  const outPath = resolve(args.out);
  if (casePath === outPath) throw new Error("output_aliases_case");

  const rawCase = await readFile(casePath, "utf8");
  const invoice = validateCase(JSON.parse(rawCase));
  const account = privateKeyToAccount(privateKey);
  const fetchWithPayment = wrapFetchWithPaymentFromConfig(fetch, {
    schemes: [{ network: NETWORK, client: new ExactEvmScheme(account) }],
    spendControls: {
      allowedAssets: [{
        network: NETWORK,
        asset: TEST_USDC,
        maxAmountPerPayment: cap,
      }],
    },
  });

  const requestBody = JSON.stringify({
    intent: INTENT,
    params: { url: invoice.url },
  });
  const response = await fetchWithPayment(ENGINE_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: requestBody,
  });

  if (response.status !== 200) {
    const failed = {
      record_version: 1,
      evidence_mode: "live_testnet",
      case_ref: `case-${createHash("sha256").update(invoice.case_id).digest("hex").slice(0, 12)}`,
      input_sha256: createHash("sha256").update(invoice.url).digest("hex"),
      intent: INTENT,
      network: NETWORK,
      provider_status: "unanswered",
      http_status: response.status,
      buyer_action: "REVIEW",
      charged: false,
    };
    await writeFile(outPath, `${JSON.stringify(failed, null, 2)}\n`, { flag: "wx" });
    console.log(JSON.stringify(failed, null, 2));
    process.exitCode = 2;
    return;
  }

  const payload = await response.json();
  const receipt = decodeReceipt(response.headers.get("x-telegraph-receipt"));
  const provider = classifyResult(payload, invoice.canonicalUrl);
  if (receipt.intent !== INTENT || receipt.chain !== NETWORK) {
    throw new Error("receipt_mismatch");
  }
  const otherFindings = Object.fromEntries(
    REQUIRED_FINDINGS.map((name) => [name, invoice.other_findings[name]]),
  );
  const action = buyerAction([provider.website_finding, ...Object.values(otherFindings)]);
  const record = {
    record_version: 1,
    evidence_mode: "live_testnet",
    case_ref: `case-${createHash("sha256").update(invoice.case_id).digest("hex").slice(0, 12)}`,
    input_sha256: createHash("sha256").update(invoice.url).digest("hex"),
    intent: INTENT,
    network: NETWORK,
    provider: {
      miner_id: payload.miner_id ?? null,
      miner_name: payload.miner_name ?? null,
      verdict: provider.verdict,
      detections: provider.detections,
      website_finding: provider.website_finding,
      result_shape: payload.result_shape ?? null,
      field_status: payload.field_status ?? null,
      signal_hash: payload.signal_hash ?? null,
      cost_usd: payload.cost_usd ?? null,
      duration_ms: payload.duration_ms ?? null,
    },
    receipt: safeReceipt(receipt),
    other_findings: otherFindings,
    buyer_action: action,
    limitations: [
      "testnet purchase",
      "a URL reputation result is one input to the invoice decision",
      "Safe does not override another failed or unanswered finding",
    ],
  };
  await writeFile(outPath, `${JSON.stringify(record, null, 2)}\n`, { flag: "wx" });
  console.log(JSON.stringify(record, null, 2));
}

main().catch(async (error) => {
  const category = error instanceof Error && /^[a-z0-9_]+$/.test(error.message)
    ? error.message
    : "unexpected_error";
  console.error(JSON.stringify({ error: category, buyer_action: null }));
  process.exitCode = 3;
});


