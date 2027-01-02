// Pure formatting, validation, and status helpers for Marketplace Earnings
// (#787) and owner-initiated Resale (#788). Exact BigInt arithmetic only:
// never use floating-point Number math on wei or token base units.

const HEX_UINT256 = /^0x[0-9a-fA-F]{1,64}$/;
const DECIMAL_AMOUNT = /^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/;

export function parseHexBigInt(value) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!HEX_UINT256.test(trimmed)) return null;
  try {
    return BigInt(trimmed);
  } catch {
    return null;
  }
}

export function formatTokenDecimal(hexAmount, decimals = 0) {
  const value = parseHexBigInt(hexAmount);
  if (value === null) return "";
  const dec = Number.isInteger(decimals) && decimals >= 0 && decimals <= 36 ? decimals : 0;
  if (dec === 0 || value === 0n) return value.toString(10);
  const raw = value.toString(10);
  if (raw.length <= dec) {
    const padded = `0.${"0".repeat(dec - raw.length)}${raw}`;
    return padded.replace(/0+$/, "").replace(/\.$/, "");
  }
  const split = raw.length - dec;
  const whole = raw.slice(0, split);
  const frac = raw.slice(split).replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : whole;
}

export function parseDecimalToHex(decimalStr, decimals = 0) {
  const text = String(decimalStr ?? "").trim();
  if (!DECIMAL_AMOUNT.test(text)) {
    return { ok: false, error: "Enter a valid positive amount." };
  }
  const dec = Number.isInteger(decimals) && decimals >= 0 && decimals <= 36 ? decimals : 0;
  const [whole, frac = ""] = text.split(".");
  if (frac.length > dec) {
    return {
      ok: false,
      error: dec === 0
        ? "Enter a whole number."
        : `Use at most ${dec} decimal place${dec === 1 ? "" : "s"}.`,
    };
  }
  const scaled = `${whole}${frac.padEnd(dec, "0")}`.replace(/^0+/, "");
  if (!scaled) {
    return { ok: false, error: "Amount must be greater than zero." };
  }
  try {
    const value = BigInt(scaled);
    if (value <= 0n) {
      return { ok: false, error: "Amount must be greater than zero." };
    }
    return { ok: true, hex: `0x${value.toString(16)}`, value };
  } catch {
    return { ok: false, error: "Amount is out of range." };
  }
}

export function formatDeciPercent(cut) {
  const n = Number(cut) || 0;
  const whole = Math.trunc(n / 10);
  const frac = Math.abs(n % 10);
  return frac === 0 ? `${whole}%` : `${whole}.${frac}%`;
}

// Estimate a single sale in token base units. A nominal percentage is not
// the effective share when the seller amount rounds down.
export function computeResaleSplitPreview(priceHex, decimals, symbol, resellerCut) {
  const price = parseHexBigInt(priceHex);
  if (price === null || price <= 0n) return "";
  if (!Number.isInteger(resellerCut) || resellerCut < 0 || resellerCut > 1000) return "";
  const scaled = price * BigInt(resellerCut);
  const resellerAmt = scaled / 1000n;
  const royaltyAmt = price - resellerAmt;
  const unit = symbol || "units";
  const seller = formatTokenDecimal(`0x${resellerAmt.toString(16)}`, decimals);
  const royalties = formatTokenDecimal(`0x${royaltyAmt.toString(16)}`, decimals);
  if (scaled % 1000n !== 0n) {
    return `Estimate per copy after rounding · ${seller} ${unit} to your Earnings · ${royalties} ${unit} royalties`;
  }
  return `Estimate per copy · ${seller} ${unit} to your Earnings (${formatDeciPercent(resellerCut)}) · ${royalties} ${unit} royalties (${formatDeciPercent(1000 - resellerCut)})`;
}

/**
 * Formats each currency total separately. Never sums different currencies or
 * fabricates a fiat conversion.
 */
export function earningsTotalBadges(totals) {
  if (!Array.isArray(totals)) return [];
  return totals
    .map((entry) => {
      if (!entry || typeof entry !== "object") return null;
      const amount = parseHexBigInt(entry.amount);
      if (amount === null || amount <= 0n) return null;
      const display = typeof entry.amount_display === "string" && entry.amount_display.trim()
        ? entry.amount_display.trim()
        : `${formatTokenDecimal(entry.amount, entry.decimals)} ${entry.symbol || "units"}`;
      return {
        payToken: String(entry.pay_token || "").toLowerCase(),
        symbol: String(entry.symbol || ""),
        display,
      };
    })
    .filter(Boolean);
}

export function validateResaleForm({
  priceText,
  payToken,
  quantityText = "1",
  accessBalanceHex = "0x0",
  decimals = 6,
  payTokens = [],
}) {
  const token = String(payToken || "").trim().toLowerCase();
  if (!token || !/^0x[0-9a-f]{40}$/.test(token)) {
    return { ok: false, error: "Choose a payment currency." };
  }
  if (payTokens.length && !payTokens.some((t) => String(t.address || "").toLowerCase() === token)) {
    return { ok: false, error: "Choose a supported payment currency." };
  }
  const priceParsed = parseDecimalToHex(priceText, decimals);
  if (!priceParsed.ok) {
    return { ok: false, error: priceParsed.error };
  }
  const qtyParsed = parseDecimalToHex(String(quantityText || "1"), 0);
  if (!qtyParsed.ok) {
    return { ok: false, error: "Enter a whole number of copies greater than zero." };
  }
  const balance = parseHexBigInt(accessBalanceHex);
  if (balance === null || qtyParsed.value > balance) {
    return { ok: false, error: "Quantity exceeds the copies held in your wallet." };
  }
  return {
    ok: true,
    priceHex: priceParsed.hex,
    quantityHex: qtyParsed.hex,
    payToken: token,
  };
}

export function shortContractAddress(addr) {
  const text = String(addr || "").trim();
  if (text.length < 12) return text;
  return `${text.slice(0, 6)}…${text.slice(-4)}`;
}

export function withdrawAttemptStatusCopy(attempt) {
  if (!attempt || typeof attempt !== "object") return "";
  switch (attempt.progress) {
    case "awaiting_approval":
      return attempt.amount_display
        ? `Approve withdrawal in Wallet or Inbox. The estimated amount is ${attempt.amount_display}.`
        : "Approve withdrawal in Wallet or Inbox.";
    case "signed_awaiting_broadcast":
      return "Signed in Wallet — resume to send this withdrawal.";
    case "awaiting_chain_settlement":
      return "Withdrawal submitted — waiting for network confirmation.";
    case "awaiting_external_wallet_result":
      return "Waiting for your connected wallet to confirm this withdrawal.";
    case "outcome_unknown":
      return "Withdrawal outcome is still unconfirmed. Check status before retrying.";
    default:
      return "Withdrawal in progress.";
  }
}

export function resaleAttemptStatusCopy(attempt) {
  if (!attempt || typeof attempt !== "object") return "";
  const isCancel = attempt.kind === "cancel";
  const isRevoke = attempt.kind === "revoke";
  const stepPrefix = attempt.total_steps === 2
    ? `Step ${attempt.step} of 2: `
    : "";
  const actionName = isRevoke
    ? "Revoke resale approval"
    : isCancel
    ? "Cancel resale listing"
    : attempt.stage === "operator_approval"
    ? "Resale approval"
    : "List for resale";
  switch (attempt.progress) {
    case "awaiting_approval":
      return `${stepPrefix}Approve "${actionName}" in Wallet or Inbox.`;
    case "ready_for_list_step":
      return "Resale approval confirmed. Continue to submit your listing.";
    case "signed_awaiting_broadcast":
      return `${stepPrefix}Signed — resume to submit "${actionName}".`;
    case "awaiting_chain_settlement":
      return `${stepPrefix}${actionName} submitted — waiting for network confirmation.`;
    case "awaiting_external_wallet_result":
      return `${stepPrefix}Waiting for your connected wallet to finish "${actionName}".`;
    case "outcome_unknown":
      return `${stepPrefix}${actionName} outcome is unconfirmed. Check status before trying again.`;
    default:
      return `${stepPrefix}${actionName} in progress.`;
  }
}

export function autoResumeKeyForAttempt(attempt) {
  if (!attempt || typeof attempt !== "object") return "";
  const id = String(attempt.attempt_id || "").trim();
  const progress = String(attempt.progress || "").trim();
  if (!id) return "";
  if (progress !== "signed_awaiting_broadcast" && progress !== "ready_for_list_step") {
    return "";
  }
  const kind = String(attempt.kind || "withdraw").trim();
  const stage = String(attempt.stage || "").trim();
  return `${id}:${kind}:${stage}:${progress}`;
}
