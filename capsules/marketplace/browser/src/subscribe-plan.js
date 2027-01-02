// Subscribe to a channel plan through Runtime (`subscribe_plan`).
//
// Runtime reads the plan on chain, raises the Wallet request and confirms the
// subscription; the page only sends the terms the person saw and reads the
// typed answer. Progress and the missing-Wallet refusal read exactly as a
// purchase's do.

import { buyProgressOutcome, walletDefaultRefusal } from "./market-listing.js";

export const SUBSCRIBE_COMPLETE_SCHEMA_V1 = "elastos.marketplace.subscribe-complete/v1";

const ADDRESS_HEX = /^0x[0-9a-f]{40}$/;
const UINT256_HEX = /^0x(?:0|[1-9a-f][0-9a-f]{0,63})$/;
const COMPLETE_KEYS = ["schema", "channel", "plan_id"];
// The answers that carry the chain's `current` terms.
const TERMS_CODES = ["terms_changed", "attempt_in_progress"];
// The typed refusals carrying nothing past their own name.
const BARE_CODES = [
  "already_subscribed",
  "own_channel",
  "channel_unavailable",
  "transaction_reverted",
  "allowance_reverted",
  "transaction_cannot_land",
  "insufficient_balance",
  "insufficient_allowance",
  "insufficient_gas",
  "unavailable",
];

/** The `subscribe_plan` body: the channel, the plan and the terms shown. */
export function subscribePlanRequestBody(channel, plan) {
  return {
    channel,
    plan_id: plan.planId,
    agreed: { price: plan.price, pay_token: plan.payToken },
  };
}

function planId(value) {
  return Number.isSafeInteger(value) && value >= 1 && value <= 255 ? value : null;
}

function parseTerms(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return null;
  }
  const id = planId(value.plan_id);
  if (
    id === null
    || !UINT256_HEX.test(String(value.price ?? ""))
    || !UINT256_HEX.test(String(value.duration ?? ""))
    || !ADDRESS_HEX.test(String(value.pay_token ?? ""))
    || typeof value.active !== "boolean"
  ) {
    return null;
  }
  return { planId: id, price: value.price, payToken: value.pay_token, duration: value.duration, active: value.active };
}

function parseComplete(answer) {
  const keys = Object.keys(answer);
  if (
    keys.length !== COMPLETE_KEYS.length
    || !COMPLETE_KEYS.every((key) => Object.hasOwn(answer, key))
    || answer.schema !== SUBSCRIBE_COMPLETE_SCHEMA_V1
    || !ADDRESS_HEX.test(String(answer.channel ?? ""))
    || planId(answer.plan_id) === null
  ) {
    return null;
  }
  return { kind: "complete", channel: answer.channel, planId: answer.plan_id };
}

const failed = () => ({ kind: "failed", stage: "", awaitsPerson: false, connectorId: "" });

/**
 * The typed answer to `subscribe_plan`, from the success payload or the
 * failure `error.answer`. Anything not positively recognised is `failed`:
 * nothing unrecognised ever reads as a subscription that went through.
 */
export function parseSubscribePlanAnswer(value) {
  const answer = value && typeof value === "object" && !Array.isArray(value) ? value : {};
  const code = typeof answer.code === "string" ? answer.code : "";
  const walletDefault = walletDefaultRefusal(answer);
  if (walletDefault) {
    return { kind: "wallet_default", ...walletDefault };
  }
  if (TERMS_CODES.includes(code)) {
    const current = parseTerms(answer.current);
    return current ? { kind: code, current } : failed();
  }
  if (BARE_CODES.includes(code)) {
    return { kind: code };
  }
  return buyProgressOutcome(answer.buy_progress) || parseComplete(answer) || failed();
}
