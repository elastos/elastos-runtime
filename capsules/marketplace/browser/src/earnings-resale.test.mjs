import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  autoResumeKeyForAttempt,
  computeResaleSplitPreview,
  earningsTotalBadges,
  formatTokenDecimal,
  parseDecimalToHex,
  resaleAttemptStatusCopy,
  validateResaleForm,
  withdrawAttemptStatusCopy,
} from "./earnings-resale.js";

const MARKETPLACE_JS = fs.readFileSync(
  path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "marketplace.js"),
  "utf8",
);

test("exact BigInt token formatting and parsing for 6 and 18 decimals", () => {
  assert.equal(formatTokenDecimal("0x1cfde0", 6), "1.9");
  assert.equal(formatTokenDecimal("0x21c0331d5dc000", 18), "0.0095");
  assert.equal(formatTokenDecimal("0x0", 18), "0");
  assert.deepEqual(parseDecimalToHex("6", 6).hex, "0x5b8d80");
  assert.deepEqual(parseDecimalToHex("0.01", 18).hex, "0x2386f26fc10000");
  assert.equal(parseDecimalToHex("0", 6).ok, false);
  assert.equal(parseDecimalToHex("-1", 6).ok, false);
  assert.equal(parseDecimalToHex("1.1234567", 6).ok, false);
});

test("computeResaleSplitPreview shows 90/10 rates for exact splits", () => {
  assert.equal(
    computeResaleSplitPreview("0x5b8d80", 6, "USDC", 900),
    "Estimate per copy · 5.4 USDC to your Earnings (90%) · 0.6 USDC royalties (10%)",
  );
  assert.equal(
    computeResaleSplitPreview("0x2386f26fc10000", 18, "ETH", 900),
    "Estimate per copy · 0.009 ETH to your Earnings (90%) · 0.001 ETH royalties (10%)",
  );
});

test("rounded proceeds show estimated amounts per copy without attaching nominal rates", () => {
  for (const [price, decimals, currency, amount] of [
    ["0x1", 6, "USDC", "0 USDC"],
    ["0x2", 6, "USDC", "0.000001 USDC"],
    ["0x1", 18, "ETH", "0 ETH"],
  ]) {
    const preview = computeResaleSplitPreview(price, decimals, currency, 900);
    assert.match(preview, /per copy after rounding/i);
    assert.ok(preview.includes(`${amount} to your Earnings`));
    assert.doesNotMatch(preview, /%/);
  }
  for (const cut of [null, undefined, -1, 1001, 900.1]) {
    assert.equal(computeResaleSplitPreview("0x1", 6, "USDC", cut), "");
  }
});

test("earningsTotalBadges keeps currencies separate and drops zeros", () => {
  const badges = earningsTotalBadges([
    { pay_token: "0x0000000000000000000000000000000000000000", symbol: "ETH", decimals: 18, amount: "0x21c0331d5dc000", amount_display: "0.0095 ETH" },
    { pay_token: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", symbol: "USDC", decimals: 6, amount: "0x1cfde0", amount_display: "1.9 USDC" },
    { pay_token: "0x1111111111111111111111111111111111111111", symbol: "DAI", decimals: 18, amount: "0x0", amount_display: "0 DAI" },
  ]);
  assert.deepEqual(badges.map((b) => b.display), ["0.0095 ETH", "1.9 USDC"]);
});

test("validateResaleForm rejects unsupported token, zero price, too many decimals, and excess qty", () => {
  const tokens = [
    { address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", symbol: "USDC", decimals: 6 },
    { address: "0x0000000000000000000000000000000000000000", symbol: "ETH", decimals: 18 },
  ];
  assert.equal(validateResaleForm({ priceText: "0", payToken: tokens[0].address, accessBalanceHex: "0x1", decimals: 6, payTokens: tokens }).ok, false);
  assert.equal(validateResaleForm({ priceText: "5", payToken: "0x2222222222222222222222222222222222222222", accessBalanceHex: "0x1", decimals: 6, payTokens: tokens }).ok, false);
  assert.equal(validateResaleForm({ priceText: "5", payToken: tokens[0].address, quantityText: "2", accessBalanceHex: "0x1", decimals: 6, payTokens: tokens }).ok, false);
  assert.equal(validateResaleForm({ priceText: "5.25", payToken: tokens[0].address, quantityText: "1", accessBalanceHex: "0x2", decimals: 6, payTokens: tokens }).ok, true);
});

test("attempt status copy differentiates awaiting approval, signed, settlement, and unknown", () => {
  assert.equal(
    withdrawAttemptStatusCopy({ progress: "awaiting_approval", amount_display: "1.9 USDC" }),
    "Approve withdrawal in Wallet or Inbox. The estimated amount is 1.9 USDC.",
  );
  assert.equal(withdrawAttemptStatusCopy({ progress: "awaiting_approval" }), "Approve withdrawal in Wallet or Inbox.");
  assert.match(withdrawAttemptStatusCopy({ progress: "signed_awaiting_broadcast" }), /Signed in Wallet/);
  assert.match(withdrawAttemptStatusCopy({ progress: "outcome_unknown" }), /unconfirmed/);
  assert.match(resaleAttemptStatusCopy({ kind: "list", stage: "operator_approval", step: 1, total_steps: 2, progress: "awaiting_approval" }), /Step 1 of 2/);
  assert.match(resaleAttemptStatusCopy({ kind: "list", stage: "list_resale", step: 2, total_steps: 2, progress: "ready_for_list_step" }), /confirmed/);
  assert.match(resaleAttemptStatusCopy({ kind: "cancel", stage: "cancel_resale", step: 1, total_steps: 1, progress: "awaiting_chain_settlement" }), /waiting for network confirmation/);
});

test("G3: Buy-once items show listing controls only to the creator owner", () => {
  const start = MARKETPLACE_JS.indexOf("function renderResalePanelMarkup(");
  assert.ok(start >= 0);
  let depth = 0;
  let end = -1;
  for (let i = MARKETPLACE_JS.indexOf("{", start); i < MARKETPLACE_JS.length; i += 1) {
    if (MARKETPLACE_JS[i] === "{") depth += 1;
    else if (MARKETPLACE_JS[i] === "}") {
      depth -= 1;
      if (depth === 0) { end = i + 1; break; }
    }
  }
  const fnSource = MARKETPLACE_JS.slice(start, end);
  const run = (terms) => {
    const termsMap = new Map([["0xledger:0x1", terms]]);
    return new Function(
      "resaleKey",
      "resaleTermsByKey",
      "resaleUiState",
      "escapeHtml",
      "escapeAttr",
      "parseHexBigInt",
      "parseDecimalToHex",
      "computeResaleSplitPreview",
      "shortContractAddress",
      "resaleAttemptStatusCopy",
      "formatTokenDecimal",
      "resaleRateHint",
      `${fnSource}\nreturn renderResalePanelMarkup;`,
    )(
      (l, t) => `${l}:${t}`,
      termsMap,
      () => ({ priceText: "", payToken: "", quantityText: "1", editing: false, busy: false, note: "", error: "", interrupted: false, revokeScope: false }),
      (s) => String(s ?? ""),
      (s) => String(s ?? ""),
      (s) => BigInt(s || "0x0"),
      () => ({ ok: false }),
      () => "",
      (a) => a,
      () => "",
      (s) => s,
      () => "",
    )({ item: { ledger: "0xledger", tokenId: "0x1" } });
  };
  const buyerHtml = run({ status: "ok", resellable: false, is_owner: false, access_balance: "0x1" });
  assert.match(buyerHtml, /Personal license — this item cannot be resold\./);
  assert.doesNotMatch(buyerHtml, /Update price|Cancel listing|List copy/);

  const creatorActiveHtml = run({
    status: "ok",
    resellable: false,
    is_owner: true,
    access_balance: "0x1",
    approved_for_all: true,
    active_listing: { quantity: "0x1", price: "0xf4240", decimals: 6, symbol: "USDC", price_display: "1 USDC" },
  });
  assert.match(creatorActiveHtml, /Active listing/);
  assert.match(creatorActiveHtml, /Update price/);
  assert.match(creatorActiveHtml, /Cancel listing/);
  assert.doesNotMatch(creatorActiveHtml, /Personal license/);
  assert.doesNotMatch(creatorActiveHtml, /Listed for resale/);

  const creatorUnlistedHtml = run({
    status: "ok",
    resellable: false,
    is_owner: true,
    access_balance: "0x1",
    approved_for_all: true,
    pay_tokens: [{ address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", symbol: "USDC", decimals: 6 }],
  });
  assert.match(creatorUnlistedHtml, /List copy/);
  assert.doesNotMatch(creatorUnlistedHtml, /Sell copy|List for resale/);
});

test("autoResumeKeyForAttempt selects only signed_awaiting_broadcast and ready_for_list_step once per key", () => {
  for (const progress of [
    "awaiting_approval",
    "awaiting_chain_settlement",
    "awaiting_external_wallet_result",
    "outcome_unknown",
    "",
    undefined,
  ]) {
    assert.equal(autoResumeKeyForAttempt({ attempt_id: "att-1", kind: "list", stage: "list_resale", progress }), "");
  }
  assert.equal(autoResumeKeyForAttempt(null), "");
  assert.equal(autoResumeKeyForAttempt({ progress: "signed_awaiting_broadcast" }), "");

  const withdrawKey = autoResumeKeyForAttempt({
    attempt_id: "w-1",
    stage: "withdraw_earnings",
    progress: "signed_awaiting_broadcast",
  });
  const readyKey = autoResumeKeyForAttempt({
    attempt_id: "r-1",
    kind: "list",
    stage: "operator_approval",
    progress: "ready_for_list_step",
  });
  const listSignedKey = autoResumeKeyForAttempt({
    attempt_id: "r-1",
    kind: "list",
    stage: "list_resale",
    progress: "signed_awaiting_broadcast",
  });
  const cancelSignedKey = autoResumeKeyForAttempt({
    attempt_id: "r-2",
    kind: "cancel",
    stage: "cancel_resale",
    progress: "signed_awaiting_broadcast",
  });
  assert.equal(withdrawKey, "w-1:withdraw:withdraw_earnings:signed_awaiting_broadcast");
  assert.equal(readyKey, "r-1:list:operator_approval:ready_for_list_step");
  assert.equal(listSignedKey, "r-1:list:list_resale:signed_awaiting_broadcast");
  assert.equal(cancelSignedKey, "r-2:cancel:cancel_resale:signed_awaiting_broadcast");
  assert.notEqual(readyKey, listSignedKey);

  // Simulate poll ticks: same key fires once, even if a failure leaves the attempt in place.
  const seen = new Set();
  const dispatched = [];
  const poll = (attempt) => {
    const key = autoResumeKeyForAttempt(attempt);
    if (!key || seen.has(key)) return;
    seen.add(key);
    dispatched.push(key);
  };
  const step1 = { attempt_id: "r-1", kind: "list", stage: "operator_approval", progress: "ready_for_list_step" };
  const step2 = { attempt_id: "r-1", kind: "list", stage: "list_resale", progress: "signed_awaiting_broadcast" };
  poll(step1);
  poll(step1);
  poll(step2);
  poll(step2);
  assert.deepEqual(dispatched, [readyKey, listSignedKey]);
});
