import assert from "node:assert/strict";
import test from "node:test";

import { activityIcon, activityOutcome, activityTitle } from "./wallet-activity.js";
import { resolveSendOutcome, sendOutcomeStatus } from "./wallet-send-flow.js";

test("unexpected wallet outcomes fail closed to unknown instead of confirmed", () => {
  const base = {
    request_id: "req-unexpected",
    capsule_id: "wallet",
    intent: "transaction_intent",
    status: "completed",
    transaction_hash: "0x" + "cd".repeat(32),
  };
  assert.equal(activityOutcome({ ...base, effect_outcome: "mystery_state" }), "unknown");
  assert.equal(activityIcon({ ...base, effect_outcome: "mystery_state" }), "?");
  assert.match(activityTitle({ ...base, effect_outcome: "mystery_state" }), /Outcome unknown/);

  const resolved = resolveSendOutcome(
    { send_outcome: "unexpected_backend_status", transaction_hash: base.transaction_hash },
    base.transaction_hash,
  );
  assert.equal(resolved, "unknown");
  assert.deepEqual(
    sendOutcomeStatus(resolved, base.transaction_hash, (h) => h.slice(0, 6)),
    ["Transaction outcome unknown — check network status before retrying.", "muted"],
  );
});

test("wallet activity distinguishes confirmed, submitted, approved, reverted, and unknown outcomes", () => {
  const base = {
    request_id: "req-1",
    capsule_id: "wallet",
    intent: "transaction_intent",
    status: "completed",
    transaction_hash: "0x" + "ab".repeat(32),
  };

  assert.equal(activityOutcome({ ...base, effect_outcome: "confirmed" }), "confirmed");
  assert.equal(activityIcon({ ...base, effect_outcome: "confirmed" }), "✓");
  assert.match(activityTitle({ ...base, effect_outcome: "confirmed" }), /Confirmed transaction/);

  assert.equal(activityOutcome({ ...base, effect_outcome: "submitted" }), "submitted");
  assert.equal(activityIcon({ ...base, effect_outcome: "submitted" }), "…");
  assert.match(activityTitle({ ...base, effect_outcome: "submitted" }), /Submitted — awaiting confirmation/);

  assert.equal(activityOutcome({ ...base, effect_outcome: "approved", transaction_hash: "" }), "approved");
  assert.equal(activityIcon({ ...base, effect_outcome: "approved", transaction_hash: "" }), "…");
  assert.match(activityTitle({ ...base, effect_outcome: "approved", transaction_hash: "" }), /Approved — awaiting broadcast/);

  // Nested EVM receipt revert (`receipt.receipt.status === "0x0"`) must never render as ✓ Sent.
  const nestedRevert = { ...base, receipt: { receipt: { status: "0x0" } } };
  assert.equal(activityOutcome(nestedRevert), "reverted");
  assert.equal(activityIcon(nestedRevert), "×");
  assert.match(activityTitle(nestedRevert), /Transaction reverted/);

  assert.equal(activityOutcome({ ...base, effect_outcome: "unknown" }), "unknown");
  assert.equal(activityIcon({ ...base, effect_outcome: "unknown" }), "?");
  assert.match(activityTitle({ ...base, effect_outcome: "unknown" }), /Outcome unknown/);
});

test("accountDisplayBalance never shows partial USD or mixes symbols across EVM chains", async () => {
  const { accountDisplayBalance } = await import("./wallet-format.js");
  const partial = {
    balanceAvailable: true,
    priceAvailable: false,
    usd: 3,
    symbol: "",
    amount: 0,
    assets: [
      { symbol: "ELA", amount: 1.5, rawValue: 15n * 10n ** 17n, available: true, priceAvailable: true, usd: 3 },
      { symbol: "ETH", amount: 9.997858, rawValue: 9997858n * 10n ** 12n, available: true, priceAvailable: false, usd: 0 },
    ],
  };
  assert.equal(accountDisplayBalance(partial, { ELA: { usd: 2 } }, "usd"), "1.5 ELA · 9.997858 ETH");

  const ethOnly = {
    balanceAvailable: true,
    priceAvailable: false,
    usd: 0,
    symbol: "ETH",
    amount: 0.5,
    assets: [
      { symbol: "ETH", amount: 0.5, rawValue: 5n * 10n ** 17n, available: true, priceAvailable: false, usd: 0 },
    ],
  };
  assert.equal(accountDisplayBalance(ethOnly, {}, "usd"), "0.5 ETH");

  const allPriced = {
    balanceAvailable: true,
    priceAvailable: true,
    usd: 1503,
    symbol: "",
    amount: 0,
    assets: [
      { symbol: "ELA", amount: 1.5, rawValue: 15n * 10n ** 17n, available: true, priceAvailable: true, usd: 3 },
      { symbol: "ETH", amount: 0.5, rawValue: 5n * 10n ** 17n, available: true, priceAvailable: true, usd: 1500 },
    ],
  };
  assert.equal(accountDisplayBalance(allPriced, { ELA: { usd: 2 }, ETH: { usd: 3000 } }, "usd"), "$1,503");
});
