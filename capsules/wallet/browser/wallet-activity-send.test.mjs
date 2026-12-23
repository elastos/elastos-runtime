import assert from "node:assert/strict";
import test from "node:test";

import { activityIcon, activityOutcome, activityTitle } from "./wallet-activity.js";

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
