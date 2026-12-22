import test from "node:test";
import assert from "node:assert/strict";

import {
  SUBSCRIBE_COMPLETE_SCHEMA_V1,
  parseSubscribePlanAnswer,
  subscribePlanRequestBody,
} from "./subscribe-plan.js";
import { BUY_OFFER_PROGRESS_SCHEMA_V1, WALLET_DEFAULT_UNUSABLE_SCHEMA_V1 } from "./market-listing.js";

const CHANNEL = "0x0000000000000000000000000000000000000c01";
const ZERO = "0x0000000000000000000000000000000000000000";
const terms = { plan_id: 2, price: "0x2710", pay_token: ZERO, duration: "0x278d00", active: true };

test("the request names the channel, the plan and the terms the person saw", () => {
  assert.deepEqual(
    subscribePlanRequestBody(CHANNEL, { planId: 2, price: "0x2710", payToken: ZERO }),
    { channel: CHANNEL, plan_id: 2, agreed: { price: "0x2710", pay_token: ZERO } },
  );
});

test("a completed subscription names its channel and plan", () => {
  assert.deepEqual(
    parseSubscribePlanAnswer({ schema: SUBSCRIBE_COMPLETE_SCHEMA_V1, channel: CHANNEL, plan_id: 2 }),
    { kind: "complete", channel: CHANNEL, planId: 2 },
  );
  for (const bad of [
    { schema: SUBSCRIBE_COMPLETE_SCHEMA_V1, channel: CHANNEL },
    { schema: SUBSCRIBE_COMPLETE_SCHEMA_V1, channel: "0xC01", plan_id: 2 },
    { schema: SUBSCRIBE_COMPLETE_SCHEMA_V1, channel: CHANNEL, plan_id: 0 },
    { schema: "elastos.marketplace.buy-offer-complete/v1", channel: CHANNEL, plan_id: 2 },
    { schema: SUBSCRIBE_COMPLETE_SCHEMA_V1, channel: CHANNEL, plan_id: 2, extra: true },
  ]) {
    assert.equal(parseSubscribePlanAnswer(bad).kind, "failed");
  }
});

test("changed terms and an attempt under way carry the chain's terms", () => {
  for (const code of ["terms_changed", "attempt_in_progress"]) {
    assert.deepEqual(parseSubscribePlanAnswer({ code, current: terms }), {
      kind: code,
      current: { planId: 2, price: "0x2710", payToken: ZERO, duration: "0x278d00", active: true },
    });
    assert.equal(parseSubscribePlanAnswer({ code, current: { ...terms, price: "10000" } }).kind, "failed");
    assert.equal(parseSubscribePlanAnswer({ code }).kind, "failed");
  }
});

test("refusals that carry nothing but their name are kept as they are", () => {
  for (const code of [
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
  ]) {
    assert.deepEqual(parseSubscribePlanAnswer({ code }), { kind: code });
  }
  assert.equal(parseSubscribePlanAnswer({ code: "own_offer" }).kind, "failed");
});

test("progress and a missing Wallet account read as they do for a purchase", () => {
  const progress = { schema: BUY_OFFER_PROGRESS_SCHEMA_V1, stage: "purchase_approval", resumable: true, awaits_person: true };
  assert.equal(parseSubscribePlanAnswer({ code: "library_error", buy_progress: progress }).kind, "wait");
  assert.equal(
    parseSubscribePlanAnswer({ code: "library_error", buy_progress: { ...progress, stage: "declined", resumable: false } }).stage,
    "declined",
  );
  assert.equal(
    parseSubscribePlanAnswer({
      code: "library_error",
      wallet_default: { schema: WALLET_DEFAULT_UNUSABLE_SCHEMA_V1, reason: "none", chain_namespace: "eip155:8453" },
    }).kind,
    "wallet_default",
  );
});

test("anything else is a failure, never a success", () => {
  for (const value of [null, undefined, "ok", [], {}, { code: 7 }]) {
    assert.equal(parseSubscribePlanAnswer(value).kind, "failed");
  }
});
