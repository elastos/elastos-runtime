import assert from "node:assert/strict";
import test from "node:test";

import {
  planWithCurrentTerms,
  sheetPlans,
  shopActionMarkup,
  subscribablePlans,
  subscribeSheetMarkup,
} from "./shop-card.js";

const CHANNEL = "0x0000000000000000000000000000000000c0ffee";
const NATIVE = "0x0000000000000000000000000000000000000000";
const TOKEN = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const formatPrice = ({ price }) => ({ value: String(BigInt(price)), unit: "ELA" });
const deps = { formatPrice, stateLabel: (busy) => `busy:${busy.stage}`, closeIcon: "x" };

function shop(plans) {
  return {
    address: CHANNEL,
    name: "Demo <channel>",
    description: "",
    categories: [],
    imageCid: "",
    itemsCount: 0,
    state: "none",
    plans,
  };
}

const monthly = { planId: 1, label: "Monthly", price: "0x10", payToken: NATIVE, duration: { value: 30, unit: "days" } };
const yearly = { planId: 2, label: "Yearly", price: "0x20", payToken: TOKEN };

test("a channel card offers Subscribe in Home, never a link away", () => {
  const markup = shopActionMarkup(shop([monthly]), formatPrice);
  assert.match(markup, /data-action="subscribe-channel"/);
  assert.doesNotMatch(markup, /ela\.city/);
});

test("only plans a subscription can name are offered", () => {
  assert.deepEqual(subscribablePlans(shop([{ ...monthly, planId: 0 }, yearly])), [yearly]);
});

test("the sheet lists every plan with its own Subscribe", () => {
  const html = subscribeSheetMarkup(shop([monthly, yearly]), {}, deps);
  assert.match(html, /Demo &lt;channel&gt;/);
  assert.equal(html.match(/data-action="subscribe-plan"/g).length, 2);
  assert.match(html, /data-plan="1"/);
  assert.match(html, /data-plan="2"/);
  assert.match(html, /30 days/);
  // The sheet opens on Close, and offers no Unsubscribe.
  assert.match(html, /data-action="close-detail"/);
  assert.doesNotMatch(html, /nsubscribe/);
});

test("a running subscription holds every other plan", () => {
  const pending = { planId: 2, stage: "purchase_approval", awaitsPerson: true };
  const html = subscribeSheetMarkup(shop([monthly, yearly]), { pending }, deps);
  assert.match(html, /busy:purchase_approval/);
  assert.match(html, /data-action="open-wallet"/);
  assert.equal((html.match(/data-action="subscribe-plan"/g) || []).length, 0);
});

test("a paused subscription offers Check status on its own plan", () => {
  const pending = { planId: 1, stage: "chain_settlement", paused: true };
  const html = subscribeSheetMarkup(shop([monthly, yearly]), { pending }, deps);
  assert.equal(html.match(/data-action="subscribe-plan"/g).length, 1);
  assert.match(html, /data-plan="1"[^>]*>Check status/);
});

test("a recorded attempt offers Continue on its plan only", () => {
  const recorded = { planId: 2, price: "0x20", payToken: TOKEN, duration: "0x0", active: true };
  const html = subscribeSheetMarkup(shop([monthly, yearly]), { recorded }, deps);
  assert.equal(html.match(/data-action="subscribe-plan"/g).length, 1);
  assert.match(html, /data-plan="2"[^>]*>Continue/);
});

test("a missing Wallet account offers Open Wallet", () => {
  const html = subscribeSheetMarkup(shop([monthly]), { walletMissing: true, note: "Add one." }, deps);
  assert.match(html, /data-action="open-wallet"/);
  assert.match(html, /Add one\./);
});

test("changed terms replace the plan, or drop it once inactive", () => {
  const current = { planId: 1, price: "0x11", payToken: TOKEN, duration: "0x278d00", active: true };
  assert.deepEqual(planWithCurrentTerms(monthly, current), {
    ...monthly,
    price: "0x11",
    payToken: TOKEN,
    duration: { value: 30, unit: "days" },
  });
  const odd = { ...current, duration: "0x3c" };
  assert.equal(planWithCurrentTerms(monthly, odd).duration, undefined);
  assert.equal(planWithCurrentTerms(monthly, { ...current, active: false }), null);
});

test("a recorded plan the index no longer lists still offers Continue on its recorded terms", () => {
  const recorded = { planId: 3, price: "0x30", payToken: NATIVE, duration: "0x0", active: true };
  const plans = sheetPlans(shop([monthly]), { recorded });
  assert.deepEqual(plans.map((plan) => [plan.planId, plan.price]), [[1, "0x10"], [3, "0x30"]]);
  const html = subscribeSheetMarkup(shop([monthly]), { recorded }, deps);
  assert.match(html, /data-plan="3"[^>]*>Continue/);
  assert.match(html, />48 ELA</);
});

test("a held plan shows the terms it pays, not the index's newer price", () => {
  const pending = { planId: 1, paused: true, body: { agreed: { price: "0x9", pay_token: NATIVE } } };
  const [plan] = sheetPlans(shop([monthly]), { pending });
  assert.equal(plan.price, "0x9");
  assert.equal(plan.duration, undefined, "the index's duration belongs to its own price");
  const same = sheetPlans(shop([monthly]), { pending: { ...pending, body: { agreed: { price: "0x10", pay_token: NATIVE } } } });
  assert.deepEqual(same, [monthly]);
});
