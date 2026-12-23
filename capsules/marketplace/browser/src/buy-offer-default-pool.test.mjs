import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  BUY_OFFER_COMPLETE_SCHEMA_V1,
  BUY_OFFER_PROGRESS_SCHEMA_V1,
  isMarketplaceOfferBuyBlocked,
  offerCompletionMessage,
  parseBuyOfferAnswer,
} from "./market-listing.js";

const PAGE_JS = readFileSync(
  fileURLToPath(new URL("../marketplace.js", import.meta.url)),
  "utf8",
);

function extractBuyOffer() {
  const start = PAGE_JS.indexOf("async function buyOffer(");
  assert.ok(start >= 0, "marketplace.js defines async function buyOffer");
  let depth = 0;
  for (let i = PAGE_JS.indexOf("{", start); i < PAGE_JS.length; i += 1) {
    if (PAGE_JS[i] === "{") depth += 1;
    if (PAGE_JS[i] === "}" && --depth === 0) return PAGE_JS.slice(start, i + 1);
  }
  throw new Error("unbalanced buyOffer");
}

function makeHarness({ defaultPoolStatus, buyOfferAnswer, buyOfferImpl }) {
  const calls = { buyOffer: [], connectDefaultPool: [], toasts: [], unresolved: [] };
  const pendingOfferBuys = new Map();
  const autoConnectedPoolKeys = new Set();
  const state = { defaultPoolStatus, catalog: [] };
  const assetUri = "elastos://QmcHh9eQuLiisfxZo4m4TxaVTSYzs4AF4LaVcmkd2o2Y76";
  const listing = {
    item: {
      chainNamespace: "eip155:8453",
      network: "base-mainnet",
      ledger: `0x${"11".repeat(20)}`,
      tokenId: "0x1",
      operative: `0x${"22".repeat(20)}`,
    },
    asset: { title: "Fixture Video" },
  };
  const offer = {
    seller: `0x${"33".repeat(20)}`,
    payToken: `0x${"44".repeat(20)}`,
    price: "150000",
    quantity: 1,
  };
  const buyOfferFn = new Function(
    "state",
    "autoConnectedPoolKeys",
    "pendingOfferBuys",
    "offerPurchaseKey",
    "offerItemPurchaseInProgress",
    "buyOfferRequestBody",
    "purchaseSubject",
    "newActionId",
    "renderOfferSheetIfShowing",
    "postObjectProvider",
    "parseBuyOfferAnswer",
    "connectDefaultHostingPool",
    "markListingCustodyUnresolved",
    "buyRefusalCopy",
    "showToast",
    "render",
    "overrideFromBuyOutcome",
    "setCardOverride",
    "recordedOfferAttempts",
    "catalogLedgerKey",
    "isMarketplaceOfferBuyBlocked",
    "MARKET_UNREACHABLE_COPY",
    "offerCompletionMessage",
    "offerSheetShowingItem",
    "closeDetail",
    "loadMediaData",
    "loadCatalogItems",
    "window",
    "BUY_POLL_BUDGET_MS",
    "BUY_POLL_MS",
    `${extractBuyOffer()}\nreturn buyOffer;`,
  )(
    state,
    autoConnectedPoolKeys,
    pendingOfferBuys,
    (l) => `${l.item.ledger}|${l.item.tokenId}`,
    () => null,
    (l, o) => ({
      asset_uri: assetUri,
      item: {
        chain_namespace: l.item.chainNamespace,
        network: l.item.network,
        ledger: l.item.ledger,
        token_id: l.item.tokenId,
      },
      seller: o.seller,
    }),
    (l) => l.asset.title,
    () => "action-fixture",
    () => {},
    async (op, body, actionId) => {
      calls.buyOffer.push({ op, body, actionId });
      if (buyOfferImpl) return buyOfferImpl(calls.buyOffer.length - 1, { op, body, actionId });
      return buyOfferAnswer;
    },
    parseBuyOfferAnswer,
    async (ledger, tokenId, options) => {
      calls.connectDefaultPool.push({ ledger, tokenId, options });
      return true;
    },
    (l) => calls.unresolved.push(l),
    () => "Hosting pool unavailable.",
    (msg) => calls.toasts.push(msg),
    () => {},
    () => null,
    () => {},
    new Map(),
    (item) => `${item.ledger}|${item.tokenId}`,
    isMarketplaceOfferBuyBlocked,
    "The market couldn’t be reached. Try again.",
    offerCompletionMessage,
    () => false,
    () => {},
    async () => {},
    async () => {},
    { setTimeout: (fn) => setTimeout(fn, 0) },
    60_000,
    10,
  );
  return { buyOfferFn, listing, offer, calls, pendingOfferBuys };
}

test("buyOffer lets Runtime discover item custody before Buy when defaultPoolStatus is needs_connect", async () => {
  const { buyOfferFn, listing, offer, calls } = makeHarness({
    defaultPoolStatus: "needs_connect",
    buyOfferAnswer: { status: "error", code: "wallet_approval_declined" },
  });
  await buyOfferFn(listing, offer);
  assert.equal(calls.buyOffer.length, 1, "expected direct buy_offer call");
  assert.equal(calls.connectDefaultPool.length, 0, "must not proactively connect default pool before buy_offer");
});

test("buyOffer still falls back to connectDefaultHostingPool once on custody_elsewhere", async () => {
  const { buyOfferFn, listing, offer, calls } = makeHarness({
    defaultPoolStatus: "needs_connect",
    buyOfferAnswer: { status: "error", code: "custody_elsewhere" },
  });
  await buyOfferFn(listing, offer);
  assert.equal(calls.buyOffer.length, 1, "expected buy_offer call first");
  assert.equal(calls.connectDefaultPool.length, 1, "expected one default-pool fallback after custody_elsewhere");
  assert.equal(calls.connectDefaultPool[0].ledger, listing.item.ledger);
  assert.equal(calls.connectDefaultPool[0].tokenId, listing.item.tokenId);
  assert.deepEqual(calls.connectDefaultPool[0].options, { continueOffer: { listing, offer } });
});

test("buyOffer treats inconclusive pre-payment check as retryable unavailable", async () => {
  const { buyOfferFn, listing, offer, calls, pendingOfferBuys } = makeHarness({
    defaultPoolStatus: "ready",
    buyOfferImpl: async (index) => {
      if (index === 0) return { code: "unavailable" };
      return {
        schema: BUY_OFFER_COMPLETE_SCHEMA_V1,
        item: {
          chain_namespace: listing.item.chainNamespace,
          network: listing.item.network,
          ledger: listing.item.ledger,
          token_id: listing.item.tokenId,
          operative: listing.item.operative,
          kid: null,
        },
        asset_uri: "elastos://QmcHh9eQuLiisfxZo4m4TxaVTSYzs4AF4LaVcmkd2o2Y76",
        adoption: "adopted",
      };
    },
  });
  await buyOfferFn(listing, offer);
  assert.equal(pendingOfferBuys.size, 0, "pre-payment unavailable should clear busy state for retry");
  assert.equal(calls.toasts.at(-1), "The market couldn’t be reached. Try again.");
  await buyOfferFn(listing, offer);
  assert.equal(calls.buyOffer.length, 2, "immediate retry must dispatch again");
  assert.equal(calls.toasts.at(-1), "Bought. The item is in your Library.");
});

test("buyOffer preserves original intent on lost response after approval and before reply", async () => {
  const complete = {
    schema: BUY_OFFER_COMPLETE_SCHEMA_V1,
    item: {
      chain_namespace: `eip155:8453`,
      network: "base-mainnet",
      ledger: `0x${"11".repeat(20)}`,
      token_id: "0x1",
      operative: `0x${"22".repeat(20)}`,
      kid: null,
    },
    asset_uri: "elastos://QmcHh9eQuLiisfxZo4m4TxaVTSYzs4AF4LaVcmkd2o2Y76",
    adoption: "adopted",
  };
  // Case 1: approval stage observed, then transport error with no error.answer
  {
    const { buyOfferFn, listing, offer, calls, pendingOfferBuys } = makeHarness({
      defaultPoolStatus: "ready",
      buyOfferImpl: async (index) => {
        if (index === 0) {
          return {
            buy_progress: {
              schema: BUY_OFFER_PROGRESS_SCHEMA_V1,
              stage: "allowance_approval",
              resumable: true,
              awaits_person: true,
            },
          };
        }
        if (index === 1) {
          throw new TypeError("Failed to fetch");
        }
        return complete;
      },
    });
    await buyOfferFn(listing, offer);
    const key = `${listing.item.ledger}|${listing.item.tokenId}`;
    const held = pendingOfferBuys.get(key);
    assert.ok(held, "lost response after approval must preserve pendingOfferBuys");
    assert.equal(held.paused, true);
    assert.equal(held.uncertain, true);
    assert.deepEqual(held.body, calls.buyOffer[0].body);
    assert.equal(
      calls.toasts.at(-1),
      "Connection lost while checking this purchase. Check status before trying again.",
    );
    assert.ok(!calls.toasts.includes("The purchase did not finish."));
    await buyOfferFn(listing, offer);
    assert.deepEqual(calls.buyOffer[2].body, calls.buyOffer[0].body);
    assert.equal(pendingOfferBuys.size, 0);
    assert.equal(calls.toasts.at(-1), "Bought. The item is in your Library.");
  }
  // Case 2: initial buy_offer throws transport error before any reply
  {
    const { buyOfferFn, listing, offer, calls, pendingOfferBuys } = makeHarness({
      defaultPoolStatus: "ready",
      buyOfferImpl: async (index) => {
        if (index === 0) throw new TypeError("Failed to fetch");
        return complete;
      },
    });
    await buyOfferFn(listing, offer);
    const key = `${listing.item.ledger}|${listing.item.tokenId}`;
    const held = pendingOfferBuys.get(key);
    assert.ok(held, "initial lost response must preserve pendingOfferBuys");
    assert.equal(held.paused, true);
    assert.equal(held.uncertain, true);
    assert.equal(
      calls.toasts.at(-1),
      "Connection lost while checking this purchase. Check status before trying again.",
    );
    await buyOfferFn(listing, offer);
    assert.deepEqual(calls.buyOffer[1].body, calls.buyOffer[0].body);
    assert.equal(pendingOfferBuys.size, 0);
    assert.equal(calls.toasts.at(-1), "Bought. The item is in your Library.");
  }
});

test("buyOffer clears pending state on explicit declined and expired refusals", async () => {
  for (const stage of ["declined", "expired"]) {
    const { buyOfferFn, listing, offer, pendingOfferBuys } = makeHarness({
      defaultPoolStatus: "ready",
      buyOfferAnswer: {
        buy_progress: {
          schema: BUY_OFFER_PROGRESS_SCHEMA_V1,
          stage,
          resumable: false,
          awaits_person: false,
        },
      },
    });
    await buyOfferFn(listing, offer);
    assert.equal(pendingOfferBuys.size, 0, `${stage} must clear pendingOfferBuys`);
  }
});
