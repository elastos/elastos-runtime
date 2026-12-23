import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { parseBuyOfferAnswer } from "./market-listing.js";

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

function makeHarness({ defaultPoolStatus, buyOfferAnswer }) {
  const calls = { buyOffer: [], connectDefaultPool: [], toasts: [], unresolved: [] };
  const pendingOfferBuys = new Map();
  const autoConnectedPoolKeys = new Set();
  const state = { defaultPoolStatus };
  const listing = {
    item: {
      chainNamespace: "eip155:8453",
      network: "base-mainnet",
      ledger: `0x${"11".repeat(20)}`,
      tokenId: "0x01",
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
      asset_uri: "elastos://bafyfixture",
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
    60_000,
    10,
  );
  return { buyOfferFn, listing, offer, calls };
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
