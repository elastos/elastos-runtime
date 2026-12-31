import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  BUY_PROGRESS_SCHEMA_V1,
  RUNTIME_CUSTODY_MINT_ID,
  buyOutcomeFromAnswer,
  isCustodyPurchaseComplete,
} from "./listing.js";
import {
  BUY_OFFER_COMPLETE_SCHEMA_V1,
  BUY_OFFER_PROGRESS_SCHEMA_V1,
  buyRefusalCopy,
  isMarketplaceOfferBuyBlocked,
  offerCompletionMessage,
  parseBuyOfferAnswer,
} from "./market-listing.js";

const PAGE_JS = readFileSync(
  fileURLToPath(new URL("../marketplace.js", import.meta.url)),
  "utf8",
);

function pageAsyncFunction(name) {
  const start = PAGE_JS.indexOf(`async function ${name}(`);
  assert.ok(start >= 0, `marketplace.js defines async function ${name}`);
  let depth = 0;
  for (let i = PAGE_JS.indexOf("{", start); i < PAGE_JS.length; i += 1) {
    if (PAGE_JS[i] === "{") depth += 1;
    if (PAGE_JS[i] === "}" && --depth === 0) return PAGE_JS.slice(start, i + 1);
  }
  throw new Error(`unbalanced ${name}`);
}

function makeHarness({ defaultPoolStatus, buyOfferAnswer, buyOfferImpl }) {
  const calls = { buyOffer: [], connectDefaultPool: [], toasts: [], unresolved: [] };
  const pendingOfferBuys = new Map();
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
    "pendingOfferBuys",
    "offerPurchaseKey",
    "offerItemPurchaseInProgress",
    "buyOfferRequestBody",
    "purchaseSubject",
    "newActionId",
    "renderOfferSheetIfShowing",
    "postObjectProvider",
    "parseBuyOfferAnswer",
    "buyRefusalCopy",
    "showToast",
    "render",
    "overrideFromBuyOutcome",
    "setCardOverride",
    "recordedOfferAttempts",
    "catalogLedgerKey",
    "catalogQuoteInvalidated",
    "catalogRowFor",
    "checkHeldOfferStatus",
    "currentOfferListing",
    "isMarketplaceOfferBuyBlocked",
    "MARKET_UNREACHABLE_COPY",
    "offerCompletionMessage",
    "markListingCustodyUnresolved",
    "offerBareOutcomeMessage",
    "offerSheetShowingItem",
    "closeDetail",
    "loadMediaData",
    "loadCatalogItems",
    "window",
    "BUY_POLL_BUDGET_MS",
    "BUY_POLL_MS",
    `${pageAsyncFunction("buyOffer")}\nreturn buyOffer;`,
  )(
    state,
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
    buyRefusalCopy,
    (msg) => calls.toasts.push(msg),
    () => {},
    () => null,
    () => {},
    new Map(),
    (item) => `${item.ledger}|${item.tokenId}`,
    new Set(),
    () => null,
    async () => {},
    null,
    isMarketplaceOfferBuyBlocked,
    "The market couldn’t be reached. Try again.",
    offerCompletionMessage,
    (target) => calls.unresolved.push(target),
    (kind) => buyRefusalCopy({ code: kind }) || "The purchase did not finish.",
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

test("buyOffer clears pending state and marks listing unresolved on custody_elsewhere refusal", async () => {
  const { buyOfferFn, listing, offer, calls, pendingOfferBuys } = makeHarness({
    defaultPoolStatus: "needs_connect",
    buyOfferAnswer: { status: "error", code: "custody_elsewhere" },
  });
  await buyOfferFn(listing, offer);
  assert.equal(pendingOfferBuys.size, 0, "custody_elsewhere refusal clears pending state");
  assert.equal(calls.unresolved.length, 1, "marks listing unresolved so Connect default hosting pool appears");
  assert.equal(calls.toasts.at(-1), buyRefusalCopy({ code: "custody_elsewhere" }));
});

test("buyOffer lets Runtime discover item custody before Buy when defaultPoolStatus is needs_connect", async () => {
  const { buyOfferFn, listing, offer, calls } = makeHarness({
    defaultPoolStatus: "needs_connect",
    buyOfferAnswer: { status: "error", code: "wallet_approval_declined" },
  });
  await buyOfferFn(listing, offer);
  assert.equal(calls.buyOffer.length, 1, "expected direct buy_offer call");
  assert.equal(calls.connectDefaultPool.length, 0, "must not proactively connect default pool before buy_offer");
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

function makeBuyMediaHarness(buyImpl, readListings = (mintId) => [{ mintId, accessState: "purchased" }]) {
  const calls = { buy: [], toasts: [], reloads: 0, renders: 0 };
  const pendingMediaBuys = new Map();
  const buyMediaFn = new Function(
    "isCustodyPurchaseComplete",
    "currentBuyListing",
    "RUNTIME_CUSTODY_MINT_ID",
    "pendingMediaBuys",
    "setBuyState",
    "postObjectProvider",
    "buyOutcomeFromAnswer",
    "buyRefusalCopy",
    "parseBuyOfferAnswer",
    "showToast",
    "loadMediaData",
    "publicError",
    "render",
    "window",
    "BUY_POLL_BUDGET_MS",
    "BUY_POLL_MS",
    `${pageAsyncFunction("buyMedia")}\nreturn buyMedia;`,
  )(
    isCustodyPurchaseComplete,
    () => ({ accessState: "available" }),
    RUNTIME_CUSTODY_MINT_ID,
    pendingMediaBuys,
    (mintId, outcome) => {
      pendingMediaBuys.set(mintId, outcome);
      calls.renders += 1;
    },
    async (op, body) => {
      calls.buy.push({ op, body });
      return buyImpl(calls.buy.length - 1, { op, body });
    },
    buyOutcomeFromAnswer,
    buyRefusalCopy,
    parseBuyOfferAnswer,
    (msg) => calls.toasts.push(msg),
    async (mintId) => { calls.reloads += 1; return readListings(mintId); },
    (msg, fallback) => msg || fallback,
    () => { calls.renders += 1; },
    { setTimeout: (fn) => setTimeout(fn, 0) },
    60_000,
    10,
  );
  return { buyMediaFn, calls, pendingMediaBuys };
}

test("buyMedia clears pending state on transaction_reverted after purchase_approval and retries cleanly", async () => {
  const mintId = "a".repeat(64);
  const { buyMediaFn, calls, pendingMediaBuys } = makeBuyMediaHarness(async (index) => {
    if (index === 0) {
      const err = new Error("pending");
      err.answer = {
        buy_progress: {
          schema: BUY_PROGRESS_SCHEMA_V1,
          stage: "purchase_approval",
          resumable: true,
          awaits_person: true,
        },
      };
      throw err;
    }
    if (index === 1) {
      const err = new Error("Runtime custody purchase denied");
      err.answer = { code: "transaction_reverted", message: "Runtime custody purchase denied" };
      throw err;
    }
    return purchaseReceipt(mintId);
  });

  await buyMediaFn(mintId);
  assert.equal(pendingMediaBuys.size, 0, "transaction_reverted must clear pendingMediaBuys");
  assert.equal(calls.toasts.at(-1), buyRefusalCopy({ code: "transaction_reverted" }));
  assert.ok(!calls.toasts.includes("Connection lost while checking this purchase. Check status before trying again."));

  await buyMediaFn(mintId);
  assert.equal(calls.buy.length, 3, "retry after restock must dispatch a fresh buy");
  assert.equal(pendingMediaBuys.size, 0);
  assert.equal(calls.toasts.at(-1), "Purchase confirmed.");
});

test("buyMedia clears pending state on allowance_reverted and already_owned after purchase_approval", async () => {
  const mintId = "b".repeat(64);
  for (const code of ["allowance_reverted", "already_owned"]) {
    const { buyMediaFn, calls, pendingMediaBuys } = makeBuyMediaHarness(async (index) => {
      if (index === 0) {
        const err = new Error("pending");
        err.answer = {
          buy_progress: {
            schema: BUY_PROGRESS_SCHEMA_V1,
            stage: "purchase_approval",
            resumable: true,
            awaits_person: true,
          },
        };
        throw err;
      }
      const err = new Error("Runtime custody purchase denied");
      err.answer = { code, message: "Runtime custody purchase denied" };
      throw err;
    });

    await buyMediaFn(mintId);
    assert.equal(pendingMediaBuys.size, 0, `${code} must clear pendingMediaBuys`);
    assert.ok(!calls.toasts.includes("Connection lost while checking this purchase. Check status before trying again."));
  }
});

test("buyMedia keeps pending state uncertain on real lost reply and unavailable after purchase_approval", async () => {
  const mintId = "c".repeat(64);
  for (const mode of ["lost_reply", "unavailable"]) {
    const { buyMediaFn, calls, pendingMediaBuys } = makeBuyMediaHarness(async (index) => {
      if (index === 0) {
        const err = new Error("pending");
        err.answer = {
          buy_progress: {
            schema: BUY_PROGRESS_SCHEMA_V1,
            stage: "purchase_approval",
            resumable: true,
            awaits_person: true,
          },
        };
        throw err;
      }
      if (mode === "lost_reply") {
        throw new TypeError("Failed to fetch");
      }
      const err = new Error("Runtime custody purchase is unavailable");
      err.answer = { code: "unavailable", message: "Runtime custody purchase is unavailable" };
      throw err;
    });

    await buyMediaFn(mintId);
    const held = pendingMediaBuys.get(mintId);
    assert.ok(held, `${mode} must keep pendingMediaBuys`);
    assert.equal(held.paused, true);
    assert.equal(held.uncertain, true);
    assert.equal(
      calls.toasts.at(-1),
      "Connection lost while checking this purchase. Check status before trying again.",
    );
  }
});

// runtime_custody_buy_terminal_response in gateway_provider_proxy/custody_buy.rs.
function purchaseReceipt(mintId) {
  const identity = {
    mint_id: mintId,
    content_id: `content:${"d".repeat(64)}`,
    cid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
  };
  return {
    schema: "elastos.library.runtime-custody-purchase/v1", ...identity,
    availability: { schema: "elastos.library.runtime-custody-availability/v1", status: "buyer_owned", ...identity },
  };
}

test("buyMedia pauses on malformed successes and checks custody without another payment", async () => {
  const mintId = "a".repeat(64);
  const other = "b".repeat(64);
  const receipt = purchaseReceipt(mintId);
  for (const invalid of [
    null, [], {}, { status: "accepted" }, { ...receipt, schema: "wrong" }, purchaseReceipt(other),
    { ...receipt, availability: null }, { ...receipt, buy_progress: {} },
    ...[{ schema: "wrong" }, { status: "pending" }, { mint_id: other }, { cid: "Qm" + "A".repeat(44) },
      { content_id: "content:" + other }].map((patch) => ({ ...receipt, availability: { ...receipt.availability, ...patch } })),
    ...[{ cid: "" }, { cid: ["b" + "a".repeat(58)] }, { content_id: other }].map((patch) => ({
      ...receipt, ...patch, availability: { ...receipt.availability, ...patch },
    })),
  ]) {
    let current = [{ mintId: other, accessState: "purchased" }];
    const { buyMediaFn, calls, pendingMediaBuys } = makeBuyMediaHarness(async () => invalid, () => current);
    await buyMediaFn(mintId);
    assert.equal(pendingMediaBuys.get(mintId)?.uncertain, true);
    assert.equal(pendingMediaBuys.get(mintId).paused, true);
    assert.equal(calls.reloads, 0);
    await buyMediaFn(mintId);
    assert.equal(pendingMediaBuys.get(mintId)?.uncertain, true, "a different mint cannot resolve this payment");
    current = [{ mintId, accessState: "available" }];
    await buyMediaFn(mintId);
    assert.equal(pendingMediaBuys.get(mintId)?.uncertain, true);
    current = [{ mintId, accessState: "purchased" }];
    await buyMediaFn(mintId);
    assert.equal(pendingMediaBuys.size, 0);
    assert.equal(calls.buy.length, 1);
    assert.equal(calls.reloads, 3);
    assert.doesNotMatch(calls.toasts.join(" "), /Bought|Purchase confirmed/i);
    assert.match(calls.toasts.at(-1), /access/);
  }
});

test("a fresh idle listing after a lost reply restores confirmation without paying again", async () => {
  const mintId = "a".repeat(64);
  const { buyMediaFn, calls, pendingMediaBuys } = makeBuyMediaHarness(async () => {
    throw new Error("lost response");
  }, () => [{ mintId, accessState: "available", purchaseInFlight: false }]);
  await buyMediaFn(mintId);
  assert.equal(pendingMediaBuys.get(mintId)?.checkOnly, true);
  await Promise.all([buyMediaFn(mintId, true), buyMediaFn(mintId, true)]);
  assert.equal(calls.buy.length, 1);
  assert.equal(calls.reloads, 1);
  assert.equal(pendingMediaBuys.size, 0);
  assert.match(calls.toasts.at(-1), /check wallet/i);
});

test("buyMedia offers Continue only after Runtime finds this mint in progress", async () => {
  const mintId = "c".repeat(64);
  const { buyMediaFn, calls, pendingMediaBuys } = makeBuyMediaHarness(async () => {
    throw new Error("lost response");
  }, () => [{ mintId, accessState: "available", purchaseInFlight: true }]);
  await buyMediaFn(mintId);
  await Promise.all([buyMediaFn(mintId), buyMediaFn(mintId)]);
  assert.equal(calls.buy.length, 1);
  assert.equal(calls.reloads, 1);
  assert.equal(pendingMediaBuys.size, 0);
  assert.match(calls.toasts.at(-1), /progress/);
});

test("only an ok provider envelope with a matching purchase receipt confirms an imported mint", async () => {
  const mintId = "d".repeat(64);
  const data = purchaseReceipt(mintId);
  const body = { mint_id: mintId };
  let reply;
  const post = new Function("fetch", "homeToken", `${pageAsyncFunction("postObjectProvider")}\nreturn postObjectProvider;`)(
    async () => ({ ok: true, json: async () => JSON.parse(reply) }), "fixture");
  for (const invalid of ["", "{", JSON.stringify(data), JSON.stringify({ data }), JSON.stringify({ status: "pending", data }),
    JSON.stringify({ status: "ok", data, error: "no" }), JSON.stringify({ status: "ok", data, buy_progress: {} })]) {
    reply = invalid;
    assert.equal(isCustodyPurchaseComplete(await post("buy", body), mintId), false);
  }
  reply = JSON.stringify({ status: "ok", data });
  assert.equal(isCustodyPurchaseComplete(await post("buy", body), mintId), true);
});

test("a missing, duplicate, or failed custody read leaves Check status available", async () => {
  const mintId = "a".repeat(64);
  const initial = [{ mintId, accessState: "available" }];
  const state = { mediaListings: initial };
  let payload;
  const read = new Function("state", "postObjectProvider", "parseRuntimeCustodyListings",
    `let mediaReadSeq = 0;\n${pageAsyncFunction("loadMediaData")}\nreturn loadMediaData;`)(
    state,
    async (operation) => {
      assert.equal(operation, "list_runtime_custody");
      if (!payload) throw new Error("offline");
      return payload;
    },
    (result) => result);
  const owned = { mintId, accessState: "purchased" };
  for (payload of [null, { listings: [], truncated: true }, { listings: [owned, owned] }]) {
    assert.equal(await read(mintId), undefined);
    assert.equal(state.mediaListings, initial);
  }
  payload = { listings: [owned] };
  await read(mintId);
  assert.deepEqual(state.mediaListings, [owned]);
});

test("confirmed access awaiting the shelf never reopens a payment from a stale in-flight flag", async () => {
  const mintId = "e".repeat(64);
  const { buyMediaFn, calls, pendingMediaBuys } = makeBuyMediaHarness(async () => purchaseReceipt(mintId),
    () => [{ mintId, accessState: "available", purchaseInFlight: true }]);
  await buyMediaFn(mintId);
  await buyMediaFn(mintId, true);
  assert.equal(calls.buy.length, 1);
  assert.equal(calls.reloads, 2);
  assert.equal(pendingMediaBuys.get(mintId)?.confirmed, true);
  assert.doesNotMatch(calls.toasts.at(-1), /resume|unknown/i);
});

test("a sold-out offer cannot start a new purchase from a live listing or stale offer sheet", async () => {
  const { buyOfferFn, calls, listing, offer } = makeHarness({ defaultPoolStatus: "ready" });
  const sold = { ...offer, quantity: "0x0" };
  const held = { ...offer, seller: "0x" + "8".repeat(40), quantity: "0x1" };
  const read = new Function("requestMarketListing", "parseMarketListing", "noteAccessSubject",
    `${pageAsyncFunction("readMarketListing")}\nreturn readMarketListing;`)(
    async () => ({}), () => ({ ok: true, listing: { ...listing, offers: [sold, held] } }), () => {});
  const result = await read({ token_uri: "fixture" });
  assert.deepEqual(result.listing.offers, [held]);
  await buyOfferFn(listing, sold);
  assert.equal(calls.buyOffer.length, 0);
});
