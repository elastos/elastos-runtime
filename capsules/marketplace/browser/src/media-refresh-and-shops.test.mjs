import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { uint256Decimal } from "./listing.js";
import { catalogCardControl } from "./market-card.js";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const PAGE_JS = readFileSync(here("../marketplace.js"), "utf8");

function pageFunction(name) {
  let start = PAGE_JS.indexOf(`function ${name}(`);
  if (start > 0 && PAGE_JS.slice(Math.max(0, start - 6), start) === "async ") {
    start -= 6;
  }
  assert.ok(start >= 0, `marketplace.js defines ${name}`);
  const openBrace = PAGE_JS.indexOf(") {", start);
  assert.ok(openBrace > start, `marketplace.js body for ${name}`);
  let depth = 0;
  for (let i = openBrace + 2; i < PAGE_JS.length; i += 1) {
    if (PAGE_JS[i] === "{") depth += 1;
    if (PAGE_JS[i] === "}" && --depth === 0) return PAGE_JS.slice(start, i + 1);
  }
  throw new Error(`unbalanced ${name}`);
}

test("loadShopAccess settles unavailable or omitted channels to unknown instead of Checking…", async () => {
  const SHOP_ACCESS_STATES = ["administrator", "subscribed", "none", "unknown"];
  const state = { shopAccess: new Map() };
  let fetchResult;
  const fetchWithTimeout = async () => fetchResult;
  const loadShopAccess = new Function(
    "state",
    "SHOP_ACCESS_STATES",
    "homeToken",
    "fetchWithTimeout",
    `${pageFunction("loadShopAccess")}\nreturn loadShopAccess;`,
  )(state, SHOP_ACCESS_STATES, "tok", fetchWithTimeout);

  fetchResult = {
    ok: true,
    json: async () => ({ unavailable: true, channels: [] }),
  };
  await loadShopAccess(["0xaaa", "0xbbb"]);
  assert.equal(state.shopAccess.get("0xaaa"), "unknown");
  assert.equal(state.shopAccess.get("0xbbb"), "unknown");

  fetchResult = {
    ok: true,
    json: async () => ({
      unavailable: false,
      channels: [{ channel: "0xaaa", state: "subscribed" }],
    }),
  };
  await loadShopAccess(["0xaaa", "0xbbb"]);
  assert.equal(state.shopAccess.get("0xaaa"), "subscribed");
  assert.equal(state.shopAccess.get("0xbbb"), "unknown");
});

test("fetchWithTimeout aborts stalled reads so refresh controls recover cleanly", async () => {
  const stalledFetch = (_url, init) =>
    new Promise((_resolve, reject) => {
      init.signal.addEventListener("abort", () => {
        reject(new DOMException("aborted", "AbortError"));
      });
    });
  const fetchWithTimeout = new Function(
    "fetch",
    `${pageFunction("fetchWithTimeout")}\nreturn fetchWithTimeout;`,
  )(stalledFetch);

  await assert.rejects(
    () => fetchWithTimeout("/api/apps/marketplace/items", {}, 15),
    (err) => err && err.name === "AbortError",
  );
});

test("syncMediaChrome hides Explore link bar and toolbar on both Shops and My listings", () => {
  const makeNode = () => {
    const classes = new Set();
    return {
      classList: {
        toggle(name, force) {
          if (force) classes.add(name);
          else classes.delete(name);
        },
        contains(name) {
          return classes.has(name);
        },
      },
    };
  };
  const els = { importForm: makeNode(), mediaToolbar: makeNode() };
  const state = { mediaTab: "explore" };
  const syncMediaChrome = new Function(
    "els",
    "state",
    "ensureMediaTabData",
    `${pageFunction("syncMediaChrome")}\nreturn syncMediaChrome;`,
  )(els, state, () => {});

  syncMediaChrome(true);
  assert.equal(els.importForm.classList.contains("hidden"), false);
  assert.equal(els.mediaToolbar.classList.contains("hidden"), false);

  state.mediaTab = "mine";
  syncMediaChrome(true);
  assert.equal(els.importForm.classList.contains("hidden"), true);
  assert.equal(els.mediaToolbar.classList.contains("hidden"), true);

  state.mediaTab = "shops";
  syncMediaChrome(true);
  assert.equal(els.importForm.classList.contains("hidden"), true);
  assert.equal(els.mediaToolbar.classList.contains("hidden"), true);
});

test("Free no-sale listings (quantity=0x0, price=0x0) render Free / Channel access instead of Sold out", () => {
  const isSoldOut = new Function("uint256Decimal", `${pageFunction("isSoldOut")}\nreturn isSoldOut;`)(uint256Decimal);
  assert.equal(isSoldOut({ quantity: "0x0", price: "0x0" }), false);
  assert.equal(isSoldOut({ quantity: "0x0", price: "0x1" }), true);
  assert.equal(isSoldOut({ quantity: "0x1", price: "0x1" }), false);

  const priceBlock = new Function(
    "ownedLabel",
    "escapeHtml",
    "formatMoney",
    "escapeAttr",
    `${pageFunction("priceBlock")}\nreturn priceBlock;`,
  )(() => "Owned", String, () => ({ value: "Ξ0", unit: "", title: "0 ETH" }), String);
  assert.match(priceBlock({ catalogOnly: false, quantity: "0x0", price: "0x0", accessState: "available" }, "default"), />Free</);
  assert.match(priceBlock({ catalogOnly: true, quantity: "0x0", price: "0x0", accessState: "available" }, "default"), />Free</);
  assert.doesNotMatch(priceBlock({ catalogOnly: true, quantity: "1", price: "0", accessState: "available" }, "default"), />Free</);

  const listing = { ledger: "0x" + "ab".repeat(20), tokenId: "0x2", accessState: "available", price: "0x0", quantity: "0x0" };
  const checkingHtml = catalogCardControl(listing, { key: "k", mint: "m".repeat(64), freeNoSale: true, access: "unavailable", channelAccess: "" });
  assert.match(checkingHtml, />Checking…</);
  assert.doesNotMatch(checkingHtml, /data-access-key=/);

  for (const channelAccess of ["none", "unknown"]) {
    const html = catalogCardControl(listing, { key: "k", mint: "m".repeat(64), freeNoSale: true, access: "unavailable", channelAccess });
    assert.match(html, />Channel access</);
    assert.doesNotMatch(html, /data-action="buy-media"/);
    assert.doesNotMatch(html, /data-action="buy-listing"/);
  }

  for (const channelAccess of ["subscribed", "administrator"]) {
    const localHeld = catalogCardControl(listing, { key: "k", mint: "m".repeat(64), freeNoSale: true, access: "unavailable", channelAccess });
    assert.match(localHeld, /data-action="open-media"/);
    assert.match(localHeld, />Open</);

    const catalogHeldWithItem = catalogCardControl(listing, { key: "k", mint: "", hasItem: true, freeNoSale: true, access: "unavailable", channelAccess });
    assert.match(catalogHeldWithItem, /data-action="open-market-item"/);
    assert.match(catalogHeldWithItem, />Open</);

    const catalogHeldWithoutItem = catalogCardControl(listing, { key: "k", mint: "", hasItem: false, freeNoSale: true, access: "unavailable", channelAccess });
    assert.match(catalogHeldWithoutItem, />Channel access</);
    assert.doesNotMatch(catalogHeldWithoutItem, /data-action="open-market-item"/);
    assert.doesNotMatch(catalogHeldWithoutItem, /data-access-key=/);
  }

  const pendingFree = catalogCardControl(listing, { key: "k", mint: "", freeNoSale: true, finalityPending: true, access: "unavailable", channelAccess: "none" });
  assert.match(pendingFree, />Channel access</);
  assert.doesNotMatch(pendingFree, /data-finality-key=/);
  assert.doesNotMatch(pendingFree, /data-access-key=/);
});

test("readCatalogOnce skips finalityWatch for recent Free no-sale items and estimates Paid items only", async () => {
  const estimates = [];
  const ledger = "0x" + "ab".repeat(20);
  const state = { catalog: [], catalogNeedsApproval: false, catalogReady: false, catalogReadAt: 0 };
  const readCatalogOnce = new Function(
    "state",
    "fetchWithTimeout",
    "homeToken",
    "estimatedReadyAt",
    "finalityWatch",
    "catalogLedgerKey",
    "ensureFreeChannelAccess",
    "catalogMimeType",
    "cidOrEmpty",
    "ACCESS_STATES",
    "uint256Decimal",
    `${pageFunction("catalogItemFromAnswer")}\n${pageFunction("readCatalogOnce")}\nreturn readCatalogOnce;`,
  )(
    state,
    async () => ({
      ok: true,
      json: async () => ({
        finalityLagSecs: 60,
        items: [
          { ledger, tokenId: "0x1", displayName: "Free Primer", quantity: 0, price: "0", accessState: "available", publishedAt: 1800000000 },
          { ledger, tokenId: "0x2", displayName: "Paid Guide", quantity: 1, price: "100", accessState: "available", publishedAt: 1800000000 },
        ],
      }),
    }),
    "token",
    (publishedAt) => publishedAt + 60,
    { estimate: (key, readyAt) => estimates.push({ key, readyAt }) },
    (item) => `${item.ledger}|${item.tokenId}`,
    () => {},
    () => "application/pdf",
    (v) => v || "",
    ["available", "purchased", "creator"],
    uint256Decimal,
  );
  const ok = await readCatalogOnce(() => true);
  assert.equal(ok, true);
  assert.deepEqual(estimates, [{ key: `${ledger}|0x2`, readyAt: 1800000060 }]);
});

test("loadMediaData aborts timed-out list_runtime_custody fetches cleanly", async () => {
  const abortedSignals = [];
  const state = {
    mediaListings: [{ mintId: "stale" }],
    mediaTruncated: true,
    mediaRejected: 2,
    mediaLoading: true,
    mediaLoadError: null,
  };
  const fetch = (_url, init = {}) => new Promise((_resolve, reject) => {
    const signal = init.signal;
    assert.ok(signal, "fetchWithTimeout must attach an AbortSignal");
    signal.addEventListener("abort", () => {
      abortedSignals.push(true);
      reject(new DOMException("The operation was aborted.", "AbortError"));
    });
  });
  const setTimer = (fn, ms) => {
    assert.equal(ms, 15_000);
    queueMicrotask(fn);
    return 1;
  };
  const clearTimer = () => {};
  const loadMediaData = new Function(
    "state",
    "fetch",
    "setTimeout",
    "clearTimeout",
    "homeToken",
    "publicError",
    "providerFailure",
    "parseRuntimeCustodyListings",
    `let mediaReadSeq = 0;\n${pageFunction("fetchWithTimeout")}\n${pageFunction("postObjectProvider")}\n${pageFunction("loadMediaData")}\nreturn loadMediaData;`,
  )(
    state,
    fetch,
    setTimer,
    clearTimer,
    "token",
    (_msg, fallback) => fallback,
    (res, data) => new Error(String(data?.error || res?.status || "failed")),
    (p) => p,
  );
  await loadMediaData();
  assert.deepEqual(abortedSignals, [true]);
  assert.deepEqual(state.mediaListings, []);
  assert.equal(state.mediaTruncated, false);
  assert.equal(state.mediaRejected, 0);
  assert.equal(state.mediaLoading, false);
  assert.equal(state.mediaLoadError, "Couldn’t load your items.");
});
