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
        remove(name) {
          classes.delete(name);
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

  // #781: a free item follows its cardAction like every card: Buy or Open.
  const listing = { ledger: "0x" + "ab".repeat(20), tokenId: "0x2", price: "0x0", quantity: "0x0" };
  const buy = catalogCardControl(listing, { action: "buy" });
  assert.match(buy, /data-action="buy-listing"[^>]*>Buy</);
  assert.doesNotMatch(buy, /channel-access|>Get<|Checking…|data-access-key=|data-finality-key=/);
  assert.match(catalogCardControl(listing, { action: "open" }), /data-action="open-catalog-item"[^>]*>Open</);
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
