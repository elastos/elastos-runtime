import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { uint256Decimal } from "./listing.js";
import { catalogCardControl } from "./market-card.js";
import { isSubscribedShop, shopActionMarkup, shopFromAnswer } from "./shop-card.js";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const PAGE_JS = readFileSync(here("../marketplace.js"), "utf8");
const PAGE_HTML = readFileSync(here("../index.html"), "utf8");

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

test("My Library shortcut requires Home authorization, protected content, and a launchable installed library capsule", () => {
  assert.match(PAGE_HTML, /id="media-library-shortcut"[\s\S]*?hidden[^>]*>[\s\S]*?My Library/);
  assert.match(PAGE_HTML, /id="media-view-library"[^>]*hidden[^>]*>My Library</);
  assert.match(PAGE_HTML, /id="media-subscriptions-shortcut"[\s\S]*?hidden[^>]*>[\s\S]*?Subscriptions/);
  assert.match(PAGE_HTML, /id="media-view-subscriptions"[^>]*data-media-view="subscriptions"/);

  const makeHarness = ({
    protectedContent = true,
    appLoading = false,
    appLoadError = null,
    apps = [{ id: "library", installed: true, launchable: true, launchTarget: "library" }],
    homeToken = "tok-home-123",
    homeParentOrigin = "http://127.0.0.1:8080",
    inIframe = true,
  } = {}) => {
    const posted = [];
    const topWindow = {
      postMessage(msg, origin) {
        posted.push({ msg, origin });
      },
    };
    const win = inIframe ? { top: topWindow } : {};
    if (!inIframe) win.top = win;
    const state = { protectedContent, appLoading, appLoadError, apps };
    const api = new Function(
      "state",
      "homeToken",
      "homeParentOrigin",
      "window",
      "LIBRARY_CAPSULE_ID",
      "showToast",
      "closeMediaPopovers",
      `${pageFunction("canLaunchHomeTarget")}\n${pageFunction("canOpenLibrary")}\n${pageFunction("openApp")}\n${pageFunction("openLibrary")}\nreturn { canLaunchHomeTarget, canOpenLibrary, openLibrary };`,
    )(state, homeToken, homeParentOrigin, win, "library", () => {}, () => {});
    return { ...api, posted };
  };

  const ready = makeHarness();
  assert.equal(ready.canOpenLibrary(), true);
  ready.openLibrary();
  assert.equal(ready.posted.length, 1);
  assert.deepEqual(ready.posted[0], {
    msg: { type: "home:open-target", target: "library", homeToken: "tok-home-123" },
    origin: "http://127.0.0.1:8080",
  });

  const deniedCases = [
    ["protectedContent disabled", { protectedContent: false }],
    ["catalog still loading", { appLoading: true }],
    ["catalog load failed", { appLoadError: "Couldn’t load apps." }],
    ["library capsule absent", { apps: [] }],
    ["library not installed", { apps: [{ id: "library", installed: false, launchable: true, launchTarget: "library" }] }],
    ["library not launchable", { apps: [{ id: "library", installed: true, launchable: false, launchTarget: "library" }] }],
    ["library missing launchTarget", { apps: [{ id: "library", installed: true, launchable: true, launchTarget: "" }] }],
    ["signed out / empty homeToken", { homeToken: "" }],
    ["whitespace homeToken", { homeToken: "   " }],
    ["missing homeParentOrigin", { homeParentOrigin: "" }],
    ["standalone window (not in Home)", { inIframe: false }],
  ];
  for (const [label, opts] of deniedCases) {
    const denied = makeHarness(opts);
    assert.equal(denied.canOpenLibrary(), false, `canOpenLibrary must be false when ${label}`);
    denied.openLibrary();
    assert.equal(denied.posted.length, 0, `openLibrary must not post when ${label}`);
  }
});

test("Channels subscribed filter reuses shop.state === subscribed and preserves search, grants, empty and detail back states", () => {
  const subscribedShop = shopFromAnswer({
    address: "0x1234567890abcdef1234567890abcdef12345678",
    name: "Studio Signals",
    description: "Weekly dispatches",
    categories: ["audio"],
    itemsCount: 3,
    state: "subscribed",
    plans: [],
  });
  const ownedShop = shopFromAnswer({
    address: "0x56d2d76a8e3a1c9551efe1201e15b517f77cb9b0",
    name: "My Own Channel",
    description: "Owned by creator",
    categories: ["video"],
    itemsCount: 2,
    state: "owned",
    plans: [],
  });
  const unsubscribedShop = shopFromAnswer({
    address: "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
    name: "Open Signals",
    description: "Public channel",
    categories: ["audio"],
    itemsCount: 5,
    state: "none",
    plans: [],
  });

  const makeShopsHarness = (overrides = {}) => {
    const state = {
      destination: "media",
      mediaTab: "shops",
      shops: [subscribedShop, ownedShop, unsubscribedShop],
      shopsFilter: "all",
      shopsNeedsApproval: false,
      shopsUnavailable: false,
      shopsAwaitingApproval: false,
      selectedShop: "",
      search: "",
      catalog: [],
      mediaListings: [],
      ...overrides,
    };
    const els = {
      storeSections: { innerHTML: "" },
      storeTitle: { textContent: "" },
      searchInput: { value: state.search },
    };
    const api = new Function(
      "state",
      "els",
      "isSubscribedShop",
      "shopActionMarkup",
      "formatMoney",
      "icons",
      "emptyState",
      "escapeHtml",
      "escapeAttr",
      "abbreviateAddress",
      "titleCase",
      "bindAppActions",
      "requestListingMetadata",
      "itemKey",
      "sortExploreListings",
      "renderMediaCard",
      "mediaViewLabel",
      "syncMediaTabSelection",
      `${pageFunction("filteredShops")}\n${pageFunction("renderShopsFilterBar")}\n${pageFunction("channelItemsFor")}\n${pageFunction("channelCategoryLabel")}\n${pageFunction("shopIconHtml")}\n${pageFunction("renderShopRow")}\n${pageFunction("renderChannelDetail")}\n${pageFunction("renderShopsSections")}\n${pageFunction("refreshSummary")}\nconst renderSections = () => renderShopsSections();\n${pageFunction("applyShopsFilter")}\nreturn { filteredShops, renderShopsSections, refreshSummary, applyShopsFilter };`,
    )(
      state,
      els,
      isSubscribedShop,
      shopActionMarkup,
      () => null,
      { package: "<svg/>", media: "<svg/>" },
      (title, body) => `<div class="empty-state"><h3>${title}</h3><p>${body}</p></div>`,
      (v) => String(v || ""),
      (v) => String(v || ""),
      (addr) => `${addr.slice(0, 6)}…${addr.slice(-4)}`,
      (v) => String(v || ""),
      () => {},
      () => {},
      (x) => x.mintId || x.catalogId || "",
      (x) => x,
      () => "",
      () => (state.shopsFilter === "subscribed" ? "Subscriptions" : "Channels"),
      () => {},
    );
    return { ...api, state, els };
  };

  const h = makeShopsHarness();
  assert.equal(h.filteredShops().length, 3);
  h.renderShopsSections();
  assert.doesNotMatch(h.els.storeSections.innerHTML, /data-shops-scope-note/);

  h.state.shopsFilter = "subscribed";
  assert.deepEqual(
    h.filteredShops().map((s) => s.address),
    [subscribedShop.address],
    "subscribed filter must include only state === subscribed and exclude owned and none",
  );
  h.renderShopsSections();
  assert.match(h.els.storeSections.innerHTML, /data-shops-scope-note[^>]*>Showing subscriptions in this channel list\.</);
  assert.equal(h.refreshSummary(), "1 subscription in this list.");

  h.state.search = "signals";
  h.els.searchInput.value = "signals";
  assert.deepEqual(h.filteredShops().map((s) => s.address), [subscribedShop.address]);
  h.state.search = "open";
  h.els.searchInput.value = "open";
  assert.deepEqual(h.filteredShops(), []);
  h.renderShopsSections();
  assert.match(h.els.storeSections.innerHTML, /data-shops-filter="subscribed"[^>]*aria-pressed="true"/);
  assert.match(h.els.storeSections.innerHTML, /No results/);
  assert.match(h.els.storeSections.innerHTML, /data-shops-filter="all" data-clear-search="true">Show all channels</);

  // Top All chip keeps the active search query; empty-state Show all channels clears it.
  h.applyShopsFilter("all");
  assert.equal(h.state.search, "open");
  assert.equal(h.els.searchInput.value, "open");
  assert.deepEqual(h.filteredShops().map((s) => s.address), [unsubscribedShop.address]);
  h.state.shopsFilter = "subscribed";
  h.state.search = "nomatch";
  h.els.searchInput.value = "nomatch";
  h.applyShopsFilter("all", { clearSearch: true });
  assert.equal(h.state.search, "");
  assert.equal(h.els.searchInput.value, "");
  assert.equal(h.filteredShops().length, 3);

  // Signed-out / no subscriptions in loaded list case
  const signedOut = makeShopsHarness({
    shops: [ownedShop, unsubscribedShop],
    shopsFilter: "subscribed",
  });
  signedOut.renderShopsSections();
  assert.match(signedOut.els.storeSections.innerHTML, /No subscriptions found in this list/);
  assert.match(signedOut.els.storeSections.innerHTML, /Only channels in this list can appear here\. Check your active wallet or browse all channels\./);
  assert.match(signedOut.els.storeSections.innerHTML, /data-shops-filter="all" data-clear-search="true">Show all channels</);
  assert.equal(signedOut.refreshSummary(), "0 subscriptions in this list.");

  // Approval and unavailable gates stay distinct under subscribed filter
  const unapproved = makeShopsHarness({
    shops: [],
    shopsFilter: "subscribed",
    shopsNeedsApproval: true,
  });
  unapproved.renderShopsSections();
  assert.match(unapproved.els.storeSections.innerHTML, /Channels need your approval/);
  assert.doesNotMatch(unapproved.els.storeSections.innerHTML, /No subscriptions found in this list/);
  assert.equal(unapproved.refreshSummary(), "Channels need your approval.");

  const unavailable = makeShopsHarness({
    shops: [],
    shopsFilter: "subscribed",
    shopsUnavailable: true,
  });
  unavailable.renderShopsSections();
  assert.match(unavailable.els.storeSections.innerHTML, /Channel list unavailable/);
  assert.equal(unavailable.refreshSummary(), "Channel list unavailable.");

  // Channel detail back link reflects active filter
  h.state.shopsFilter = "subscribed";
  h.state.search = "";
  h.state.selectedShop = subscribedShop.address;
  h.renderShopsSections();
  assert.match(h.els.storeSections.innerHTML, /data-action="all-channels"[^>]*>&larr; Subscribed channels</);
  assert.equal(h.refreshSummary(), "1 subscription in this list.");
});
