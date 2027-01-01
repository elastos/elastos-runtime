// Catalog-first Explore (#781), as the page wires it: cards from the catalog
// and this page's click results only, and every chain check after a click.
//
// Drives the page's own functions, taken verbatim from marketplace.js (they
// live inside its closure), with the module helpers they call.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { cardIdentityKey, createCardOverrides, effectiveCardAction, overrideFromBuyOutcome, overrideFromOpenRefusal } from "./card-overrides.js";
import { catalogItemFromAnswer, offerListingFromCatalogRow, updateCatalogOffers } from "./catalog-item.js";
import { RUNTIME_CUSTODY_MINT_ID } from "./listing.js";
import { BUY_OPEN_UNKNOWN_WARNING, buyOpenWarning, marketItemClaim, marketItemKey } from "./market-listing.js";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const PAGE_JS = readFileSync(here("../marketplace.js"), "utf8");

function pageFunction(name) {
  let start = PAGE_JS.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `marketplace.js defines ${name}`);
  if (PAGE_JS.slice(start - 6, start) === "async ") start -= 6;
  let depth = 0;
  for (let i = PAGE_JS.indexOf(") {", start) + 2; i < PAGE_JS.length; i += 1) {
    if (PAGE_JS[i] === "{") depth += 1;
    if (PAGE_JS[i] === "}" && --depth === 0) return PAGE_JS.slice(start, i + 1);
  }
  throw new Error(`unbalanced ${name}`);
}

const LEDGER = `0x${"ab".repeat(20)}`;
const SELLER = `0x${"cd".repeat(20)}`;
const USDC = `0x${"ef".repeat(20)}`;
const CID = "bafybeigvnnulsmbnexrvyspkzpem6qjcgsbu4zjkefisghju6vuo7c7rs4";
const CHAIN = "eip155:8453";
const MINT = "9672d187".padEnd(64, "0");

function row(overrides = {}) {
  return catalogItemFromAnswer({
    ledger: LEDGER,
    tokenId: "0x2a",
    operative: `0x${"12".repeat(20)}`,
    displayName: "Field notes",
    contentCategory: "video",
    price: "1000000",
    payToken: USDC,
    quantity: 3,
    item: { chain_namespace: CHAIN, network: "base", ledger: LEDGER, token_id: "0x2a" },
    assetUri: `elastos://${CID}`,
    playbackCompatibility: "elastos",
    offers: [{ seller: SELLER, price: "0xf4240", payToken: USDC, quantity: "0x3" }],
    cardAction: "buy",
    ...overrides,
  });
}

const catalogLedgerKey = new Function(`${pageFunction("catalogLedgerKey")}\nreturn catalogLedgerKey;`)();

// --- Step 2: no card reads anything ---------------------------------------

test("no card reads the chain: the access watch, card reads and finality watch are gone", () => {
  for (const removed of ["createAccessWatch", "accessWatch", "card_access", "finalityWatch", "readCatalogAccess", "retry-access", "Checking…"]) {
    assert.equal(PAGE_JS.includes(removed), false, `marketplace.js still names ${removed}`);
  }
  assert.doesNotMatch(pageFunction("readCatalogOnce"), /ensureFreeChannelAccess|channel-access/);
  assert.doesNotMatch(pageFunction("loadMediaData"), /ensureFreeChannelAccess|channel-access/);
  assert.doesNotMatch(pageFunction("loadShopsData"), /loadShopAccess|channel-access/);
});

test("Explore shows one card per item: a local listing replaces its catalog row by (chain, ledger, token)", () => {
  const local = { mintId: MINT, chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2a", accessState: "available" };
  const otherChain = row({ item: { chain_namespace: "eip155:1", network: "eth", ledger: LEDGER, token_id: "0x2a" } });
  const state = { mediaTab: "explore", catalogReady: true, mediaListings: [local], catalog: [row({ cardAction: "open" }), otherChain, row({ tokenId: "0x2b", item: undefined })] };
  const exploreSourceItems = new Function("state", "cardIdentityKey", "catalogCardAction",
    `${pageFunction("catalogShelf")}\n${pageFunction("exploreSourceItems")}\nreturn exploreSourceItems;`)(state, cardIdentityKey, effectiveCardAction);
  const shown = exploreSourceItems();
  assert.equal(shown.length, 3);
  assert.equal(shown[0].mintId, MINT);
  assert.equal(shown[0].cardAction, "open", "the local card shows what the catalog says about access");
  assert.equal(state.mediaListings[0].cardAction, undefined, "this Home's own record is not changed");
  assert.equal(shown[1], otherChain, "the same ledger on another chain is another item");
  assert.equal(shown[2].tokenId, "0x2b");
});

test("a local listing's card offers Open or Buy by its mint, from the catalog's answer", () => {
  const pendingMediaBuys = new Map();
  const mediaActionButton = new Function("pendingMediaBuys", "escapeAttr", "catalogActionButton",
    `${pageFunction("mediaActionButton")}\nreturn mediaActionButton;`)(pendingMediaBuys, String, () => "catalog");
  const local = { mintId: MINT, ledger: LEDGER, tokenId: "0x2a", accessState: "available" };
  assert.match(mediaActionButton(local), /data-action="buy-media"[^>]*>Buy</);
  assert.match(mediaActionButton({ ...local, cardAction: "open" }), /data-action="open-media"[^>]*>Open</);
  assert.equal(mediaActionButton({ ...row(), catalogOnly: true }), "catalog");
});

// --- Step 3: the Buy click -------------------------------------------------

function buyPage({ catalog = [row()], mediaListings = [], listing = null, readError = null } = {}) {
  const calls = { toasts: [], opened: [], sheets: [], reads: [], downloads: [], nextListing: listing };
  const state = { catalog, mediaListings };
  const deps = {
    state,
    cardOverrides: createCardOverrides(),
    cardIdentityKey,
    catalogLedgerKey,
    catalogListingLoading: new Set(),
    catalogQuoteInvalidated: new Set(),
    downloadedMints: new Map(),
    listingMetadata: new Map(),
    itemKey: (item) => item.mintId || item.catalogId || "",
    offerListingFromCatalogRow,
    updateCatalogOffers,
    newActionId: () => "action-1",
    markCatalogListingBusy: () => {},
    readMarketListing: async (start, actionId) => {
      calls.reads.push({ start, actionId });
      if (readError) throw readError;
      return { legacy: false, listing: calls.nextListing };
    },
    noteListingOnCard: () => {},
    openOfferSheet: (sheet) => calls.sheets.push(sheet),
    offerSheetOwnershipCopy: (accessState) => (accessState === "purchased" ? "You own this" : ""),
    openMedia: (mint) => calls.opened.push(mint),
    openMintInViewer: (mint) => calls.opened.push(mint),
    showToast: (text, error) => calls.toasts.push({ text, error }),
    publicError: (message, fallback) => message || fallback,
    notePendingFinality: () => false,
    render: () => {},
    els: { detailModal: { classList: { contains: () => false } } },
    downloadMarketCopy: async (item, options) => calls.downloads.push({ item, options }),
    NOT_FOR_SALE_COPY: "This item is not for sale right now.",
  };
  const names = Object.keys(deps);
  const functions = ["catalogRowFor", "localListingFor", "localCopyFor", "setCardOverride", "buyCatalogItem", "openCatalogItem", "catalogItemClaimFor"]
    .map(pageFunction).join("\n");
  const api = new Function(...names, `${functions}\nreturn { buyCatalogItem, openCatalogItem };`)(...names.map((name) => deps[name]));
  return { api, calls, deps };
}

test("Buy on an item this Home listed says so and opens it, with no chain read", async () => {
  const local = { mintId: MINT, chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2a", accessState: "creator" };
  const page = buyPage({ mediaListings: [local] });
  await page.api.buyCatalogItem(LEDGER, "0x2a");
  assert.deepEqual(page.calls.opened, [MINT]);
  assert.equal(page.calls.toasts[0].text, "This is your item.");
  assert.equal(page.calls.reads.length, 0);
});

test("Buy checks current access when a past purchase conflicts with the catalog", async () => {
  const local = { mintId: MINT, chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2a", accessState: "purchased" };
  for (const accessState of ["available", "purchased"]) {
    const listing = { item: row(), accessState, offers: [{ seller: SELLER }] };
    const page = buyPage({ mediaListings: [local], listing });
    await page.api.buyCatalogItem(LEDGER, "0x2a");
    assert.deepEqual(page.calls.opened, []);
    assert.equal(page.calls.reads.length, 1);
    assert.deepEqual(page.calls.sheets, [listing]);
  }
});

test("Buy opens the offer sheet from the catalog's own offers, with no chain read", async () => {
  const page = buyPage();
  await page.api.buyCatalogItem(LEDGER, "0x2a");
  assert.equal(page.calls.reads.length, 0);
  assert.equal(page.calls.sheets.length, 1);
  assert.equal(page.calls.sheets[0].offers[0].seller, SELLER);
  assert.equal(page.calls.sheets[0].custodyRoute, "unknown");
  assert.equal(buyOpenWarning(page.calls.sheets[0]), BUY_OPEN_UNKNOWN_WARNING);
});

test("Buy reads the listing once, with the click's action id, when the row has no offer", async () => {
  const listing = { item: { chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2a" }, offers: [{ seller: SELLER }], accessState: "available" };
  const page = buyPage({ catalog: [row({ offers: [] })], listing });
  await page.api.buyCatalogItem(LEDGER, "0x2a");
  assert.deepEqual(page.calls.reads, [{ start: { item: { ledger: LEDGER, token_id: "0x2a" } }, actionId: "action-1" }]);
  assert.deepEqual(page.calls.sheets, [listing]);
});

test("Buy says Not for sale when the listing read finds no offer either", async () => {
  const listing = { item: { chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2a" }, offers: [], accessState: "available" };
  const page = buyPage({ catalog: [row({ offers: [] })], listing });
  await page.api.buyCatalogItem(LEDGER, "0x2a");
  assert.equal(page.calls.sheets.length, 1);
  assert.equal(page.calls.sheets[0].checkAvailability, true);
  assert.equal(page.calls.toasts[0].text, "This item is not for sale right now.");
});

test("Buy keeps the final answer unbound on the card, and a failed read leaves Buy to try again", async () => {
  // `unbound` (404 from Runtime): this market cannot sell the item. Final.
  const unbound = buyPage({
    catalog: [row({ offers: [] })],
    readError: Object.assign(new Error("This isn’t an item this market can sell."), { code: "unbound" }),
  });
  await unbound.api.buyCatalogItem(LEDGER, "0x2a");
  assert.equal(unbound.calls.sheets.length, 0);
  assert.deepEqual(unbound.calls.toasts, [{ text: "This isn’t an item this market can sell.", error: true }]);
  assert.equal(unbound.deps.cardOverrides.get(unbound.deps.state.catalog[0]), "not_for_sale");

  // The market could not be reached: not an answer about the item.
  const unreachable = buyPage({
    catalog: [row({ offers: [] })],
    readError: Object.assign(new Error("The market couldn’t be reached. Try again."), { code: "unavailable" }),
  });
  await unreachable.api.buyCatalogItem(LEDGER, "0x2a");
  assert.equal(unreachable.deps.cardOverrides.get(unreachable.deps.state.catalog[0]), "");
});

test("Check availability forces a live read, shows sold-out cleanly, then refreshes restocked offers", async () => {
  const soldOut = { item: { chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2a" }, offers: [], accessState: "available" };
  const page = buyPage({ catalog: [row()], listing: soldOut });
  await page.api.buyCatalogItem(LEDGER, "0x2a", { forceLive: true });
  assert.equal(page.calls.reads.length, 1, "forceLive bypasses cached catalog offer");
  assert.equal(page.calls.sheets.length, 1);
  assert.equal(page.calls.sheets[0].checkAvailability, true);
  assert.deepEqual(page.calls.sheets[0].offers, []);
  assert.equal(page.deps.state.catalog[0].offers.length, 0);
  assert.equal(page.deps.state.catalog[0].quantity, "0x0");
  assert.equal(page.calls.toasts[0].text, "No copies are currently listed.");

  const restocked = { item: { chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2a" }, offers: [{ seller: SELLER, price: "0xf4240", payToken: USDC, quantity: "0x2" }], accessState: "available" };
  page.calls.nextListing = restocked;
  await page.api.buyCatalogItem(LEDGER, "0x2a", { forceLive: true });
  assert.equal(page.calls.reads.length, 2);
  assert.equal(page.calls.sheets[1].offers.length, 1);
  assert.equal(page.deps.state.catalog[0].offers.length, 1);
  assert.equal(page.deps.state.catalog[0].quantity, "0x2");
  assert.equal(page.calls.sheets[1].checkAvailability, undefined);
});

// --- Step 4: the Open click ------------------------------------------------

test("Open uses this Home's own copy first, else downloads with the row's claim and opens it", async () => {
  const local = { mintId: MINT, chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2a", accessState: "purchased" };
  const withLocal = buyPage({ catalog: [row({ cardAction: "open" })], mediaListings: [local] });
  await withLocal.api.openCatalogItem(LEDGER, "0x2a");
  assert.deepEqual(withLocal.calls.opened, [MINT]);
  assert.equal(withLocal.calls.downloads.length, 0);

  const remote = buyPage({ catalog: [row({ cardAction: "open" })] });
  await remote.api.openCatalogItem(LEDGER, "0x2a");
  assert.equal(remote.calls.reads.length, 0);
  assert.equal(remote.calls.downloads.length, 1);
  assert.deepEqual(marketItemClaim(remote.calls.downloads[0].item), {
    chain_namespace: CHAIN, network: "base", ledger: LEDGER, token_id: "0x2a",
  });
  assert.deepEqual(remote.calls.downloads[0].options, { open: true, actionId: "action-1" });
});

test("renderExploreSections distinguishes approval-required, unreachable, and truly empty catalog", () => {
  function runEmptyExplore(state) {
    const els = { storeSections: { innerHTML: "" } };
    const api = new Function(
      "state",
      "els",
      "exploreSourceItems",
      "filteredMediaListings",
      "shelfNotice",
      "marketPendingMarkup",
      "renderExploreChips",
      "bindAppActions",
      "catalogShelf",
      "catalogItemsUrl",
      "marketNotice",
      "emptyState",
      "icons",
      `${pageFunction("renderExploreSections")}\nreturn renderExploreSections;`,
    )(
      state,
      els,
      () => [],
      () => [],
      () => "",
      () => state.catalogFailed
        ? "<div><h3>Couldn’t reach the catalog</h3><button data-action=\"retry-market\">Try again</button></div>"
        : "",
      () => {},
      () => {},
      () => false,
      () => "",
      () => state.catalogNeedsApproval ? "<section>Allow Elacity Marketplace catalog access</section>" : "",
      (title, copy) => `<div><h3>${title}</h3><p>${copy}</p></div>`,
      { media: "" },
    );
    api();
    return els.storeSections.innerHTML;
  }

  const needsApprovalHtml = runEmptyExplore({
    mediaTab: "explore",
    catalogReady: true,
    catalogNeedsApproval: true,
    mediaListings: [],
    search: "",
  });
  assert.match(needsApprovalHtml, /Allow Elacity Marketplace catalog access/);
  assert.doesNotMatch(needsApprovalHtml, /No items in the catalog yet/);

  const unreachableHtml = runEmptyExplore({
    mediaTab: "explore",
    catalogReady: false,
    catalogFailed: true,
    catalogNeedsApproval: false,
    mediaListings: [],
    search: "",
  });
  assert.match(unreachableHtml, /Couldn’t reach the catalog/);
  assert.match(unreachableHtml, /data-action="retry-market"/);
  assert.doesNotMatch(unreachableHtml, /No items in the catalog yet/);

  const emptyHtml = runEmptyExplore({
    mediaTab: "explore",
    catalogReady: true,
    catalogNeedsApproval: false,
    mediaListings: [],
    search: "",
  });
  assert.match(emptyHtml, /No items in the catalog yet/);
});

test("Open reads the listing for its claim only when the catalog named none", async () => {
  const item = { chainNamespace: CHAIN, network: "base", ledger: LEDGER, tokenId: "0x2a", operative: SELLER };
  const page = buyPage({ catalog: [row({ cardAction: "open", item: undefined })], listing: { item, offers: [] } });
  await page.api.openCatalogItem(LEDGER, "0x2a");
  assert.equal(page.calls.reads.length, 1);
  assert.equal(page.calls.downloads[0].item, item);
});

// --- Steps 3-5: what a click leaves on its card -----------------------------

test("download and buy answers turn the card, and a completed download is this Home's copy", async () => {
  const calls = { posted: [], toasts: [], opened: [] };
  const catalog = [row({ cardAction: "open" })];
  const deps = {
    state: { catalog, mediaListings: [], catalogLoaded: false },
    cardOverrides: createCardOverrides(),
    cardIdentityKey,
    catalogLedgerKey,
    overrideFromOpenRefusal,
    overrideFromBuyOutcome,
    downloadedMints: new Map(),
    pendingMarketDownloads: new Set(),
    marketItemClaim,
    RUNTIME_CUSTODY_MINT_ID,
    newActionId: () => "fresh",
    render: () => {},
    renderOfferSheetIfShowing: () => {},
    offerSheetShowingItem: () => false,
    closeDetail: () => {},
    loadMediaData: async () => {},
    loadCatalogItems: async () => {},
    markListingCustodyUnresolved: () => {},
    openMintInViewer: (mint) => calls.opened.push(mint),
    showToast: (text, error) => calls.toasts.push({ text, error }),
    downloadRefusalCopy: () => "refused",
    DOWNLOAD_SAVED_COPY: "Saved to this Home.",
    postObjectProvider: async (operation, payload, actionId) => {
      calls.posted.push({ operation, payload, actionId });
      if (calls.answer instanceof Error) throw calls.answer;
      return calls.answer;
    },
  };
  const names = Object.keys(deps);
  const api = new Function(...names,
    `${["setCardOverride", "rememberLocalCopy", "downloadMarketCopy"].map(pageFunction).join("\n")}\nreturn { setCardOverride, downloadMarketCopy };`,
  )(...names.map((name) => deps[name]));
  const item = catalog[0].item;

  calls.answer = Object.assign(new Error("no"), { answer: { code: "no_access" } });
  await api.downloadMarketCopy(item, { open: true, actionId: "click-1" });
  assert.equal(calls.posted[0].actionId, "click-1");
  assert.equal(calls.posted[0].operation, "download_owned_copy");
  assert.equal(deps.cardOverrides.get(catalog[0]), "no_access");

  calls.answer = Object.assign(new Error("no"), { answer: { code: "no_holder" } });
  await api.downloadMarketCopy(item, {});
  assert.equal(calls.posted[1].actionId, "fresh", "a request without a click id still carries one");
  assert.equal(deps.cardOverrides.get(catalog[0]), "unavailable");

  calls.answer = { mint_id: MINT, content_kind: "media" };
  await api.downloadMarketCopy(item, { open: false, actionId: "click-3" });
  assert.deepEqual(deps.downloadedMints.get(cardIdentityKey(item)), { mintId: MINT, contentKind: "media" });
  assert.equal(calls.toasts.at(-1).text, "Saved to this Home.");

  // A row the catalog named without a chain is the same card.
  const bare = row({ tokenId: "0x2b", item: undefined });
  deps.state.catalog.push(bare);
  api.setCardOverride({ chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2b" }, "already_owned");
  assert.equal(deps.cardOverrides.get(bare), "already_owned");
});

test("buyOffer leaves its outcome on the card and sends one action id per Confirm", () => {
  const source = pageFunction("buyOffer");
  assert.match(source, /overrideFromBuyOutcome\(outcome\.kind\)/);
  assert.match(source, /setCardOverride\(listing\.item, /);
  assert.match(source, /postObjectProvider\("buy_offer", body, actionId\)/);
  assert.match(source, /walletMissing = true/);
  assert.doesNotMatch(source, /checkBalance|buyerBalances/);
});

test("pending buys are one per account: a catalog sheet keys the last account its chain answered", () => {
  const knownAccessSubjects = new Map();
  const cardOverrides = createCardOverrides();
  const pendingOfferBuys = new Map();
  const recordedOfferAttempts = new Map();
  const { observeAccessSubject, noteAccessSubject, offerPurchaseKey, purchaseSubject } = new Function(
    "marketItemKey",
    "knownAccessSubjects",
    "cardOverrides",
    "pendingOfferBuys",
    "recordedOfferAttempts",
    `${pageFunction("observeAccessSubject")}\n${pageFunction("noteAccessSubject")}\n${pageFunction("purchaseSubject")}\n${pageFunction("offerPurchaseKey")}\n`
      + "return { observeAccessSubject, noteAccessSubject, offerPurchaseKey, purchaseSubject };",
  )(marketItemKey, knownAccessSubjects, cardOverrides, pendingOfferBuys, recordedOfferAttempts);
  const fromCatalog = { item: { chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2a", kid: null }, asset: { uri: `elastos://${CID}` } };
  const a = { ...fromCatalog, accessSubject: "ab".repeat(16) };
  const b = { ...fromCatalog, accessSubject: "bc".repeat(16) };
  assert.notEqual(offerPurchaseKey(a), offerPurchaseKey(b), "two accounts on one asset are two purchases");
  assert.equal(purchaseSubject(fromCatalog), "", "no account is known before any listing answer");

  // M7: unassigned pending buy migrates in place on first verified subject.
  const unassignedKey = offerPurchaseKey(fromCatalog);
  const live = { body: { item: { chain_namespace: CHAIN } }, subject: "", key: unassignedKey, paused: false };
  pendingOfferBuys.set(unassignedKey, live);
  noteAccessSubject(a);
  assert.equal(offerPurchaseKey(fromCatalog), offerPurchaseKey(a), "a catalog sheet keys the account its chain last answered");
  assert.equal(pendingOfferBuys.has(unassignedKey), false);
  assert.equal(pendingOfferBuys.get(offerPurchaseKey(a)), live, "in-flight poll reference stays identical");
  assert.equal(live.key, offerPurchaseKey(a));
  assert.equal(live.subject, a.accessSubject);
  assert.equal(live.paused, false);

  // Real account switch pauses previous buyer's poll without migrating it.
  cardOverrides.set(fromCatalog.item, "already_owned");
  noteAccessSubject(b);
  assert.equal(offerPurchaseKey(fromCatalog), offerPurchaseKey(b), "a new account takes over the catalog sheet");
  assert.notEqual(offerPurchaseKey(fromCatalog), offerPurchaseKey(a));
  assert.equal(pendingOfferBuys.get(offerPurchaseKey(a)).paused, true);
  assert.equal(pendingOfferBuys.has(offerPurchaseKey(b)), false);
  assert.equal(cardOverrides.get(fromCatalog.item), "", "account switch clears already_owned override");

  const otherChain = { ...fromCatalog, item: { ...fromCatalog.item, chainNamespace: "eip155:1" } };
  assert.equal(purchaseSubject(otherChain), "", "an account is known per chain");
  noteAccessSubject({ ...b, accessSubject: null });
  assert.equal(purchaseSubject(fromCatalog), b.accessSubject, "an answer without an account keeps the known one");

  // Explicit wallet removal clears known subject and pauses active buy.
  const liveB = { body: { item: { chain_namespace: CHAIN } }, subject: b.accessSubject, key: offerPurchaseKey(b), paused: false };
  pendingOfferBuys.set(offerPurchaseKey(b), liveB);
  observeAccessSubject(CHAIN, "");
  assert.equal(purchaseSubject(fromCatalog), "");
  assert.equal(liveB.paused, true);
});

test("M8/M9/M10: checkHeldOfferStatus, terms_changed, accessUnknown, already_owned, and check-access", async () => {
  // M9: Check access emits data-action="check-access" and accessUnknown retains invalidation.
  assert.match(pageFunction("renderOfferSheetContent"), /data-action="check-access"/);
  assert.match(PAGE_JS, /action === "check-access" \|\| action === "refresh-availability"[\s\S]{0,400}refreshOfferSheetItem[\s\S]{0,300}forceLive: true/);
  const unknownPage = buyPage({
    catalog: [row({ offers: [] })],
    listing: { item: { chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2a" }, offers: [{ seller: SELLER }], accessState: "available", accessUnknown: true },
  });
  await unknownPage.api.buyCatalogItem(LEDGER, "0x2a");
  assert.equal(unknownPage.deps.catalogQuoteInvalidated.has(`${LEDGER}|0x2a`), true);

  // M8: checkHeldOfferStatus performs read-only readMarketListing with zero buy_offer calls.
  const heldItem = { chainNamespace: CHAIN, network: "base", ledger: LEDGER, tokenId: "0x2a", operative: `0x${"12".repeat(20)}` };
  const heldListing = { item: heldItem, offers: [{ seller: SELLER, price: "0xf4240", payToken: USDC, quantity: "0x3" }], accessState: "available" };
  const pendingOfferBuys = new Map();
  const heldKey = `${LEDGER}|0x2a`;
  pendingOfferBuys.set(heldKey, { key: heldKey, checkOnly: true, paused: true, checking: false, seller: SELLER });
  const reads = [];
  let refreshed = 0;
  let shownListing = heldListing;
  const checkHeldOfferStatus = new Function(
    "pendingOfferBuys",
    "offerPurchaseKey",
    "renderOfferSheetIfShowing",
    "readMarketListing",
    "newActionId",
    "noteListingOnCard",
    "offerSheetShowingItem",
    "renderOfferSheetContent",
    "offerSheetOwnershipCopy",
    "loadMediaData",
    "state",
    "loadCatalogItems",
    "render",
    "showToast",
    "publicError",
    "currentOfferListing",
    `${pageFunction("checkHeldOfferStatus")}\nreturn checkHeldOfferStatus;`,
  )(
    pendingOfferBuys,
    () => heldKey,
    () => {},
    async (start, actionId) => {
      reads.push({ start, actionId });
      return { legacy: false, listing: { ...heldListing, accessState: "purchased" } };
    },
    () => "read-1",
    () => {},
    () => true,
    (next) => { shownListing = next; },
    (accessState) => (accessState === "purchased" ? "You own this" : ""),
    async () => { refreshed += 1; },
    { catalogLoaded: true },
    async () => { refreshed += 1; },
    () => {},
    () => {},
    (m, fb) => m || fb,
    heldListing,
  );
  await checkHeldOfferStatus(heldListing, heldListing.offers[0]);
  assert.equal(reads.length, 1);
  assert.equal(pendingOfferBuys.size, 0);
  assert.equal(shownListing.accessState, "purchased");
  assert.equal(refreshed, 2);

  // Open sheet learns that its item opens only on ela.city, and only its own item.
  {
    const fItem = { chainNamespace: CHAIN, network: "base", ledger: LEDGER, tokenId: "0x2a" };
    const fOther = { ...fItem, tokenId: "0x2b" };
    for (const [shown, code, readability] of [
      [fItem, "foreign", "foreign"],
      [fItem, "no_holder", "unknown"],
      [fOther, "foreign", "unknown"],
    ]) {
      const currentOfferListing = { item: shown, asset: { readability: "unknown" } };
      const painted = [];
      const deps = {
        currentOfferListing,
        pendingMarketDownloads: new Set(),
        catalogLedgerKey,
        marketItemClaim: (value) => value,
        newActionId: () => "action-1",
        overrideFromOpenRefusal,
        setCardOverride: () => {},
        markListingCustodyUnresolved: () => {},
        postObjectProvider: async () => { throw Object.assign(new Error("no"), { answer: { code } }); },
        offerSheetShowingItem: (value) => marketItemKey(value) === marketItemKey(currentOfferListing.item),
        renderOfferSheetIfShowing: () => painted.push(currentOfferListing.asset.readability),
        downloadRefusalCopy: () => "",
        showToast: () => {},
        render: () => {},
      };
      const names = Object.keys(deps);
      const download = new Function(...names, `${pageFunction("downloadMarketCopy")}\nreturn downloadMarketCopy;`)(
        ...names.map((name) => deps[name]),
      );
      await download(fItem, { open: true });
      assert.equal(painted.at(-1), readability, `${shown.tokenId} ${code}`);
    }
  }

  // M9 & M10: behavioral execution of buyOffer for M7, M8, M9, and M10.
  const makeBuyOfferHarness = ({ catalog = [], knownSubjects = new Map(), overrides = createCardOverrides(), postImpl, readImpl } = {}) => {
    const stateH = { catalog, mediaListings: [], catalogLoaded: false };
    const pendingH = new Map();
    const recordedH = new Map();
    const invalidatedH = new Set();
    const toastsH = [];
    const postCalls = [];
    const readCalls = [];
    let renderCalls = 0;
    const sheetListing = {
      item: { chainNamespace: CHAIN, network: "base", ledger: LEDGER, tokenId: "0x2a", operative: `0x${"12".repeat(20)}`, kid: null },
      asset: { uri: `elastos://${CID}`, title: "Field notes" },
      playbackCompatibility: "elastos",
      offers: [{ seller: SELLER, price: "0xf4240", payToken: USDC, quantity: "0x3" }],
      accessState: "available",
      accessUnknown: true,
    };
    const depsH = {
      state: stateH,
      updateCatalogOffers,
      pendingOfferBuys: pendingH,
      recordedOfferAttempts: recordedH,
      knownAccessSubjects: knownSubjects,
      cardOverrides: overrides,
      catalogQuoteInvalidated: invalidatedH,
      currentOfferListing: sheetListing,
      marketItemKey,
      catalogLedgerKey,
      newActionId: () => "act-1",
      renderOfferSheetIfShowing: () => {},
      offerSheetShowingItem: (item) => marketItemKey(item) === marketItemKey(sheetListing.item),
      renderOfferSheetContent: () => {},
      loadMediaData: async () => {},
      loadCatalogItems: async () => {},
      render: () => { renderCalls += 1; },
      showToast: (text, error) => toastsH.push({ text, error }),
      publicError: (m, fb) => m || fb,
      noteListingOnCard: () => {},
      readMarketListing: async (start, actionId) => {
        readCalls.push({ start, actionId });
        if (readImpl) return readImpl(start, actionId);
        return { legacy: false, listing: { ...sheetListing, accessState: "purchased", accessUnknown: false } };
      },
      offerSheetOwnershipCopy: (accessState) => (accessState === "purchased" ? "You own this" : ""),
      postObjectProvider: async (op, body, actionId) => {
        postCalls.push({ op, body, actionId });
        return postImpl(postCalls.length - 1, { op, body, actionId });
      },
      parseBuyOfferAnswer: (answer) => answer,
      overrideFromBuyOutcome: (kind) => (kind === "already_owned" || kind === "complete" ? "already_owned" : ""),
      setCardOverride: (item, value) => overrides.set(item, value),
      offerCompletionMessage: () => "Done.",
      markListingCustodyUnresolved: () => {},
      closeDetail: () => {},
      offerBareOutcomeMessage: (kind) => kind,
      buyRefusalCopy: () => "",
      MARKET_UNREACHABLE_COPY: "Unreachable.",
      isMarketplaceOfferBuyBlocked: () => false,
      buyOfferRequestBody: (l, o) => ({
        item: { chain_namespace: l.item.chainNamespace, network: l.item.network, ledger: l.item.ledger, token_id: l.item.tokenId },
        asset_uri: l.asset.uri,
        seller: o.seller,
        agreed: { price: o.price, pay_token: o.payToken, quantity: "0x1" },
      }),
      window: { setTimeout: (fn) => setTimeout(fn, 0) },
      BUY_POLL_BUDGET_MS: 5_000,
      BUY_POLL_MS: 0,
    };
    const names = Object.keys(depsH);
    const fns = [
      "observeAccessSubject",
      "purchaseSubject",
      "offerPurchaseKey",
      "offerItemPurchaseInProgress",
      "catalogRowFor",
      "applyTermsChanged",
      "checkHeldOfferStatus",
      "buyOffer",
    ].map(pageFunction).join("\n");
    const apiH = new Function(...names, `${fns}\nreturn { observeAccessSubject, offerPurchaseKey, buyOffer };`)(...names.map((n) => depsH[n]));
    return { apiH, stateH, pendingH, invalidatedH, toastsH, postCalls, readCalls, sheetListing, overrides, getRenderCalls: () => renderCalls };
  };

  // M7: in-flight unassigned buyOffer migrates cleanly when first buyer subject arrives mid-poll.
  {
    const subjA = "aa".repeat(16);
    const h = makeBuyOfferHarness({
      postImpl: async (idx) => {
        if (idx === 0) {
          h.apiH.observeAccessSubject(CHAIN, subjA);
          return { kind: "wait", stage: "purchase_approval", awaitsPerson: true };
        }
        return { kind: "already_owned" };
      },
    });
    await h.apiH.buyOffer(h.sheetListing, h.sheetListing.offers[0]);
    assert.equal(h.postCalls.length, 2, "mid-poll subject migration keeps the poll loop running");
    assert.equal(h.pendingH.size, 0, "migrated entry is cleared when the loop completes");
    assert.equal(h.sheetListing.accessState, "purchased");
  }

  // M8: an answer for another item leaves a read-only status check.
  // The listing reports access, not the outcome of this payment.
  for (const accessState of ["purchased", "creator", "available"]) {
    const h = makeBuyOfferHarness({
      postImpl: async () => ({ kind: "complete", assetUri: "elastos://other" }),
      readImpl: async () => ({ legacy: false, listing: { ...h.sheetListing, accessState } }),
    });
    const key = h.apiH.offerPurchaseKey(h.sheetListing);
    await h.apiH.buyOffer(h.sheetListing, h.sheetListing.offers[0]);
    assert.equal(h.pendingH.get(key)?.checkOnly, true);
    assert.equal(h.postCalls.length, 1);
    assert.equal(h.readCalls.length, 0);
    await h.apiH.buyOffer(h.sheetListing, h.sheetListing.offers[0]);
    assert.equal(h.postCalls.length, 1, "Checking status must not send another order");
    assert.equal(h.readCalls.length, 1);
    assert.equal(h.pendingH.size, 0);
    assert.doesNotMatch(h.toastsH.at(-1).text, /purchase confirmed|you now own/i);
    assert.match(h.toastsH.at(-1).text, /check wallet/i);
  }

  // M9: terms_changed (changed price and withdrawn seller) updates catalog row and invalidates quote across reopen.
  {
    const catalogRow = row();
    const h = makeBuyOfferHarness({
      catalog: [catalogRow],
      postImpl: async () => ({
        kind: "terms_changed",
        current: { seller: SELLER, price: "0x1e8480", payToken: USDC, quantity: "0x2" },
      }),
    });
    await h.apiH.buyOffer(h.sheetListing, h.sheetListing.offers[0]);
    assert.equal(h.invalidatedH.has(`${LEDGER}|0x2a`), true);
    assert.equal(catalogRow.offers[0].price, "0x1e8480");
    assert.equal(catalogRow.price, "0x1e8480");
    assert.equal(catalogRow.quantity, "0x2");
    const reopenCalls = [];
    const reopenPage = buyPage({
      catalog: [catalogRow],
      listing: { item: h.sheetListing.item, offers: catalogRow.offers, accessState: "available" },
    });
    reopenPage.deps.catalogQuoteInvalidated.add(`${LEDGER}|0x2a`);
    await reopenPage.api.buyCatalogItem(LEDGER, "0x2a");
    assert.equal(reopenPage.calls.reads.length, 1, "invalidated quote forces live read on reopen");
    assert.equal(reopenCalls.length, 0);

    const withdrawnRow = row();
    const h2 = makeBuyOfferHarness({
      catalog: [withdrawnRow],
      postImpl: async () => ({ kind: "terms_changed", current: null }),
    });
    await h2.apiH.buyOffer(h2.sheetListing, h2.sheetListing.offers[0]);
    assert.equal(h2.invalidatedH.has(`${LEDGER}|0x2a`), true);
    assert.deepEqual(withdrawnRow.offers, []);
    assert.equal(withdrawnRow.quantity, "0x0");
  }

  // M10: already_owned keeps catalogRow.cardAction account-neutral ("buy"),
  // updates the sheet and account-scoped override, and switching Wallet
  // accounts clears stale Open state (both override and cached catalog Open)
  // and repaints immediately.
  {
    const subjA = "aa".repeat(16);
    const subjB = "bb".repeat(16);
    const catalogRow = row({ cardAction: "buy" });
    const indexedOpenRow = row({ tokenId: "0x2b", cardAction: "open" });
    const h = makeBuyOfferHarness({
      catalog: [catalogRow, indexedOpenRow],
      postImpl: async () => ({ kind: "already_owned" }),
    });
    h.apiH.observeAccessSubject(CHAIN, subjA);
    await h.apiH.buyOffer(h.sheetListing, h.sheetListing.offers[0]);
    assert.equal(h.sheetListing.accessState, "purchased");
    assert.equal(h.sheetListing.accessUnknown, false);
    assert.equal(catalogRow.cardAction, "buy", "already_owned must not mutate shared catalog row");
    assert.equal(h.overrides.get(h.sheetListing.item), "already_owned");
    assert.equal(effectiveCardAction(catalogRow, h.overrides.get(catalogRow)), "open");

    const rendersBeforeSwitch = h.getRenderCalls();
    h.apiH.observeAccessSubject(CHAIN, subjB);
    assert.equal(h.overrides.get(h.sheetListing.item), "");
    assert.equal(effectiveCardAction(catalogRow, h.overrides.get(catalogRow)), "buy");
    assert.equal(indexedOpenRow.cardAction, "buy", "account switch resets catalog-originated Open on that chain");
    assert.ok(h.getRenderCalls() > rendersBeforeSwitch, "account switch repaints immediately");
  }
});

test("restored catalog-first invariants: stale catalog response ignored, no-account state synced, pending_finality parsed", async () => {
  const { pendingFinalityFromAnswer, finalityCopy } = await import("./market-finality.js");
  const nowMs = Date.now();
  const readyAt = Math.floor(nowMs / 1000) + 120;
  const parsed = pendingFinalityFromAnswer({ code: "pending_finality", ready_at: readyAt });
  assert.equal(parsed, readyAt);
  assert.match(finalityCopy(parsed, nowMs), /Confirming on Base · ready in about 2 min/);

  const observed = [];
  const state = { catalog: [], exploreGroup: "", catalogTotal: null, catalogNextOffset: null, catalogQuery: "", catalogNeedsApproval: false, catalogReady: false };
  const readCatalogOnce = new Function(
    "state",
    "catalogItemsUrl",
    "fetchCatalogPage",
    "catalogItemFromAnswer",
    "cardIdentityKey",
    "catalogCount",
    "observeAccessSubject",
    `${pageFunction("readCatalogOnce")}\nreturn readCatalogOnce;`,
  )(
    state,
    () => "/api/apps/marketplace/items",
    async () => ({ items: [row()], total: 1, nextOffset: null, hasWalletAccount: false, chainNamespace: CHAIN }),
    catalogItemFromAnswer,
    cardIdentityKey,
    (v) => (Number.isSafeInteger(v) && v >= 0 ? v : null),
    (chain, subject) => observed.push({ chain, subject }),
  );
  // Stale response (current() === false) leaves state and subject untouched.
  assert.equal(await readCatalogOnce(() => false), true);
  assert.equal(state.catalog.length, 0);
  assert.deepEqual(observed, []);
  // Current no-account response clears subject on chain.
  assert.equal(await readCatalogOnce(() => true), true);
  assert.equal(state.catalog.length, 1);
  assert.deepEqual(observed, [{ chain: CHAIN, subject: "" }]);
});

test("the account a purchase belongs to is learned from listing answers and used by every buy", () => {
  assert.match(pageFunction("readMarketListing"), /noteAccessSubject\(parsed\.listing\)/);
  assert.match(pageFunction("buyOffer"), /subject: purchaseSubject\(listing\)/);
  assert.match(pageFunction("openOfferSheet"), /pending\.subject !== subject/);
});

test("every listing read carries an action id", async () => {
  const sent = [];
  const requestMarketListing = new Function("fetch", "homeToken", "newActionId", "AbortSignal", "pendingFinalityFromAnswer",
    "finalityCopy", "PENDING_FINALITY_CODE", "marketListingErrorMessage",
    `${pageFunction("requestMarketListing")}\nreturn requestMarketListing;`,
  )(async (url, init) => { sent.push(init); return { ok: true, json: async () => ({}) }; }, "tok", () => "generated",
    { timeout: () => undefined }, () => null, () => "", "pending_finality", () => "");
  await requestMarketListing({ item: { ledger: LEDGER, token_id: "0x2a" } });
  await requestMarketListing({ item: { ledger: LEDGER, token_id: "0x2a" } }, "click");
  assert.equal(sent[0].headers["x-elastos-action-id"], "generated");
  assert.equal(sent[1].headers["x-elastos-action-id"], "click");
  assert.equal(JSON.parse(sent[0].body).card_access, undefined);
});

// --- Step 8: menu focus across renders --------------------------------------

test("the More actions trigger is found again by mint or by catalog key", () => {
  const buttons = [
    { dataset: { action: "card-menu", mint: MINT } },
    { dataset: { action: "card-menu", catalogKey: `${LEDGER}|0x2a` } },
  ];
  const els = { storeSections: { querySelectorAll: () => buttons } };
  const cardMenuTrigger = new Function("els", `${pageFunction("cardMenuTrigger")}\nreturn cardMenuTrigger;`)(els);
  assert.equal(cardMenuTrigger(MINT), buttons[0]);
  assert.equal(cardMenuTrigger(undefined, `${LEDGER}|0x2a`), buttons[1]);
  assert.equal(cardMenuTrigger("", ""), undefined, "an empty name matches no card");
  assert.match(pageFunction("renderSections"), /cardMenuTrigger\(menu\.dataset\.mint, menu\.dataset\.catalogKey\)/);
  assert.match(pageFunction("closeDetail"), /cardMenuTrigger\(detailPreviousFocus\.dataset\.mint, detailPreviousFocus\.dataset\.catalogKey\)/);
});

test("a catalog card's menu reads what this person holds and what this card is doing now", async () => {
  const { catalogSecondaryActions, cardMenuMarkup } = await import("./market-card.js");
  const { effectiveCardAction } = await import("./card-overrides.js");
  const overrides = createCardOverrides();
  const copies = new Map();
  const downloads = new Set();
  const loading = new Set();
  const catalogCardMenu = new Function("cardOverrides", "catalogSecondaryActions", "effectiveCardAction", "localCopyFor",
    "pendingMarketDownloads", "catalogListingLoading", "catalogLedgerKey", "cardMenuMarkup", "escapeAttr",
    `${pageFunction("catalogCardMenu")}\nreturn catalogCardMenu;`,
  )(overrides, catalogSecondaryActions, effectiveCardAction, (item) => copies.get(catalogLedgerKey(item)), downloads, loading,
    catalogLedgerKey, cardMenuMarkup, String);
  const item = row();
  const key = catalogLedgerKey(item);
  const actions = (markup) => [...markup.matchAll(/role="menuitem" type="button"(?: data-action="([^"]+)")?/g)].map((m) => m[1] || "-");

  loading.add(key);
  assert.match(catalogCardMenu(item, ""), /data-action="buy-listing"[^>]*disabled aria-busy="true"/);
  loading.clear();
  assert.deepEqual(actions(catalogCardMenu(item, "")), ["buy-listing"]);

  overrides.set(item, "already_owned");
  assert.deepEqual(actions(catalogCardMenu(item, "")), ["open-catalog-item", "download-catalog-copy", "list-catalog-item"]);
  copies.set(key, { mintId: MINT });
  const held = catalogCardMenu(item, "");
  assert.deepEqual(actions(held), ["open-catalog-item", "-", "list-catalog-item"]);
  assert.match(held, /aria-disabled="true" title="Already in this Home">/);

  overrides.set(item, "unavailable");
  assert.equal(catalogCardMenu(item, ""), "", "an unavailable card has no More actions button");
});

test("choosing Open, Download or Buy in a card menu closes it and returns focus to its button", () => {
  const events = [];
  const trigger = { focus: () => events.push("focus") };
  const menu = { querySelector: (selector) => (selector === '[data-action="card-menu"]' ? trigger : null) };
  const leaveCardMenu = new Function("closeCardMenus", `${pageFunction("leaveCardMenu")}\nreturn leaveCardMenu;`)(() => events.push("close"));
  leaveCardMenu({ closest: (selector) => (selector === ".menu" ? menu : null) });
  assert.deepEqual(events, ["close", "focus"]);
  events.length = 0;
  leaveCardMenu({ closest: () => null });
  assert.deepEqual(events, [], "a card's own Open or Buy button is not in a menu");
  for (const action of ["open-catalog-item", "buy-listing", "download-catalog-copy"]) {
    assert.match(PAGE_JS, new RegExp(`action === "${action}"[^\\n]*\\) \\{\\n\\s+leaveCardMenu\\(target\\);`), action);
  }
});

test("a free item has no Get: no card click asks a channel", () => {
  for (const removed of ['"channel-access"', "/channel-access", "claimFreeCatalogItem", "loadShopAccess", "shopAccess",
    "SHOP_ACCESS_STATES", "isFreeChannelListing", "item-details"]) {
    assert.equal(PAGE_JS.includes(removed), false, `marketplace.js still names ${removed}`);
  }
  assert.doesNotMatch(pageFunction("catalogActionButton"), /free/);
});

// --- Step 9b: Shops ---------------------------------------------------------

test("Subscribe opens the channel on ela.city through Home's link sheet", () => {
  const posted = [];
  const openChannelOnElaCity = new Function("window", "homeParentOrigin", "homeToken", "showToast", "elaCityChannelUrl",
    `${pageFunction("openChannelOnElaCity")}\nreturn openChannelOnElaCity;`,
  )({ top: { postMessage: (message, origin) => posted.push({ message, origin }) } }, "https://home.local", "tok", () => {},
    (address) => `https://base.ela.city/channels/${address}`);
  openChannelOnElaCity(LEDGER);
  assert.deepEqual(posted, [{
    message: { type: "home:open-external", url: `https://base.ela.city/channels/${LEDGER}`, homeToken: "tok" },
    origin: "https://home.local",
  }]);
});

test("closeDetail restores focus via detailReturnTarget after a background re-render detaches the original trigger", () => {
  const events = [];
  const detached = { dataset: { action: "buy-listing", ledger: LEDGER, token: "0x2a" }, focus: () => events.push("detached") };
  const replacement = { dataset: { action: "buy-listing", ledger: LEDGER, token: "0x2a" }, disabled: false, focus: () => events.push("replacement") };
  const els = {
    detailModal: { classList: { remove: () => events.push("close-modal") } },
    storeSections: { querySelectorAll: () => [replacement] },
    mediaTabs: { querySelector: () => null },
  };
  const fn = new Function(
    "els", "inlinePreview", "detailModels", "currentOfferListing", "detailPreviousFocus", "detailReturnTarget", "document", "cardMenuTrigger",
    `${pageFunction("captureDetailReturnTarget")}\n${pageFunction("resolveDetailReturnFocus")}\n${pageFunction("closeDetail")}\nreturn { captureDetailReturnTarget, closeDetail };`,
  )(
    els,
    { close: () => {} },
    null,
    null,
    detached,
    { action: "buy-listing", ledger: LEDGER, token: "0x2a", mint: "", catalogKey: `${LEDGER}|0x2a`, cardId: "" },
    { contains: () => false },
    () => null,
  );
  assert.equal(typeof fn.captureDetailReturnTarget, "function");
  fn.closeDetail();
  assert.deepEqual(events, ["close-modal", "replacement"]);
});

test("refreshOfferSheetItem refreshes in place, keeps focus inside the sheet, and never reopens if dismissed mid-flight", async () => {
  let sheetOpen = true;
  let activeEl = null;
  let closeCalled = 0;
  let rendered = [];
  let resolveRead = null;
  const refreshBtn = {
    attrs: new Map(),
    setAttribute(k, v) { this.attrs.set(k, v); },
    removeAttribute(k) { this.attrs.delete(k); },
    isConnected: true,
    focus() { activeEl = this; },
  };
  const closeBtn = { focus() { activeEl = this; } };
  activeEl = refreshBtn;
  const detailContent = {
    contains: (node) => node === refreshBtn || node === closeBtn,
    querySelector: (sel) => (sel === "[data-action='close-detail']" ? closeBtn : null),
  };
  const listing = { item: { chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2a" }, offers: [], accessState: "available" };
  const refreshOfferSheetItem = new Function(
    "updateCatalogOffers", "catalogLedgerKey", "catalogListingLoading", "offerSheetFocusMark", "catalogRowFor", "newActionId",
    "markCatalogListingBusy", "readMarketListing", "catalogQuoteInvalidated", "noteListingOnCard",
    "offerSheetShowingItem", "offerSheetOwnershipCopy", "showToast", "renderOfferSheetContent", "currentOfferListing",
    "els", "document", "restoreOfferSheetFocus", "notePendingFinality", "setCardOverride", "publicError", "render",
    `${pageFunction("refreshOfferSheetItem")}\nreturn refreshOfferSheetItem;`,
  )(
    updateCatalogOffers, catalogLedgerKey,
    new Set(),
    () => ({ action: "refresh-availability", seller: "" }),
    () => row(),
    () => "act-refresh",
    () => {},
    () => new Promise((resolve) => { resolveRead = resolve; }),
    new Set(),
    () => {},
    () => sheetOpen,
    () => "",
    () => {},
    (next) => { rendered.push(next); activeEl = null; },
    { ...listing, manageResale: true },
    { detailContent, detailModal: { classList: { contains: () => sheetOpen } } },
    { get activeElement() { return activeEl; } },
    () => { activeEl = closeBtn; },
    () => false,
    () => {},
    (msg, fb) => msg || fb,
    () => {},
  );
  // 1. In-place refresh retains focus inside sheet without closing.
  const first = refreshOfferSheetItem(LEDGER, "0x2a", { triggerAction: "refresh-availability", triggerButton: refreshBtn });
  assert.equal(refreshBtn.attrs.get("aria-busy"), "true");
  assert.equal(closeCalled, 0);
  resolveRead({ legacy: false, listing });
  await first;
  assert.equal(rendered.length, 1);
  assert.equal(rendered[0].checkAvailability, true);
  assert.equal(rendered[0].manageResale, true, "a fresh listing retains the permission controls");
  assert.equal(activeEl, closeBtn);
  assert.equal(detailContent.contains(activeEl), true);

  // 2. Dismissing while refresh is in flight must not reopen or repaint the sheet.
  rendered = [];
  const second = refreshOfferSheetItem(LEDGER, "0x2a", { triggerAction: "refresh-availability", triggerButton: refreshBtn });
  sheetOpen = false;
  resolveRead({ legacy: false, listing });
  await second;
  assert.equal(rendered.length, 0);
});
