// Catalog-first Explore (#781), as the page wires it: cards from the catalog
// and this page's click results only, and every chain check after a click.
//
// Drives the page's own functions, taken verbatim from marketplace.js (they
// live inside its closure), with the module helpers they call.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { cardIdentityKey, createCardOverrides, effectiveCardAction, overrideFromBuyOutcome, overrideFromListing, overrideFromOpenRefusal } from "./card-overrides.js";
import { catalogItemFromAnswer, offerListingFromCatalogRow } from "./catalog-item.js";
import { RUNTIME_CUSTODY_MINT_ID } from "./listing.js";
import { MARKET_CARD_ACCESS_SCHEMA_V1, downloadControl, marketItemClaim, marketItemKey, parseMarketCardAccess } from "./market-listing.js";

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
    displayName: "Field notes",
    contentCategory: "video",
    price: "1000000",
    payToken: USDC,
    quantity: 3,
    item: { chain_namespace: CHAIN, network: "base", ledger: LEDGER, token_id: "0x2a" },
    assetUri: `elastos://${CID}`,
    offers: [{ seller: SELLER, price: "0xf4240", payToken: USDC, quantity: "0x3" }],
    cardAction: "buy",
    ...overrides,
  });
}

const catalogLedgerKey = new Function(`${pageFunction("catalogLedgerKey")}\nreturn catalogLedgerKey;`)();

// --- Step 2: no card waits for a read ---------------------------------------

test("no card waits for the chain: the access watch, its states and the finality watch are gone", () => {
  for (const removed of ["createAccessWatch", "accessWatch", "finalityWatch", "readCatalogAccess", "retry-access", "Checking…"]) {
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
  const exploreSourceItems = new Function("state", "cardIdentityKey",
    `${pageFunction("catalogShelf")}\n${pageFunction("exploreSourceItems")}\nreturn exploreSourceItems;`)(state, cardIdentityKey);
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

// --- An item this person already holds, before any click ---------------------

function accessPage({ rows, answers }) {
  const buttons = rows.map((entry, index) => ({
    dataset: { ledger: entry.ledger, token: entry.tokenId },
    rect: { top: index * 100, bottom: index * 100 + 40, left: 0, right: 80, width: 80, height: 40 },
    getBoundingClientRect() { return this.rect; },
  }));
  const calls = { reads: [], renders: 0, active: 0, most: 0 };
  const paint = () => rows.map((entry) =>
    (effectiveCardAction(entry, deps.cardOverrides.get(entry)) === "open" ? "open-catalog-item" : "buy-listing"));
  let painted = [];
  const deps = {
    document: { hidden: false },
    window: { innerHeight: 1000, innerWidth: 1000 },
    els: {
      // What is painted: a card keeps its last control until a repaint.
      storeSections: { querySelectorAll: (selector) => buttons.filter((button, index) =>
        selector.includes(`"${painted[index]}"`)) },
      detailModal: { classList: { contains: () => deps.sheetOpen } },
    },
    state: { catalog: rows },
    cardOverrides: createCardOverrides(),
    checkedCards: new Set(),
    knownAccessSubjects: new Map(),
    firstAccessSubjects: new Map(),
    pendingOfferBuys: new Map(),
    pendingMarketDownloads: new Set(),
    catalogListingLoading: new Set(),
    cardIdentityKey,
    catalogLedgerKey,
    overrideFromListing,
    parseMarketCardAccess,
    requestMarketListing: async (start, actionId, options) => {
      calls.reads.push(start.item.token_id);
      assert.deepEqual(options, { cardAccess: true });
      const answer = answers[start.item.token_id];
      calls.active += 1;
      calls.most = Math.max(calls.most, calls.active);
      await Promise.resolve();
      calls.active -= 1;
      if (answer instanceof Error) throw answer;
      return answer;
    },
    render: () => {
      calls.renders += 1;
      painted = paint();
    },
    ensureMediaTabData: () => {},
  };
  painted = paint();
  const names = Object.keys(deps);
  const functions = ["onVisibilityChange", "catalogRowFor", "setCardOverride", "noteListingOnCard", "noteAccessSubject", "nextCardToCheck", "checkShownCards"];
  const api = new Function(...names, `let checkingCards = false;
    ${functions.map(pageFunction).join("\n")}\nreturn { checkShownCards, noteAccessSubject, onVisibilityChange };`)(...names.map((name) => deps[name]));
  return { answers, api, buttons, calls, deps };
}

function accessAnswer(tokenId, accessState, subject = "ab".repeat(16)) {
  return {
    schema: MARKET_CARD_ACCESS_SCHEMA_V1,
    item: { chain_namespace: CHAIN, network: "base", ledger: LEDGER, token_id: tokenId, operative: SELLER, kid: null },
    asset: { uri: `elastos://${CID}`, title: "", description: "", cover_cid: null, category: "", mime_type: "", readability: "unknown" },
    access_state: accessState,
    access_subject: subject,
  };
}

const itemRow = (tokenId) => row({
  tokenId, item: { chain_namespace: CHAIN, network: "base", ledger: LEDGER, token_id: tokenId },
});

test("a card on screen turns to Open when the chain grants its item, one read at a time", async () => {
  const rows = ["0x1", "0x2", "0x3", "0x4"].map(itemRow);
  const page = accessPage({ rows, answers: {
    "0x1": accessAnswer("0x1", "purchased"),
    "0x2": accessAnswer("0x2", "available"),
    "0x3": new Error("unreachable"),
    "0x4": accessAnswer("0x4", "purchased"),
  } });
  page.buttons[3].rect = { top: 5000, bottom: 5040, left: 0, right: 80, width: 80, height: 40 };
  await Promise.all([page.api.checkShownCards(), page.api.checkShownCards()]);
  assert.deepEqual(page.calls.reads, ["0x1", "0x2", "0x3"], "a card out of sight is not read");
  assert.equal(page.calls.most, 1);
  assert.deepEqual(rows.map((entry) => page.deps.cardOverrides.get(entry)), ["already_owned", "", "", ""]);
  assert.equal(page.calls.renders, 1, "only a changed card repaints");

  await page.api.checkShownCards();
  assert.equal(page.calls.reads.length, 3, "a card is asked once, whatever the answer");
});

test("nothing is checked while a person is buying, opening, downloading, or away", async () => {
  const page = accessPage({ rows: [itemRow("0x1")], answers: { "0x1": accessAnswer("0x1", "available") } });
  const quiet = async (label) => {
    await page.api.checkShownCards();
    assert.equal(page.calls.reads.length, 0, label);
  };
  page.deps.sheetOpen = true;
  await quiet("a sheet is open");
  page.deps.sheetOpen = false;
  page.deps.pendingOfferBuys.set("a", { paused: false });
  await quiet("a purchase is running");
  page.deps.pendingOfferBuys.set("a", { paused: true });
  page.deps.pendingMarketDownloads.add("a");
  await quiet("a copy is downloading");
  page.deps.pendingMarketDownloads.clear();
  page.deps.catalogListingLoading.add("a");
  await quiet("a click is reading");
  page.deps.catalogListingLoading.clear();
  page.deps.document.hidden = true;
  await quiet("the tab is hidden");
  page.deps.document.hidden = false;
  await page.api.checkShownCards();
  assert.equal(page.calls.reads.length, 1);
});

test("a new Wallet account drops what the last one held", async () => {
  const rows = ["0x1", "0x2"].map(itemRow);
  const page = accessPage({ rows, answers: {
    "0x1": accessAnswer("0x1", "purchased"),
    "0x2": accessAnswer("0x2", "available", "cd".repeat(16)),
  } });
  page.buttons[1].rect = { ...page.buttons[1].rect, top: 5000, bottom: 5040 };
  await page.api.checkShownCards();
  assert.equal(page.deps.cardOverrides.get(rows[0]), "already_owned");
  page.buttons[1].rect = { ...page.buttons[1].rect, top: 100, bottom: 140 };
  // Asked again for the new account; it holds nothing.
  page.answers["0x1"] = accessAnswer("0x1", "available", "cd".repeat(16));
  await page.api.checkShownCards();
  assert.deepEqual(page.calls.reads, ["0x1", "0x2", "0x1"]);
  assert.equal(page.deps.cardOverrides.get(rows[0]), "");
});

test("coming back to the page asks again: the Wallet account may have changed there", async () => {
  const rows = ["0x1", "0x2"].map(itemRow);
  const page = accessPage({ rows, answers: {
    "0x1": accessAnswer("0x1", "purchased"),
    "0x2": accessAnswer("0x2", "available"),
  } });
  await page.api.checkShownCards();
  assert.equal(page.deps.cardOverrides.get(rows[0]), "already_owned");
  page.answers["0x1"] = accessAnswer("0x1", "available", "cd".repeat(16));
  page.answers["0x2"] = accessAnswer("0x2", "available", "cd".repeat(16));
  page.api.onVisibilityChange();
  await new Promise((resolve) => { setImmediate(resolve); });
  assert.deepEqual(page.calls.reads, ["0x1", "0x2", "0x1", "0x2"]);
  assert.equal(page.deps.cardOverrides.get(rows[0]), "", "the first account's Open is gone");
});

test("a new account is noticed with only Open cards on screen", async () => {
  const rows = [itemRow("0x1"), { ...itemRow("0x2"), cardAction: "open" }];
  const page = accessPage({ rows, answers: { "0x1": accessAnswer("0x1", "purchased") } });
  await page.api.checkShownCards();
  assert.equal(page.deps.cardOverrides.get(rows[0]), "already_owned");
  page.answers["0x1"] = accessAnswer("0x1", "available");
  page.api.onVisibilityChange();
  await new Promise((resolve) => { setImmediate(resolve); });
  assert.equal(page.deps.cardOverrides.get(rows[0]), "already_owned", "the same account keeps its Open");
  page.answers["0x1"] = accessAnswer("0x1", "available", "cd".repeat(16));
  page.api.onVisibilityChange();
  await new Promise((resolve) => { setImmediate(resolve); });
  assert.equal(page.deps.cardOverrides.get(rows[0]), "");
  assert.deepEqual(page.calls.reads, ["0x1", "0x1", "0x1"], "an Open the index gave is not asked");
});

test("an answer read for the last account is dropped when the account changed meanwhile", async () => {
  const rows = [itemRow("0x1")];
  const page = accessPage({ rows, answers: { "0x1": accessAnswer("0x1", "available") } });
  await page.api.checkShownCards();
  page.deps.checkedCards.clear();
  page.answers["0x1"] = accessAnswer("0x1", "purchased");
  const running = page.api.checkShownCards();
  page.answers["0x1"] = accessAnswer("0x1", "available", "cd".repeat(16));
  page.api.noteAccessSubject({ item: { chainNamespace: CHAIN }, accessSubject: "cd".repeat(16) });
  await running;
  assert.equal(page.deps.cardOverrides.get(rows[0]), "");
  assert.equal(page.deps.knownAccessSubjects.get(CHAIN), "cd".repeat(16));
  assert.equal(page.calls.reads.length, 3, "the card is asked again for the new account");
});

// --- Step 3: the Buy click -------------------------------------------------

function buyPage({ catalog = [row()], mediaListings = [], listing = null, readError = null, sheet = null } = {}) {
  const calls = { toasts: [], opened: [], sheets: [], reads: [], downloads: [] };
  const state = { catalog, mediaListings };
  const deps = {
    state,
    cardOverrides: createCardOverrides(),
    cardIdentityKey,
    catalogLedgerKey,
    catalogListingLoading: new Set(),
    downloadedMints: new Map(),
    changedOffers: new Set(),
    listingMetadata: new Map(),
    itemKey: (item) => item.mintId || item.catalogId || "",
    offerListingFromCatalogRow,
    newActionId: () => "action-1",
    markCatalogListingBusy: () => {},
    readMarketListing: async (start, actionId) => {
      calls.reads.push({ start, actionId });
      if (readError) throw readError;
      return { legacy: false, listing };
    },
    noteListingOnCard: () => {},
    openOfferSheet: (sheet) => calls.sheets.push(sheet),
    offerSheetOwnershipCopy: (accessState) => (accessState === "purchased" ? "You already have access to this item" : ""),
    openMedia: (mint) => calls.opened.push(mint),
    openMintInViewer: (mint) => calls.opened.push(mint),
    showToast: (text, error) => calls.toasts.push({ text, error }),
    publicError: (message, fallback) => message || fallback,
    notePendingFinality: () => false,
    render: () => {},
    els: { detailModal: { classList: { contains: () => false } } },
    downloadMarketCopy: async (item, options) => calls.downloads.push({ item, options }),
    NOT_FOR_SALE_COPY: "This item is not for sale right now.",
    currentOfferListing: sheet,
  };
  const names = Object.keys(deps);
  const functions = ["catalogRowFor", "localListingFor", "localCopyFor", "buyCatalogItem", "openCatalogItem", "catalogItemClaimFor"]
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

test("Buy opens the offer sheet from the catalog's own offers, with no chain read", async () => {
  const page = buyPage();
  await page.api.buyCatalogItem(LEDGER, "0x2a");
  assert.equal(page.calls.reads.length, 0);
  assert.equal(page.calls.sheets.length, 1);
  assert.equal(page.calls.sheets[0].offers[0].seller, SELLER);
});

test("after an offer changed, and for Check access, the sheet comes from a fresh read", async () => {
  const listing = { item: { chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2a" }, offers: [{ seller: SELLER, price: "0x2" }], accessState: "available" };
  const page = buyPage({ listing });
  const applyTermsChanged = new Function("changedOffers", "cardIdentityKey",
    `${pageFunction("applyTermsChanged")}\nreturn applyTermsChanged;`)(page.deps.changedOffers, cardIdentityKey);

  await page.api.buyCatalogItem(LEDGER, "0x2a", true);
  assert.equal(page.calls.reads.length, 1, "Check access asks the chain, whatever the row holds");

  await page.api.buyCatalogItem(LEDGER, "0x2a");
  assert.equal(page.calls.reads.length, 1);
  applyTermsChanged(page.calls.sheets[1], SELLER, null);
  await page.api.buyCatalogItem(LEDGER, "0x2a");
  assert.equal(page.calls.reads.length, 2, "the row still has the offer Runtime refused");
  assert.equal(page.calls.sheets[2], listing);
  assert.match(PAGE_JS, /buyCatalogItem\(target\.dataset\.ledger, target\.dataset\.token, action === "view-offers"\)/);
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
  assert.equal(page.calls.sheets.length, 0);
  assert.equal(page.calls.toasts[0].text, "This item is not for sale right now.");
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

test("Open on the sheet of a pasted item uses this Home's copy, or the sheet's own item", async () => {
  const item = { chainNamespace: CHAIN, network: "base", ledger: LEDGER, tokenId: "0x2a" };
  const local = { mintId: MINT, chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2a", accessState: "purchased" };
  const held = buyPage({ catalog: [], mediaListings: [local], sheet: { item } });
  await held.api.openCatalogItem(LEDGER, "0x2a");
  assert.deepEqual(held.calls.opened, [MINT]);
  const remote = buyPage({ catalog: [], sheet: { item } });
  await remote.api.openCatalogItem(LEDGER, "0x2a");
  assert.equal(remote.calls.reads.length, 0);
  assert.equal(remote.calls.downloads[0].item, item);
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

test("an open sheet learns that its item opens only on ela.city, and only its own item", async () => {
  const item = { chainNamespace: CHAIN, network: "base", ledger: LEDGER, tokenId: "0x2a" };
  const other = { ...item, tokenId: "0x2b" };
  for (const [shown, code, readability] of [
    [item, "foreign", "foreign"],
    [item, "no_holder", "unknown"],
    [other, "foreign", "unknown"],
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
      ...names.map((name) => deps[name]));
    await download(item, { open: true });
    assert.equal(painted.at(-1), readability, `${shown.tokenId} ${code}`);
  }
});

test("buyOffer leaves its outcome on the card and sends one action id per Confirm", () => {
  const source = pageFunction("buyOffer");
  assert.match(source, /overrideFromBuyOutcome\(outcome\.kind\)/);
  assert.match(source, /setCardOverride\(listing\.item, /);
  assert.match(source, /postObjectProvider\("buy_offer", body, actionId\)/);
  assert.match(source, /walletMissing = true/);
  assert.doesNotMatch(source, /checkBalance|buyerBalances/);
});

test("a Buy refused as already owned leaves a sheet that offers Open and Download, not Buy", async () => {
  const listing = offerListingFromCatalogRow(row());
  // Closed and opened again while Runtime checked: the same item, a new object.
  const onScreen = offerListingFromCatalogRow(row());
  const calls = { toasts: [], posted: [] };
  const els = { detailContent: { innerHTML: "" } };
  const deps = {
    els,
    calls,
    state: { catalog: [row()] },
    shown: onScreen,
    pendingOfferBuys: new Map(),
    recordedOfferAttempts: new Map(),
    pendingMarketDownloads: new Set(),
    BUY_POLL_BUDGET_MS: 1000,
    CUSTODY_ELSEWHERE_COPY: "",
    OFFER_IN_PROGRESS_COPY: "",
    MAX_MARKET_OFFERS: 50,
    icons: { close: "" },
    catalogLedgerKey,
    downloadControl,
    buyOpenWarning: () => "",
    offerPurchaseKey: () => "purchase",
    offerItemPurchaseInProgress: () => null,
    offersWithRecordedAttempt: (offers) => offers,
    buyOfferRequestBody: () => ({}),
    purchaseSubject: () => "",
    newActionId: () => "click",
    postObjectProvider: async (operation) => {
      calls.posted.push(operation);
      throw Object.assign(new Error("no"), { answer: { code: "already_owned" } });
    },
    parseBuyOfferAnswer: (answer) => ({ kind: answer.code }),
    overrideFromBuyOutcome,
    setCardOverride: () => {},
    offerSheetShowingItem: () => true,
    offerBareOutcomeMessage: () => "You already have access to this item.",
    showToast: (text, error) => calls.toasts.push({ text, error }),
    render: () => {},
    offerSheetFocusMark: () => null,
    restoreOfferSheetFocus: () => {},
    offerSheetIcon: () => "",
    offerSheetReadabilityCopy: () => "",
    offerBuyStateFor: () => null,
    renderOfferRow: () => '<button data-action="buy-offer">Buy</button>',
    itemPropertiesSection: () => "",
    bindAppActions: () => {},
    escapeHtml: String,
    escapeAttr: String,
  };
  const names = Object.keys(deps);
  const api = new Function(...names, `let currentOfferListing = shown;
    ${["offerSheetOwnershipCopy", "renderOfferSheetContent", "renderOfferSheetIfShowing", "buyOffer"].map(pageFunction).join("\n")}
    return { buyOffer, renderOfferSheetIfShowing };`)(...names.map((name) => deps[name]));

  api.renderOfferSheetIfShowing(onScreen.item);
  assert.match(els.detailContent.innerHTML, /data-action="buy-offer"/);
  assert.doesNotMatch(els.detailContent.innerHTML, /open-catalog-item|download-market-copy/);

  await api.buyOffer(listing, listing.offers[0]);
  assert.deepEqual(calls.posted, ["buy_offer"], "the refusal alone changes the sheet: nothing more is read");
  assert.deepEqual(calls.toasts, [{ text: "You already have access to this item.", error: false }]);
  assert.doesNotMatch(els.detailContent.innerHTML, /data-action="buy-offer"/);
  assert.match(els.detailContent.innerHTML,
    new RegExp(`data-action="open-catalog-item" data-ledger="${LEDGER}" data-token="0x2a"[^>]*>Open<`));
  assert.match(els.detailContent.innerHTML, /data-action="download-market-copy"[^>]*>Download copy</);

  deps.pendingMarketDownloads.add(catalogLedgerKey(onScreen.item));
  api.renderOfferSheetIfShowing(onScreen.item);
  assert.match(els.detailContent.innerHTML, /data-action="open-catalog-item"[^>]* disabled aria-busy="true"/);
});

test("pending buys are one per account: a catalog sheet keys the last account its chain answered", () => {
  const knownAccessSubjects = new Map();
  const { noteAccessSubject, offerPurchaseKey, purchaseSubject } = new Function("marketItemKey", "knownAccessSubjects", "firstAccessSubjects", "cardOverrides", "checkedCards", "render",
    `${pageFunction("noteAccessSubject")}\n${pageFunction("purchaseSubject")}\n${pageFunction("offerPurchaseKey")}\n`
    + "return { noteAccessSubject, offerPurchaseKey, purchaseSubject };")(marketItemKey, knownAccessSubjects, new Map(), createCardOverrides(), new Set(), () => {});
  const fromCatalog = { item: { chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2a", kid: null }, asset: { uri: `elastos://${CID}` } };
  const a = { ...fromCatalog, accessSubject: "ab".repeat(16) };
  const b = { ...fromCatalog, accessSubject: "bc".repeat(16) };
  assert.notEqual(offerPurchaseKey(a), offerPurchaseKey(b), "two accounts on one asset are two purchases");
  assert.equal(purchaseSubject(fromCatalog), "", "no account is known before any listing answer");

  const unnamed = offerPurchaseKey(fromCatalog);
  noteAccessSubject(a);
  assert.equal(offerPurchaseKey(fromCatalog), unnamed, "a purchase begun before any answer keeps its key once the account is named");
  assert.equal(offerPurchaseKey(fromCatalog), offerPurchaseKey(a), "a catalog sheet keys the account its chain last answered");
  noteAccessSubject(b);
  assert.equal(offerPurchaseKey(fromCatalog), offerPurchaseKey(b), "a new account takes over the catalog sheet");
  assert.notEqual(offerPurchaseKey(fromCatalog), offerPurchaseKey(a));

  const otherChain = { ...fromCatalog, item: { ...fromCatalog.item, chainNamespace: "eip155:1" } };
  assert.equal(purchaseSubject(otherChain), "", "an account is known per chain");
  noteAccessSubject({ ...b, accessSubject: null });
  assert.equal(purchaseSubject(fromCatalog), b.accessSubject, "an answer without an account keeps the known one");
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
  await requestMarketListing({ item: { ledger: LEDGER, token_id: "0x2a" } }, "", { cardAccess: true });
  assert.equal(JSON.parse(sent[2].body).card_access, true);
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
  assert.deepEqual(actions(catalogCardMenu(item, "")), ["open-catalog-item", "download-catalog-copy", "-"]);
  copies.set(key, { mintId: MINT });
  const held = catalogCardMenu(item, "");
  assert.deepEqual(actions(held), ["open-catalog-item", "-", "-"]);
  assert.match(held, /aria-disabled="true" title="Already in this Home">/);
  assert.match(held, /aria-disabled="true" title="Listing is coming soon">/);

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
