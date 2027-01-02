// DEMO-ISSUES B: a pasted link whose folder is neither an item nor a listing
// package is answered `not_a_listing` (404). The page says so plainly and
// finally, never "The market couldn't be reached. Try again."
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { marketListingStartFromInput, parseRuntimeCustodyListings, runtimeListingStateCopy, uint256Decimal } from "./listing.js";
import { catalogCardControl } from "./market-card.js";
import { cardIdentityKey } from "./card-overrides.js";

const PAGE = process.env.MARKETPLACE_PAGE_UNDER_TEST || new URL("../marketplace.js", import.meta.url);

/** The page's own `marketListingErrorMessage`, run as written. */
function marketListingErrorMessage() {
  const source = readFileSync(PAGE, "utf8");
  const start = source.indexOf("function marketListingErrorMessage(code)");
  assert.ok(start > 0, "marketListingErrorMessage is in marketplace.js");
  const end = source.indexOf("\n  }\n", start);
  const unreachable = source.match(/const MARKET_UNREACHABLE_COPY = ("[^"]*");/)[1];
  return new Function(
    "runtimeListingStateCopy",
    `const MARKET_UNREACHABLE_COPY = ${unreachable}; return ${source.slice(start, end + 4)}`,
  )(runtimeListingStateCopy);
}

test("a link that is not a listing is told so, finally", () => {
  const message = marketListingErrorMessage()("not_a_listing");
  assert.equal(message, "That link isn’t a listing.");
  assert.doesNotMatch(message, /try again|couldn’t be reached/i);
});

test("guard: a market that could not be read still says Try again", () => {
  assert.match(marketListingErrorMessage()("unavailable"), /Try again/);
});

// The page's own `newActionId`, as written.
function newActionIdSource() {
  const source = readFileSync(PAGE, "utf8");
  const start = source.indexOf("function newActionId(");
  assert.ok(start > 0, "newActionId is in marketplace.js");
  return source.slice(start, source.indexOf("\n  }\n", start) + 4);
}

// Exercise the page's actual click and fetch functions, without a browser or
// credentials. The action header joins diagnostics only; request bodies and
// existing Home-token authority stay unchanged.
function importActionHarness({ withoutUuid = false, failImport = false } = {}) {
  const source = readFileSync(PAGE, "utf8");
  const names = ["importListing", "readMarketListing", "requestMarketListing", "postObjectProvider"];
  const functions = names.map((name) => {
    const start = source.indexOf(`async function ${name}(`);
    assert.ok(start > 0, `${name} is in marketplace.js`);
    const end = source.indexOf("\n  }\n", start);
    assert.ok(end > start);
    return source.slice(start, end + 4);
  }).join("\n");
  const calls = [];
  let ids = 0;
  const page = new Function("fetch", "crypto", "marketListingStartFromInput", `
    const homeToken = "fixture-home-token";
    const state = { mediaListings: [] };
    let importInFlight = false;
    const els = { importInput: { value: "" }, importSubmit: {
      disabled: false, setAttribute() {}, removeAttribute() {}
    } };
    const legacyListingUriFromLink = (value) => value;
    const showToast = () => {};
    const publicError = (value) => value;
    const loadMediaData = async () => {};
    const render = () => {};
    ${newActionIdSource()}
    ${functions}
    return { importListing, requestMarketListing, postObjectProvider };
  `)(async (route, init) => {
    calls.push({ route, init });
    if (failImport && route.endsWith("/import_runtime_custody")) throw new Error("unavailable");
    return { ok: true, json: async () => route === "/api/apps/marketplace/listing"
      ? { legacy_listing: true } : { status: "ok", data: {} } };
  }, withoutUuid ? {} : { randomUUID: () => `00000000-0000-4000-8000-${String(++ids).padStart(12, "0")}` }, marketListingStartFromInput);
  return { ...page, calls };
}

test("one Add listing action joins lookup and legacy import, and the next click has a fresh ID", async () => {
  const page = importActionHarness();
  const link = `elastos://bafy${"a".repeat(55)}`;
  await page.importListing(link);
  await page.importListing(link);
  assert.deepEqual(page.calls.map(({ route }) => route), [
    "/api/apps/marketplace/listing", "/api/provider/object/import_runtime_custody",
    "/api/apps/marketplace/listing", "/api/provider/object/import_runtime_custody",
  ]);
  const ids = page.calls.map(({ init }) => init.headers["x-elastos-action-id"]);
  assert.match(ids[0] || "", /^[0-9a-f-]{36}$/);
  assert.equal(ids[0], ids[1]);
  assert.equal(ids[2], ids[3]);
  assert.notEqual(ids[0], ids[2]);
  for (const { init } of page.calls) {
    assert.equal(init.headers["x-elastos-home-token"], "fixture-home-token");
    assert.equal(init.headers["content-type"], "application/json");
  }
  assert.deepEqual(JSON.parse(page.calls[0].init.body), { start: { token_uri: link } });
  assert.deepEqual(JSON.parse(page.calls[1].init.body), { listing_uri: link });
});

test("a site link identifies a single item and cannot start a legacy folder import", async () => {
  const page = importActionHarness();
  const ledger = `0x${"ab".repeat(20)}`;
  await page.importListing(`https://base.ela.city/cinema/view/${ledger}/42`);
  assert.deepEqual(page.calls.map(({ route, init }) => [route, JSON.parse(init.body)]), [
    ["/api/apps/marketplace/listing", { start: { item: { ledger, token_id: "0x2a" } } }],
  ]);
});

// #781: every market read names the click it serves; a read made with no
// click still carries its own id. A shelf read keeps the header optional.
test("a listing read always carries an action id; a shelf read without a click omits it", async () => {
  const page = importActionHarness();
  await page.requestMarketListing({ item: { ledger: "fixture", token_id: "1" } });
  await page.postObjectProvider("list_runtime_custody", {});
  assert.match(page.calls[0].init.headers["x-elastos-action-id"], /^[0-9a-f-]{36}$/);
  assert.equal(Object.hasOwn(page.calls[1].init.headers, "x-elastos-action-id"), false);
});

test("Add listing still carries a trace ID when randomUUID is unavailable", async () => {
  const page = importActionHarness({ withoutUuid: true });
  await page.importListing(`elastos://bafy${"a".repeat(55)}`);
  assert.equal(page.calls.length, 2);
  const ids = page.calls.map(({ init }) => init.headers["x-elastos-action-id"]);
  assert.match(ids[0] || "", /^[A-Za-z0-9-]{1,64}$/);
  assert.equal(ids[0], ids[1]);
});

test("Add shows verified local cards with the catalog online, loading or unreachable", async () => {
  const cid = `bafy${"a".repeat(55)}`;
  const row = {
    schema: "elastos.library.runtime-custody-listing/v1", mint_id: "ab".repeat(32),
    display_name: "Added clip.mp4", content_kind: "media", listing_uri: `elastos://${cid}`,
    metadata_cid: cid, mime_type: "video/mp4", codecs: "avc1.640028", quantity: "0x1", price: "0x0",
    pay_token: `0x${"0".repeat(40)}`, seller_address: `0x${"1".repeat(40)}`,
    chain_namespace: "eip155:8453", ledger: `0x${"2".repeat(40)}`, token_id: "0x1",
    published_at: null, purchase_in_flight: false, access_state: "purchased",
    availability: { schema: "elastos.library.runtime-custody-availability-summary/v1",
      status: "last_verified_fetch", checked_at: 1800000000, required_replicas: 1,
      observed_replicas: 0, receipt_digest: "", recheck_before_buy: true, recheck_before_open: true },
  };
  const payload = { schema: "elastos.library.runtime-custody-listings/v1", truncated: false,
    listings: [row, { ...row, mint_id: "cd".repeat(32), listing_uri: null, token_id: "0x2" }] };
  const source = readFileSync(PAGE, "utf8");
  const names = ["importListing", "readMarketListing", "requestMarketListing", "postObjectProvider",
    "loadMediaData", "showToast", "renderExploreSections", "exploreSplitListings", "exploreLocalSectionMarkup",
    "catalogShelf", "catalogItemsUrl", "exploreSourceItems", "filteredMediaListings", "shelfCapacity", "shelfCapacityKey", "purchaseUnderWay", "purchasesFirst",
    "marketPendingMarkup", "catalogLedgerKey", "isChannelAccess", "isSoldOut",
    "sortExploreListings", "groupExploreListings", "exploreGroupFor", "exploreGroupId", "shelfNotice",
    "renderMediaCard", "cardStateName", "statusTag", "priceBlock", "mediaCardSubtitle",
    "cardActions", "cardSecondaryActions", "mediaActionButton", "buyStateNoteMarkup", "availabilitySummary"];
  const functions = names.map((name) => {
    let start = source.indexOf(`function ${name}(`);
    assert.ok(start > 0, name);
    if (source.slice(start - 6, start) === "async ") start -= 6;
    const end = source.indexOf("\n  }\n", start);
    return source.slice(start, end + 4);
  }).join("\n");
  const calls = [];
  // Use the page’s Add, reload, filters, cards and action buttons. The fixture
  // supplies Runtime responses, chain access states, and DOM plumbing.
  const page = new Function("fetch", "parseRuntimeCustodyListings", "uint256Decimal", "cardIdentityKey", "catalogCardControl", "marketListingStartFromInput", `
    const homeToken = "fixture-home-token";
    const crypto = { randomUUID: () => "fixture-add-action" };
    const window = { setTimeout() { return 1; }, clearTimeout() {} };
    let importInFlight = false;
    let mediaReadSeq = 0;
    const classes = new Set();
    const els = { importInput: { value: "fixture link" }, importSubmit: {
      disabled: false, setAttribute() {}, removeAttribute() {}
    }, storeSections: { innerHTML: "" }, toast: { textContent: "", classList: {
      add(name) { classes.add(name); }, remove(name) { classes.delete(name); },
      toggle(name, yes) { if (yes) classes.add(name); else classes.delete(name); }
    } } };
    const state = { mediaTab: "explore", catalogReady: true, catalogLoading: false,
      catalog: [{ catalogOnly: true, mintId: "", catalogId: "c", chainNamespace: "eip155:8453",
        ledger: "${row.ledger}", tokenId: "0x1", cardAction: "buy", quantity: "0x1", price: "0x0" }], mediaListings: [], mediaTruncated: false,
      mediaRejected: 0, search: "", exploreFilter: "all", exploreGroup: "", exploreSort: "newest",
      catalogQuery: "/api/apps/marketplace/items?sort=newest&kind=all&offset=0" };
    const EXPLORE_GROUPS = [{ id: "videos", title: "Videos", shape: "wide", limit: 8, matches: () => true }];
    const EXPLORE_ROW_LIMIT = 8, MAX_RUNTIME_CUSTODY_LISTINGS = 128;
    const SHELF_CARD_WIDTH = { wide: 300, page: 196 }, SHELF_GAP = 20;
    const KIND_PLACEHOLDER_ICON = { videos: "i-media" };
    let shelfFitDrawn = "";
    const listingMetadata = new Map(), pendingDownloads = new Set(), pendingMediaBuys = new Map();
    const itemKey = (item) => item.mintId || item.catalogId || "";
    const newActionId = () => crypto.randomUUID();
    const catalogActionButton = () => "catalog-card", catalogCardMenu = () => "";
    const pendingMarketDownloads = new Set(), catalogListingLoading = new Set();
    const formatMoney = (item) => ({ value: item.price, title: "" });
    const skeletonCards = () => "", addCardTile = () => "", cardMenuMarkup = () => "", catalogMoreMarkup = () => "";
    const legacyListingUriFromLink = (value) => value;
    const publicError = (value) => value, escapeHtml = (value) => String(value), escapeAttr = escapeHtml;
    const icons = { media: "" }, spriteIcon = () => "", formatBadge = () => "MP4";
    const ownedLabel = () => "Purchased", sellerByline = () => "Seller";
    const marketNotice = () => "", renderExploreChips = () => {}, bindAppActions = () => {};
    const requestListingMetadata = () => {}, emptyState = (title) => title;
    const render = () => renderExploreSections();
    ${functions}
    return { importListing, state, els, renderExploreSections, availabilitySummary };
  `)(async (route) => {
    calls.push(route);
    const data = route.endsWith("/listing") ? { legacy_listing: true }
      : { status: "ok", data: route.endsWith("list_runtime_custody") ? payload : { status: "verified" } };
    return { ok: true, json: async () => data };
  }, parseRuntimeCustodyListings, uint256Decimal, cardIdentityKey, catalogCardControl, marketListingStartFromInput);
  await page.importListing(`elastos://${cid}`);
  assert.deepEqual(calls, ["/api/apps/marketplace/listing", "/api/provider/object/import_runtime_custody",
    "/api/provider/object/list_runtime_custody"]);
  assert.equal(page.els.toast.textContent, "Listing added.");
  assert.equal(page.els.importInput.value, "");
  assert.equal(page.state.mediaRejected, 0, "successful Runtime rows must not turn into the hidden-items notice");
  assert.equal(page.state.mediaListings.length, 2);
  assert.equal((page.els.storeSections.innerHTML.match(/<article /g) || []).length, 2, "the catalog copy is deduplicated");
  assert.match(page.els.storeSections.innerHTML, /data-action="open-media"/);
  assert.doesNotMatch(page.els.storeSections.innerHTML, /data-action="share-listing"|items? could not be read/);
  assert.equal(page.availabilitySummary(page.state.mediaListings[0].availability), "Manifest checked");
  page.state.mediaTab = "mine";
  page.renderExploreSections();
  assert.doesNotMatch(page.els.storeSections.innerHTML, /<article /, "My listings remains creator-only");
  page.state.mediaTab = "explore";
  page.state.catalogReady = false;
  page.state.catalogFailed = true;
  payload.listings = [
    { ...row, access_state: "available" },
    { ...row, mint_id: "ef".repeat(32), display_name: "Creator-only film", access_state: "creator" },
    { ...row, mint_id: "bad", display_name: "Malformed listing" },
  ];
  await page.importListing(`elastos://${cid}`);
  const offline = page.els.storeSections.innerHTML;
  assert.match(offline, /Couldn’t reach the market/);
  assert.match(offline, /data-action="retry-market"/);
  assert.match(offline, /Listings on this Home/);
  assert.match(offline, /Added clip\.mp4/);
  assert.match(offline, new RegExp(`data-action="buy-media" data-mint="${row.mint_id}"`));
  assert.doesNotMatch(offline, /open-media|share-listing|Creator-only film|Malformed listing/);
  assert.equal((offline.match(/<article /g) || []).length, 1);
  assert.equal(page.state.mediaRejected, 1);
  page.state.catalogLoading = true;
  page.renderExploreSections();
  assert.match(page.els.storeSections.innerHTML, /Loading the market/);
  page.state.mediaTab = "mine";
  page.renderExploreSections();
  assert.match(page.els.storeSections.innerHTML, /Creator-only film/);
  assert.doesNotMatch(page.els.storeSections.innerHTML, /Added clip|Loading the market/);
});

test("legacy direct links only open the imported item and keep the shelf on errors", async (t) => {
  const source = readFileSync(PAGE, "utf8");
  const extractFn = (name) => {
    const start = source.indexOf(`async function ${name}(`);
    assert.ok(start > 0, `${name} is in marketplace.js`);
    const end = source.indexOf("\n  }\n", start);
    assert.ok(end > start);
    return source.slice(start, end + 4);
  };
  const functions = ["importListing", "postObjectProvider", "loadMediaData"].map(extractFn).join("\n");
  const cid = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
  const ledger = "0x" + "1".repeat(40);
  const tokenId = "0x12";
  const row = {
    schema: "elastos.library.runtime-custody-listing/v1",
    mint_id: "ab".repeat(32),
    display_name: "Direct Link Clip",
    listing_uri: `elastos://${cid}`,
    metadata_cid: "bafy" + "a".repeat(55),
    content_kind: "media",
    mime_type: "video/mp4",
    codecs: "avc1.640028",
    chain_namespace: "eip155:8453",
    ledger,
    token_id: tokenId,
    seller_address: "0x" + "2".repeat(40),
    price: "0x38d7ea4c68000",
    pay_token: "0x" + "0".repeat(40),
    quantity: "0x3",
    published_at: null,
    access_state: "available",
    purchase_in_flight: false,
    availability: {
      schema: "elastos.library.runtime-custody-availability-summary/v1",
      status: "last_verified_fetch",
      checked_at: 1800000000,
      observed_replicas: 0,
      required_replicas: 1,
      recheck_before_buy: true,
      recheck_before_open: true,
      receipt_digest: "",
    },
  };
  const payload = { schema: "elastos.library.runtime-custody-listings/v1", truncated: false, listings: [row] };
  const makePage = (failFollowUp, rows = [row], result = { mint_id: row.mint_id }) => {
    const readStarts = [];
    const opened = [];
    const noted = [];
    const toasts = [];
    const page = new Function(
      "fetch", "parseRuntimeCustodyListings", "marketListingStartFromInput",
      "readStarts", "opened", "noted", "toasts", "failFollowUp",
      `
      let importInFlight = false, mediaReadSeq = 0;
      const homeToken = "t", state = { mediaListings: [], mediaTruncated: false, mediaRejected: 0, mediaLoadError: null };
      const els = { importInput: { value: "", setAttribute() {} }, importSubmit: { disabled: false, setAttribute() {}, removeAttribute() {} } };
      const newActionId = () => "act";
      const legacyListingUriFromLink = (value) => value;
      const publicError = (value) => value;
      const fetchWithTimeout = (url, init) => fetch(url, init);
      const showToast = (msg, isErr) => toasts.push({ msg, isErr });
      const render = () => {};
      const noteListingOnCard = (listing) => noted.push(listing);
      const openOfferSheet = (listing) => opened.push(listing);
      const readMarketListing = async (start) => {
        readStarts.push(start);
        if (start.token_uri) return { legacy: true };
        if (failFollowUp) throw new Error("market offline");
        return { legacy: false, listing: { item: start.item, asset: { uri: "elastos://${cid}" }, offers: [] } };
      };
      ${functions}
      return { importListing, state, els };
    `,
    )(async (route) => {
      const data = route.endsWith("list_runtime_custody")
        ? { status: "ok", data: { ...payload, listings: rows } }
        : { status: "ok", data: result };
      return { ok: true, json: async () => data };
    }, parseRuntimeCustodyListings, marketListingStartFromInput, readStarts, opened, noted, toasts, failFollowUp);
    return { page, readStarts, opened, noted, toasts };
  };

  const okCase = makePage(false);
  await okCase.page.importListing(`elastos://${cid}`);
  assert.deepEqual(okCase.readStarts, [
    { token_uri: `elastos://${cid}` },
    { item: { ledger, token_id: tokenId } },
  ]);
  assert.equal(okCase.noted.length, 1);
  assert.equal(okCase.opened.length, 1);
  assert.equal(okCase.opened[0].item.token_id, tokenId);

  const owned = { ...row, access_state: "purchased" };
  const unrelated = {
    ...row, mint_id: "01".repeat(32), token_id: "0x1",
    listing_uri: "elastos://bafy" + "b".repeat(55),
  };
  await t.test("a new shelf row cannot replace the purchased item named by Runtime", async () => {
    const click = makePage(false, [unrelated, owned]);
    click.page.state.mediaListings = parseRuntimeCustodyListings({ ...payload, listings: [owned] }).listings;
    await click.page.importListing(row.listing_uri);
    assert.deepEqual(click.readStarts, [{ token_uri: row.listing_uri }, { item: { ledger, token_id: tokenId } }]);
    assert.deepEqual(click.opened.map((sheet) => sheet.item.token_id), [tokenId]);
  });

  await t.test("a missing mint leaves the sheet closed even when another item arrives", async () => {
    const click = makePage(false, [unrelated, { ...owned, mint_id: "02".repeat(32) }]);
    await click.page.importListing(row.listing_uri);
    assert.deepEqual(click.readStarts, [{ token_uri: row.listing_uri }]);
    assert.equal(click.opened.length, 0);
  });

  await t.test("an older response without a mint matches the exact package URI", async () => {
    const click = makePage(false, [unrelated, owned], {});
    await click.page.importListing(row.listing_uri);
    assert.deepEqual(click.opened.map((sheet) => sheet.item.token_id), [tokenId]);
  });

  await t.test("an ambiguous package without a mint never opens another item", async () => {
    const click = makePage(false, [{ ...unrelated, listing_uri: row.listing_uri }, owned], {});
    await click.page.importListing(row.listing_uri);
    assert.deepEqual(click.readStarts, [{ token_uri: row.listing_uri }]);
    assert.equal(click.opened.length, 0);
  });

  const fallbackCase = makePage(true);
  await fallbackCase.page.importListing(`elastos://${cid}`);
  assert.equal(fallbackCase.opened.length, 0);
  assert.equal(fallbackCase.page.state.mediaListings.length, 1);
  assert.equal(fallbackCase.toasts.at(-1)?.isErr, false);
});
