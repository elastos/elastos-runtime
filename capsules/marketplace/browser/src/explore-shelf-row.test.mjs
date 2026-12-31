// The Explore landing shows each kind as ONE row of fixed-size cards, as many
// as the shelf's width holds, and redraws when a resize changes that number.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const PAGE_JS = readFileSync(here("../marketplace.js"), "utf8");
const STUDIO_CSS = readFileSync(here("../media-studio.css"), "utf8");

function pageFunction(name) {
  const start = PAGE_JS.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `marketplace.js defines ${name}`);
  let depth = 0;
  for (let i = PAGE_JS.indexOf(") {", start) + 2; i < PAGE_JS.length; i += 1) {
    if (PAGE_JS[i] === "{") depth += 1;
    if (PAGE_JS[i] === "}" && --depth === 0) return PAGE_JS.slice(start, i + 1);
  }
  throw new Error(`unbalanced ${name}`);
}

function pageConstant(name) {
  const match = PAGE_JS.match(new RegExp(`const ${name} = ([^;]+);`));
  assert.ok(match, `marketplace.js defines ${name}`);
  return match[1];
}

function shelfPage(width) {
  const els = { storeSections: { clientWidth: width, querySelector: () => ({}) } };
  const redraws = [];
  const api = new Function("els", "renderSections",
    `const SHELF_CARD_WIDTH = ${pageConstant("SHELF_CARD_WIDTH")};
     const SHELF_GAP = ${pageConstant("SHELF_GAP")};
     let shelfFitDrawn = "";
     ${["shelfCapacity", "shelfCapacityKey", "refitShelves"].map(pageFunction).join("\n")}
     return { shelfCapacity, shelfCapacityKey, refitShelves, drawn: () => { shelfFitDrawn = shelfCapacityKey(); } };`,
  )(els, () => redraws.push(els.storeSections.clientWidth));
  return { api, els, redraws };
}

test("a row holds as many fixed-size cards as its width fits, and at least one", () => {
  const { api, els } = shelfPage(980);
  assert.equal(api.shelfCapacity("wide"), 3, "3 x 300 + 2 x 20 = 940 <= 980");
  assert.equal(api.shelfCapacity("page"), 4, "4 x 196 + 3 x 20 = 844 <= 980 < 1060");
  els.storeSections.clientWidth = 1640;
  assert.equal(api.shelfCapacity("wide"), 5);
  assert.equal(api.shelfCapacity("page"), 7);
  els.storeSections.clientWidth = 280;
  assert.equal(api.shelfCapacity("wide"), 1, "a screen narrower than one card still shows one");
  els.storeSections.clientWidth = 0;
  assert.equal(api.shelfCapacity("wide"), null, "a shelf not laid out yet has no capacity");
});

test("the page and the stylesheet agree on each shape's card size", () => {
  const widths = new Function(`return ${pageConstant("SHELF_CARD_WIDTH")};`)();
  assert.match(STUDIO_CSS, new RegExp(`\\.grid\\.shelf\\.videos \\{ grid-template-columns: repeat\\(auto-fill, min\\(${widths.wide}px, 100%\\)\\); \\}`));
  assert.match(STUDIO_CSS, new RegExp(`\\.grid\\.shelf\\.docs \\{ grid-template-columns: repeat\\(auto-fill, min\\(${widths.page}px, 100%\\)\\); \\}`));
  assert.match(STUDIO_CSS, new RegExp(`\\.media-studio \\.grid \\{ display: grid; gap: ${pageConstant("SHELF_GAP")}px; \\}`));
});

test("a resize redraws the shelves only when a row's capacity changes", () => {
  const { api, els, redraws } = shelfPage(980);
  api.drawn();
  els.storeSections.clientWidth = 990;
  api.refitShelves();
  assert.deepEqual(redraws, [], "the same three and four cards fit: nothing is redrawn");
  els.storeSections.clientWidth = 1640;
  api.refitShelves();
  assert.deepEqual(redraws, [1640], "a wider window fills its row");
});

function myListingsPage(count, width, launchable = true, search = "") {
  const names = ["renderExploreSections", "exploreSplitListings", "exploreLocalSectionMarkup", "catalogShelf",
    "catalogItemsUrl", "exploreSourceItems", "sortExploreListings", "groupExploreListings", "exploreGroupFor",
    "exploreGroupId", "shelfNotice", "filteredMediaListings", "shelfCapacity", "shelfCapacityKey",
    "purchaseUnderWay", "purchasesFirst"];
  return new Function(`
    const uint256Decimal = () => "0";
    const pendingMediaBuys = new Map();
    const EXPLORE_GROUPS = [{ id: "videos", title: "Videos", shape: "wide", limit: 3, matches: (mime) => mime.startsWith("video/") }];
    const EXPLORE_ROW_LIMIT = 3;
    const SHELF_CARD_WIDTH = ${pageConstant("SHELF_CARD_WIDTH")}, SHELF_GAP = ${pageConstant("SHELF_GAP")};
    let shelfFitDrawn = "";
    const els = { storeSections: { innerHTML: "", clientWidth: ${width} } };
    const state = {
      mediaTab: "mine", catalogNeedsApproval: false, catalogReady: true, catalogLoading: false, catalog: [],
      mediaListings: Array.from({ length: ${count} }, (_, index) => ({
        mintId: "m" + index, mimeType: "video/mp4", displayName: "clip " + index, accessState: "creator", publishedAt: index,
      })),
      search: "", exploreFilter: "all", exploreGroup: "", exploreSort: "newest", mediaTruncated: false, mediaRejected: 0,
    };
    const listingMetadata = new Map(), itemKey = (listing) => listing.mintId;
    const marketNotice = () => "", renderExploreChips = () => {}, bindAppActions = () => {};
    const requestListingMetadata = () => {}, emptyState = (title) => title;
    const escapeHtml = (value) => String(value), escapeAttr = escapeHtml;
    const icons = { media: "" }, spriteIcon = () => "", formatBadge = () => "";
    const ownedLabel = () => "", sellerByline = () => "";
    const CREATOR_CAPSULE_ID = "creator";
    state.apps = [{ id: "creator", launchTarget: "creator", launchable: ${launchable} }];
    state.search = ${JSON.stringify(search)};
    ${pageFunction("addCardTile")}
    ${names.map(pageFunction).join("\n")}
    function renderMediaCard(listing) { return "<article>" + listing.displayName + "</article>"; }
    renderExploreSections();
    return els.storeSections.innerHTML;
  `)();
}

test("My listings always renders a unified grid with the Add tile", () => {
  for (const width of [390, 980]) {
    const first = myListingsPage(0, width);
    assert.equal((first.match(/data-action="open-creator"/g) || []).length, 1);
    assert.match(first, /Add an item/);
    assert.doesNotMatch(first, /<article>|No listings yet/);
  }
  assert.doesNotMatch(myListingsPage(0, 980, false), /data-action="open-creator"/);
  assert.doesNotMatch(myListingsPage(0, 980, true, "missing"), /data-action="open-creator"/);
  const roomy = myListingsPage(2, 980);
  assert.equal((roomy.match(/<article>/g) || []).length, 2);
  assert.match(roomy, /class="grid videos pc2-feed-grid"/);
  assert.match(roomy, /class="add-tile"/);
  assert.doesNotMatch(roomy, /data-action="explore-more"/);
  const full = myListingsPage(3, 980);
  assert.equal((full.match(/<article>/g) || []).length, 3);
  assert.match(full, /class="add-tile"/);
  const more = myListingsPage(5, 980);
  assert.equal((more.match(/<article>/g) || []).length, 5);
  assert.match(more, /class="add-tile"/);
});

test("the All landing renders one unified PC2 grid and asks covers for every card shown", () => {
  const names = ["renderExploreSections", "exploreSplitListings", "exploreLocalSectionMarkup", "catalogShelf",
    "catalogItemsUrl", "exploreSourceItems", "sortExploreListings", "groupExploreListings",
    "exploreGroupFor", "exploreGroupId", "shelfNotice", "filteredMediaListings", "shelfCapacity", "shelfCapacityKey",
    "purchaseUnderWay", "purchasesFirst"];
  const page = new Function(`
    const uint256Decimal = () => "0";
    const pendingMediaBuys = new Map();
    const EXPLORE_GROUPS = [
      { id: "videos", title: "Videos", shape: "wide", limit: 3, matches: (mime) => mime.startsWith("video/") },
      { id: "documents", title: "Documents", shape: "page", limit: 5, matches: (mime) => mime === "application/pdf" },
    ];
    const EXPLORE_ROW_LIMIT = 3;
    const SHELF_CARD_WIDTH = ${pageConstant("SHELF_CARD_WIDTH")}, SHELF_GAP = ${pageConstant("SHELF_GAP")};
    let shelfFitDrawn = "";
    const asked = [];
    const els = { storeSections: { innerHTML: "", clientWidth: 2600 } };
    const row = (kind, index) => ({ catalogOnly: true, catalogId: kind + index, mintId: "", ledger: "0x1",
      tokenId: kind + index, chainNamespace: "eip155:8453", shelfKind: kind,
      mimeType: kind === "videos" ? "video/mp4" : "application/pdf", displayName: kind + " " + index, metadataCid: "cid" });
    const state = {
      mediaTab: "explore", catalogNeedsApproval: false, catalogReady: true, catalogLoading: false,
      catalog: [...Array.from({ length: 12 }, (_, i) => row("videos", i)), ...Array.from({ length: 12 }, (_, i) => row("documents", i))],
      catalogTotal: 91, catalogNextOffset: 24, catalogQuery: "",
      mediaListings: [{ mintId: "own", ledger: "", mimeType: "application/pdf", displayName: "own pdf", accessState: "creator", metadataCid: "cid" }],
      search: "", exploreFilter: "all", exploreGroup: "", exploreSort: "newest", mediaTruncated: false, mediaRejected: 0,
    };
    const listingMetadata = new Map(), itemKey = (listing) => listing.mintId || listing.catalogId;
    const marketNotice = () => "", renderExploreChips = () => {}, bindAppActions = () => {};
    const requestListingMetadata = (listings) => asked.push(...listings.map(itemKey));
    const emptyState = (title) => title, skeletonCards = () => "", catalogMoreMarkup = () => '<button data-action="explore-load-more">Load more</button>';
    const escapeHtml = (value) => String(value), escapeAttr = escapeHtml;
    const icons = { media: "" }, spriteIcon = () => "", formatBadge = () => "";
    const ownedLabel = () => "", sellerByline = () => "";
    const cardIdentityKey = (item) => item.chainNamespace + item.ledger + item.tokenId;
    ${names.map(pageFunction).join("\n")}
    function renderMediaCard(listing) { return "<article>" + listing.displayName + "</article>"; }
    state.catalogQuery = catalogItemsUrl(0);
    renderExploreSections();
    return { html: els.storeSections.innerHTML, asked };
  `)();
  assert.match(page.html, /class="grid videos pc2-feed-grid"/);
  assert.match(page.html, /data-action="explore-load-more"/);
  assert.doesNotMatch(page.html, /data-action="explore-more"/);
  assert.equal((page.html.match(/<article>videos /g) || []).length, 12);
  assert.equal((page.html.match(/<article>(documents |own pdf)/g) || []).length, 13);
  assert.equal(page.asked.length, 25, "every card shown has its cover asked for");
  assert.ok(page.asked.includes("documents10"), "a card past the first twenty still gets its cover");
});

test("Documents category view reuses the unified responsive PC2 grid with Load more", () => {
  const names = ["renderExploreSections", "exploreSplitListings", "exploreLocalSectionMarkup", "catalogShelf",
    "catalogItemsUrl", "exploreSourceItems", "sortExploreListings", "groupExploreListings",
    "exploreGroupFor", "exploreGroupId", "shelfNotice", "filteredMediaListings", "shelfCapacity", "shelfCapacityKey",
    "purchaseUnderWay", "purchasesFirst"];
  const html = new Function(`
    const uint256Decimal = () => "0";
    const pendingMediaBuys = new Map();
    const EXPLORE_GROUPS = [
      { id: "videos", title: "Videos", shape: "wide", limit: 3, matches: (mime) => mime.startsWith("video/") },
      { id: "documents", title: "Documents", shape: "page", limit: 5, matches: (mime) => mime === "application/pdf" },
    ];
    const EXPLORE_ROW_LIMIT = 3;
    const SHELF_CARD_WIDTH = ${pageConstant("SHELF_CARD_WIDTH")}, SHELF_GAP = ${pageConstant("SHELF_GAP")};
    let shelfFitDrawn = "";
    const els = { storeSections: { innerHTML: "", clientWidth: 390 } };
    const state = {
      mediaTab: "explore", catalogNeedsApproval: false, catalogReady: true, catalogLoading: false,
      catalog: [
        { catalogOnly: true, catalogId: "doc1", mintId: "", ledger: "0x1", tokenId: "doc1", chainNamespace: "eip155:8453", shelfKind: "documents", mimeType: "application/pdf", displayName: "Between Peaks", metadataCid: "cid1" },
        { catalogOnly: true, catalogId: "doc2", mintId: "", ledger: "0x1", tokenId: "doc2", chainNamespace: "eip155:8453", shelfKind: "documents", mimeType: "application/pdf", displayName: "Valley Atlas", metadataCid: "cid2" },
      ],
      catalogTotal: 4, catalogNextOffset: 2, catalogQuery: "",
      mediaListings: [], search: "", exploreFilter: "documents", exploreGroup: "documents", exploreSort: "newest",
      mediaTruncated: false, mediaRejected: 0,
    };
    const listingMetadata = new Map(), itemKey = (listing) => listing.mintId || listing.catalogId;
    const marketNotice = () => "", renderExploreChips = () => {}, bindAppActions = () => {}, requestListingMetadata = () => {};
    const emptyState = (title) => title, skeletonCards = () => "";
    const catalogMoreMarkup = () => state.catalogNextOffset !== null ? '<button data-action="explore-load-more">Load more</button>' : "";
    const escapeHtml = (value) => String(value), escapeAttr = escapeHtml;
    const icons = { media: "" }, spriteIcon = () => "", formatBadge = () => "";
    const ownedLabel = () => "", sellerByline = () => "";
    const cardIdentityKey = (item) => item.chainNamespace + item.ledger + item.tokenId;
    ${names.map(pageFunction).join("\n")}
    function renderMediaCard(listing) { return "<article>" + listing.displayName + "</article>"; }
    state.catalogQuery = catalogItemsUrl(0);
    renderExploreSections();
    return els.storeSections.innerHTML;
  `)();
  assert.match(html, /class="grid videos pc2-feed-grid"/);
  assert.doesNotMatch(html, /class="grid docs"/);
  assert.match(html, /Documents <span class="n">4<\/span>/);
  assert.match(html, /data-action="explore-all"/);
  assert.match(html, /data-action="explore-load-more"/);
});

test("search with no matches in loaded items keeps Load more while more market pages remain", () => {
  const names = ["renderExploreSections", "exploreSplitListings", "exploreLocalSectionMarkup", "catalogShelf",
    "catalogItemsUrl", "exploreSourceItems", "sortExploreListings", "groupExploreListings",
    "exploreGroupFor", "exploreGroupId", "shelfNotice", "filteredMediaListings", "shelfCapacity", "shelfCapacityKey",
    "purchaseUnderWay", "purchasesFirst"];
  const renderSearch = (nextOffset, loadingMore = false) => new Function(`
    const uint256Decimal = () => "0";
    const pendingMediaBuys = new Map();
    const EXPLORE_GROUPS = [
      { id: "videos", title: "Videos", shape: "wide", limit: 3, matches: (mime) => mime.startsWith("video/") },
      { id: "documents", title: "Documents", shape: "page", limit: 5, matches: (mime) => mime === "application/pdf" },
    ];
    const EXPLORE_ROW_LIMIT = 3;
    const SHELF_CARD_WIDTH = ${pageConstant("SHELF_CARD_WIDTH")}, SHELF_GAP = ${pageConstant("SHELF_GAP")};
    let shelfFitDrawn = "";
    const els = { storeSections: { innerHTML: "", clientWidth: 1040 } };
    const state = {
      mediaTab: "explore", catalogNeedsApproval: false, catalogReady: true, catalogLoading: false,
      catalogLoadingMore: ${JSON.stringify(loadingMore)},
      catalog: [
        { catalogOnly: true, catalogId: "v1", mintId: "", ledger: "0x1", tokenId: "v1", chainNamespace: "eip155:8453", shelfKind: "videos", mimeType: "video/mp4", displayName: "Alpine Route", channelName: "Northlight", metadataCid: "cid1" },
        { catalogOnly: true, catalogId: "v2", mintId: "", ledger: "0x1", tokenId: "v2", chainNamespace: "eip155:8453", shelfKind: "videos", mimeType: "video/mp4", displayName: "Forms in Motion", channelName: "Studio Color", metadataCid: "cid2" },
      ],
      catalogTotal: 8, catalogNextOffset: ${JSON.stringify(nextOffset)}, catalogQuery: "",
      mediaListings: [], search: "valley atlas", exploreFilter: "all", exploreGroup: "", exploreSort: "newest",
      mediaTruncated: false, mediaRejected: 0,
    };
    const listingMetadata = new Map(), itemKey = (listing) => listing.mintId || listing.catalogId;
    const marketNotice = () => "", renderExploreChips = () => {}, bindAppActions = () => {}, requestListingMetadata = () => {};
    const emptyState = (title, body) => "<h2>" + title + "</h2><p>" + body + "</p>", skeletonCards = () => "";
    const catalogMoreMarkup = () => state.catalogNextOffset !== null ? '<button data-action="explore-load-more">Load more</button>' : "";
    const escapeHtml = (value) => String(value), escapeAttr = escapeHtml;
    const icons = { media: "" }, spriteIcon = () => "", formatBadge = () => "";
    const ownedLabel = () => "", sellerByline = () => "";
    const cardIdentityKey = (item) => item.chainNamespace + item.ledger + item.tokenId;
    const formatMoney = () => ({ value: "", title: "" });
    const cardStateName = () => "available";
    ${names.map(pageFunction).join("\n")}
    function renderMediaCard(listing) { return "<article>" + listing.displayName + "</article>"; }
    state.catalogQuery = catalogItemsUrl(0);
    renderExploreSections();
    return els.storeSections.innerHTML;
  `)();

  const partial = renderSearch(2, false);
  assert.match(partial, /No matches in loaded items/);
  assert.doesNotMatch(partial, /No results/);
  assert.match(partial, /Checked 2 loaded items\. More are available on the market\./);
  assert.match(partial, /data-action="explore-load-more"/);

  const scanning = renderSearch(2, true);
  assert.match(scanning, /Searching more items…/);
  assert.doesNotMatch(scanning, /No results/);
  assert.match(scanning, /data-action="explore-load-more"/);

  const exhausted = renderSearch(null, false);
  assert.match(exhausted, /No results/);
  assert.doesNotMatch(exhausted, /data-action="explore-load-more"/);
});

test("sections keep a clear gap between a shelf and the next title", () => {
  assert.match(STUDIO_CSS, /\.media-studio \.section:not\(:first-child\) \{ margin-top: 40px; \}/);
});

test("only a change of width refits the shelves; a change of height never does", () => {
  let observe = null;
  const frames = [];
  const refits = [];
  class FakeResizeObserver {
    constructor(callback) { observe = callback; }
    observe() {}
  }
  const watchShelfWidth = new Function("ResizeObserver", "requestAnimationFrame",
    `${pageFunction("watchShelfWidth")}\nreturn watchShelfWidth;`,
  )(FakeResizeObserver, (callback) => frames.push(callback));
  watchShelfWidth({}, () => refits.push(1));
  const resize = (width, height) => observe([{ contentRect: { width, height } }]);
  const flush = () => frames.splice(0).forEach((callback) => callback());
  resize(980, 400);
  flush();
  assert.equal(refits.length, 1, "the first width is a fit");
  // A redraw, a cover, a section growing: the height moves, the width stays.
  for (const height of [420, 900, 380, 1200]) resize(980, height);
  flush();
  assert.equal(refits.length, 1, "a height change never redraws the shelves");
  resize(640, 1200);
  resize(641, 1200);
  flush();
  assert.equal(refits.length, 2, "width changes in one frame are one refit");
});

test("a scrollbar coming and going leaves the shelf's width alone", () => {
  const css = readFileSync(here("../marketplace.css"), "utf8");
  const main = css.slice(css.indexOf(".store-main {"), css.indexOf("}", css.indexOf(".store-main {")));
  assert.match(main, /scrollbar-gutter: stable;/);
});

test("unified PC2 Feed leads with purchases under way", () => {
  const order = new Function("pendingMediaBuys", `
    ${["purchaseUnderWay", "purchasesFirst"].map(pageFunction).join("\n")}
    return (listings) => purchasesFirst(listings).map((listing) => listing.mintId);
  `);
  const row = (mintId, fields = {}) => ({ mintId, accessState: "available", ...fields });
  const pending = new Map([["c", { stage: "chain_settlement" }], ["e", { kind: "declined" }]]);
  assert.deepEqual(
    order(pending)([row("a"), row("b"), row("c"), row("d", { purchaseInFlight: true }), row("e"),
      row("f", { accessState: "purchased", purchaseInFlight: true })]),
    ["c", "d", "a", "b", "e", "f"],
    "under way first, in market order; a declined or finished purchase keeps its place",
  );
  assert.match(pageFunction("renderExploreSections"), /purchasesFirst\(/);
});
