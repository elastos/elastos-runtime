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

function myListingsPage(count, width) {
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
    const addCardTile = () => '<div class="add-tile"></div>';
    ${names.map(pageFunction).join("\n")}
    function renderMediaCard(listing) { return "<article>" + listing.displayName + "</article>"; }
    renderExploreSections();
    return els.storeSections.innerHTML;
  `)();
}

test("My listings always leaves a way to add: the Add tile in the row, or See all", () => {
  // 980 px holds three wide cards.
  const roomy = myListingsPage(2, 980);
  assert.equal((roomy.match(/<article>/g) || []).length, 2);
  assert.match(roomy, /class="add-tile"/);
  assert.doesNotMatch(roomy, /data-action="explore-more"/);
  const full = myListingsPage(3, 980);
  assert.equal((full.match(/<article>/g) || []).length, 3, "a full row keeps its three cards");
  assert.doesNotMatch(full, /class="add-tile"/);
  assert.match(full, /data-action="explore-more"/, "a row the Add tile no longer fits offers See all, where it is");
  const more = myListingsPage(5, 980);
  assert.equal((more.match(/<article>/g) || []).length, 3);
  assert.match(more, /data-action="explore-more"/);
});

test("the All landing titles each kind with the market's count and asks covers for every card shown", () => {
  const names = ["renderExploreSections", "exploreSplitListings", "exploreLocalSectionMarkup", "catalogShelf",
    "catalogItemsUrl", "exploreSourceItems", "sortExploreListings", "groupExploreListings", "marketKindShelves",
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
      catalogShelves: new Map([["videos", { total: 71 }], ["documents", { total: 20 }]]),
      catalogTotal: 91, catalogNextOffset: null, catalogQuery: "",
      mediaListings: [{ mintId: "own", ledger: "", mimeType: "application/pdf", displayName: "own pdf", accessState: "creator", metadataCid: "cid" }],
      search: "", exploreFilter: "all", exploreGroup: "", exploreSort: "newest", mediaTruncated: false, mediaRejected: 0,
    };
    const listingMetadata = new Map(), itemKey = (listing) => listing.mintId || listing.catalogId;
    const marketNotice = () => "", renderExploreChips = () => {}, bindAppActions = () => {};
    const requestListingMetadata = (listings) => asked.push(...listings.map(itemKey));
    const emptyState = (title) => title, skeletonCards = () => "";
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
  assert.match(page.html, /Videos <span class="n">71<\/span>/);
  assert.match(page.html, /Documents <span class="n">21<\/span>/, "the market's 20 documents and this Home's own one");
  // 2600 px holds 8 videos (300 px) and 12 documents (196 px).
  assert.equal((page.html.match(/<article>videos /g) || []).length, 8);
  assert.equal((page.html.match(/<article>(documents |own pdf)/g) || []).length, 12);
  assert.equal(page.asked.length, 20, "every card shown has its cover asked for");
  assert.ok(page.asked.includes("documents10"), "a card past the first twenty still gets its cover");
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

test("a row leads with the purchases under way, so one never waits behind See all", () => {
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
  assert.match(pageFunction("renderExploreSections"), /const row = purchasesFirst\(group\.listings\)\.slice\(0, fits\);/);
});
