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
    "exploreGroupId", "shelfNotice", "filteredMediaListings", "shelfCapacity", "shelfCapacityKey"];
  return new Function(`
    const uint256Decimal = () => "0";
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
