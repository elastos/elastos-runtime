// Explore follows the market's own order and kinds (#781, user test F1): the
// market sorts and filters across everything it holds, a page of it is never
// re-sorted as if it were all, and the next page is one button away.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { cardIdentityKey } from "./card-overrides.js";
import { catalogItemFromAnswer } from "./catalog-item.js";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const PAGE_JS = readFileSync(here("../marketplace.js"), "utf8");
const PAGE_HTML = readFileSync(here("../index.html"), "utf8");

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
const CHAIN = "eip155:8453";

function row(tokenId, displayName) {
  return catalogItemFromAnswer({
    ledger: LEDGER,
    tokenId,
    displayName,
    contentCategory: "video",
    price: "1000000",
    quantity: 1,
    item: { chain_namespace: CHAIN, network: "base", ledger: LEDGER, token_id: tokenId },
    cardAction: "buy",
  });
}

function explorePage(state) {
  const names = ["catalogItemsUrl", "catalogShelf", "exploreSourceItems", "fetchCatalogPage", "catalogCount", "readCatalogOnce"];
  const kinds = [{ id: "videos" }, { id: "musics" }, { id: "documents" }, { id: "images" }, { id: "other" }];
  return new Function("state", "cardIdentityKey", "catalogItemFromAnswer", "fetchWithTimeout", "homeToken", "newActionId", "EXPLORE_GROUPS",
    `${names.map(pageFunction).join("\n")}\nreturn { ${names.join(", ")} };`,
  )(state, cardIdentityKey, catalogItemFromAnswer, state.fetch, "tok", () => "action", kinds);
}

test("the market is asked for the order and kind a person chose, from the page asked for", () => {
  const state = { exploreSort: "newest", exploreGroup: "" };
  const page = explorePage(state);
  assert.equal(page.catalogItemsUrl(), "/api/apps/marketplace/items?sort=newest&kind=all&offset=0");
  state.exploreSort = "price-asc";
  state.exploreGroup = "videos";
  assert.equal(page.catalogItemsUrl(36), "/api/apps/marketplace/items?sort=price-asc&kind=videos&offset=36");
});

test("the sort offers only orders the market can keep, and no title order", () => {
  const options = [...PAGE_HTML.matchAll(/<option value="([^"]+)">/g)].map((match) => match[1]);
  assert.deepEqual(options, ["newest", "listed", "price-asc", "price-desc"]);
  assert.doesNotMatch(PAGE_JS, /exploreSort === "title"/);
});

test("Explore keeps the market's order; this Home's own unindexed items follow it", () => {
  const held = { mintId: "m1", chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2", accessState: "purchased" };
  const addedByLink = { mintId: "m2", chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x9", accessState: "purchased" };
  const mine = { mintId: "m3", chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x8", accessState: "creator" };
  const state = {
    mediaTab: "explore", catalogReady: true, catalogNeedsApproval: false,
    mediaListings: [addedByLink, held, mine],
    catalog: [row("0x3", "Newest"), row("0x2", "Held"), row("0x1", "Oldest")],
  };
  const shown = explorePage(state).exploreSourceItems();
  assert.deepEqual(shown.map((item) => item.tokenId), ["0x3", "0x2", "0x1", "0x9", "0x8"]);
  assert.equal(shown[1].mintId, "m1", "a held item is shown from its own listing, in the market's place");
  assert.equal(shown[3].ownShelf, true, "an item the market's page does not hold comes after the market's rows");
  assert.equal(shown[4].mintId, "m3", "what this Home listed stays in sight, after the market's rows");
});

test("a further page is added below, once per item, and a failed one leaves the shelf", async () => {
  let reply = { ok: true, json: async () => ({ items: [], total: 0, nextOffset: null }) };
  const asked = [];
  const state = {
    exploreSort: "newest", exploreGroup: "videos", catalog: [], catalogNextOffset: null,
    fetch: async (url) => { asked.push(url); return reply; },
  };
  const page = explorePage(state);
  const current = () => true;
  const wire = (tokenId) => ({ ledger: LEDGER, tokenId, displayName: tokenId, cardAction: "buy",
    item: { chain_namespace: CHAIN, network: "base", ledger: LEDGER, token_id: tokenId } });
  reply = { ok: true, json: async () => ({ items: [wire("0x3"), wire("0x2")], total: 3, nextOffset: 36 }) };
  assert.equal(await page.readCatalogOnce(current), true);
  assert.deepEqual(state.catalog.map((item) => item.tokenId), ["0x3", "0x2"]);
  assert.equal(state.catalogTotal, 3);
  assert.equal(state.catalogNextOffset, 36);
  assert.equal(state.catalogQuery, "/api/apps/marketplace/items?sort=newest&kind=videos&offset=0");

  reply = { ok: true, json: async () => ({ items: [wire("0x2"), wire("0x1")], total: 3, nextOffset: null }) };
  assert.equal(await page.readCatalogOnce(current, { append: true }), true);
  assert.equal(asked.at(-1), "/api/apps/marketplace/items?sort=newest&kind=videos&offset=36");
  assert.deepEqual(state.catalog.map((item) => item.tokenId), ["0x3", "0x2", "0x1"]);
  assert.equal(state.catalogNextOffset, null);

  reply = { ok: false, json: async () => ({}) };
  state.catalogNextOffset = 72;
  assert.equal(await page.readCatalogOnce(current, { append: true }), false);
  assert.equal(state.catalog.length, 3, "a page that could not be added leaves the pages shown");
});

test("the All landing reads one kind=all page at a time, preserving mixed-category sort order and nextOffset pagination", async () => {
  const asked = [];
  const wire = (tokenId, category, price, name) => ({
    ledger: LEDGER,
    tokenId,
    displayName: name,
    contentCategory: category,
    price: String(price),
    quantity: 1,
    cardAction: "buy",
    item: { chain_namespace: CHAIN, network: "base", ledger: LEDGER, token_id: tokenId },
  });
  const allOrdered = [
    wire("0x08", "image", 1_000_000, "Strata"),
    wire("0x03", "video", 1_200_000, "Second Light"),
    wire("0x02", "video", 1_500_000, "Forms in Motion"),
    wire("0x04", "audio", 2_000_000, "Blue Hour"),
    wire("0x05", "audio", 2_250_000, "Wavelength"),
    wire("0x01", "video", 3_000_000, "The Alpine Route"),
    wire("0x06", "document", 4_000_000, "Between Peaks"),
    wire("0x07", "document", 4_500_000, "Valley Atlas"),
  ];
  const pageSize = 2;
  let fetchImpl = async (url) => {
    asked.push(url);
    const parsed = new URL(url, "http://home");
    const offset = Number(parsed.searchParams.get("offset") || "0");
    const items = allOrdered.slice(offset, offset + pageSize);
    const nextOffset = offset + items.length < allOrdered.length ? offset + items.length : null;
    return { ok: true, json: async () => ({ items, total: allOrdered.length, nextOffset }) };
  };
  const state = {
    exploreSort: "price-asc",
    exploreGroup: "",
    catalog: [],
    catalogNextOffset: null,
    fetch: (url) => fetchImpl(url),
  };
  const page = explorePage(state);
  assert.equal(await page.readCatalogOnce(() => true), true);
  assert.deepEqual(asked, ["/api/apps/marketplace/items?sort=price-asc&kind=all&offset=0"]);
  assert.equal(state.catalogShelves, null);
  assert.deepEqual(state.catalogFailedShelves, []);
  assert.equal(state.catalogTotal, 8);
  assert.equal(state.catalogNextOffset, 2);
  assert.deepEqual(state.catalog.map((item) => item.tokenId), ["0x08", "0x03"]);

  for (const expectedOffset of [2, 4, 6]) {
    assert.equal(await page.readCatalogOnce(() => true, { append: true }), true);
    assert.equal(asked.at(-1), `/api/apps/marketplace/items?sort=price-asc&kind=all&offset=${expectedOffset}`);
  }
  assert.equal(asked.length, 4);
  assert.equal(state.catalogNextOffset, null);
  assert.deepEqual(
    state.catalog.map((item) => item.tokenId),
    ["0x08", "0x03", "0x02", "0x04", "0x05", "0x01", "0x06", "0x07"],
    "all 8 mixed-category items stay in global price-asc order across 4 pages",
  );

  // Duplicate row across page boundary is shown once where it first appeared.
  state.catalogNextOffset = 6;
  fetchImpl = async () => ({ ok: true, json: async () => ({ items: [allOrdered[6], allOrdered[7]], total: 8, nextOffset: null }) });
  assert.equal(await page.readCatalogOnce(() => true, { append: true }), true);
  assert.equal(state.catalog.length, 8);

  // Append failure preserves loaded rows; initial failure clears catalog.
  state.catalogNextOffset = 8;
  fetchImpl = async () => ({ ok: false, json: async () => ({}) });
  assert.equal(await page.readCatalogOnce(() => true, { append: true }), false);
  assert.equal(state.catalog.length, 8);

  assert.equal(await page.readCatalogOnce(() => true), false);
  assert.equal(state.catalogReady, false);
  assert.equal(state.catalog.length, 0);
  assert.equal(state.catalogShelves, null);
  assert.deepEqual(state.catalogFailedShelves, []);
  assert.equal(state.catalogNextOffset, null);
});

test("Lit-protected catalog rows carry honest incompatibility metadata before payment", () => {
  const lit = catalogItemFromAnswer({
    ledger: LEDGER,
    tokenId: "0x10",
    displayName: "Lit Film",
    contentCategory: "video",
    protectionTypes: ["cenc:lit-aes-gcm-v3"],
    playbackCompatibility: "incompatible_lit",
    price: "1000000",
    quantity: 1,
    item: { chain_namespace: CHAIN, network: "base", ledger: LEDGER, token_id: "0x10" },
    cardAction: "buy",
  });
  assert.equal(lit.playbackCompatibility, "incompatible_lit");
  assert.deepEqual(lit.protectionTypes, ["cenc:lit-aes-gcm-v3"]);
});
