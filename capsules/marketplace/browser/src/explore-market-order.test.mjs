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

test("the All landing reads each kind's own first page, and counts each kind the market holds", async () => {
  const asked = [];
  const wire = (tokenId) => ({ ledger: LEDGER, tokenId, displayName: tokenId, cardAction: "buy",
    item: { chain_namespace: CHAIN, network: "base", ledger: LEDGER, token_id: tokenId } });
  const pages = {
    videos: { items: [wire("0x1"), wire("0x2")], total: 71 },
    musics: { items: [], total: 0 },
    documents: { items: [wire("0x3"), wire("0x1")], total: 20 },
    images: { items: [], total: 0 },
    other: { items: [], total: 0 },
  };
  const state = {
    exploreSort: "newest", exploreGroup: "", catalog: [], catalogNextOffset: 36,
    fetch: async (url) => {
      asked.push(url);
      const kind = new URL(url, "http://home").searchParams.get("kind");
      return { ok: true, json: async () => pages[kind] };
    },
  };
  const page = explorePage(state);
  assert.equal(await page.readCatalogOnce(() => true), true);
  assert.deepEqual(asked.map((url) => new URL(url, "http://home").searchParams.get("kind")),
    ["videos", "musics", "documents", "images", "other"]);
  assert.deepEqual(state.catalog.map((row) => `${row.shelfKind}:${row.tokenId}`),
    ["videos:0x1", "videos:0x2", "documents:0x3"], "an item filed under two kinds is shown once");
  assert.equal(state.catalogShelves.get("videos").total, 71);
  assert.equal(state.catalogShelves.get("documents").total, 20);
  assert.equal(state.catalogTotal, 91);
  assert.equal(state.catalogNextOffset, null, "each kind pages in its own view");
  assert.equal(state.catalogQuery, "/api/apps/marketplace/items?sort=newest&kind=all&offset=0");

  pages.images = null;
  state.fetch = async (url) => {
    const kind = new URL(url, "http://home").searchParams.get("kind");
    return pages[kind] ? { ok: true, json: async () => pages[kind] } : { ok: false, json: async () => ({}) };
  };
  const partial = explorePage(state);
  assert.equal(await partial.readCatalogOnce(() => true), true, "one failed shelf must not clear the shelves that answered");
  assert.equal(state.catalogReady, true);
  assert.deepEqual(state.catalogFailedShelves, ["images"]);
  assert.equal(state.catalogShelves.get("videos").total, 71);
  assert.equal(state.catalogShelves.get("documents").total, 20);
  assert.equal(state.catalog.length, 3);

  state.fetch = async () => ({ ok: false, json: async () => ({}) });
  const allDown = explorePage(state);
  assert.equal(await allDown.readCatalogOnce(() => true), false, "only total catalog failure clears shelves");
  assert.equal(state.catalogReady, false);
  assert.equal(state.catalogShelves, null);
  assert.deepEqual(state.catalogFailedShelves, []);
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
