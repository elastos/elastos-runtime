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
  const names = ["catalogItemsUrl", "catalogShelf", "exploreSourceItems", "readCatalogOnce"];
  return new Function("state", "cardIdentityKey", "catalogItemFromAnswer", "fetchWithTimeout", "homeToken", "newActionId",
    `${names.map(pageFunction).join("\n")}\nreturn { ${names.join(", ")} };`,
  )(state, cardIdentityKey, catalogItemFromAnswer, state.fetch, "tok", () => "action");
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
    exploreSort: "newest", exploreGroup: "", catalog: [], catalogNextOffset: null,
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
  assert.equal(state.catalogQuery, "/api/apps/marketplace/items?sort=newest&kind=all&offset=0");

  reply = { ok: true, json: async () => ({ items: [wire("0x2"), wire("0x1")], total: 3, nextOffset: null }) };
  assert.equal(await page.readCatalogOnce(current, { append: true }), true);
  assert.equal(asked.at(-1), "/api/apps/marketplace/items?sort=newest&kind=all&offset=36");
  assert.deepEqual(state.catalog.map((item) => item.tokenId), ["0x3", "0x2", "0x1"]);
  assert.equal(state.catalogNextOffset, null);

  reply = { ok: false, json: async () => ({}) };
  state.catalogNextOffset = 72;
  assert.equal(await page.readCatalogOnce(current, { append: true }), false);
  assert.equal(state.catalog.length, 3, "a page that could not be added leaves the pages shown");
});
