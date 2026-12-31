import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { catalogCardControl } from "./market-card.js";
import { uint256Decimal } from "./listing.js";
import { catalogItemFromAnswer } from "./catalog-item.js";
import { cardIdentityKey } from "./card-overrides.js";

const page = readFileSync(new URL("../marketplace.js", import.meta.url), "utf8");

function pageFunction(name) {
  const start = page.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `${name} is present`);
  let depth = 0;
  for (let index = page.indexOf(") {", start) + 2; index < page.length; index += 1) {
    if (page[index] === "{") depth += 1;
    if (page[index] === "}" && --depth === 0) return page.slice(start, index + 1);
  }
  throw new Error(`unbalanced ${name}`);
}

// #781: a missing price is not a card state. The card says the price is
// unavailable and still offers Buy, whose click explains (a listing read,
// then "not for sale" when no offer exists).
test("unknown market prices render as unavailable, and Buy explains on click", () => {
  const source = `${pageFunction("cardStateName")}\n${pageFunction("priceBlock")}`;
  const run = new Function("formatMoney", "escapeHtml", "escapeAttr", "isSoldOut", `${source}; return { cardStateName, priceBlock };`)(
    () => ({ value: "0", unit: "", title: "0" }),
    String,
    String,
    () => false,
  );
  const listing = { price: "" };
  assert.equal(run.cardStateName(listing), "unavailable");
  assert.match(run.priceBlock(listing, "unavailable"), /Price unavailable/);
  const control = catalogCardControl({ ledger: "0x" + "ab".repeat(20), tokenId: "0x1", price: "" }, { action: "buy" });
  assert.match(control, /data-action="buy-listing"[^>]*>Buy</);
  assert.match(pageFunction("buyCatalogItem"), /NOT_FOR_SALE_COPY/);
});

test("Explore searches and sorts known prices without pricing an unavailable item at zero", () => {
  const state = { catalog: [], mediaListings: [], mediaTab: "explore" };
  const functions = [
    "catalogShelf", "exploreSourceItems", "filteredMediaListings", "sortExploreListings", "formatMoney", "compactUnits",
    "cardStateName", "isChannelAccess", "isSoldOut", "priceBlock", "ownedLabel",
  ].map(pageFunction).join("\n");
  const api = new Function("state", "uint256Decimal", "escapeHtml", "escapeAttr", "cardIdentityKey", `
    const payTokens = new Map();
    const NATIVE_PAY_TOKEN = "0x0000000000000000000000000000000000000000";
    const catalogCardAction = (listing) => listing.cardAction;
    const localCopyFor = () => null;
    ${functions}
    return { filteredMediaListings, sortExploreListings, cardStateName, priceBlock };
  `)(state, uint256Decimal, String, String, cardIdentityKey);
  const wire = (displayName, tokenId, price, cardAction = "buy") =>
    catalogItemFromAnswer({ displayName, tokenId, price, cardAction, ledger: "0x" + "ab".repeat(20), quantity: 1 });
  const missing = wire("Unknown", "0x1", "");
  const free = wire("Free", "0x2", "0");
  const paid = wire("Paid", "0x3", "72");
  const owned = wire("Held", "0x4", "", "open");
  state.catalog = [missing, paid, owned, free];
  state.catalogReady = true;
  const search = (text) => {
    state.search = text;
    return api.filteredMediaListings().map(item => item.displayName);
  };
  assert.deepEqual(search("price unavailable"), ["Unknown"]);
  assert.deepEqual(search("you have access"), ["Held"]);
  assert.deepEqual(search("price 0"), ["Free"]);
  assert.deepEqual(search("72 base units"), ["Paid"]);
  assert.deepEqual(search("held"), ["Held"]);
  assert.deepEqual(search("absent"), []);
  for (const invalid of [undefined, "broken", "-1", (1n << 256n).toString()]) {
    assert.equal(wire("Unknown", "0x1", invalid).price, "");
  }
  assert.equal(wire("Largest", "0x1", ((1n << 256n) - 1n).toString()).price,
    "0x" + "f".repeat(64));
  assert.equal(owned.price, "");
  assert.equal(api.cardStateName(owned), "owned");
  assert.match(api.priceBlock(owned, "owned"), /You have access/);
  for (const [order, known] of [["price-asc", [free, paid]], ["price-desc", [paid, free]]]) {
    state.exploreSort = order;
    assert.deepEqual(api.sortExploreListings(state.catalog), [...known, missing, owned]);
  }
});

test("Wallet opens from Marketplace with the Home token", () => {
  const posted = [];
  const open = new Function("window", "homeParentOrigin", "homeToken", "showToast", `${pageFunction("openWalletForApproval")}; return openWalletForApproval;`)(
    { top: { postMessage: (message, origin) => posted.push({ message, origin }) } },
    "https://home.test",
    "launch-token",
    assert.fail,
  );
  open();
  assert.deepEqual(posted, [{
    message: { type: "home:open-target", target: "wallet", homeToken: "launch-token" },
    origin: "https://home.test",
  }]);
});

test("Marketplace has a passkey-bound default pool connect request", () => {
  assert.match(page, /protected_content\.default_pool\.connect/);
  assert.match(page, /\/api\/protected-content\/default-pool\/connect/);
  assert.match(page, /requestHomePasskeyStepUp/);
});

test("Marketplace describes local apps and protected content without install claims", () => {
  const capsule = JSON.parse(readFileSync(new URL("../../capsule.json", import.meta.url), "utf8"));
  assert.match(capsule.description, /apps on this Home/i);
  assert.match(capsule.description, /protected content/i);
  assert.equal(capsule.interfaces[0].methods.some((method) => method.id === "capsule.install"), false);
});
