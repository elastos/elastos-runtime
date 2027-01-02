// Catalog-first Explore (#781): a card's state comes only from the catalog's
// `cardAction` and this page's own click results. Nothing here reads the
// chain for a card; every check runs after a click, in Buy or Open.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  CARD_OVERRIDES,
  cardIdentityKey,
  createCardOverrides,
  effectiveCardAction,
  overrideFromBuyOutcome,
  overrideFromListing,
  overrideFromOpenRefusal,
} from "./card-overrides.js";
import {
  catalogItemFromAnswer,
  catalogNeedsListingRead,
  offerListingFromCatalogRow,
} from "./catalog-item.js";
import { catalogCardControl, catalogSecondaryActions, cardMenuMarkup } from "./market-card.js";
import {
  BUY_OPEN_UNKNOWN_WARNING,
  NO_REACHABLE_HOLDER_COPY,
  buyOpenWarning,
  downloadRefusalCopy,
  marketItemClaim,
  parseBuyOfferAnswer,
} from "./market-listing.js";
import { cheapestPlan, elaCityChannelUrl, isSubscribedShop, shopActionMarkup, shopFromAnswer } from "./shop-card.js";

const LEDGER = `0x${"ab".repeat(20)}`;
const SELLER = `0x${"cd".repeat(20)}`;
const USDC = `0x${"ef".repeat(20)}`;
const CID = "bafybeigvnnulsmbnexrvyspkzpem6qjcgsbu4zjkefisghju6vuo7c7rs4";
const CHAIN = "eip155:8453";

function answerRow(overrides = {}) {
  return {
    ledger: LEDGER,
    tokenId: "0x2a",
    operative: `0x${"12".repeat(20)}`,
    sellerAddress: SELLER,
    metadataCid: CID,
    displayName: "Field notes",
    contentCategory: "video",
    price: "1000000",
    payToken: USDC,
    quantity: 3,
    opType: "sale",
    views: 7,
    publishedAt: 1800000000,
    item: { chain_namespace: CHAIN, network: "base", ledger: LEDGER, token_id: "0x2a", kid: `0x${"9".repeat(32)}` },
    assetUri: `elastos://${CID}`,
    playbackCompatibility: "elastos",
    offers: [{ seller: SELLER, price: "0xf4240", payToken: USDC, quantity: "0x3" }],
    cardAction: "buy",
    ...overrides,
  };
}

// --- Step 2: the local card-override map ----------------------------------

test("card identity is (chain, ledger, token), the same for a catalog row and a listing item", () => {
  const row = catalogItemFromAnswer(answerRow());
  assert.equal(cardIdentityKey(row), `${CHAIN}|${LEDGER}|0x2a`);
  assert.equal(
    cardIdentityKey({ chainNamespace: CHAIN, ledger: LEDGER.toUpperCase().replace("0X", "0x"), tokenId: "0x02A" }),
    cardIdentityKey(row),
  );
  assert.equal(cardIdentityKey({ chain_namespace: CHAIN, ledger: LEDGER, token_id: "0x2a" }), cardIdentityKey(row));
});

test("an override replaces the catalog's answer for one card, and only its own values are kept", () => {
  const overrides = createCardOverrides();
  const row = catalogItemFromAnswer(answerRow());
  assert.equal(effectiveCardAction(row, overrides.get(row)), "buy");
  overrides.set(row, "already_owned");
  assert.equal(effectiveCardAction(row, overrides.get(row)), "open");
  const open = catalogItemFromAnswer(answerRow({ cardAction: "open" }));
  overrides.set(open, "no_access");
  assert.equal(effectiveCardAction(open, overrides.get(open)), "buy");
  assert.throws(() => overrides.set(row, "checking"));
  assert.deepEqual(
    [...CARD_OVERRIDES].sort(),
    ["already_owned", "custody_elsewhere", "foreign", "no_access", "no_wallet", "not_for_sale", "unavailable"],
  );
});

test("Refresh forgets what a click learned about reach, but a purchase stays Open", () => {
  const overrides = createCardOverrides();
  const bought = { chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x1" };
  const elsewhere = { chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x2" };
  overrides.set(bought, "already_owned");
  overrides.set(elsewhere, "custody_elsewhere");
  overrides.clearTransient();
  assert.equal(overrides.get(bought), "already_owned");
  assert.equal(overrides.get(elsewhere), "");
});

test("a listing read leaves custody_elsewhere only on an item this person holds", () => {
  const listing = (accessState, extra = {}) => ({ accessState, asset: { readability: "verified" }, ...extra });
  // D1: an item not owned keeps its Buy, whatever its pool route says.
  assert.equal(overrideFromListing(listing("available", { custodyRoute: "unresolved" })), "");
  assert.equal(overrideFromListing(listing("available")), "");
  for (const owned of ["purchased", "creator"]) {
    assert.equal(overrideFromListing(listing(owned, { custodyRoute: "unresolved" })), "custody_elsewhere", owned);
    assert.equal(overrideFromListing(listing(owned, { custodyRoute: "pool" })), "already_owned", owned);
    assert.equal(overrideFromListing(listing(owned, { asset: { readability: "foreign" } })), "foreign", owned);
  }
});

test("Buy and Open answers name the override the card shows next", () => {
  assert.equal(overrideFromBuyOutcome("already_owned"), "already_owned");
  assert.equal(overrideFromBuyOutcome("complete"), "already_owned");
  // A Buy no longer stops on custody (D1): it leaves nothing on the card.
  assert.equal(overrideFromBuyOutcome("custody_elsewhere"), "");
  assert.equal(overrideFromBuyOutcome("wallet_default"), "no_wallet");
  assert.equal(overrideFromBuyOutcome("insufficient_balance"), "");
  assert.equal(overrideFromOpenRefusal("no_access"), "no_access");
  assert.equal(overrideFromOpenRefusal("custody_elsewhere"), "custody_elsewhere");
  assert.equal(overrideFromOpenRefusal("no_holder"), "unavailable");
  assert.equal(overrideFromOpenRefusal("foreign"), "foreign");
  assert.equal(overrideFromOpenRefusal("access_confirming"), "");
});

// --- Step 2: the catalog row ---------------------------------------------

test("a catalog row keeps the gateway's claim, offers and cardAction, and no mint or access state", () => {
  const row = catalogItemFromAnswer(answerRow({ mintId: "f".repeat(64), accessState: "purchased" }));
  assert.equal(row.mintId, "");
  assert.equal("accessState" in row, false);
  assert.equal(row.catalogOnly, true);
  assert.equal(row.cardAction, "buy");
  assert.equal(row.chainNamespace, CHAIN);
  assert.equal(row.price, "0xf4240");
  assert.equal(row.quantity, "0x3");
  assert.equal(row.assetUri, `elastos://${CID}`);
  assert.deepEqual(row.offers, [{ seller: SELLER, price: "0xf4240", payToken: USDC, quantity: "0x3" }]);
  assert.deepEqual(marketItemClaim(row.item), {
    chain_namespace: CHAIN, network: "base", ledger: LEDGER, token_id: "0x2a", kid: `0x${"9".repeat(32)}`,
  });
  assert.equal(catalogItemFromAnswer(answerRow({ channelName: "  Studio One  " })).channelName, "Studio One");
  assert.equal(catalogItemFromAnswer(answerRow({ cardAction: "open" })).cardAction, "open");
  assert.equal(catalogItemFromAnswer(answerRow({ cardAction: "maybe" })).cardAction, "buy");
  assert.equal(catalogItemFromAnswer(answerRow({ ledger: "nope" })), null);
});

test("a claim, offer or asset the row cannot vouch for is dropped, never trusted", () => {
  const row = catalogItemFromAnswer(answerRow({
    item: { chain_namespace: CHAIN, network: "base", ledger: `0x${"00".repeat(20)}`, token_id: "0x2a" },
    assetUri: "https://evil.example/x",
    offers: [{ seller: "bad", price: "0x1", payToken: USDC, quantity: "0x1" }, { seller: SELLER, price: "12", payToken: USDC, quantity: "0x1" }],
  }));
  assert.equal(row.item, null, "a claim for another ledger is not this row's claim");
  assert.equal(row.chainNamespace, "");
  assert.equal(row.assetUri, "");
  assert.deepEqual(row.offers, []);
});

// --- Step 3: what a Buy click needs ---------------------------------------

test("Buy reads the listing only when the row has no offer, no operative, no asset, no claim, or unknown compatibility", () => {
  assert.equal(catalogNeedsListingRead(catalogItemFromAnswer(answerRow())), false);
  assert.equal(catalogNeedsListingRead(catalogItemFromAnswer(answerRow({ playbackCompatibility: "elastos_legacy" }))), false);
  assert.equal(catalogNeedsListingRead(catalogItemFromAnswer(answerRow({ playbackCompatibility: "unknown" }))), true);
  assert.equal(catalogNeedsListingRead(catalogItemFromAnswer(answerRow({ operative: "" }))), true);
  assert.equal(catalogNeedsListingRead(catalogItemFromAnswer(answerRow({ operative: "not-an-address" }))), true);
  assert.equal(catalogNeedsListingRead(catalogItemFromAnswer(answerRow({ offers: [] }))), true);
  assert.equal(catalogNeedsListingRead(catalogItemFromAnswer(answerRow({ assetUri: "" }))), true);
  assert.equal(catalogNeedsListingRead(catalogItemFromAnswer(answerRow({ item: undefined }))), true);
});

test("cardOverrides.syncSubject preserves first-subject click state, clears on switch/removal, and clears no_wallet on add", () => {
  const overrides = createCardOverrides();
  const item = { chainNamespace: CHAIN, ledger: LEDGER, tokenId: "0x1" };
  const otherChain = { chainNamespace: "eip155:1", ledger: LEDGER, tokenId: "0x1" };
  const chainless = { ledger: LEDGER, tokenId: "0x2" };
  overrides.set(item, "already_owned");
  overrides.set(otherChain, "already_owned");
  overrides.set(chainless, "already_owned");

  // First non-empty observation keeps pre-existing click overrides.
  assert.equal(overrides.syncSubject(CHAIN, "a".repeat(32)), false);
  assert.equal(overrides.get(item), "already_owned");
  assert.equal(overrides.get(otherChain), "already_owned");
  assert.equal(overrides.get(chainless), "already_owned");

  // Real account switch clears durable overrides on that chain and chain-less keys only.
  assert.equal(overrides.syncSubject(CHAIN, "b".repeat(32)), true);
  assert.equal(overrides.get(item), "");
  assert.equal(overrides.get(chainless), "");
  assert.equal(overrides.get(otherChain), "already_owned");

  // Wallet removal clears that chain's overrides as well.
  overrides.set(item, "already_owned");
  assert.equal(overrides.syncSubject(CHAIN, ""), true);
  assert.equal(overrides.get(item), "");
  assert.equal(overrides.get(otherChain), "already_owned");

  // Re-adding a wallet after explicit empty state clears no_wallet overrides only.
  overrides.set(item, "no_wallet");
  overrides.set(chainless, "no_wallet");
  assert.equal(overrides.syncSubject(CHAIN, "c".repeat(32)), false);
  assert.equal(overrides.get(item), "");
  assert.equal(overrides.get(chainless), "");
});

test("the offer sheet opens from the catalog row and buys exactly the row's claim", () => {
  const row = catalogItemFromAnswer(answerRow());
  const listing = offerListingFromCatalogRow(row, { title: "Field notes, vol. 1", coverCid: CID });
  assert.equal(listing.asset.uri, `elastos://${CID}`);
  assert.equal(listing.asset.title, "Field notes, vol. 1");
  assert.equal(listing.asset.coverCid, CID);
  assert.equal(listing.asset.readability, "unknown");
  assert.equal(listing.custodyRoute, "unknown");
  assert.equal(buyOpenWarning(listing), BUY_OPEN_UNKNOWN_WARNING);
  assert.equal(listing.accessState, "available");
  assert.equal(listing.item.operative, row.operative);
  assert.deepEqual(listing.offers, row.offers);
  assert.notEqual(listing.offers, row.offers, "the sheet may rewrite its offers; the row keeps its own");
  assert.equal("buyerBalances" in listing, false, "no balance is shown before Confirm");
  assert.equal(offerListingFromCatalogRow(catalogItemFromAnswer(answerRow({ offers: [] })), {}), null);
  assert.equal(offerListingFromCatalogRow(catalogItemFromAnswer(answerRow({ playbackCompatibility: "unknown" })), {}), null);
  {
    const compatListing = offerListingFromCatalogRow(catalogItemFromAnswer(answerRow({ playbackCompatibility: "elastos" })));
    assert.equal(compatListing.custodyRoute, "unknown", "elastos");
    assert.equal(buyOpenWarning(compatListing), BUY_OPEN_UNKNOWN_WARNING, "elastos");
  }
  for (const compatibility of ["elastos_legacy", "incompatible_lit", "incompatible"]) {
    const blockedListing = offerListingFromCatalogRow(catalogItemFromAnswer(answerRow({ playbackCompatibility: compatibility })));
    assert.equal("custodyRoute" in blockedListing, false, compatibility);
    assert.equal(buyOpenWarning(blockedListing), "", compatibility);
    assert.equal(
      blockedListing.asset.readability,
      compatibility === "elastos_legacy" ? "unverified" : "foreign",
      compatibility,
    );
  }
});

test("Confirm names an item the market cannot sell as its own refusal", () => {
  assert.deepEqual(parseBuyOfferAnswer({ code: "unbound" }), { kind: "unbound" });
  assert.deepEqual(parseBuyOfferAnswer({ code: "asset_mismatch" }), { kind: "asset_mismatch" });
});

// --- Step 2/4/5: the card's control ---------------------------------------

const KEY = `data-ledger="${LEDGER}" data-token="0x2a"`;

test("a card shows Buy or Open from the catalog alone, with no Checking… and no Try again", () => {
  const buy = catalogCardControl({ ledger: LEDGER, tokenId: "0x2a" }, { action: "buy" });
  assert.match(buy, new RegExp(`data-action="buy-listing" ${KEY}[^>]*>Buy<`));
  const open = catalogCardControl({ ledger: LEDGER, tokenId: "0x2a" }, { action: "open" });
  assert.match(open, new RegExp(`data-action="open-catalog-item" ${KEY}[^>]*>Open<`));
  for (const markup of [buy, open]) {
    assert.doesNotMatch(markup, /Checking…|Try again|data-access-key|data-finality-key|retry-access/);
  }
});

test("what a click learned decides the card next", () => {
  const card = (override, extra = {}) => catalogCardControl({ ledger: LEDGER, tokenId: "0x2a" }, { action: "buy", override, ...extra });
  assert.match(card("custody_elsewhere"), /data-action="connect-default-pool"[^>]*>Connect default hosting pool</);
  assert.match(card("unavailable"), /disabled[^>]*>Unavailable</);
  assert.match(card("foreign"), />Opens on ela\.city</);
  assert.match(card("no_wallet"), /data-action="open-wallet"[^>]*>Add a Wallet account</);
  assert.match(card("", { action: "open", downloading: true }), /disabled aria-busy="true"[^>]*>Opening…</);
  assert.match(card("", { busy: true }), /data-action="buy-listing"[^>]*aria-busy="true"/);
});

test("a free item shows Buy or Open from its cardAction, like every card", () => {
  const free = { ledger: LEDGER, tokenId: "0x2a", price: "0x0", quantity: "0x0" };
  const buy = catalogCardControl(free, { action: "buy" });
  assert.match(buy, new RegExp(`data-action="buy-listing" ${KEY}[^>]*>Buy<`));
  assert.doesNotMatch(buy, /channel-access|>Get</);
  assert.match(catalogCardControl(free, { action: "open" }), /data-action="open-catalog-item"[^>]*>Open</);
});

// --- Step 8: the More actions menu, by what this person holds -------------

const menuIds = (ctx) => catalogSecondaryActions(ctx).map((entry) => entry.action);

test("an owned item's menu offers Open, Download and List, in that order", () => {
  assert.deepEqual(menuIds({ action: "open", hasLocalCopy: false }), ["open-catalog-item", "download-catalog-copy", "list-catalog-item"]);
  assert.deepEqual(menuIds({ action: "buy", override: "already_owned", hasLocalCopy: false }),
    ["open-catalog-item", "download-catalog-copy", "list-catalog-item"]);
  const [open, download, list] = catalogSecondaryActions({ action: "open", hasLocalCopy: false });
  assert.deepEqual([open.label, download.label, list.label], ["Open", "Download", "List"]);
  assert.equal(Boolean(open.disabled || download.disabled || list.disabled), false);
});

test("Download is busy while it runs, and disabled once this Home holds a copy", () => {
  const busy = catalogSecondaryActions({ action: "open", hasLocalCopy: false, downloading: true });
  assert.equal(busy.find((entry) => entry.action === "download-catalog-copy").busy, true);
  const held = catalogSecondaryActions({ action: "open", hasLocalCopy: true })
    .find((entry) => entry.action === "download-catalog-copy");
  assert.equal(held.disabled, true);
  assert.equal(held.title, "Already in this Home");
});

test("an item this person does not own offers Buy only, and never Details", () => {
  assert.deepEqual(menuIds({ action: "buy", hasLocalCopy: false }), ["buy-listing"]);
  assert.deepEqual(menuIds({ action: "open", override: "no_access", hasLocalCopy: false }), ["buy-listing"]);
  assert.equal(catalogSecondaryActions({ action: "buy", hasLocalCopy: false })[0].label, "Buy");
  assert.equal(catalogSecondaryActions({ action: "buy", hasLocalCopy: false, buying: true })[0].busy, true);
  for (const ctx of [{ action: "open" }, { action: "open", hasLocalCopy: true }, { action: "buy" }]) {
    assert.equal(menuIds(ctx).includes("item-details"), false);
  }
});

test("a card a click found out of reach has no menu", () => {
  for (const override of ["custody_elsewhere", "unavailable", "foreign", "no_wallet", "not_for_sale"]) {
    assert.deepEqual(menuIds({ action: "open", override, hasLocalCopy: false }), [], override);
    assert.deepEqual(menuIds({ action: "buy", override, hasLocalCopy: false }), [], override);
  }
});

test("a disabled menu entry says why and carries no action", () => {
  const markup = cardMenuMarkup([
    { action: "download-catalog-copy", label: "Download", icon: "i-download", attrs: KEY, disabled: true, title: "Already in this Home" },
  ], { trigger: `data-catalog-key="${LEDGER}|0x2a"` });
  assert.match(markup, /role="menuitem" type="button" aria-disabled="true" title="Already in this Home">/);
  assert.doesNotMatch(markup, /data-action="download-catalog-copy"/);
  assert.doesNotMatch(markup, new RegExp(`menuitem[^>]*${KEY}`));
});

test("a catalog row preserves numeric opType on the row and its offer sheet listing", () => {
  const resell = catalogItemFromAnswer(answerRow({ opType: 2 }));
  assert.equal(resell.opType, 2);
  assert.equal(offerListingFromCatalogRow(resell).opType, 2);
  const once = catalogItemFromAnswer(answerRow({ opType: 1 }));
  assert.equal(once.opType, 1);
  assert.equal(offerListingFromCatalogRow(once).opType, 1);
  const unknown = catalogItemFromAnswer(answerRow({ opType: "sale" }));
  assert.equal(unknown.opType, 0);

  const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  assert.match(html, /id="search-input"[^>]*aria-label="Search Marketplace"/);
  const mjs = readFileSync(new URL("../marketplace.js", import.meta.url), "utf8");
  assert.match(mjs, /Math\.max\(state\.catalogTotal,\s*sorted\.length\)/);
  assert.match(mjs, /offerRightsSummary\(/);
  const mljs = readFileSync(new URL("./market-listing.js", import.meta.url), "utf8");
  assert.match(mljs, /You can resell your access\./);
  assert.match(mljs, /You can’t resell your access\./);
});

test("the menu is left out when a card has nothing to put in it", () => {
  assert.equal(cardMenuMarkup([], { trigger: 'data-catalog-key="k"' }), "");
  const markup = cardMenuMarkup([
    { action: "download-catalog-copy", label: "Download", icon: "i-download", attrs: KEY, busy: true },
  ], { trigger: `data-catalog-key="${LEDGER}|0x2a"` });
  assert.match(markup, new RegExp(`data-action="card-menu" data-catalog-key="${LEDGER}\\|0x2a"`));
  assert.match(markup, /aria-haspopup="menu" aria-expanded="false"/);
  assert.match(markup, /<ul class="menu-list" role="menu" hidden>/);
  assert.match(markup, new RegExp(`role="menuitem" type="button" data-action="download-catalog-copy" ${KEY} disabled aria-busy="true"`));
});

// --- Step 9b: Shops from the channel list alone ---------------------------


const CHANNEL = `0x${"5a".repeat(20)}`;
const money = (terms) => ({ value: `$${BigInt(terms.price) / 1000000n}`, unit: "" });

test("a channel keeps its state and plans, and never a creator address", () => {
  const shop = shopFromAnswer({
    address: CHANNEL, name: "Docs", itemsCount: 2, state: "subscribed", creator: SELLER,
    plans: [
      { planId: 1, label: "Month", price: "0x4c4b40", payToken: USDC, duration: { value: 1, unit: "month" } },
      { planId: 0, label: "Free week", price: "0x0", payToken: USDC },
      { planId: 2, label: "bad", price: "5", payToken: USDC },
      { planId: "3", label: "string id", price: "0x1", payToken: USDC },
      { planId: 256, label: "too big", price: "0x1", payToken: USDC },
      { planId: -1, label: "negative", price: "0x1", payToken: USDC },
      { planId: 1.5, label: "fraction", price: "0x1", payToken: USDC },
    ],
  });
  assert.equal(shop.state, "subscribed");
  assert.equal("creator" in shop, false);
  // The gateway sends a plan id as a number (a u8).
  assert.deepEqual(shop.plans, [
    { planId: 1, label: "Month", price: "0x4c4b40", payToken: USDC, duration: { value: 1, unit: "month" } },
    { planId: 0, label: "Free week", price: "0x0", payToken: USDC },
  ]);
  assert.equal(shopFromAnswer({ address: CHANNEL, state: "admin" }).state, "none");
});

test("a channel card says Yours, Subscribed, or offers native Subscribe when subscribable plans exist", () => {
  const plans = [
    { planId: 1, label: "Year", price: "0x2faf080", payToken: USDC },
    { planId: 2, label: "Month", price: "0x4c4b40", payToken: USDC },
  ];
  assert.equal(cheapestPlan(plans).planId, 2);
  assert.equal(cheapestPlan([]), null);
  assert.match(shopActionMarkup({ address: CHANNEL, state: "owned", plans }, money), /store-row-state">Yours</);
  assert.match(shopActionMarkup({ address: CHANNEL, state: "subscribed", plans }, money), /store-row-state">Subscribed</);
  const subscribe = shopActionMarkup({ address: CHANNEL, state: "none", plans }, money);
  assert.match(subscribe, new RegExp(`data-action="subscribe-channel" data-shop="${CHANNEL}"`));
  assert.match(subscribe, />Subscribe · \$5</);
  assert.doesNotMatch(subscribe, /disabled|Checking…|Access unknown|ela\.city/);
  assert.equal(shopActionMarkup({ address: CHANNEL, state: "none", plans: [] }, money), "");
  const monthly = [
    { planId: 1, label: "Month", price: "0x4c4b40", payToken: USDC, duration: { value: 1, unit: "month" } },
  ];
  assert.match(shopActionMarkup({ address: CHANNEL, state: "none", plans: monthly }, money), />Subscribe · \$5 \/ mo</);
});

test("Subscribe opens the channel's own page on ela.city", () => {
  assert.equal(elaCityChannelUrl(CHANNEL), `https://base.ela.city/channels/${CHANNEL}`);
  assert.equal(elaCityChannelUrl("javascript:alert(1)"), "");
});

test("isSubscribedShop accepts only shop.state === subscribed and never assumes ownership", () => {
  assert.equal(isSubscribedShop(shopFromAnswer({ address: CHANNEL, state: "subscribed" })), true);
  assert.equal(isSubscribedShop(shopFromAnswer({ address: CHANNEL, state: "owned" })), false);
  assert.equal(isSubscribedShop(shopFromAnswer({ address: CHANNEL, state: "none" })), false);
  assert.equal(isSubscribedShop(shopFromAnswer({ address: CHANNEL, state: "admin" })), false);
  assert.equal(isSubscribedShop(null), false);
});

test("Open and Download say why a copy could not be built", () => {
  assert.equal(downloadRefusalCopy({ answer: { code: "no_holder" } }), NO_REACHABLE_HOLDER_COPY);
  assert.equal(downloadRefusalCopy({ answer: { code: "foreign" } }), "This item opens on ela.city.");
});

test("Explore keeps an available seller's quantity, price and pay token together when the first offer sells out", () => {
  const other = { seller: "0x" + "8".repeat(40), quantity: "0x2", price: "0x3", payToken: "0x" + "c".repeat(40) };
  const sold = { ...answerRow().offers[0], quantity: "0x0" };
  const item = catalogItemFromAnswer(answerRow({ quantity: 0, offers: [sold, other] }));
  assert.deepEqual(item.offers, [other]);
  assert.equal(item.quantity, other.quantity);
  assert.equal(item.price, other.price);
  assert.equal(item.payToken, other.payToken);
  assert.equal(item.sellerAddress, other.seller);
  const empty = catalogItemFromAnswer(answerRow({ quantity: 0, offers: [sold] }));
  assert.equal(offerListingFromCatalogRow(empty), null);
});
