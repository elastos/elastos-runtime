// AUDIT-REPRO J2 (red, no fix): Explore cards on another Home.
//
// Drives the page's own functions, taken verbatim from marketplace.js (they
// live inside its closure), with the shapes Runtime really sends:
// `list_runtime_custody` (src/listing.js) and the catalog (`/items`, with
// the index's own `cardAction`).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  RUNTIME_CUSTODY_MINT_ID,
  parseRuntimeCustodyListings,
  uint256Decimal,
  viewerForListing,
} from "./listing.js";
import { cardIdentityKey, createCardOverrides, effectiveCardAction } from "./card-overrides.js";
import { catalogCardControl } from "./market-card.js";
import { catalogItemFromAnswer } from "./catalog-item.js";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const PAGE_JS = readFileSync(here("../marketplace.js"), "utf8");

function pageFunction(name) {
  const start = PAGE_JS.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `marketplace.js defines ${name}`);
  let depth = 0;
  for (let i = PAGE_JS.indexOf("{", start); i < PAGE_JS.length; i += 1) {
    if (PAGE_JS[i] === "{") depth += 1;
    if (PAGE_JS[i] === "}" && --depth === 0) return PAGE_JS.slice(start, i + 1);
  }
  throw new Error(`unbalanced ${name}`);
}

const escapeAttr = (value) => String(value).replace(/"/g, "&quot;");
const MINT = "9672d187".padEnd(64, "0");
const LEDGER = `0x${"ab".repeat(20)}`;
const TOKEN = "0xad527f81";

// The page's card functions over one shared state.
function cardPage({ mediaListings = [], catalog = [] } = {}) {
  const state = { mediaTab: "explore", catalogReady: catalog.length > 0, mediaListings, catalog };
  const names = ["state", "pendingMediaBuys", "escapeAttr", "cardIdentityKey", "catalogCardAction", "catalogActionButton"];
  const body = ["catalogShelf", "exploreSourceItems", "mediaActionButton"].map(pageFunction).join("\n");
  const api = new Function(...names, `${body}\nreturn { exploreSourceItems, mediaActionButton };`)(
    state, new Map(), escapeAttr, cardIdentityKey, effectiveCardAction,
    (listing) => `<button data-action="catalog" data-ledger="${listing.ledger}">catalog</button>`,
  );
  return { api, state };
}

const catalogActionButton = new Function("cardOverrides", "effectiveCardAction", "catalogCardControl",
  "pendingMarketDownloads", "catalogListingLoading",
  `${pageFunction("catalogLedgerKey")}\n${pageFunction("catalogActionButton")}\nreturn catalogActionButton;`,
)(createCardOverrides(), effectiveCardAction, catalogCardControl, new Set(), new Set());

test("a sold-out mint checks current offers or continues an active purchase", () => {
  const pending = new Map();
  const functions = ["isChannelAccess", "isSoldOut", "cardStateName", "cardActions", "purchaseUnderWay", "mediaActionButton"].map(pageFunction).join("\n");
  const actions = new Function("pendingMediaBuys", "uint256Decimal", "escapeAttr", "catalogActionButton",
    `${functions}\nreturn (listing) => cardActions(listing, cardStateName(listing));`,
  )(pending, uint256Decimal, escapeAttr, catalogActionButton);
  const row = { mintId: MINT, ledger: LEDGER, tokenId: TOKEN, accessState: "available", quantity: "0x0", price: "0x1" };
  assert.match(actions(row), new RegExp(`data-action="view-offers" data-ledger="${LEDGER}" data-token="${TOKEN}"[^>]*>Details<`));
  const resumed = { ...row, purchaseInFlight: true };
  assert.match(actions(resumed), /data-action="resume-buy"[^>]*>Continue</);
  pending.set(MINT, { kind: "waiting", paused: true, stage: "external_wallet_result" });
  assert.match(actions(row), /data-action="resume-buy"[^>]*>Check status</);
  pending.set(MINT, { kind: "waiting", awaitsPerson: true });
  assert.match(actions(row), /data-action="open-wallet"/);
  pending.set(MINT, { kind: "waiting", feeReplacementEffectId: "effect" });
  assert.match(actions(row), /data-action="replace-buy-hash"/);
  pending.set(MINT, { kind: "declined" });
  assert.match(actions(resumed), /data-action="view-offers"/, "a decline supersedes the earlier in-flight flag");
  assert.doesNotMatch(actions(resumed), /data-action="(buy-media|resume-buy)"/);
  assert.match(actions({ ...row, quantity: "0x1" }), /data-action="buy-media"[^>]*>Buy again</);
});

// J2-F1. A channel-granted (or market-bought) item: the index answers
// `access` for this account, the gateway sends `cardAction: "open"`, and the
// card is Open -- which builds the copy and opens it, or opens this Home's
// own copy (catalog-first-page.test.mjs drives that click).
test("audit_j2_f1 a catalog item the index grants this account is an Open card", () => {
  const row = catalogItemFromAnswer({
    ledger: LEDGER,
    tokenId: TOKEN,
    cardAction: "open",
    displayName: "1717998-uhd_3840_2160_25fps",
    contentCategory: "video",
    price: "0",
  });
  const page = cardPage({ catalog: [row] });
  const shown = page.api.exploreSourceItems();
  assert.equal(shown.length, 1);
  assert.equal(shown[0].catalogOnly, true);
  assert.match(page.api.mediaActionButton(shown[0]), /data-action="catalog"/);
  assert.match(catalogActionButton(shown[0], ""), /data-action="open-catalog-item"[^>]*>Open</);
});

// J2-F3. A listing added by "Add listing" / a Share link (Imported origin) on a
// Home whose account a channel grants the item: Runtime's shelf row is
// `access_state: "available"` (no purchase record; the chain is not asked,
// protected_content_runtime.rs:13399-13402) and names no ledger, so the page
// has nothing to key the chain's access watch on, and the card says Buy.
test("audit_j2_f3 a local card for an item the chain grants this account does not offer Buy", () => {
  const shelf = parseRuntimeCustodyListings({
    schema: "elastos.library.runtime-custody-listings/v1",
    truncated: false,
    listings: [{
      schema: "elastos.library.runtime-custody-listing/v1",
      mint_id: MINT,
      display_name: "1717998-uhd_3840_2160_25fps",
      content_kind: "media",
      listing_uri: "elastos://bafybeigvnnulsmbnexrvyspkzpem6qjcgsbu4zjkefisghju6vuo7c7rs4",
      metadata_cid: "QmX1KSGkt3fLX5GsuN7wVWrCj55PSnfbk4JJ2BTY2QRJ7F",
      mime_type: "video/mp4",
      codecs: "avc1.640028",
      quantity: "0x3e8",
      price: "0xf4240",
      pay_token: "0x0000000000000000000000000000000000000000",
      seller_address: "0xab5028bdbb0826ad6f1885478e421db677b0001a",
      // What the producer sends since STAB-27 (WP-D `runtime_custody_listing_summary`).
      chain_namespace: "eip155:8453",
      ledger: LEDGER,
      token_id: TOKEN,
      published_at: 1789656297,
      purchase_in_flight: false,
      availability: {
        schema: "elastos.library.runtime-custody-availability-summary/v1",
        status: "last_verified_receipt",
        checked_at: 1789656121,
        required_replicas: 3,
        observed_replicas: 3,
        receipt_digest: "357bc17ce614dda83ef2542c01f574c4db5571fe648e2e60eb9977c8b5f0c8ef",
        recheck_before_buy: true,
        recheck_before_open: true,
      },
      access_state: "available",
    }],
  });
  const local = shelf.listings[0];
  const granted = catalogItemFromAnswer({
    ledger: LEDGER,
    tokenId: TOKEN,
    cardAction: "open",
    item: { chain_namespace: "eip155:8453", network: "base", ledger: LEDGER, token_id: TOKEN },
  });
  const page = cardPage({ mediaListings: [local], catalog: [granted] });
  const shown = page.api.exploreSourceItems();
  assert.equal(shown.length, 1, "the catalog row and the local listing are one card");
  const button = page.api.mediaActionButton(shown[0]);
  assert.ok(local.ledger, `the shelf row must name its ledger so the catalog row can answer for it; button: ${button}`);
  assert.doesNotMatch(button, />Buy</, "a channel subscriber is offered Buy");
  assert.match(button, new RegExp(`data-action="open-media" data-mint="${MINT}"`));
});

// J2-F5. A card a click left on Unavailable (no reachable holder) or Pool
// not connected must not stay so for the page's life: Refresh lets the next
// click ask again. A completed purchase stays Open until the index agrees.
test("audit_j2_f5 Refresh forgets what clicks learned about reach, and keeps purchases", async () => {
  const overrides = createCardOverrides();
  const item = { chainNamespace: "eip155:8453", ledger: LEDGER, tokenId: TOKEN };
  const bought = { ...item, tokenId: "0x1" };
  overrides.set(item, "unavailable");
  overrides.set(bought, "already_owned");
  const state = { mediaRefreshing: false, mediaTab: "explore", catalogLoaded: true, shopsLoaded: true };
  const listingMetadata = new Map([["available", { title: "A film" }], ["unavailable", null]]);
  const refresh = new Function(
    "state", "loadMediaData", "loadCatalogItems", "loadPayTokens", "loadDefaultPoolStatus", "loadShopsData", "render", "showToast",
    "refreshSummary", "cardOverrides",
    `async ${pageFunction("refreshMediaSurface")}\nreturn refreshMediaSurface;`,
  )(state, async () => {}, async () => {}, async () => {}, async () => {}, async () => {}, () => {}, () => {}, () => "", overrides);
  await refresh(null);
  assert.equal(overrides.get(item), "", "an explicit Refresh lets the next click ask again");
  assert.equal(overrides.get(bought), "already_owned");
});

test("Explore uses current seller stock without changing the imported package or losing access and Continue", async () => {
  const item = { chainNamespace: "eip155:8453", ledger: LEDGER, tokenId: TOKEN };
  const local = { ...item, mintId: MINT, accessState: "available", sellerAddress: "0x" + "a".repeat(40),
    payToken: "0x" + "b".repeat(40), price: "0x9", quantity: "0x3" };
  const catalog = { ...item, catalogOnly: true, cardAction: "buy", sellerAddress: local.sellerAddress,
    payToken: local.payToken, quantity: "0x0", price: "0x9", offers: [] };
  const state = { mediaTab: "explore", catalogReady: true, mediaListings: [local], catalog: [catalog] };
  const pending = new Map();
  const functions = ["catalogShelf", "exploreSourceItems", "isChannelAccess", "isSoldOut", "cardStateName", "cardActions",
    "mediaActionButton", "purchaseUnderWay", "currentBuyListing", "showBuyConfirmation"].map(pageFunction).join("\n");
  const overrides = createCardOverrides();
  const api = new Function("state", "cardIdentityKey", "uint256Decimal", "pendingMediaBuys", "escapeAttr", "catalogCardAction",
    "catalogActionButton", "RUNTIME_CUSTODY_MINT_ID",
    `${functions}
    async ${pageFunction("buyMedia")}
    const payments = [], messages = [];
    const postObjectProvider = async (op) => payments.push(op), showToast = (msg) => messages.push(msg);
    const setBuyState = () => {}, render = () => {}, BUY_POLL_BUDGET_MS = 0;
    let detailPreviousFocus, detailReturnTarget;
    const document = {}, icons = {}, captureDetailReturnTarget = () => null, bindAppActions = () => {};
    const els = { detailContent: { querySelector: () => null }, detailModal: { classList: { add() {} } } };
    const formatMoney = () => ({ title: "9 USDC" }), abbreviateAddress = String, escapeHtml = String;
    const mediaSubtitle = () => "", availabilitySummary = () => "";
    return {
      buyMedia, payments, messages,
      item: () => exploreSourceItems()[0],
      actions: row => cardActions(row, cardStateName(row)),
      confirmation(mintId) {
        els.detailContent.innerHTML = "";
        showBuyConfirmation(mintId);
        return els.detailContent.innerHTML;
      },
    };`
  )(state, cardIdentityKey, uint256Decimal, pending, String, (row) => effectiveCardAction(row, overrides.get(row)),
    catalogActionButton, RUNTIME_CUSTODY_MINT_ID);
  assert.equal(api.item().quantity, "0x0");
  assert.match(api.actions(api.item()), /data-action="view-offers"/);
  assert.equal(api.confirmation(MINT), "");
  catalog.cardAction = "open";
  assert.match(api.actions(api.item()), /data-action="open-media"/);
  catalog.cardAction = "buy";
  overrides.set(item, "already_owned");
  assert.match(api.actions(api.item()), /data-action="open-media"/);
  overrides.clear(item);
  local.purchaseInFlight = true;
  assert.match(api.actions(api.item()), /data-action="resume-buy"/);
  local.purchaseInFlight = false;
  catalog.quantity = "0x1";
  assert.equal(api.item().quantity, "0x1");
  assert.match(api.actions(api.item()), /data-action="buy-media"/);
  assert.match(api.confirmation(MINT), /1 still listed/);
  catalog.price = "0xa";
  await api.buyMedia(MINT);
  assert.deepEqual(api.payments, [], "Confirm on the open sheet cannot buy on changed terms");
  assert.match(api.messages.at(-1), /listing changed/i);
  assert.equal(api.confirmation(MINT), "", "a new price needs a new offer");
  catalog.price = local.price;
  catalog.sellerAddress = "0x" + "e".repeat(40);
  assert.equal(api.item().catalogOnly, true, "another seller's terms belong on the offer sheet");
  assert.equal(api.confirmation(MINT), "");
  pending.set(MINT, { kind: "waiting", paused: true });
  assert.match(api.actions(api.item()), /data-action="resume-buy"/);
  pending.clear();
  catalog.offers = [{ seller: local.sellerAddress, quantity: "0x2", price: local.price, payToken: local.payToken }];
  assert.equal(api.item().quantity, "0x2");
  assert.match(api.confirmation(MINT), /2 still listed/);
  assert.equal(api.item().mintId, MINT);
  assert.equal(local.quantity, "0x3");
  local.accessState = "creator";
  assert.equal(api.item().accessState, "creator");
  state.mediaTab = "mine";
  assert.equal(api.item(), local);
});

test("Explore shows the creator's own active seller terms and keeps original counts when a seller is missing", () => {
  const item = { chainNamespace: "eip155:8453", ledger: LEDGER, tokenId: TOKEN };
  const creator = { ...item, mintId: MINT, accessState: "creator", sellerAddress: "0x" + "a".repeat(40),
    payToken: "0x" + "b".repeat(40), price: "0x9", quantity: "0x3" };
  const mine = { seller: creator.sellerAddress, quantity: "0x1", price: "0xa", payToken: "0x" + "c".repeat(40) };
  const other = { ...mine, seller: "0x" + "e".repeat(40), quantity: "0x7", price: "0x4" };
  const row = { ...item, catalogOnly: true, cardAction: "open", sellerAddress: other.seller,
    payToken: other.payToken, quantity: other.quantity, price: other.price, offers: [other, mine] };
  const page = cardPage({ mediaListings: [creator], catalog: [row] });
  const current = () => page.api.exploreSourceItems()[0];
  const terms = ({ quantity, price, payToken, sellerAddress }) => [quantity, price, payToken, sellerAddress];
  assert.deepEqual(terms(current()), [mine.quantity, mine.price, mine.payToken, mine.seller]);
  assert.equal(current().catalogStock, true);
  assert.equal(current().accessState, "creator");
  row.offers = [other];
  assert.deepEqual(terms(current()), terms(creator));
  assert.equal(current().catalogStock, false);
  page.state.mediaTab = "mine";
  assert.equal(current(), creator);
});
