#!/usr/bin/env node

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { catalogCardControl } from "../capsules/marketplace/browser/src/market-card.js";
import { effectiveCardAction } from "../capsules/marketplace/browser/src/card-overrides.js";
import {
  catalogItemFromAnswer,
  offerListingFromCatalogRow,
} from "../capsules/marketplace/browser/src/catalog-item.js";
import {
  BUY_OPEN_UNKNOWN_WARNING,
  BUY_OPEN_UNRESOLVED_WARNING,
  buyOpenWarning,
  isMarketplaceOfferBuyBlocked,
  offerRightsSummary,
  offerSheetReadabilityCopy,
} from "../capsules/marketplace/browser/src/market-listing.js";

function assert(condition, message, details = undefined) {
  if (!condition) {
    throw new Error(`${message}${details ? `\n${JSON.stringify(details, null, 2)}` : ""}`);
  }
}

const html = readFileSync(resolve("capsules/marketplace/browser/index.html"), "utf8");
const js = readFileSync(resolve("capsules/marketplace/browser/marketplace.js"), "utf8");
// The protected-item listing contract lives in its own module so that the
// tests beside it can import it. This file pins the contract in that module
// and pins marketplace.js to importing it rather than keeping a second copy.
const listingJs = readFileSync(resolve("capsules/marketplace/browser/src/listing.js"), "utf8");
const listingTests = readFileSync(resolve("capsules/marketplace/browser/src/listing.test.mjs"), "utf8");
const css = readFileSync(resolve("capsules/marketplace/browser/marketplace.css"), "utf8");
const marketListingJs = readFileSync(resolve("capsules/marketplace/browser/src/market-listing.js"), "utf8");
const marketListingTests = readFileSync(resolve("capsules/marketplace/browser/src/market-listing.test.mjs"), "utf8");
// The control every Explore card offers lives in its own module, beside its
// render tests.
const cardJs = readFileSync(resolve("capsules/marketplace/browser/src/market-card.js"), "utf8");
const cardTests = readFileSync(resolve("capsules/marketplace/browser/src/market-card.test.mjs"), "utf8");
const marketFinalityJs = readFileSync(resolve("capsules/marketplace/browser/src/market-finality.js"), "utf8");
// Catalog-first Explore (#781): a card is decided by the catalog's
// `cardAction` plus what a click learned (the override map); every check runs
// on click, for that one item.
const cardOverridesJs = readFileSync(resolve("capsules/marketplace/browser/src/card-overrides.js"), "utf8");
const catalogFirstTests = readFileSync(resolve("capsules/marketplace/browser/src/catalog-first.test.mjs"), "utf8");
const catalogFirstPageTests = readFileSync(resolve("capsules/marketplace/browser/src/catalog-first-page.test.mjs"), "utf8");
const layoutSmoke = readFileSync(resolve("scripts/marketplace-product-layout-smoke.mjs"), "utf8");
const vendorScript = readFileSync(resolve("scripts/vendor-ui-tokens.sh"), "utf8");

// `cardActions`: the catalog branch returns before the mint-keyed secondary
// actions (Share, rebuild) are built.
const cardActionsBody = js.slice(js.indexOf("  function cardActions("), js.indexOf("  function cardSecondaryActions("));
const catalogReturn = [
  'if (listing.catalogOnly) {',
  'const soldOut = state === "soldout";',
  'return `${catalogCardMenu(listing, size, soldOut)}${catalogActionButton(listing, size, soldOut)}`;',
].join(" ");
const secondaryStart = cardActionsBody.indexOf("const secondary =");
const cardActionsCatalogFirst = secondaryStart > 0
  && cardActionsBody.slice(0, secondaryStart).replace(/\s+/g, " ").includes(catalogReturn);

const letterSpacingValues = [...css.matchAll(/letter-spacing:\s*([^;]+);/g)].map((match) => match[1].trim());

assert(
  html.includes("<title>Marketplace · ElastOS</title>")
    && html.includes('<script src="./elastos-theme.js"></script>')
    && html.includes('<link rel="stylesheet" href="./elastos-ui.css">')
    && html.includes('<div class="store-product-name">Marketplace</div>')
    && html.includes('data-destination="media"'),
  "Marketplace must expose the Apps and Media surfaces and load the canonical shared theme assets.",
);
assert(
  vendorScript.includes("marketplace/browser"),
  "Marketplace must participate in the canonical shared token vendoring list.",
);
assert(
  letterSpacingValues.length > 0 && letterSpacingValues.every((value) => value === "0"),
  "Marketplace UIUX must keep every letter-spacing declaration at 0.",
  { letterSpacingValues },
);
assert(
  js.includes('let homeToken = new URLSearchParams(window.location.hash.replace(/^#/, "")).get("home_token") || "";')
    && !js.includes('params.get("home_token")'),
  "Marketplace must read the Home token from the hash once, not from search params.",
);
assert(
  js.includes("function announceHomeChrome()")
    && js.includes('window.top.postMessage({ type: "home:app-ready", homeToken }, homeParentOrigin);')
    && js.includes("homeChromeReady = true;")
    && js.includes("syncHomeMenuManifest();"),
  "Marketplace must announce Home readiness before syncing the menu manifest.",
);
assert(
  js.includes('type: "home:menu-manifest"')
    && js.includes('title: "File"')
    && js.includes('title: "View"')
    && js.includes('{ label: "New Window", cmd: "__new-window" }')
    && js.includes('{ label: "Close Window", cmd: "__close-window" }')
    && js.includes('{ label: "Refresh", cmd: "refresh" }')
    && js.includes("lastHomeMenuManifestSignature"),
  "Marketplace must publish the accepted Home menu and deduplicate unchanged manifests.",
);
const homeCommands = js.slice(
  js.indexOf("  function handleTrustedHomeMessage("),
  js.indexOf("  function modelsQueryFromLocation("),
);
assert(
  homeCommands.includes('if (event.origin !== "null" || event.source !== window.parent) {')
    && homeCommands.includes('if (data?.type !== "elastos:menu-command" || typeof data.cmd !== "string") {')
    && homeCommands.includes('data?.type === "elastos.marketplace.navigate/v1"')
    && js.includes('target: "assistant"')
    && js.includes("function applyModelsLaunch")
    && !js.includes("window.location.origin")
    && !homeCommands.includes('event.source !== window.top')
    && js.includes('if (event.origin !== homeParentOrigin || event.source !== window.top) return;')
    && js.includes('result?.type !== "elastos.home.passkey-step-up.result/v1"')
    && js.includes('result.requestId !== requestId'),
  "Marketplace must accept inbound Home commands only from the opaque parent boundary.",
);
assert(
  js.includes('fetch("/api/capsules/catalog", { headers: { "x-elastos-home-token": homeToken } })')
    && js.includes('fetch("/api/capsules/interfaces", { headers: { "x-elastos-home-token": homeToken } })')
    && js.includes('postObjectProvider("list_runtime_custody", {})')
    && js.includes('`/api/provider/object/${operation}`')
    && js.includes('postObjectProvider("buy", { mint_id: mintId })')
    && !js.includes("/api/apps/marketplace/catalog")
    && js.includes('type: "home:open-target"')
    // The viewer follows the item. Marketplace used to name the player for
    // everything, which sent pictures and documents to a video surface.
    && js.includes("target: viewerForListing(listing),")
    && !js.includes('target: "elacity-player"'),
  "Marketplace must keep the canonical catalog/interface reads, typed media routes, and Home launch target path.",
);
assert(
  // The kind is Runtime's answer, carried in the row. Deciding it from the
  // MIME instead would be a second rule for a question the open path already
  // enforces, and a second rule can disagree.
  listingJs.includes("export function viewerForListing(listing) {")
    && listingJs.includes("listing?.contentKind === CONTENT_KIND_MEDIA")
    && listingJs.includes('? "elacity-player"')
    && listingJs.includes(': "elacity-reader"')
    && listingJs.includes('export const CONTENT_KIND_MEDIA = "media";')
    && listingJs.includes('export const CONTENT_KIND_OBJECT = "object";')
    && listingJs.includes('"content_kind",')
    && !/viewerForListing[\s\S]{0,200}startsWith\("video\//.test(listingJs)
    && listingTests.includes("an item opens in the viewer its own kind names")
    && listingTests.includes("the kind decides the viewer, and the MIME never overrides it")
    && listingTests.includes("an item whose kind cannot be read opens in the viewer that can say so"),
  "The viewer for a listed item must be chosen by the kind Runtime names, with tests covering both viewers, a disagreeing MIME, and the unreadable case.",
);
assert(
  listingJs.includes('export const RUNTIME_CUSTODY_LISTINGS_RESPONSE_SCHEMA_V1 = "elastos.library.runtime-custody-listings/v1";')
    && listingJs.includes('export const RUNTIME_CUSTODY_LISTING_SCHEMA_V1 = "elastos.library.runtime-custody-listing/v1";')
    && listingJs.includes('export const RUNTIME_CUSTODY_AVAILABILITY_SCHEMA_V1 = "elastos.library.runtime-custody-availability-summary/v1";')
    && listingJs.includes("export const MAX_RUNTIME_CUSTODY_LISTINGS = 128;")
    && listingJs.includes("export const MAX_RUNTIME_CUSTODY_PUBLIC_TEXT_BYTES = 256;")
    && listingJs.includes("const MAX_U32 = 0xffffffff;")
    && listingJs.includes("const UINT256_HEX = /^0x(?:0|[1-9a-f][0-9a-f]{0,63})$/;")
    && listingJs.includes("const ADDRESS_HEX = /^0x[0-9a-f]{40}$/;")
    && listingJs.includes("const SHA256_HEX = /^[0-9a-f]{64}$/;")
    && listingJs.includes("function boundedTimestamp(value) {")
    && listingJs.includes("Number.isSafeInteger(value)")
    && listingJs.includes('typeof value !== "string"')
    && listingJs.includes("new TextEncoder().encode(value).length > maxBytes")
    && listingJs.includes("observedReplicas < requiredReplicas")
    && listingJs.includes("export function uint256Decimal(value) {")
    && listingJs.includes("if (!UINT256_HEX.test(value)) {")
    && listingJs.includes("return BigInt(value).toString(10);")
    && !listingJs.includes("MAX_PUBLISHED_AT_LENGTH"),
  "The protected-item listing contract must keep its canonical Runtime values and validators.",
);
assert(
  // Every field Runtime's own summary emits is named here, including the
  // availability receipt digest whose absence once emptied the whole shelf.
  listingJs.includes('"receipt_digest",')
    && listingJs.includes("const AVAILABILITY_KEYS = [")
    && listingJs.includes("const LISTING_KEYS = [")
    && listingJs.includes("boundedText(value.codecs, MAX_RUNTIME_CUSTODY_PUBLIC_TEXT_BYTES)")
    && listingTests.includes("an object row Runtime publishes today is accepted, empty codecs and all")
    && listingTests.includes("the availability receipt digest is accepted and stays out of the rendered row"),
  "The listing parser must accept exactly what Runtime publishes for both media and object rows, with tests that say so.",
);
assert(
  // An owned copy can always be built again: the chain says whose it is, and
  // the file is made of material anyone can fetch. So a person who holds one
  // is offered that, whether the copy never arrived or they deleted it.
  js.includes('postObjectProvider("download_owned_copy", { mint_id: mintId })')
    && js.includes("async function downloadOwnedCopy(mintId) {")
    && js.includes('data-action="download-copy"')
    && js.includes("const pendingDownloads = new Set();")
    // The gate is that an item still on sale to this person offers no
    // rebuild. A catalog card returns its own controls (catalog menu and
    // main control) before the mint-keyed rebuild is considered, so the
    // rebuild answers only to a mint this Home holds, mine or owned.
    && cardActionsCatalogFirst
    && /const secondary = state === "mine" \|\| state === "owned"\n\s*\? cardSecondaryActions\(/.test(js)
    && /data-action="download-copy"/.test(js),
  "Marketplace must let a person rebuild a copy they own, and offer it only on copies they own.",
);
assert(
  // The other half of adding a listing: the person who listed it has the link
  // to pass on. Runtime has answered with it since listings existed and no
  // surface showed it, so reaching an item on another Home meant already
  // knowing its address.
  js.includes("function showShareListing(mintId) {")
    && js.includes('data-action="share-listing"')
    && js.includes('id="share-listing-uri"')
    // The link is selected for the person rather than written to their
    // clipboard: reading that authority from a capsule is a line this app's
    // own gate holds, a few assertions below.
    && js.includes("field?.select();")
    && js.includes("press the copy key")
    && js.includes('listing.accessState !== "creator"')
    && listingJs.includes('"listing_uri",')
    && listingJs.includes("listingUriFromInput(value.listing_uri)")
    && listingTests.includes("a link that is not a listing link"),
  "Marketplace must give the person who listed an item the link others add it by.",
);
assert(
  // A shared asset link reaches Runtime as a `token_uri` start. The app
  // checks the link's shape before asking anything, and `legacy_listing:
  // true` keeps reaching the old import path -- unchanged, and still with
  // the shape Runtime has always required of it.
  js.includes("async function readMarketListing(start, actionId) {")
    && js.includes("const normalizedUri = legacyListingUriFromLink(link);")
    && js.includes('postObjectProvider("import_runtime_custody", { listing_uri: normalizedUri }, actionId)')
    && js.includes("const start = marketListingStartFromInput(value);")
    && js.includes("function legacyListingUriFromLink(link) {")
    && listingJs.includes("export function marketListingStartFromInput(value) {")
    && listingJs.includes("export function marketListingLinkFromInput(value) {")
    && listingJs.includes("const MARKET_LINK_FOLDER_URI =")
    && js.includes("result.legacy")
    && html.includes('id="import-listing-uri"')
    && html.includes('id="import-listing"')
    && listingJs.includes("export function listingUriFromInput(value) {")
    && listingJs.includes("const LISTING_URI = /^elastos:\\/\\/[A-Za-z0-9]{16,128}$/;")
    && listingTests.includes("a listing link is accepted in the shapes Runtime publishes")
    && listingTests.includes("a listing link that is not one is refused before Runtime is asked"),
  "Marketplace must let a person add a listing another Home published, and check the link's shape before asking Runtime.",
);
assert(
  // Buy and read are separate workflows (shared-context.md D1): the offer
  // sheet reads a `ListingObject` and buys through `buy_offer`, never
  // through the mint-keyed `buy` op, and it never learns this Home's account
  // (D14) -- Explore's own Buy sends the chain's own key only.
  js.includes('from "./src/market-listing.js";')
    && js.includes("function openOfferSheet(listing, { returnFocus = null } = {}) {")
    && js.includes("function renderOfferSheetContent(listing, options = {}) {")
    && js.includes("async function buyOffer(listing, offer) {")
    && js.includes('postObjectProvider("buy_offer", body, actionId)')
    && js.includes("parseBuyOfferAnswer(")
    && js.includes("marketItemKey(listing.item)")
    && js.includes('data-action="buy-listing"')
    && js.includes("async function buyCatalogItem(ledger, tokenId")
    && js.includes("{ item: { ledger, token_id: tokenId } }")
    && js.includes("The seller changed the terms. Review and confirm.")
    && offerSheetReadabilityCopy("unverified") === "Not yet verified to open here"
    && offerSheetReadabilityCopy("foreign") === "Opens on ela.city",
  "Marketplace must buy a market listing -- from a link or from Explore -- through the offer sheet and buy_offer, never through a mint or an account.",
);
assert(
  // A bought item is labelled by what this Home holds: only a copy this
  // Home holds is "In your library"; a catalog item this person may open
  // without a copy here says "You have access" (#781: the card state comes
  // from the catalog, so "Purchased" from this Home's own records is gone).
  // A catalog card's More actions menu follows what this person holds: an
  // owned item offers Open, Download and List (List disabled until listing
  // from a card exists); an item they do not own offers Buy only.
  js.includes("function ownedLabel(listing) {\n    if (listing.catalogOnly && !localCopyFor(listing)) {\n      return \"You have access\";\n    }\n    return \"In your library\";")
    && cardJs.includes('{ action: "list-catalog-item", label: "List", icon: "i-plus", busy: buying },')
    && cardJs.includes('return [{ action: "buy-listing", label: "Buy", icon: "i-shop", busy: buying }];')
    && catalogFirstTests.includes("an owned item's menu offers Open, Download and List, in that order")
    && catalogFirstTests.includes("an item this person does not own offers Buy only, and never Details")
    && !js.includes('action === "item-details"')
    && !cardJs.includes('data-action="channel-access"')
    && js.includes("function itemPropertiesSection(listing) {")
    && !js.includes("Owned — preparing"),
  "Marketplace must label a bought item by what this Home holds and offer Open, Download and List, or Buy, in a catalog card's menu.",
);
assert(
  // What the offer sheet says is decided by typed answers, never by guesses:
  // the item this Home holds or listed is not offered again, a purchase
  // already under way holds every other seller's Buy, and the completion
  // toast promises only as much as adoption delivered. The layout smoke
  // drives each of these in a browser; this pins the pieces it relies on.
  js.includes("function offerSheetOwnershipCopy(accessState) {")
    && js.includes('const OFFER_IN_PROGRESS_COPY = "Another purchase of this item is in progress";')
    && js.includes('outcome.kind === "attempt_in_progress"')
    && js.includes("recordedOfferAttempts.set(currentKey, { offer: outcome.current });")
    && marketListingJs.includes("export function offerCompletionMessage(adoption) {")
    && marketListingJs.includes('"Bought. It opens on ela.city."')
    && marketListingJs.includes('"Bought. Use Download copy to add it to your Library here."')
    // Nothing adopts a pending purchase by itself, so no copy promises it.
    && !js.includes("It will appear in your Library once")
    && js.includes('class="offer-sheet-status" role="status"')
    && js.includes("restoreOfferSheetFocus(focusMark);")
    && js.includes("This offer is no longer available")
    && js.includes("showToast(`${OFFER_IN_PROGRESS_COPY}.`, false);")
    && layoutSmoke.includes("Reopening a sold-out listing must keep Continue without starting a purchase")
    && layoutSmoke.includes("The purchase confirmation must open with focus on Cancel, not on Buy")
    && marketListingJs.includes('const BUY_OFFER_OFFER_CODES = ["terms_changed", "attempt_in_progress"];')
    && marketListingTests.includes("attempt_in_progress carries the recorded offer, validated like one")
    && layoutSmoke.includes("attempt_in_progress must mark the recorded seller's row and hold every other row's Buy")
    && layoutSmoke.includes('"/api/apps/marketplace/listing"]'),
  "Marketplace's offer sheet must honour access_state, attempt_in_progress and adoption, and its browser smoke must drive them.",
);
assert(
  // R46: a purchase rests on the chain's terms alone, so a listing whose
  // readability is `unknown` and whose kid is null still sells, says nothing
  // about where it opens, names no kid, and its catalog row reads as "not
  // learned yet". R48: a Buy refused as unavailable says the market could
  // not be reached; "The purchase did not finish." stays for a real failure.
  marketListingJs.includes('export const MARKET_READABILITY_STATES = ["verified", "unverified", "foreign", "unknown"];')
    && marketListingJs.includes('const BUY_OFFER_UNAVAILABLE_MESSAGE = "Runtime custody purchase is unavailable";')
    && marketListingTests.includes("readability unknown (R46) parses, with a null kid, and keeps its offers to buy")
    && marketListingTests.includes("a buy_offer refused as unavailable is its own kind, not a failed purchase (R48)")
    && marketListingTests.includes("marketItemClaim leaves kid out when the listing's kid is null (R46)")
    && js.includes('const MARKET_UNREACHABLE_COPY = "The market couldn’t be reached. Try again.";')
    && js.includes('if (outcome.kind === "unavailable") {')
    && js.includes("showToast(MARKET_UNREACHABLE_COPY, true);")
    && js.includes('"The purchase did not finish."')
    // A click's listing read leaves Open on the card for an item this person
    // holds; only `foreign` says where it opens, so `unknown` says nothing.
    && cardOverridesJs.includes('return listing.asset?.readability === "foreign" ? "foreign" : "already_owned";')
    && js.includes("offerSheetReadabilityCopy(listing.asset.readability, compatibility)")
    && js.includes("isMarketplaceOfferBuyBlocked({ compatibility })")
    && offerSheetReadabilityCopy("unknown") === ""
    && offerSheetReadabilityCopy("verified") === ""
    && offerSheetReadabilityCopy("unverified") === "Not yet verified to open here"
    && offerSheetReadabilityCopy("foreign") === "Opens on ela.city"
    && !/Opens (?:on your Home|in ElastOS)/.test(offerRightsSummary({ compatibility: "unknown", readability: "unknown", opType: 1 }))
    && !/Opens (?:on your Home|in ElastOS)/.test(offerRightsSummary({ compatibility: "elastos_legacy", readability: "verified", opType: 1 }))
    && !/Opens (?:on your Home|in ElastOS)/.test(offerRightsSummary({ compatibility: "unknown", readability: "unverified", opType: 1 }))
    && isMarketplaceOfferBuyBlocked({ compatibility: "incompatible_lit" }) === true
    && isMarketplaceOfferBuyBlocked({ compatibility: "incompatible" }) === true
    && isMarketplaceOfferBuyBlocked({ compatibility: "elastos_legacy" }) === true
    && isMarketplaceOfferBuyBlocked({ compatibility: "elastos" }) === false
    && layoutSmoke.includes("An item of unknown readability must say nothing about where it opens and keep every Buy enabled")
    && layoutSmoke.includes("A Buy of an item whose kid is null must name no kid, and a Buy refused as unavailable must stay pressable"),
  "Marketplace must sell an item of unknown readability, name no null kid, and word an unreachable market apart from a failed purchase.",
);
assert(
  // R44: a purchase Runtime recorded keeps a Continue row on its recorded
  // terms even when its seller no longer lists the item. R45: a bought item
  // whose adoption is pending has a control that spends nothing -- Download
  // copy, which names the item and lets Runtime rerun adoption.
  js.includes("const offers = offersWithRecordedAttempt(listing.offers, inProgress?.recorded);")
    && marketListingJs.includes("export function offersWithRecordedAttempt(offers, recorded) {")
    && marketListingJs.includes("export function marketItemClaim(item) {")
    && marketListingTests.includes("a recorded attempt whose seller is no longer listed gets its own row, on the recorded terms")
    && js.includes("async function downloadMarketCopy(item, { open = false, actionId = newActionId() } = {}) {")
    && js.includes('postObjectProvider("download_owned_copy", { item: marketItemClaim(item) }, actionId)')
    && js.includes('data-action="download-market-copy"')
    && js.includes("item: marketItemClaim(listing.item),")
    && layoutSmoke.includes("A recorded purchase whose seller no longer lists the item must still offer Continue on its recorded terms")
    && layoutSmoke.includes("Download copy on a held sheet must name the item, pay nothing, and reload media and catalog")
    && layoutSmoke.includes("A refused Download copy must say what is missing and keep the sheet open")
    && marketListingJs.includes('export const DOWNLOAD_NO_ACCESS_COPY = "This account has no access to this item.";')
    && marketListingJs.includes('if (code === "no_access") {\n    return DOWNLOAD_NO_ACCESS_COPY;')
    && marketListingJs.includes('if (code === "access_confirming") {\n    return DOWNLOAD_CONFIRMING_COPY;')
    && marketListingTests.includes("a grant the chain has not finalized yet says the access is still being confirmed")
    && marketListingTests.includes("any other download refusal says the copy could not be downloaded, never that items could not load")
    && (js.match(/showToast\(downloadRefusalCopy\(error\), true\);/g) || []).length === 2
    && !js.includes('publicError(error.message, "That copy could not be downloaded.")')
    // #781: a card's state comes from the index; an item this person can
    // open with no copy here says so, offers Open, and its menu downloads.
    && layoutSmoke.includes("An item the index lets this person open, with no copy here, says You have access and offers Open -- never Buy, Purchased or Details")
    && layoutSmoke.includes("An owned card's menu offers Open, Download and List"),
  "Marketplace must keep a recorded purchase resumable, give a pending adoption a Download copy that never pays, word a refused download by its code, and its browser smoke must drive all three.",
);
assert(
  // The wallet asks for a signature, not for a decision, and it arrives after
  // the availability re-check. A person who has not seen the terms by then has
  // waited minutes to find out what they cost.
  js.includes("function showBuyConfirmation(mintId) {")
    && js.includes('if (action === "confirm-buy") {')
    && js.includes("Your wallet asks you to approve the payment.")
    && js.includes("uint256Decimal(listing.price)")
    && js.includes("uint256Decimal(listing.quantity)")
    && js.includes("Seller ${escapeHtml(abbreviateAddress(sellerAddr))}")
    && js.includes("money.title")
    && js.includes("showBuyConfirmation(target.dataset.mint)"),
  "Marketplace must show a purchase's terms, and what follows them, before it spends anything.",
);
assert(
  // A purchase lives in Runtime, not in the page that started it. Saying so is
  // its own field rather than another access_state value, because a new value
  // falls silently into a consumer's default while an unknown field is refused
  // loudly by the parser on the other side of this contract.
  listingJs.includes('"purchase_in_flight",')
    && listingJs.includes("purchaseInFlight: value.purchase_in_flight,")
    && js.includes('data-action="resume-buy"')
    && js.includes("listing.purchaseInFlight")
    && js.includes("A purchase of this is already under way.")
    && listingTests.includes("a purchase already under way survives the page that started it"),
  "Marketplace must show a purchase that is still under way after the page that started it has gone.",
);
assert(
  // A purchase is a sequence of waits. The app reads which one it is in from
  // typed data and keeps asking, instead of posting once and reporting a
  // sentence it filtered away.
  js.includes("buyOutcomeFromAnswer(error?.answer)")
    && js.includes("const BUY_POLL_MS = 4000;")
    && js.includes('outcome.kind === "declined"')
    && js.includes('target: "wallet"')
    && js.includes("function buyStateLabel(buyState) {")
    && js.includes("function buyStateNote(buyState) {")
    && js.includes("failure.answer = answer && typeof answer === \"object\" ? answer : {};")
    && !js.includes("const pendingMediaBuys = new Set();")
    && listingJs.includes("export function buyOutcomeFromAnswer(answer) {")
    && listingJs.includes('export const BUY_PROGRESS_SCHEMA_V1 = "elastos.protected-content.buy-progress/v1";')
    && listingTests.includes("a purchase waiting on the person is told apart from one waiting on the network")
    && listingTests.includes("a declined purchase stops, and asking again is the person's choice")
    && listingTests.includes("an answer that carries no progress is a failure, not a wait"),
  "Marketplace must drive a purchase from the typed stage Runtime reports, and stop when the person declined.",
);
assert(
  js.includes('} from "./src/listing.js";')
    && js.includes("uint256Decimal(listing.quantity)")
    && js.includes("uint256Decimal(listing.price)")
    && js.includes("`quantity ${uint256Decimal(listing.quantity)}`")
    // A price is searched as it is shown as well as in full. Both come from
    // `formatMoney`, which reads the uint256 through `uint256Decimal` and
    // scales it by moving digits -- no step of a price is a JavaScript
    // number, which is the rule this line exists to hold.
    && js.includes("const money = formatMoney(listing);")
    && js.includes("`price ${money.value} ${money.title}`")
    && js.includes("const full = uint256Decimal(listing.price);")
    && js.includes("function shiftDecimal(digits, decimals) {")
    && !js.includes("Number(listing.price)")
    && !js.includes("parseFloat")
    && js.includes('postObjectProvider("buy", { mint_id: mintId })')
    && js.includes("state.mediaRejected")
    && !js.includes("function parseRuntimeCustodyListing(")
    && !js.includes("function assertExactKeys("),
  "Marketplace must read the listing contract from its module, keep one copy of it, and say when a row was refused.",
);
assert(
  !js.includes("/api/viewers/")
    && !js.includes("publisher_principal_id")
    && !js.includes("window.open")
    && !js.includes("target=_blank"),
  "Marketplace must keep protected media actions on the typed Runtime path only.",
);
assert(
  js.includes("function isValidCapsuleIconVariant(capsuleName, entry)")
    && js.includes("CAPSULE_ICON_ROUTE")
    && js.includes('route.startsWith(`/apps/${capsuleName}/`)')
    && !js.includes("FIRST_PARTY_ICON_IDS")
    && !js.includes("OWN_ICON_CAPSULES")
    && !js.includes("resolveFirstPartyIconId")
    && !js.includes('id.includes("wallet")')
    && !js.includes('`/apps/${encodeURIComponent(name)}/icons/icon-128.png`'),
  "Marketplace must use only strict declared capsule icon routes and one generic fallback.",
);
assert(
  !html.includes("onerror=")
    && !js.includes("onerror=")
    && js.includes("function bindRasterIconFallbacks(root) {")
    && js.includes('image.addEventListener("error", () => {'),
  "Marketplace must bind raster icon fallback in JavaScript, not with inline event attributes.",
);
assert(
  js.includes('if (!app.iconRoute) {')
    && js.includes("app-icon-glyph")
    && js.includes("No executable actions declared")
    && !js.includes("Install pending")
    && !html.includes("install-modal"),
  "Marketplace must show a generic glyph fallback and must not offer fake install actions.",
);
assert(
  !js.includes("localStorage")
    && !js.includes("sessionStorage")
    && !js.includes("navigator.clipboard")
    && !js.includes("indexedDB")
    && !js.includes("carrier")
    && js.includes("\\b(schema|projection|provider|adapter|capability|affordance|runtime|runtime-owned|launch token|hostcall|request failed|failed to fetch|unauthorized|forbidden|[45]\\d\\d)\\b"),
  "Marketplace must keep browser authority local and redact internal Runtime errors.",
);

// An item Base has not finalized is told on click, never watched on a card
// (#781). The card's Buy and Open stay pressable; the click's listing read
// answers `pending_finality` with its estimate, the person reads why and how
// long it usually takes, and the next click asks again. No timer re-reads a
// card, so no card holds a disabled control or a finality key.
assert(
  js.includes('from "./src/market-finality.js";')
    && js.includes("const readyAt = pendingFinalityFromAnswer(data);")
    && js.includes("throw Object.assign(new Error(finalityCopy(readyAt, Date.now())), { code, readyAt });")
    && js.includes("function notePendingFinality(error) {\n    if (!error || error.code !== PENDING_FINALITY_CODE) {")
    && (js.match(/if \(!notePendingFinality\(error\)\) \{/g) || []).length >= 2
    && marketFinalityJs.includes('export const PENDING_FINALITY_CODE = "pending_finality";')
    && !/createFinalityWatch|finalityWatch|data-finality-key/.test(js + cardJs)
    && !/setInterval/.test(js)
    && catalogFirstPageTests.includes("no card reads the chain: the access watch, card reads and finality watch are gone"),
  "Marketplace must tell a click on an item Base has not finalized how long it usually takes, and never hold a card's Buy or Open on a watch.",
);

// A catalog card's main control is the catalog's `cardAction` -- Open when
// the index reports access, otherwise Buy -- unless a click on that card
// learned otherwise (the override map). No card reads the chain: the access
// watch, its read slots and its Checking…/Try again/View states are gone,
// and Buy and Open run their checks on click, each with its action id.
assert(
  !js.includes("market-access.js")
    && !/accessWatch|createReadSlots|data-access-key|retry-access|view-listing|Checking…/.test(js + cardJs)
    && js.includes("import {\n  cardIdentityKey,\n  createCardOverrides,\n  effectiveCardAction,")
    && js.includes("action: effectiveCardAction(listing, override),")
    && cardOverridesJs.includes("export function effectiveCardAction(row, override = \"\") {")
    && cardOverridesJs.includes('return row?.cardAction === "open" ? "open" : "buy";')
    && cardOverridesJs.includes("export function overrideFromBuyOutcome(kind) {")
    && cardOverridesJs.includes("export function overrideFromOpenRefusal(code) {")
    && cardJs.includes('data-action="open-catalog-item"')
    && cardJs.includes('data-action="buy-listing"')
    && js.includes("async function buyCatalogItem(ledger, tokenId")
    && js.includes("async function openCatalogItem(ledger, tokenId, actionId = newActionId()) {")
    && js.includes("await downloadMarketCopy(item, { open: true, actionId });")
    && js.includes('"x-elastos-action-id": actionId || newActionId(),')
    && catalogFirstTests.includes("a card shows Buy or Open from the catalog alone, with no Checking… and no Try again")
    && catalogFirstTests.includes("what a click learned decides the card next")
    && catalogFirstPageTests.includes("every listing read carries an action id")
    && catalogFirstPageTests.includes("Open uses this Home's own copy first, else downloads with the row's claim and opens it"),
  "Marketplace must decide each card from the catalog's cardAction and its own click results, and run every check on click.",
);

// Missing price or seller is not a card state: an unpriced row shows the
// catalog's own control, pressable, and the Buy workflow explains on click.
// Whatever a card shows is final, never a watched, disabled placeholder.
const unpricedRow = { ledger: "0x" + "ab".repeat(20), tokenId: "0x1", price: "" };
for (const action of ["buy", "open"]) {
  const controls = catalogCardControl(unpricedRow, { action });
  const buttons = controls.match(/<button\b[^>]*>/g) || [];
  assert(buttons.length === 1 && !buttons[0].includes(" disabled"), "An unpriced card keeps one pressable control.");
  assert(!/data-access-key|data-finality-key|Checking…/.test(controls), "An unpriced card is never watched.");
  assert(controls.includes(action === "buy" ? 'data-action="buy-listing"' : 'data-action="open-catalog-item"'),
    "An unpriced card shows the catalog's Buy or Open.");
}
for (const [override, control] of [["already_owned", 'data-action="open-catalog-item"'], ["no_access", 'data-action="buy-listing"']]) {
  const action = effectiveCardAction({ ...unpricedRow, cardAction: override === "no_access" ? "open" : "buy" }, override);
  assert(catalogCardControl(unpricedRow, { action, override }).includes(control),
    "A click that found the item owned leaves Open on the card, and one that found no access leaves Buy.");
}

// A click that found no reachable Home serving the item leaves a final
// Unavailable with nothing to press; a later Refresh may ask again.
const unavailableCard = catalogCardControl(unpricedRow, { action: "open", override: "unavailable" });
assert(
  cardJs.includes('case "unavailable":')
    && /disabled aria-disabled="true"[^>]*>Unavailable</.test(unavailableCard)
    && !unavailableCard.includes("data-action=")
    && cardOverridesJs.includes('case "no_holder":\n      return "unavailable";')
    && cardTests.includes("an Open that found no reachable holder is a disabled Unavailable"),
  "Marketplace cards must settle as Unavailable when a click found no reachable holder, with nothing to press.",
);

// An item whose pool this Home cannot reach refuses fresh/unraised purchases
// with `custody_elsewhere` before payment, and offers Connect default hosting pool.
assert(
  marketListingJs.includes('const TOP_OPTIONAL_KEYS = ["offers_truncated", "access_unknown", "custody_route", "delivery_mode", "playback_compatibility", "access_subject", "no_reachable_holder", "buyer_balances"];')
    && marketListingJs.includes('export const MARKET_CUSTODY_ROUTES = ["pool", "unresolved"];')
    && marketListingJs.includes("Connect the default hosting pool, then try again.")
    && cardJs.includes('data-action="connect-default-pool"')
    && js.includes('if (action === "connect-default-pool")')
    && js.includes('const elsewhere = listing.custodyRoute === "unresolved";')
    && js.includes("notes.push(CUSTODY_ELSEWHERE_COPY);")
    && js.includes("readOnly: Boolean(ownership) || checkAccess || (buyBlockedIncompatible && !inProgress),")
    && js.includes("const openWarning = buyOpenWarning(listing);")
    && marketListingJs.includes("export function buyOpenWarning(listing) {")
    && cardJs.includes('title="${escapeAttr(CUSTODY_ELSEWHERE_COPY)}">${CUSTODY_UNRESOLVED_LABEL}</span>')
    && cardJs.includes('case "custody_elsewhere":\n      // This Home cannot reach the item\'s pool')
    && cardOverridesJs.includes("export function overrideFromListing(listing) {")
    && js.includes("const override = overrideFromListing(listing);")
    && !cardOverridesJs.includes('case "custody_elsewhere":\n      return "custody_elsewhere";\n    case "wallet_default":')
    && marketListingJs.includes('if (adoption === "custody_elsewhere") {\n    return CUSTODY_ELSEWHERE_PURCHASE_COPY;')
    && js.includes('outcome.kind === "custody_elsewhere"')
    && js.includes('markListingCustodyUnresolved(listing);')
    && js.includes('showToast(buyRefusalCopy(error.answer) || publicError(error.message, "The purchase did not finish."), true);'),
  "Marketplace must offer a default pool connection when this Home cannot reach the item’s pool.",
);

// A download takes minutes. Its control says so -- disabled, "Downloading…",
// with a status line -- for as long as it runs, across closing and reopening
// the sheet, and it ends on "Saved to this Home." or the honest refusal.
assert(
  marketListingJs.includes("export function downloadControl(downloading) {")
    && marketListingTests.includes("a download in flight is a disabled Downloading… control with a status line")
    && js.includes("const downloadState = downloadControl(download && pendingMarketDownloads.has(catalogLedgerKey(listing.item)));")
    && js.includes("showToast(DOWNLOAD_SAVED_COPY, false);")
    && !js.includes("Downloaded. The copy is in your Library."),
  "Marketplace must show a download in progress until it finishes, wherever the item is shown.",
);

// Catalog-first Buy communicates unchecked hosting pool availability without
// reading `/listing` or blocking Buy, while incompatible rows omit it and
// explicit `unresolved` listings keep the stronger warning.
{
  const ledger = `0x${"ab".repeat(20)}`;
  const seller = `0x${"cd".repeat(20)}`;
  const usdc = `0x${"ef".repeat(20)}`;
  const cid = "bafybeigvnnulsmbnexrvyspkzpem6qjcgsbu4zjkefisghju6vuo7c7rs4";
  const makeRow = (playbackCompatibility) => catalogItemFromAnswer({
    ledger,
    tokenId: "0x2a",
    operative: `0x${"12".repeat(20)}`,
    displayName: "Field notes",
    contentCategory: "video",
    price: "1000000",
    payToken: usdc,
    quantity: 1,
    playbackCompatibility,
    item: { chain_namespace: "eip155:8453", network: "base", ledger, token_id: "0x2a" },
    assetUri: `elastos://${cid}`,
    offers: [{ seller, price: "0xf4240", payToken: usdc, quantity: "0x1" }],
    cardAction: "buy",
  });
  const buyableListing = offerListingFromCatalogRow(makeRow("elastos"));
  assert(
    buyableListing.custodyRoute === "unknown"
      && buyOpenWarning(buyableListing) === BUY_OPEN_UNKNOWN_WARNING,
    "Catalog-first buyable row must carry custodyRoute=unknown and show the unchecked availability warning.",
    buyableListing,
  );
  const blockedListing = offerListingFromCatalogRow(makeRow("incompatible_lit"));
  assert(
    !("custodyRoute" in blockedListing) && buyOpenWarning(blockedListing) === "",
    "Incompatible catalog-first row must omit custodyRoute and stay silent on hosting pool warning.",
    blockedListing,
  );
  assert(
    buyOpenWarning({ accessState: "available", asset: { readability: "verified" }, custodyRoute: "unresolved" })
      === BUY_OPEN_UNRESOLVED_WARNING,
    "Explicit unresolved listing must keep BUY_OPEN_UNRESOLVED_WARNING.",
  );
}

assert(
  html.includes('id="media-library-shortcut"')
    && html.includes('id="media-view-library"')
    && html.includes('id="media-subscriptions-shortcut"')
    && html.includes('id="media-view-subscriptions"')
    && js.includes("isSubscribedShop")
    && js.includes("function canLaunchHomeTarget()")
    && js.includes("function canOpenLibrary()")
    && js.includes("function openLibrary()")
    && js.includes("function openSubscriptions()")
    && js.includes("function renderShopsFilterBar()"),
  "Marketplace must expose Home-authorized My Library launch and real subscribed-channel filtering.",
);

console.log("marketplace-product-behavior-smoke: OK");
