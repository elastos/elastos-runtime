import { feeReplacementEffectFrom } from "./listing.js";

// The market listing contract, as Runtime publishes it, and the buy_offer
// answer contract, as Runtime answers it.
//
// This module is the consumer half of two written agreements: the
// `elastos.marketplace.listing/v1` object Runtime publishes for one market
// item, and the answers of the `buy_offer` object provider operation. The
// producer writes a fixture of each (`fixtures/`), and the fixture tests
// beside this file hold the two sides together.
//
// `parseMarketListing` follows the same discipline `listing.js` established
// for `parseRuntimeCustodyListing`: every field the producer may send is
// named here, and an unnamed field -- at the top level or inside `item`,
// `asset`, an offer, or `source` -- is refused rather than ignored, because a
// field this parser does not know about is a field it cannot have decided is
// safe. Unlike that parser, this one never throws: a market listing is shown
// item by item, one bad listing is one row the caller declines to render, so
// the return shape is `{ok, listing}` or `{ok: false, reason}`.
//
// `parseBuyOfferAnswer` reads the same wait/fail envelope `buyOutcomeFromAnswer`
// already reads (`buy_progress` carrying `schema`, `stage`, `resumable`,
// `awaits_person`, `connector_id`), plus the typed codes `buy_offer` adds:
// `terms_changed` and `attempt_in_progress` (each carrying `current`, an
// offer or null), `own_offer`, `already_owned`, `asset_mismatch`, and the
// unavailable refusal (R48: Runtime could not reach the market). `complete`
// is never a default: it is returned only for the exact
// `elastos.marketplace.buy-offer-complete/v1` envelope -- `schema`, the
// `item` bought, `asset_uri`, and `adoption` -- because a market purchase of
// a foreign item has no mint to report. Everything else -- `{}`, `null`, a
// non-object, an unrecognised `code`, `buy_progress` that fails its own
// shape check, the mint-based terminal shape of `buy` -- is `failed`. This
// matters because `{}` is exactly what `postObjectProvider` can hand this
// parser on a genuine failure (its body parse falls back to `{}`, and
// `providerFailure` coerces a non-object answer to `{}` too), so `{}`
// reaching here is not evidence of anything and must never be read as a
// purchase having gone through.
//
// uint256 values stay canonical lowercase hex strings exactly as Runtime
// sends them, never JavaScript numbers. Free text tied to
// `bounded_directory_text` (`api/gateway_marketplace_directory.rs`) --
// `asset.title/description/category/mime_type` -- is bounded the same way
// that function is: by Unicode scalar value count, not UTF-8 byte length.

export const MARKET_LISTING_SCHEMA_V1 = "elastos.marketplace.listing/v1";
export const MARKET_CARD_ACCESS_SCHEMA_V1 = "elastos.marketplace.card-access/v1";
export const BUY_OFFER_PROGRESS_SCHEMA_V1 = "elastos.protected-content.buy-progress/v1";
// `buy_offer`'s terminal success envelope: the item bought, the asset it
// names, and how far adoption got. Exported so
// a caller that wants to recognise this shape outside `parseBuyOfferAnswer`
// names the same schema rather than a copy of it.
export const BUY_OFFER_COMPLETE_SCHEMA_V1 = "elastos.marketplace.buy-offer-complete/v1";
// `custody_elsewhere`: this Home cannot reach the pool that keeps the item's
// keys, so no copy of it can be built or opened here until the pool is added
// in Custody.
export const BUY_OFFER_ADOPTION_STATES = ["adopted", "foreign", "pending", "custody_elsewhere"];
// `unknown` (R46): Runtime could not read the asset's metadata or its KID
// binding when it answered. A purchase rests on the chain's terms alone, so
// an unknown readability is advisory like the others and never a gate.
export const MARKET_READABILITY_STATES = ["verified", "unverified", "foreign", "unknown"];
export const MARKET_ACCESS_STATES = ["available", "purchased", "creator"];
export const MARKET_SOURCE_STARTS = ["token_uri", "kid", "item"];
export const MAX_MARKET_OFFERS = 32; // Runtime's PROTECTED_CONTENT_OFFERS_MAX

const MAX_TEXT_BYTES = 256;
// `bounded_directory_text`'s own cap, in Unicode scalar values
// (`api/gateway_marketplace_directory.rs` MARKET_DIRECTORY_MAX_TEXT_CHARS).
const MAX_DIRECTORY_TEXT_CHARS = 256;

// uint256 in hex: lowercase, no leading zero except the value zero itself.
const UINT256_HEX = /^0x(?:0|[1-9a-f][0-9a-f]{0,63})$/;
const ADDRESS_HEX = /^0x[0-9a-f]{40}$/;
// `0x` plus the 32 hex digits of a content id (protected_content_elacity_metadata.rs).
const KID_HEX = /^0x[0-9a-f]{32}$/;
const CONTENT_CID = /^(Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{45,95})$/;
// `elastos://` plus exactly the same CIDv0/CIDv1 shape `CONTENT_CID` accepts
// -- an asset's URI names a content-addressed folder, never an arbitrary
// alphanumeric string.
const ASSET_URI = /^elastos:\/\/(?:Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{45,95})$/;

const TOP_KEYS = ["schema", "item", "asset", "offers", "access_state", "source"];
const TOP_OPTIONAL_KEYS = ["offers_truncated", "access_unknown", "custody_route", "delivery_mode", "playback_compatibility", "access_subject", "no_reachable_holder", "buyer_balances"];
// Whether this Home can reach the pool that keeps the item's keys, stated
// only when Runtime proved it: `pool` -- its own, one it serves or one added
// in Custody; `unresolved` -- none it knows, so Buy, Open and Download wait.
export const MARKET_CUSTODY_ROUTES = ["pool", "unresolved"];
// How the item's custody committee authorized playback, stated only when
// verified from the item's signed pool mint share.
export const MARKET_DELIVERY_MODES = ["local_provider", "pool_served"];
// One canonical playback compatibility vocabulary shared with catalog and Runtime.
export const MARKET_PLAYBACK_COMPATIBILITIES = ["elastos", "elastos_legacy", "incompatible_lit", "incompatible", "unknown"];
// Runtime's opaque name for the account whose access the object reports:
// never the account itself, only a tag that changes when the account does.
const ACCESS_SUBJECT = /^[0-9a-f]{32}$/;
const ITEM_KEYS = ["chain_namespace", "network", "ledger", "token_id", "operative"];
const ITEM_OPTIONAL_KEYS = ["kid"];
const ASSET_KEYS = ["uri", "title", "description", "cover_cid", "category", "mime_type", "readability"];
const OFFER_KEYS = ["seller", "quantity", "price", "pay_token", "payment_processor"];
// What the buyer holds of one pay token the offers name; never the account.
const BUYER_BALANCE_KEYS = ["pay_token", "balance"];
const SOURCE_KEYS = ["start", "read_at_block"];
const BUY_OFFER_COMPLETE_KEYS = ["schema", "item", "asset_uri", "adoption"];

const BUY_OFFER_STAGES = [
  "allowance_approval",
  "purchase_approval",
  "external_wallet_result",
  "chain_settlement",
  "access_evidence",
  "declined",
  "expired",
];
// The typed answers that carry `current`: an offer, or `null`.
// `terms_changed`: the seller's fresh offer, `null` once it is gone.
// `attempt_in_progress`: the offer an earlier purchase of this item was
// recorded against, `null` when that purchase went through another path.
const BUY_OFFER_OFFER_CODES = ["terms_changed", "attempt_in_progress"];
// The typed refusals carrying nothing past their own name.
const BUY_OFFER_BARE_CODES = [
  "own_offer",
  "already_owned",
  "asset_mismatch",
  // The item is not one this market can sell (no binding on its chain).
  "unbound",
  "transaction_reverted",
  "allowance_reverted",
  "transaction_cannot_land",
  "insufficient_balance",
  "insufficient_allowance",
  "insufficient_gas",
  "unsupported_protection",
  "compatibility_unverified",
  "custody_elsewhere",
];
// R48: a `buy_offer` refused because Runtime could not reach the market or
// the chain. `provider_error_from` carries it under the generic
// `library_error` code with this stable sentence
// (`RUNTIME_CUSTODY_PURCHASE_UNAVAILABLE_MESSAGE`, protected_content_runtime.rs)
// and no typed field of its own, so this exact pair is what names it; a
// typed `unavailable` code, as the listing endpoint uses, names it too.
const BUY_OFFER_UNAVAILABLE_CODE = "library_error";
const BUY_OFFER_UNAVAILABLE_MESSAGE = "Runtime custody purchase is unavailable";
// STAB-24 (S5): a buy refused before any Wallet request because this Home
// has no usable Wallet account for the chain. Runtime says so as data, the
// field Creator already reads, under the generic `library_error` code.
export const WALLET_DEFAULT_UNUSABLE_SCHEMA_V1 = "elastos.protected-content.wallet-default-unusable/v1";

/**
 * Parse one `ListingObject`, exactly as Runtime published it.
 *
 * @returns {{ok: true, listing: object} | {ok: false, reason: string}}
 */
export function parseMarketListing(value) {
  const topError = keysError(value, TOP_KEYS, TOP_OPTIONAL_KEYS);
  if (topError) {
    return fail(topError);
  }
  if (value.schema !== MARKET_LISTING_SCHEMA_V1) {
    return fail("invalid market listing schema");
  }
  const item = parseMarketItem(value.item);
  if (!item.ok) {
    return item;
  }
  const asset = parseMarketAsset(value.asset);
  if (!asset.ok) {
    return asset;
  }
  if (!Array.isArray(value.offers) || value.offers.length > MAX_MARKET_OFFERS) {
    return fail("invalid market listing offers");
  }
  const offers = [];
  for (const rawOffer of value.offers) {
    const offer = parseMarketOffer(rawOffer);
    if (!offer.ok) {
      return offer;
    }
    offers.push(offer.offer);
  }
  if (!MARKET_ACCESS_STATES.includes(value.access_state)) {
    return fail("invalid market listing access state");
  }
  const source = parseMarketSource(value.source);
  if (!source.ok) {
    return source;
  }
  if ("offers_truncated" in value && value.offers_truncated !== true) {
    return fail("invalid market listing truncation flag");
  }
  if ("access_unknown" in value && value.access_unknown !== true) {
    return fail("invalid market listing access-unknown flag");
  }
  if ("custody_route" in value && !MARKET_CUSTODY_ROUTES.includes(value.custody_route)) {
    return fail("invalid market listing custody route");
  }
  if ("delivery_mode" in value && !MARKET_DELIVERY_MODES.includes(value.delivery_mode)) {
    return fail("invalid market listing delivery mode");
  }
  if ("playback_compatibility" in value && !MARKET_PLAYBACK_COMPATIBILITIES.includes(value.playback_compatibility)) {
    return fail("invalid market listing playback compatibility");
  }
  if ("access_subject" in value
    && (typeof value.access_subject !== "string" || !ACCESS_SUBJECT.test(value.access_subject))) {
    return fail("invalid market listing access subject");
  }
  if ("no_reachable_holder" in value && value.no_reachable_holder !== true) {
    return fail("invalid market listing holder flag");
  }
  const buyerBalances = parseBuyerBalances(value.buyer_balances);
  if (!buyerBalances.ok) {
    return buyerBalances;
  }

  const listing = {
    schema: value.schema,
    item: item.item,
    asset: asset.asset,
    offers,
    accessState: value.access_state,
    source: source.source,
  };
  if (value.offers_truncated === true) {
    listing.offersTruncated = true;
  }
  if (value.access_unknown === true) {
    listing.accessUnknown = true;
  }
  if (MARKET_CUSTODY_ROUTES.includes(value.custody_route)) {
    listing.custodyRoute = value.custody_route;
  }
  if (MARKET_DELIVERY_MODES.includes(value.delivery_mode)) {
    listing.deliveryMode = value.delivery_mode;
  }
  if (MARKET_PLAYBACK_COMPATIBILITIES.includes(value.playback_compatibility)) {
    listing.playbackCompatibility = value.playback_compatibility;
  }
  if (typeof value.access_subject === "string") {
    listing.accessSubject = value.access_subject;
  }
  if (value.no_reachable_holder === true) {
    listing.noReachableHolder = true;
  }
  if (buyerBalances.balances) {
    listing.buyerBalances = buyerBalances.balances;
  }
  return { ok: true, listing };
}

// `buyer_balances`, when stated: pay token (lowercase) -> uint256 hex.
function parseBuyerBalances(value) {
  if (value === undefined) {
    return { ok: true, balances: null };
  }
  if (!Array.isArray(value) || value.length > MAX_MARKET_OFFERS) {
    return fail("invalid market listing buyer balances");
  }
  const balances = {};
  for (const entry of value) {
    if (keysError(entry, BUYER_BALANCE_KEYS, [])
      || typeof entry.pay_token !== "string" || !ADDRESS_HEX.test(entry.pay_token)
      || typeof entry.balance !== "string" || !UINT256_HEX.test(entry.balance)
      || Object.hasOwn(balances, entry.pay_token)) {
      return fail("invalid market listing buyer balance");
    }
    balances[entry.pay_token] = entry.balance;
  }
  return { ok: true, balances };
}

/** A positive card answer carries no offer terms or purchase authority. */
export function parseMarketCardAccess(value) {
  const error = keysError(value,
    ["schema", "item", "asset", "access_state", "access_subject"], ["custody_route", "delivery_mode", "no_reachable_holder"]);
  if (error) return fail(error);
  if (value.schema !== MARKET_CARD_ACCESS_SCHEMA_V1
    || !["creator", "purchased"].includes(value.access_state)
    || typeof value.access_subject !== "string" || !ACCESS_SUBJECT.test(value.access_subject)
    || ("custody_route" in value && !MARKET_CUSTODY_ROUTES.includes(value.custody_route))
    || ("delivery_mode" in value && !MARKET_DELIVERY_MODES.includes(value.delivery_mode))
    || ("no_reachable_holder" in value && value.no_reachable_holder !== true)) {
    return fail("invalid market card access");
  }
  const item = parseMarketItem(value.item);
  if (!item.ok) return item;
  const asset = parseMarketAsset(value.asset);
  if (!asset.ok) return asset;
  const listing = {
    schema: value.schema,
    item: item.item,
    asset: asset.asset,
    accessState: value.access_state,
    accessSubject: value.access_subject,
    custodyRoute: value.custody_route,
  };
  if (MARKET_DELIVERY_MODES.includes(value.delivery_mode)) {
    listing.deliveryMode = value.delivery_mode;
  }
  if (MARKET_PLAYBACK_COMPATIBILITIES.includes(value.playback_compatibility)) {
    listing.playbackCompatibility = value.playback_compatibility;
  }
  if (value.no_reachable_holder === true) {
    listing.noReachableHolder = true;
  }
  return { ok: true, listing };
}

/**
 * The typed answer to `buy_offer`, read from either the success payload or
 * the failure `error.answer` `postObjectProvider` throws (see
 * `marketplace.js`'s `postObjectProvider` / `providerFailure`).
 *
 * @returns {{kind: "complete"|"wait"|"terms_changed"|"attempt_in_progress"|"own_offer"|"already_owned"|"asset_mismatch"|"transaction_reverted"|"allowance_reverted"|"transaction_cannot_land"|"insufficient_balance"|"insufficient_allowance"|"insufficient_gas"|"wallet_default"|"unavailable"|"failed", ...}}
 */
export function parseBuyOfferAnswer(value) {
  const answer = value && typeof value === "object" && !Array.isArray(value) ? value : {};
  const code = typeof answer.code === "string" ? answer.code : "";

  const walletDefault = walletDefaultRefusal(answer);
  if (walletDefault) {
    return { kind: "wallet_default", ...walletDefault };
  }
  if (BUY_OFFER_OFFER_CODES.includes(code)) {
    if (answer.current === null) {
      return { kind: code, current: null };
    }
    const current = parseMarketOffer(answer.current);
    // `current` is still an offer, validated like one. Terms this parser
    // cannot read are not terms it can show, and showing nothing trustworthy
    // as "the new terms" or "the purchase in progress" would be worse than
    // refusing the whole answer. A missing `current` is refused the same way.
    if (!current.ok) {
      return failedAnswer();
    }
    return { kind: code, current: current.offer };
  }
  if (BUY_OFFER_BARE_CODES.includes(code)) {
    return { kind: code };
  }

  const progress = buyProgressOutcome(answer.buy_progress);
  if (progress) {
    return progress;
  }

  if (
    code === "unavailable"
    || (code === BUY_OFFER_UNAVAILABLE_CODE && answer.message === BUY_OFFER_UNAVAILABLE_MESSAGE)
  ) {
    if (
      typeof answer.detail === "string"
      && /insufficient funds for gas/i.test(answer.detail)
    ) {
      return { kind: "insufficient_gas" };
    }
    return { kind: "unavailable" };
  }

  const complete = parseBuyOfferComplete(answer);
  if (complete) {
    return { kind: "complete", item: complete.item, assetUri: complete.assetUri, adoption: complete.adoption };
  }
  // Nothing positively recognised this answer as the terminal success
  // envelope. That covers `{}`, `null`, a non-object, an unrecognised
  // `code`, `buy_progress` that failed its own shape check, and the old
  // mint-based terminal shape -- none of which is evidence a purchase went
  // through.
  return failedAnswer();
}

/**
 * A Runtime payment's `buy_progress` (buy and Subscribe share it): `wait`
 * while it can resume, `failed` once it cannot, `null` for anything that is
 * not that schema.
 */
export function buyProgressOutcome(progress) {
  if (
    !progress
    || typeof progress !== "object"
    || progress.schema !== BUY_OFFER_PROGRESS_SCHEMA_V1
    || !BUY_OFFER_STAGES.includes(progress.stage)
    || typeof progress.resumable !== "boolean"
    || typeof progress.awaits_person !== "boolean"
  ) {
    return null;
  }
  const connectorId = typeof progress.connector_id === "string" ? progress.connector_id : "";
  if (progress.resumable) {
    return { kind: "wait", stage: progress.stage, awaitsPerson: progress.awaits_person, connectorId, ...feeReplacementEffectFrom(progress) };
  }
  return { kind: "failed", stage: progress.stage, awaitsPerson: false, connectorId };
}

// The typed `wallet_default` refusal, when `answer` carries one: its reason
// and the chain it is about. `null` otherwise -- never a guess.
export function walletDefaultRefusal(answer) {
  const refusal = answer.wallet_default;
  if (
    !refusal
    || typeof refusal !== "object"
    || refusal.schema !== WALLET_DEFAULT_UNUSABLE_SCHEMA_V1
    || typeof refusal.reason !== "string"
  ) {
    return null;
  }
  return {
    reason: refusal.reason,
    chainNamespace: typeof refusal.chain_namespace === "string" ? refusal.chain_namespace : "",
  };
}

// `buy_offer`'s terminal success answer: `schema`, the `item` bought,
// `asset_uri`, and `adoption`. Returns `{item, assetUri, adoption}` on a
// match, or `null` -- never throws, never guesses.
function parseBuyOfferComplete(answer) {
  const keyError = keysError(answer, BUY_OFFER_COMPLETE_KEYS, []);
  if (keyError || answer.schema !== BUY_OFFER_COMPLETE_SCHEMA_V1) {
    return null;
  }
  const item = buyOfferCompleteItem(answer.item);
  if (!item) {
    return null;
  }
  if (!ASSET_URI.test(String(answer.asset_uri ?? ""))) {
    return null;
  }
  if (!BUY_OFFER_ADOPTION_STATES.includes(answer.adoption)) {
    return null;
  }
  return { item, assetUri: answer.asset_uri, adoption: answer.adoption };
}

// The item a completed `buy_offer` names: a listing's item, read by the same
// `parseMarketItem`. Its `kid` may be null or absent (R46): a purchase rests
// on the chain's terms alone, and a paid purchase must never read as a
// failed one because Runtime could not learn the KID. Returns the parsed
// item or `null`.
function buyOfferCompleteItem(value) {
  const item = parseMarketItem(value);
  return item.ok ? item.item : null;
}

/** Stable per-item key for page state: `"<chain>|<ledger>|<token_id>"`. */
export function marketItemKey(item) {
  if (!item || typeof item !== "object") {
    return "||";
  }
  const chain = String(item.chainNamespace ?? item.chain_namespace ?? "");
  const ledger = String(item.ledger ?? "");
  const tokenId = String(item.tokenId ?? item.token_id ?? "");
  return `${chain}|${ledger}|${tokenId}`;
}

/**
 * The item as a request names it (Runtime's `RuntimeMarketBuyItemClaim`):
 * `buy_offer` and `download_owned_copy` both send exactly this. There is no
 * `operative`, because Runtime derives it, and `kid` appears only when the
 * listing bound one -- a null kid (R46) is left out, never sent as null.
 */
export function marketItemClaim(item) {
  const claim = {
    chain_namespace: item.chainNamespace,
    network: item.network,
    ledger: item.ledger,
    token_id: item.tokenId,
  };
  if (item.kid) {
    claim.kid = item.kid;
  }
  return claim;
}

/** What a download says when the chain grants this account no access. */
export const DOWNLOAD_NO_ACCESS_COPY = "This account has no access to this item.";
/** What a download says while the chain has not finalized the grant yet. */
export const DOWNLOAD_CONFIRMING_COPY = "Your access is still being confirmed on Base. Try again in a few minutes.";
/** What a finished download says. */
export const DOWNLOAD_SAVED_COPY = "Saved to this Home.";
/** What a download says while it runs: the grant, the content and the copy take a while. */
export const DOWNLOAD_PROGRESS_COPY = "Building your copy on this Home. This can take a few minutes.";

/**
 * The Download copy control for one item: while a download of it is in
 * flight -- started from this sheet, a card, or before the sheet was last
 * closed -- it is a disabled "Downloading…" with a status line.
 */
export function downloadControl(downloading) {
  return downloading
    ? { label: "Downloading…", busy: true, status: DOWNLOAD_PROGRESS_COPY }
    : { label: "Download copy", busy: false, status: "" };
}

/**
 * What an item whose pool this Home cannot reach says, wherever it is
 * offered: the person adds the pool in Custody, and the item then buys,
 * downloads and opens here. The wire code stays `custody_elsewhere`.
 */
export const CUSTODY_ELSEWHERE_COPY =
  "This item's hosting pool is not connected to this Home yet. Connect the default hosting pool, then try again.";
/** The card's short state for such an item; its title is the copy above. */
export const CUSTODY_UNRESOLVED_LABEL = "Pool not connected";
/** What a completed purchase of such an item says. */
export const CUSTODY_ELSEWHERE_PURCHASE_COPY =
  "Bought. This item's hosting pool is not connected to this Home yet. Connect the default hosting pool to open it.";
/** What a listing-package buy refused before payment, for the same reason, says. */
export const CUSTODY_ELSEWHERE_REFUSAL_COPY =
  "Nothing was paid. This item's hosting pool is not connected to this Home yet. Connect the default hosting pool, then try again.";

/** The Buy sheet's note when no pool this Home knows keeps the item. */
export const BUY_OPEN_UNRESOLVED_WARNING = "This item's hosting pool is not connected to this Home yet.";
/**
 * The Buy sheet's note for a catalog-first offer sheet opened without a
 * listing read: this Home has not checked hosting pool availability yet.
 */
export const BUY_OPEN_UNKNOWN_WARNING =
  "This item's hosting pool availability has not been checked yet. ElastOS will verify it before payment.";

/**
 * The Buy sheet's note for an item this person does not hold whose listing
 * says `custody_route: "unresolved"` or whose catalog-first sheet carries
 * `custodyRoute: "unknown"`, else "". It never blocks the Buy (D1) and reads
 * nothing: it uses the listing the sheet shows.
 */
export function buyOpenWarning(listing) {
  const held = listing.accessState === "purchased" || listing.accessState === "creator";
  if (
    held
    || listing.asset?.readability === "foreign"
    || isMarketplaceOfferBuyBlocked({ compatibility: listing.playbackCompatibility })
  ) {
    return "";
  }
  if (listing.custodyRoute === "unresolved") {
    return BUY_OPEN_UNRESOLVED_WARNING;
  }
  if (listing.custodyRoute === "unknown") {
    return BUY_OPEN_UNKNOWN_WARNING;
  }
  return "";
}

/**
 * What a completed `buy_offer` says, by how far adoption got: only an
 * adopted item is in this Home's Library yet. A pending one names Download
 * copy, the control that finishes it without paying again (R45); one whose
 * pool this Home cannot reach was bought, and opens once the pool is added.
 */
export function offerCompletionMessage(adoption) {
  if (adoption === "foreign") {
    return "Bought. It opens on ela.city.";
  }
  if (adoption === "pending") {
    return "Bought. Use Download copy to add it to your Library here.";
  }
  if (adoption === "custody_elsewhere") {
    return CUSTODY_ELSEWHERE_PURCHASE_COPY;
  }
  return "Bought. The item is in your Library.";
}

/** The card's control, and the sheet's words, when this Home has no Wallet account (D5). */
export const NO_WALLET_ACCOUNT_LABEL = "Add a Wallet account";

/** The chain's everyday name, for a sentence; the namespace itself when it has none. */
export function chainDisplayName(chainNamespace) {
  const names = { "eip155:8453": "Base", "eip155:84532": "Base Sepolia" };
  return Object.hasOwn(names, chainNamespace) ? names[chainNamespace] : chainNamespace;
}

/** What a buy refused for a missing Wallet account says (D5, STAB-24). */
export function noWalletAccountCopy(chainNamespace) {
  const chain = chainNamespace ? ` for ${chainDisplayName(chainNamespace)}` : "";
  return `Nothing was paid. Add a Wallet account${chain} in Wallet, then try again.`;
}

const BUY_OFFER_FAILURE_COPIES = {
  custody_elsewhere: CUSTODY_ELSEWHERE_REFUSAL_COPY,
  transaction_reverted: "The purchase transaction failed on chain (the last copy may have sold out). Nothing was bought, though the reverted transaction may have used a small network fee. Check availability before trying again.",
  allowance_reverted: "The token spending approval failed on chain. Choose Buy to try again.",
  transaction_cannot_land: "The earlier purchase transaction can no longer land because its wallet nonce was already used. Choose Buy to make a new request.",
  insufficient_gas: "Your wallet needs a little ETH for the network fee. Add a small amount, then press Buy again.",
  unsupported_protection: "Nothing was paid. This item uses a protection format ElastOS cannot play or open yet.",
  compatibility_unverified: "Nothing was paid. ElastOS could not verify this item's protection format yet. Try again later.",
};

/**
 * What a buy refused for funds says: the buyer's wallet holds less of the
 * pay token than the price (`insufficient_balance`), or the pay token's
 * approval to spend it is below the price (`insufficient_allowance`).
 * `symbol` names the pay token when this page knows it.
 */
export function fundsRefusalCopy(code, symbol) {
  if (code === "insufficient_balance") {
    const token = symbol || "funds";
    return `Your wallet doesn’t hold enough ${token} for this purchase. Add ${token}, then press Buy again.`;
  }
  if (code === "insufficient_allowance") {
    const token = symbol ? `${symbol} ` : "";
    return `The network refused this purchase because the ${token}spending approval is below the price.`;
  }
  return null;
}

/** Both buy paths use the typed refusal and, when known, the pay token's symbol. */
export function buyRefusalCopy(answer, symbol) {
  if (!answer || typeof answer !== "object") {
    return null;
  }
  if (answer.approval_closed?.schema === "elastos.protected-content.approval-closed/v1"
    && answer.approval_closed.reason === "handoff_expired"
    && typeof answer.message === "string") {
    return answer.message;
  }
  const walletDefault = walletDefaultRefusal(answer);
  if (walletDefault) {
    return noWalletAccountCopy(walletDefault.chainNamespace);
  }
  return Object.hasOwn(BUY_OFFER_FAILURE_COPIES, answer.code)
    ? BUY_OFFER_FAILURE_COPIES[answer.code]
    : fundsRefusalCopy(answer.code, symbol);
}

/**
 * What a card says of an item the chain grants this account when every Home
 * this one can reach refused its document (`no_reachable_holder`): it cannot
 * be opened from its hosting pool until a holder serves it again.
 */
export const NO_REACHABLE_HOLDER_COPY = "No encrypted copy is available from a reachable custody Home.";

/** What a download says of an item that opens only where it was protected. */
export const DOWNLOAD_FOREIGN_COPY = "This item opens on ela.city.";
/** What every other download refusal says. */
export const DOWNLOAD_UNAVAILABLE_COPY = "That copy could not be downloaded.";

/**
 * The sentence for a refused `download_owned_copy`, decided by the answer's
 * `code` and never by its message. Runtime's `no_access` and
 * `access_confirming` are the refusals a person can act on; everything else
 * -- a chain that could not answer, an item this Home cannot build -- is the
 * copy not being downloadable now.
 */
export function downloadRefusalCopy(failure) {
  const code = failure?.answer?.code;
  if (code === "no_access") {
    return DOWNLOAD_NO_ACCESS_COPY;
  }
  if (code === "access_confirming") {
    return DOWNLOAD_CONFIRMING_COPY;
  }
  if (code === "custody_elsewhere") {
    return CUSTODY_ELSEWHERE_COPY;
  }
  if (code === "no_holder") {
    return NO_REACHABLE_HOLDER_COPY;
  }
  if (code === "foreign") {
    return DOWNLOAD_FOREIGN_COPY;
  }
  return DOWNLOAD_UNAVAILABLE_COPY;
}

/**
 * The offer rows a sheet shows while Runtime holds a purchase recorded on
 * `recorded`'s terms (`attempt_in_progress` with a `current` offer). That
 * attempt can move on only when the person presses Continue on its exact
 * terms, so it keeps a row even after its seller's live offer is gone or
 * changed: the recorded offer replaces a row marked `_gone`, or is added
 * after the live rows when its seller has none. `recorded` null (Runtime
 * named no seller) adds nothing. The listing's own `offers` stay unchanged.
 */
export function offersWithRecordedAttempt(offers, recorded) {
  if (!recorded) {
    return offers;
  }
  const index = offers.findIndex((entry) => entry.seller === recorded.seller);
  if (index === -1) {
    return [...offers, recorded];
  }
  if (offers[index]._gone) {
    return offers.map((entry, at) => (at === index ? recorded : entry));
  }
  return offers;
}

function parseMarketItem(value) {
  const keyError = keysError(value, ITEM_KEYS, ITEM_OPTIONAL_KEYS);
  if (keyError) {
    return fail(keyError);
  }
  const chainNamespace = boundedText(value.chain_namespace, MAX_TEXT_BYTES);
  if (chainNamespace === null) {
    return fail("invalid market listing item chain namespace");
  }
  const network = boundedText(value.network, MAX_TEXT_BYTES);
  if (network === null) {
    return fail("invalid market listing item network");
  }
  if (!ADDRESS_HEX.test(String(value.ledger ?? ""))) {
    return fail("invalid market listing item ledger");
  }
  if (!UINT256_HEX.test(String(value.token_id ?? ""))) {
    return fail("invalid market listing item token id");
  }
  if (!ADDRESS_HEX.test(String(value.operative ?? ""))) {
    return fail("invalid market listing item operative");
  }
  const item = {
    chainNamespace,
    network,
    ledger: value.ledger,
    tokenId: value.token_id,
    operative: value.operative,
  };
  // `kid` may be absent, or null when Runtime could not learn it (R46).
  if (value.kid === null) {
    item.kid = null;
  } else if ("kid" in value) {
    if (!KID_HEX.test(String(value.kid ?? ""))) {
      return fail("invalid market listing item kid");
    }
    item.kid = value.kid;
  }
  return { ok: true, item };
}

function parseMarketAsset(value) {
  const keyError = keysError(value, ASSET_KEYS, []);
  if (keyError) {
    return fail(keyError);
  }
  if (!ASSET_URI.test(String(value.uri ?? ""))) {
    return fail("invalid market listing asset uri");
  }
  const title = boundedDirectoryText(value.title, MAX_DIRECTORY_TEXT_CHARS);
  if (title === null) {
    return fail("invalid market listing asset title");
  }
  const description = boundedDirectoryText(value.description, MAX_DIRECTORY_TEXT_CHARS);
  if (description === null) {
    return fail("invalid market listing asset description");
  }
  let coverCid = null;
  if (value.cover_cid !== null) {
    if (typeof value.cover_cid !== "string" || !CONTENT_CID.test(value.cover_cid)) {
      return fail("invalid market listing asset cover");
    }
    coverCid = value.cover_cid;
  }
  const category = boundedDirectoryText(value.category, MAX_DIRECTORY_TEXT_CHARS);
  if (category === null) {
    return fail("invalid market listing asset category");
  }
  const mimeType = boundedDirectoryText(value.mime_type, MAX_DIRECTORY_TEXT_CHARS);
  if (mimeType === null) {
    return fail("invalid market listing asset mime type");
  }
  if (!MARKET_READABILITY_STATES.includes(value.readability)) {
    return fail("invalid market listing asset readability");
  }
  return {
    ok: true,
    asset: {
      uri: value.uri,
      title,
      description,
      coverCid,
      category,
      mimeType,
      readability: value.readability,
    },
  };
}

function parseMarketOffer(value) {
  const keyError = keysError(value, OFFER_KEYS, []);
  if (keyError) {
    return fail(keyError);
  }
  if (!ADDRESS_HEX.test(String(value.seller ?? ""))) {
    return fail("invalid market listing offer seller");
  }
  if (!UINT256_HEX.test(String(value.quantity ?? ""))) {
    return fail("invalid market listing offer quantity");
  }
  if (!UINT256_HEX.test(String(value.price ?? ""))) {
    return fail("invalid market listing offer price");
  }
  if (!ADDRESS_HEX.test(String(value.pay_token ?? ""))) {
    return fail("invalid market listing offer pay token");
  }
  // Always present (R16): `null` for a native-token offer, which pays
  // through no processor, and a canonical address otherwise. A missing key
  // is refused by `keysError` above, like every other required field.
  if (
    value.payment_processor !== null
    && (typeof value.payment_processor !== "string" || !ADDRESS_HEX.test(value.payment_processor))
  ) {
    return fail("invalid market listing offer payment processor");
  }
  return {
    ok: true,
    offer: {
      seller: value.seller,
      quantity: value.quantity,
      price: value.price,
      payToken: value.pay_token,
      paymentProcessor: value.payment_processor,
    },
  };
}

function parseMarketSource(value) {
  const keyError = keysError(value, SOURCE_KEYS, []);
  if (keyError) {
    return fail(keyError);
  }
  if (!MARKET_SOURCE_STARTS.includes(value.start)) {
    return fail("invalid market listing source start");
  }
  if (!UINT256_HEX.test(String(value.read_at_block ?? ""))) {
    return fail("invalid market listing source block");
  }
  return { ok: true, source: { start: value.start, readAtBlock: value.read_at_block } };
}

function keysError(value, required, optional) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return "invalid market listing object";
  }
  const known = new Set([...required, ...optional]);
  for (const key of Object.keys(value)) {
    if (!known.has(key)) {
      return `invalid market listing field: ${key}`;
    }
  }
  for (const key of required) {
    if (!(key in value)) {
      return `invalid market listing field: ${key}`;
    }
  }
  return null;
}

function boundedText(value, maxBytes) {
  if (typeof value !== "string") {
    return null;
  }
  if (new TextEncoder().encode(value).length > maxBytes) {
    return null;
  }
  if (/[\x00-\x1f\x7f]/.test(value)) {
    return null;
  }
  return value;
}

// `bounded_directory_text` counts Unicode scalar values, not bytes -- a
// producer-side truncation rule this parser mirrors as a refusal instead,
// consistent with every other field here: a value outside the bound is
// declined, never silently cut down to fit.
function boundedDirectoryText(value, maxChars) {
  if (typeof value !== "string") {
    return null;
  }
  if (/[\x00-\x1f\x7f]/.test(value)) {
    return null;
  }
  if ([...value].length > maxChars) {
    return null;
  }
  return value;
}

function failedAnswer() {
  return { kind: "failed", stage: "", awaitsPerson: false, connectorId: "" };
}

/**
 * Advisory readability/compatibility line for the Marketplace offer sheet.
 * `verified` and `unknown` (R46) with unknown/compatible protection stay silent.
 */
export function offerSheetReadabilityCopy(readability, compatibility = "unknown") {
  if (compatibility === "incompatible_lit") {
    return "Protected with Lit — not playable in ElastOS";
  }
  if (compatibility === "incompatible") {
    return "Unsupported protection — not playable in ElastOS";
  }
  if (compatibility === "elastos_legacy") {
    return "Older ElastOS format — not eligible for new purchases in ElastOS";
  }
  if (readability === "unverified") {
    return "Not yet verified to open here";
  }
  if (readability === "foreign") {
    return "Opens on ela.city";
  }
  return "";
}

/**
 * Returns true when a fresh in-app purchase must be blocked because the
 * item's protection format cannot play in ElastOS.
 */
export function isMarketplaceOfferBuyBlocked({ compatibility } = {}) {
  return compatibility === "incompatible_lit"
    || compatibility === "incompatible"
    || compatibility === "elastos_legacy";
}

/**
 * Honest delivery and license copy for the Marketplace offer sheet.
 * Unknown, unverified, legacy, and incompatible items never promise
 * authorized ElastOS playback.
 */
export function offerRightsSummary({ compatibility, readability, opType, deliveryMode } = {}) {
  if (compatibility === "incompatible_lit") {
    return "Protected with Lit — not playable in ElastOS. Purchase and open on ela.city.";
  }
  if (compatibility === "incompatible") {
    return "Unsupported protection format — not playable in ElastOS.";
  }
  if (compatibility === "elastos_legacy") {
    return "Older ElastOS protection format — not eligible for new purchases in ElastOS. Existing owners keep access.";
  }
  if (readability === "foreign") {
    return "Opens on ela.city after purchase.";
  }
  if (readability === "unverified") {
    return "Protection metadata could not be verified — ElastOS playback is not guaranteed.";
  }
  const licenseSuffix = opType === 2
    ? " You can resell your access."
    : opType === 1
    ? " For personal use only. You can’t resell your access."
    : "";
  if (readability !== "verified") {
    return `We couldn’t verify whether this item opens here.${licenseSuffix}`;
  }
  const playbackDeliveryCopy = deliveryMode === "local_provider"
    ? "Opens on your Home."
    : deliveryMode === "pool_served"
    ? "Opens in ElastOS through the hosting pool."
    : "Opens in ElastOS.";
  return `${playbackDeliveryCopy}${licenseSuffix}`;
}

function fail(reason) {
  return { ok: false, reason };
}
