// One Explore catalog row, as the page renders and buys it.
//
// The gateway reads the market index once per page and sends every item with
// its buy claim, its live offers and `cardAction` ("buy" or "open"), which it
// takes from the index's own `access` answer. This module keeps the page's
// own shape so a field it has never seen cannot reach a card, and turns a row
// into the offer sheet a Buy click opens -- without a chain read.

const ADDRESS_HEX = /^0x[0-9a-f]{40}$/;
const TOKEN_ID_HEX = /^0x[0-9a-f]{1,64}$/;
const UINT256_HEX = /^0x(?:0|[1-9a-f][0-9a-f]{0,63})$/;
const KID_HEX = /^0x[0-9a-f]{32}$/;
const CHAIN_NAMESPACE = /^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$/;
const CONTENT_CID = /^(Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{45,95})$/;
const ASSET_URI = /^elastos:\/\/(?:Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{45,95})$/;
// Runtime's PROTECTED_CONTENT_OFFERS_MAX, as `market-listing.js` reads it.
const MAX_OFFERS = 32;

/**
 * One catalog row, or `null` for a row with no usable ledger and token id.
 * `mintId` stays empty: the catalog no longer joins this Home's own records,
 * and a card buys and opens by the chain's own key.
 */
export function catalogItemFromAnswer(entry) {
  const ledger = String(entry?.ledger || "");
  const tokenId = String(entry?.tokenId || "");
  if (!ADDRESS_HEX.test(ledger) || !TOKEN_ID_HEX.test(tokenId)) {
    return null;
  }
  const item = itemClaim(entry.item, ledger, tokenId);
  const protectionTypes = Array.isArray(entry.protectionTypes)
    ? entry.protectionTypes.map((value) => String(value || "").trim()).filter(Boolean).slice(0, 8)
    : [];
  const compatibilityAllowed = ["elastos", "elastos_legacy", "incompatible_lit", "incompatible", "unknown"];
  const playbackCompatibility = compatibilityAllowed.includes(entry.playbackCompatibility)
    ? entry.playbackCompatibility
    : "unknown";
  const row = {
    mintId: "",
    catalogId: `${ledger}:${tokenId}`,
    // The chain's own key: what Buy and Open send, never an account.
    chainNamespace: item ? item.chainNamespace : "",
    ledger,
    channelName: String(entry.channelName || "").trim().slice(0, 120),
    tokenId,
    item,
    operative: ADDRESS_HEX.test(String(entry.operative || "")) ? entry.operative : "",
    assetUri: ASSET_URI.test(String(entry.assetUri || "")) ? entry.assetUri : "",
    offers: [],
    cardAction: entry.cardAction === "open" ? "open" : "buy",
    displayName: String(entry.displayName || "").slice(0, 256),
    mimeType: catalogMimeType(String(entry.contentCategory || "")),
    protectionTypes,
    playbackCompatibility,
    codecs: "",
    quantity: uint256Hex(entry.quantity) || "0x0",
    opType: Number(entry?.opType) || 0,
    price: uint256Hex(entry.price),
    payToken: String(entry.payToken || ""),
    sellerAddress: String(entry.sellerAddress || ""),
    publishedAt: Number(entry.publishedAt) || 0,
    views: Number(entry.views) || 0,
    metadataCid: CONTENT_CID.test(String(entry.metadataCid || "").trim()) ? String(entry.metadataCid).trim() : "",
    purchaseInFlight: false,
    availability: null,
    catalogOnly: true,
  };
  if (Array.isArray(entry.offers) && entry.offers.length) updateCatalogOffers(row, entry.offers);
  return row;
}

// The headline belongs to one seller. Keep its terms together when the
// first offer sells out or a fresh Runtime read changes the seller list.
export function updateCatalogOffers(row, offers) {
  row.offers = catalogOffers(offers);
  const first = row.offers[0];
  row.quantity = first?.quantity ?? "0x0";
  if (first) {
    row.price = first.price;
    row.payToken = first.payToken;
    row.sellerAddress = first.seller;
  }
}

// The index reports a category where a listing reports a MIME. The shelf
// groups on MIME, so the category is spelled as one -- `video` becomes
// `video/*` -- rather than teaching the grouping a second vocabulary.
// The index's `media.contentType` is the file's MIME type for what it
// holds today ("application/pdf", "text/markdown"), and a bare kind
// ("video") for older items. A MIME type is kept as it is; a kind is named
// as closely as it allows.
const MIME_TYPE = /^[a-z0-9][a-z0-9.+-]{0,62}\/[a-z0-9*][a-z0-9.+*-]{0,126}$/;

export function catalogMimeType(category) {
  const value = String(category || "").trim().toLowerCase();
  if (MIME_TYPE.test(value)) {
    return value;
  }
  const codecsMatch = value.match(/^([a-z0-9][a-z0-9.+-]{0,62}\/[a-z0-9*][a-z0-9.+*-]{0,126})\s*;\s*codecs=["']?[a-z0-9.,\s_-]+["']?$/);
  if (codecsMatch) {
    return codecsMatch[1];
  }
  const known = {
    video: "video/*",
    videos: "video/*",
    film: "video/*",
    movie: "video/*",
    audio: "audio/*",
    audios: "audio/*",
    music: "audio/*",
    image: "image/*",
    images: "image/*",
    photo: "image/*",
    photos: "image/*",
    document: "application/pdf",
    documents: "application/pdf",
    pdf: "application/pdf",
    ebook: "application/epub+zip",
    ebooks: "application/epub+zip",
    book: "application/epub+zip",
    books: "application/epub+zip",
    comic: "application/vnd.comicbook+zip",
    comics: "application/vnd.comicbook+zip",
    article: "text/plain",
    articles: "text/plain",
    text: "text/plain",
    "3d-model": "model/*",
  }[value];
  return known || "application/octet-stream";
}

/**
 * True when a Buy click must read the item's listing first: the row names no
 * live offer, no operative, no asset to buy, no claim (the market chain was
 * unknown), or unverified (`unknown`) protection compatibility.
 */
export function catalogNeedsListingRead(row) {
  return !row.item || !row.operative || !row.assetUri || row.offers.length === 0 || row.playbackCompatibility === "unknown";
}

/**
 * The offer sheet's listing for a row that has everything a Buy needs, or
 * `null`. `presentation` is what this Home's metadata read learned (title,
 * cover). Readability is not known without a listing read, so it is
 * `unknown`, which the sheet treats as nothing to say. Non-blocked rows carry
 * `custodyRoute: "unknown"` so the Buy sheet notes that hosting pool
 * availability has not been checked yet without blocking Buy or adding a
 * listing read. No balance is shown: Confirm reports low funds.
 */
export function offerListingFromCatalogRow(row, presentation = {}) {
  if (catalogNeedsListingRead(row)) {
    return null;
  }
  const blocked = row.playbackCompatibility === "incompatible_lit"
    || row.playbackCompatibility === "incompatible"
    || row.playbackCompatibility === "elastos_legacy";
  const readability = row.playbackCompatibility === "elastos_legacy"
    ? "unverified"
    : blocked ? "foreign" : "unknown";
  return {
    item: { ...row.item, operative: row.operative },
    opType: Number(row.opType) || 0,
    playbackCompatibility: row.playbackCompatibility || "unknown",
    ...(blocked ? {} : { custodyRoute: "unknown" }),
    asset: {
      uri: row.assetUri,
      title: String(presentation.title || row.displayName || ""),
      description: "",
      coverCid: presentation.coverCid || null,
      category: "",
      mimeType: row.mimeType,
      readability,
    },
    offers: row.offers.map((offer) => ({ ...offer })),
    accessState: "available",
  };
}

// The buy claim the gateway named for this row: only for this row's own
// ledger and token, and only with a chain this page can name.
function itemClaim(value, ledger, tokenId) {
  if (!value || typeof value !== "object") {
    return null;
  }
  const chainNamespace = String(value.chain_namespace || "");
  const network = String(value.network || "");
  if (!CHAIN_NAMESPACE.test(chainNamespace) || !network || network.length > 64
    || String(value.ledger || "") !== ledger || String(value.token_id || "") !== tokenId) {
    return null;
  }
  const claim = { chainNamespace, network, ledger, tokenId };
  if (KID_HEX.test(String(value.kid || ""))) {
    claim.kid = value.kid;
  }
  return claim;
}

function catalogOffers(value) {
  if (!Array.isArray(value)) {
    return [];
  }
  return value
    .filter((offer) => typeof offer?.seller === "string" && ADDRESS_HEX.test(offer.seller)
      && typeof offer.price === "string" && UINT256_HEX.test(offer.price)
      && typeof offer.payToken === "string" && ADDRESS_HEX.test(offer.payToken)
      && typeof offer.quantity === "string" && UINT256_HEX.test(offer.quantity) && offer.quantity !== "0x0")
    .slice(0, MAX_OFFERS)
    .map((offer) => ({ seller: offer.seller, price: offer.price, payToken: offer.payToken, quantity: offer.quantity }));
}

// A decimal or hex price, as canonical hex; "" when there is none.
function uint256Hex(value) {
  const raw = String(value ?? "");
  if (!/^(?:[0-9]{1,78}|0x[0-9a-f]{1,64})$/i.test(raw)) {
    return "";
  }
  const amount = BigInt(raw);
  return amount < (1n << 256n) ? `0x${amount.toString(16)}` : "";
}
