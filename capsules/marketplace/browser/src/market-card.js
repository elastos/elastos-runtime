// The controls an Explore card offers for a catalog item, as markup.
//
// Kept apart from the page so every state can be rendered and checked on its
// own: what the card shows is decided here from the catalog row and what a
// click learned, and nothing here reads or asks anything.

import {
  CUSTODY_ELSEWHERE_COPY,
  CUSTODY_UNRESOLVED_LABEL,
  NO_REACHABLE_HOLDER_COPY,
  NO_WALLET_ACCOUNT_LABEL,
  isMarketplaceOfferBuyBlocked,
} from "./market-listing.js";

// What a card says once a Buy click found that this market cannot sell its item.
export const NOT_FOR_SALE_CARD_COPY = "This market cannot sell this item. Refresh to check again.";

// The format badge: what this item IS, in the shortest true word.
//
// Taken from the MIME's subtype rather than from a table of names, so an
// item of a kind nobody anticipated still gets a badge instead of nothing.
// Deliberately no resolution beside it: the design shows "MP4 · 720p", and
// this Home is told the codec but never the frame size, so it says the part
// it knows rather than a number it guessed.
export function formatBadge(listing, fileName = "") {
  // A file's own extension is the most exact name for its type (CBZ, EPUB,
  // MD); the MIME type answers when the name has none.
  const extension = /\.([a-z0-9]{1,5})$/i.exec(String(fileName || "").trim());
  const mime = String(listing.mimeType || "").toLowerCase();
  // Protected audio and video can share the MP4 container.
  if (mime === "audio/mp4" && (!extension || extension[1].toLowerCase() === "mp4")) return "AUDIO";
  if (extension) {
    const named = extension[1].toUpperCase();
    return { JPEG: "JPG", HTM: "HTML" }[named] || named;
  }
  const subtype = mime.slice(mime.indexOf("/") + 1);
  // A catalog item is told only its kind (`video/*`): the badge names the
  // kind, not the wildcard.
  if (subtype === "*") {
    const kind = mime.slice(0, mime.indexOf("/"));
    return ["video", "image", "audio"].includes(kind) ? kind.toUpperCase() : "FILE";
  }
  const named = {
    "quicktime": "MOV",
    "x-matroska": "MKV",
    "mpeg": mime.startsWith("audio/") ? "MP3" : "MPEG",
    "svg+xml": "SVG",
    "epub+zip": "EPUB",
    "vnd.openxmlformats-officedocument.wordprocessingml.document": "DOCX",
    "plain": "TXT",
    "jpeg": "JPG",
    "markdown": "MD",
    "x-markdown": "MD",
    "vnd.comicbook+zip": "CBZ",
    "x-cbz": "CBZ",
    "vnd.comicbook-rar": "CBR",
    "x-cbr": "CBR",
    "octet-stream": "FILE",
  }[subtype];
  const badge = named || subtype.replace(/^x-/, "").toUpperCase();
  return badge.length > 0 && badge.length <= 6 ? badge : "FILE";
}

/**
 * The main control of an Explore card for a catalog item, as markup.
 *
 * `listing` is the catalog row (`ledger`, `tokenId`). `ctx`:
 * - `action`: "buy" or "open" -- the catalog's `cardAction`, after any
 *   override (`effectiveCardAction`);
 * - `override`: what a click on this card learned (`card-overrides.js`);
 * - `downloading`: a copy of it is being built now;
 * - `busy`: a Buy click is reading its listing;
 * - `soldOut`: the card shows no remaining copies;
 * - `size`: the button size class.
 *
 * Every state here is final: the card never waits for a read. Checks run
 * after a click, in the Buy or Open workflow.
 */
export function catalogCardControl(listing, ctx = {}) {
  const size = ctx.size || "";
  const item = `data-ledger="${escapeAttr(listing.ledger)}" data-token="${escapeAttr(listing.tokenId)}"`;
  switch (ctx.override) {
    case "custody_elsewhere":
      // This Home cannot reach the item's pool: nothing here can be bought,
      // downloaded or opened until the pool is connected.
      return `<span class="store-row-state" title="${escapeAttr(CUSTODY_ELSEWHERE_COPY)}">${CUSTODY_UNRESOLVED_LABEL}</span><button class="btn btn-ghost ${size}" type="button" data-action="connect-default-pool" ${item}>Connect default hosting pool</button>`;
    case "unavailable":
      return `<button class="btn btn-ghost ${size}" type="button" disabled aria-disabled="true" title="${escapeAttr(NO_REACHABLE_HOLDER_COPY)}">Unavailable</button>`;
    case "foreign":
      return `<span class="store-row-state">Opens on ela.city</span>`;
    case "no_wallet":
      return `<button class="btn btn-ghost ${size}" type="button" data-action="open-wallet">${NO_WALLET_ACCOUNT_LABEL}</button>`;
    case "not_for_sale":
      // A Buy click on this card already got the final answer: this market
      // cannot sell the item. Offering Buy again would repeat the refusal.
      return `<button class="btn btn-ghost ${size}" type="button" disabled aria-disabled="true" title="${escapeAttr(NOT_FOR_SALE_CARD_COPY)}">Not for sale</button>`;
    default:
      break;
  }
  if (ctx.action === "open") {
    const busy = ctx.downloading ? ' disabled aria-busy="true" aria-disabled="true"' : "";
    return `<button class="btn btn-primary ${size}" type="button" data-action="open-catalog-item" ${item}${busy}>${ctx.downloading ? "Opening…" : "Open"}</button>`;
  }
  if (ctx.soldOut || isMarketplaceOfferBuyBlocked({ compatibility: listing?.playbackCompatibility })) {
    const busy = ctx.busy ? ' aria-busy="true" aria-disabled="true"' : "";
    return `<button class="btn btn-ghost ${size}" type="button" data-action="view-offers" ${item}${busy}>Details</button>`;
  }
  const busy = ctx.busy ? ' aria-busy="true" aria-disabled="true"' : "";
  return `<button class="btn btn-primary ${size}" type="button" data-action="buy-listing" ${item}${busy}>Buy</button>`;
}

// A card whose click found the item out of reach has its own main control
// for that state (Connect, Unavailable, Opens on ela.city, Add a Wallet
// account, Not for sale) and no "More actions".
const OUT_OF_REACH_OVERRIDES = ["custody_elsewhere", "unavailable", "foreign", "no_wallet", "not_for_sale"];

/**
 * The secondary actions of a catalog card, in menu order. Each entry is
 * `{action, label, icon, busy, disabled, title}`; a `disabled` entry is
 * shown with its `title` and does nothing.
 *
 * The menu follows what this person holds. An item they own (the catalog
 * says Open, or a click found it `already_owned`) offers Open, Download and
 * List: Download is disabled once this Home holds a copy, and List stays
 * disabled until listing from a card exists. An item they do not own offers
 * Details when sold out or incompatible, otherwise Buy.
 */
export function catalogSecondaryActions({ action, soldOut = false, override = "", compatibility = "unknown", hasLocalCopy = false, downloading = false, buying = false }) {
  if (OUT_OF_REACH_OVERRIDES.includes(override)) {
    return [];
  }
  const owned = override === "already_owned" || (action === "open" && override !== "no_access");
  if (!owned) {
    if (soldOut || isMarketplaceOfferBuyBlocked({ compatibility })) {
      return [{ action: "view-offers", label: "Details", icon: "i-viewer", busy: buying }];
    }
    return [{ action: "buy-listing", label: "Buy", icon: "i-shop", busy: buying }];
  }
  return [
    { action: "open-catalog-item", label: "Open", icon: "i-viewer", busy: downloading },
    hasLocalCopy
      ? { action: "download-catalog-copy", label: "Download", icon: "i-download", disabled: true, title: "Already in this Home" }
      : { action: "download-catalog-copy", label: "Download", icon: "i-download", busy: downloading },
    { action: "list-catalog-item", label: "List", icon: "i-plus", busy: buying },
  ];
}

/**
 * The "More actions" menu for a card, or "" when it has nothing to offer.
 * `actions` are `{action, label, icon, attrs, busy, disabled, title}`:
 * `attrs` names the item each entry acts on. A `disabled` entry stays in
 * the menu's focus order (`aria-disabled`) with its `title`, and carries no
 * action, so a click on it does nothing. `trigger` names the card on the
 * menu button, so focus can return to it after a repaint.
 */
export function cardMenuMarkup(actions, { trigger, size = "" }) {
  if (!actions.length) {
    return "";
  }
  const entries = actions.map((entry) => {
    const icon = spriteIcon(entry.icon, "", "width:15px;height:15px");
    if (entry.disabled) {
      return `<li><button role="menuitem" type="button" aria-disabled="true" title="${escapeAttr(entry.title)}">${icon}${escapeHtml(entry.label)}</button></li>`;
    }
    const busy = entry.busy ? " disabled aria-busy=\"true\"" : "";
    return `<li><button role="menuitem" type="button" data-action="${escapeAttr(entry.action)}" ${entry.attrs || ""}${busy}>${icon}${escapeHtml(entry.label)}</button></li>`;
  }).join("");
  return `
      <div class="menu">
        <button class="btn btn-icon ${size}" type="button" data-action="card-menu" ${trigger}
                aria-label="More actions" aria-haspopup="menu" aria-expanded="false">${spriteIcon("i-more", "fill", "width:16px;height:16px")}</button>
        <ul class="menu-list" role="menu" hidden>${entries}</ul>
      </div>`;
}

// An icon from the design's own sprite, drawn the way the page draws it.
function spriteIcon(id, extraClass = "", style = "") {
  return `<svg class="icon ${extraClass}"${style ? ` style="${escapeAttr(style)}"` : ""} aria-hidden="true"><use href="#${escapeAttr(id)}"/></svg>`;
}

function escapeHtml(value) {
  return String(value || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function escapeAttr(value) {
  return escapeHtml(value);
}
