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
} from "./market-listing.js";

// The format badge: what this item IS, in the shortest true word.
//
// Taken from the MIME's subtype rather than from a table of names, so an
// item of a kind nobody anticipated still gets a badge instead of nothing.
// Deliberately no resolution beside it: the design shows "MP4 · 720p", and
// this Home is told the codec but never the frame size, so it says the part
// it knows rather than a number it guessed.
export function formatBadge(listing) {
  const mime = String(listing.mimeType || "").toLowerCase();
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
 * - `free`: a free channel listing, which asks for channel access on click;
 * - `downloading`: a copy of it is being built now;
 * - `busy`: a Buy click is reading its listing;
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
    default:
      break;
  }
  if (ctx.action === "open") {
    const busy = ctx.downloading ? ' disabled aria-busy="true" aria-disabled="true"' : "";
    return `<button class="btn btn-primary ${size}" type="button" data-action="open-catalog-item" ${item}${busy}>${ctx.downloading ? "Opening…" : "Open"}</button>`;
  }
  const busy = ctx.busy ? ' aria-busy="true" aria-disabled="true"' : "";
  if (ctx.free) {
    // Included with a channel subscription: the click asks the chain.
    return `<button class="btn btn-primary ${size}" type="button" data-action="channel-access" ${item}${busy} title="Included with a channel subscription.">Get</button>`;
  }
  return `<button class="btn btn-primary ${size}" type="button" data-action="buy-listing" ${item}${busy}>Buy</button>`;
}

/**
 * The secondary actions of a catalog card, in menu order. Each entry is
 * `{action, label, icon, busy}`. Download saves a copy to this Home without
 * opening it: offered when this person may open the item and this Home has
 * no copy, and never while a click found the item out of reach. Details
 * shows the item's properties, read from its own listing: offered for an
 * item this person may open, or one that opens on ela.city, whatever this
 * Home holds. An item on sale to them has the offer sheet instead.
 */
export function catalogSecondaryActions({ action, override = "", hasLocalCopy, downloading = false, detailsLoading = false }) {
  const actions = [];
  const mayOpen = action === "open" || override === "already_owned";
  if (mayOpen && !hasLocalCopy && !["custody_elsewhere", "unavailable", "foreign", "no_access"].includes(override)) {
    actions.push({ action: "download-catalog-copy", label: "Download", icon: "i-download", busy: downloading });
  }
  if ((mayOpen || override === "foreign") && override !== "no_access") {
    actions.push({ action: "item-details", label: "Details", icon: "i-eye", busy: detailsLoading });
  }
  return actions;
}

/**
 * The "More actions" menu for a card, or "" when it has nothing to offer.
 * `actions` are `{action, label, icon, attrs, busy}`: `attrs` names the item
 * each entry acts on. `trigger` names the card on the menu button, so focus
 * can return to it after a repaint.
 */
export function cardMenuMarkup(actions, { trigger, size = "" }) {
  if (!actions.length) {
    return "";
  }
  const entries = actions.map((entry) => {
    const busy = entry.busy ? " disabled aria-busy=\"true\"" : "";
    return `<li><button role="menuitem" type="button" data-action="${escapeAttr(entry.action)}" ${entry.attrs || ""}${busy}>${spriteIcon(entry.icon, "", "width:15px;height:15px")}${escapeHtml(entry.label)}</button></li>`;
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
