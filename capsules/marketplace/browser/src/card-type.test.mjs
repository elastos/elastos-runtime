// A card names what its item IS (user test, Home 4): its badge is the file's
// real type, its empty cover shows its kind, and it always has a name.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { catalogMimeType } from "./catalog-item.js";
import { formatBadge } from "./market-card.js";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const PAGE_JS = readFileSync(here("../marketplace.js"), "utf8");

function pageFunction(name) {
  const start = PAGE_JS.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `marketplace.js defines ${name}`);
  let depth = 0;
  for (let i = PAGE_JS.indexOf(") {", start) + 2; i < PAGE_JS.length; i += 1) {
    if (PAGE_JS[i] === "{") depth += 1;
    if (PAGE_JS[i] === "}" && --depth === 0) return PAGE_JS.slice(start, i + 1);
  }
  throw new Error(`unbalanced ${name}`);
}

function pageBlock(startText, endText) {
  const start = PAGE_JS.indexOf(startText);
  assert.ok(start >= 0, startText);
  return PAGE_JS.slice(start, PAGE_JS.indexOf(endText, start) + endText.length);
}

test("the index's MIME type is kept; a bare kind is named as closely as it allows", () => {
  assert.equal(catalogMimeType("application/pdf"), "application/pdf");
  assert.equal(catalogMimeType("Text/Markdown"), "text/markdown");
  assert.equal(catalogMimeType("application/epub+zip"), "application/epub+zip");
  assert.equal(catalogMimeType("text"), "text/plain");
  assert.equal(catalogMimeType("comic"), "application/vnd.comicbook+zip");
  assert.equal(catalogMimeType("video"), "video/*");
  assert.equal(catalogMimeType(""), "application/octet-stream");
  assert.equal(catalogMimeType("not a type"), "application/octet-stream");
});

test("the badge is the file's own extension, else its MIME type, and FILE only when nothing is known", () => {
  const octet = { mimeType: "application/octet-stream" };
  assert.equal(formatBadge(octet, "comic-sample.cbz"), "CBZ");
  assert.equal(formatBadge(octet, "Leaves.epub"), "EPUB");
  assert.equal(formatBadge(octet, "lorem.txt"), "TXT");
  assert.equal(formatBadge(octet, "notes.md"), "MD");
  assert.equal(formatBadge(octet, "cover.jpeg"), "JPG");
  assert.equal(formatBadge({ mimeType: "text/markdown" }), "MD");
  assert.equal(formatBadge({ mimeType: "application/pdf" }), "PDF");
  assert.equal(formatBadge({ mimeType: "text/plain" }), "TXT");
  assert.equal(formatBadge({ mimeType: "application/vnd.comicbook+zip" }), "CBZ");
  assert.equal(formatBadge({ mimeType: "video/*" }), "VIDEO");
  assert.equal(formatBadge(octet), "FILE");
  assert.equal(formatBadge(octet, "no-extension"), "FILE");
});

test("an item's published document gives its file name and type, screened", () => {
  const metadataFacts = new Function("cidOrEmpty", "MAX_LISTING_TITLE_CHARS",
    `${pageFunction("metadataFacts")}\nreturn metadataFacts;`)(() => "", 120);
  assert.deepEqual(
    metadataFacts({ name: "Leaves", media: { originalName: "books/Leaves.epub", contentType: "Application/EPUB+zip" } }),
    { title: "Leaves", coverCid: "", fileName: "Leaves.epub", mimeType: "application/epub+zip" },
  );
  assert.deepEqual(
    metadataFacts({ media: { contentType: "<b>pdf</b>" }, properties: { mimeType: "text/plain" } }),
    { title: "", coverCid: "", fileName: "", mimeType: "text/plain" },
  );
  // Live ElastOS v1 `Other` items (e.g. Kidpreneur Playbook) put "Other" in
  // `media.contentType` and the real MIME in `media.mimeType` / `asset.mimeType`.
  const playbookFacts = metadataFacts({
    name: "Kidpreneur Playbook",
    contentType: "Other",
    media: { contentType: "Other", mimeType: "application/pdf" },
    asset: { mimeType: "application/pdf" },
  });
  assert.deepEqual(playbookFacts, {
    title: "Kidpreneur Playbook",
    coverCid: "",
    fileName: "",
    mimeType: "application/pdf",
  });
  assert.equal(formatBadge(playbookFacts), "PDF");
});

function cardPage(meta = null) {
  const groups = pageBlock("  const KIND_PLACEHOLDER_ICON =", "\n  ];");
  return new Function("formatBadge", `
    ${groups}
    const listingMetadata = new Map();
    const itemKey = (listing) => listing.catalogId;
    const escapeHtml = (value) => String(value), escapeAttr = escapeHtml;
    const spriteIcon = (id) => "<icon " + id + ">";
    const uint256Decimal = () => "1", cardStateName = () => "available", statusTag = () => "";
    const priceBlock = () => "", cardActions = () => "", buyStateNoteMarkup = () => "";
    const mediaCardSubtitle = () => "", sellerByline = () => "", ownedLabel = () => "";
    ${pageFunction("exploreGroupFor")}
    ${pageFunction("exploreGroupId")}
    ${pageFunction("isChannelAccess")}
    ${pageFunction("renderMediaCard")}
    return (listing) => {
      listingMetadata.clear();
      if (${JSON.stringify(meta)}) listingMetadata.set(listing.catalogId, ${JSON.stringify(meta)});
      return renderMediaCard(listing);
    };
  `)(formatBadge);
}

const row = (fields) => ({ catalogId: "c1", mintId: "", catalogOnly: true, quantity: "0x1", price: "0x1",
  displayName: "Item", mimeType: "application/octet-stream", ...fields });

test("a card's empty cover shows its kind: a page for a document, a play frame only for a video", () => {
  const card = cardPage();
  const doc = card(row({ shelfKind: "documents" }));
  assert.match(doc, /class="card doc /, "a document the market filed as one is a page, whatever its type said");
  assert.doesNotMatch(doc, /i-media/);
  assert.match(card(row({ mimeType: "video/mp4" })), /<icon i-media>/);
  assert.match(card(row({ shelfKind: "images" })), /<icon i-image>/);
  assert.match(card(row({ shelfKind: "musics" })), /<icon i-music>/);
  assert.match(card(row({ shelfKind: "other" })), /<icon i-box>/);
  assert.match(card(row({ mimeType: "text/markdown" })), /class="card doc /);
});

test("a card is never nameless: its title, else its file name, else Untitled", () => {
  assert.match(cardPage()(row({ displayName: "" })), /<h3 class="card-title" title="Untitled">Untitled<\/h3>/);
  const named = cardPage({ title: "", coverCid: "", fileName: "lorem.txt", mimeType: "text/plain" })(
    row({ displayName: "", shelfKind: "documents" }));
  assert.match(named, /<h3 class="card-title" title="lorem.txt">lorem.txt<\/h3>/);
  assert.match(named, /<span class="tag left">TXT<\/span>/);
});

test("card avatar uses channel initial and never falls back to 0 from a hex address", () => {
  const withChannel = cardPage()(row({ displayName: "Demo", channelName: "Isolated Studio Channel", mimeType: "video/mp4" }));
  assert.match(withChannel, /class="card-avatar" aria-hidden="true">I<\/span>/);
  const hexSellerCard = new Function("formatBadge", `
    ${pageBlock("  const KIND_PLACEHOLDER_ICON =", "\n  ];")}
    const listingMetadata = new Map();
    const itemKey = (listing) => listing.catalogId;
    const escapeHtml = (value) => String(value), escapeAttr = escapeHtml;
    const spriteIcon = (id) => "<icon " + id + ">";
    const uint256Decimal = () => "1", cardStateName = () => "available", statusTag = () => "";
    const priceBlock = () => "", cardActions = () => "", buyStateNoteMarkup = () => "";
    const mediaCardSubtitle = () => "", sellerByline = () => "by 0x705bd8...bb1234", ownedLabel = () => "";
    ${pageFunction("exploreGroupFor")}
    ${pageFunction("exploreGroupId")}
    ${pageFunction("isChannelAccess")}
    ${pageFunction("renderMediaCard")}
    return (listing) => renderMediaCard(listing);
  `)(formatBadge)(row({ displayName: "2nd seat", mimeType: "video/mp4" }));
  assert.match(hexSellerCard, /class="card-avatar" aria-hidden="true">2<\/span>/);
  assert.doesNotMatch(hexSellerCard, /class="card-avatar" aria-hidden="true">0<\/span>/);
});

test("creator cards identify original package quantity until this seller has a current offer", () => {
  const card = cardPage();
  const creator = row({ mintId: "mint", catalogOnly: false, accessState: "creator" });
  assert.match(card(creator), /1 originally listed/);
  assert.match(card({ ...creator, catalogStock: true }), /1 available/);
});
