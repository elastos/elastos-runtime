import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { cardIdentityKey } from "./card-overrides.js";
import { catalogMimeType } from "./catalog-item.js";

const page = readFileSync(new URL("../marketplace.js", import.meta.url), "utf8");

function pageFunction(name) {
  const start = page.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `${name} is present`);
  let depth = 0;
  for (let index = page.indexOf("{", start); index < page.length; index += 1) {
    if (page[index] === "{") depth += 1;
    if (page[index] === "}" && --depth === 0) return page.slice(start, index + 1);
  }
  throw new Error(`unbalanced ${name}`);
}

test("catalogMimeType preserves valid MIME strings, strips codecs parameters, and maps plural/alias categories", () => {
  assert.equal(catalogMimeType("video/mp4"), "video/mp4");
  assert.equal(catalogMimeType('video/mp4; codecs="avc1.640028"'), "video/mp4");
  assert.equal(catalogMimeType("AUDIO/MPEG"), "audio/mpeg");
  assert.equal(catalogMimeType("image/png"), "image/png");
  assert.equal(catalogMimeType("application/pdf"), "application/pdf");
  assert.equal(catalogMimeType("video"), "video/*");
  assert.equal(catalogMimeType("Videos"), "video/*");
  assert.equal(catalogMimeType("Audio"), "audio/*");
  assert.equal(catalogMimeType("unknown"), "application/octet-stream");
  assert.equal(catalogMimeType("video/mp4; bad"), "application/octet-stream");
});

test("Marketplace categorizes parameterized or media-kind videos under Videos and preserves timestamp/mime on catalog join", () => {
  const functions = ["catalogShelf", "exploreGroupFor", "exploreSourceItems"].map(pageFunction).join("\n");
  const groupsStart = page.indexOf("const EXPLORE_GROUPS = [");
  const groupsEnd = page.indexOf("];", groupsStart);
  const groupsDecl = page.slice(groupsStart, groupsEnd + 2);
  const state = {
    mediaTab: "explore",
    catalogReady: true,
    catalogNeedsApproval: false,
    catalog: [
      {
        catalogOnly: true,
        ledger: "0xabc",
        tokenId: "0x9",
        mimeType: "video/mp4",
        contentKind: "media",
        publishedAt: 1700000500,
        views: 12,
        cardAction: "open",
        shelfKind: "videos",
      },
    ],
    mediaListings: [
      {
        mintId: "ee".repeat(32),
        catalogOnly: false,
        ledger: "0xabc",
        tokenId: "0x9",
        mimeType: "application/octet-stream",
        contentKind: "media",
        publishedAt: null,
        views: 0,
      },
    ],
  };
  const { exploreGroupFor, exploreSourceItems } = new Function(
    "state",
    "catalogLedgerKey",
    "cardIdentityKey",
    `${groupsDecl}\n${functions}\nreturn { exploreGroupFor, exploreSourceItems };`,
  )(state, (listing) => `${String(listing.ledger || "").toLowerCase()}|${listing.tokenId || ""}`, cardIdentityKey);

  assert.equal(exploreGroupFor({ mimeType: 'video/mp4; codecs="avc1.640028"' }).id, "videos");
  assert.equal(exploreGroupFor({ mimeType: "application/octet-stream", contentKind: "media" }).id, "videos");
  assert.equal(exploreGroupFor({ shelfKind: "videos", mimeType: "application/octet-stream" }).id, "videos");

  const merged = exploreSourceItems();
  assert.equal(merged.length, 1);
  assert.equal(merged[0].mimeType, "video/mp4");
  assert.equal(merged[0].publishedAt, 1700000500);
  assert.equal(merged[0].views, 12);
});
