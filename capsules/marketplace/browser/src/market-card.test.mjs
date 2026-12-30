import assert from "node:assert/strict";
import test from "node:test";

import { NOT_FOR_SALE_CARD_COPY, catalogCardControl, catalogSecondaryActions, formatBadge } from "./market-card.js";
import { CUSTODY_ELSEWHERE_COPY, NO_REACHABLE_HOLDER_COPY } from "./market-listing.js";

const LEDGER = `0x${"e".repeat(40)}`;

function item() {
  return { ledger: LEDGER, tokenId: "0x3e" };
}

function render(listing, ctx = {}) {
  return catalogCardControl(listing, { size: "", action: "buy", ...ctx });
}

// Every element the markup opens, with its attributes and its text.
function elements(markup) {
  return [...markup.matchAll(/<(button|span)([^>]*)>([^<]*)<\/\1>/g)].map(([, tag, attrs, text]) => ({
    tag,
    text,
    action: attrs.match(/data-action="([^"]*)"/)?.[1] ?? null,
    disabled: /\sdisabled(\s|$|=)/.test(attrs),
    title: attrs.match(/title="([^"]*)"/)?.[1] ?? null,
  }));
}

function only(markup) {
  const found = elements(markup);
  assert.equal(found.length, 1, markup);
  return found[0];
}

test("no access in the catalog is Buy", () => {
  const control = only(render(item()));
  assert.deepEqual([control.text, control.action, control.disabled], ["Buy", "buy-listing", false]);
});

// D5 (STAB-24): with no Wallet account there is nothing to buy with.
test("a Buy that found no Wallet account leaves Add a Wallet account, never Buy", () => {
  const control = only(render(item(), { override: "no_wallet" }));
  assert.deepEqual([control.text, control.action, control.disabled], ["Add a Wallet account", "open-wallet", false]);
});

test("access the catalog reports is Open, which builds the copy and opens it", () => {
  const control = only(render(item(), { action: "open" }));
  assert.deepEqual([control.text, control.action, control.disabled], ["Open", "open-catalog-item", false]);
  const opening = only(render(item(), { action: "open", downloading: true }));
  assert.deepEqual([opening.text, opening.disabled], ["Opening…", true]);
  const foreign = only(render(item(), { action: "open", override: "foreign" }));
  assert.deepEqual([foreign.tag, foreign.text], ["span", "Opens on ela.city"]);
});

// PR5 point 1: a granted item that no reachable Home serves would only fail
// to open from its pool.
test("an Open that found no reachable holder is a disabled Unavailable", () => {
  const control = only(render(item(), { action: "open", override: "unavailable" }));
  assert.deepEqual([control.text, control.action, control.disabled], ["Unavailable", null, true]);
  assert.equal(control.title, NO_REACHABLE_HOLDER_COPY);
});

// A Buy click that got the final answer `unbound` is that click's answer:
// the card does not offer the same Buy again.
test("a Buy that found an item this market cannot sell leaves a disabled Not for sale, never Buy", () => {
  for (const action of ["buy", "open"]) {
    const control = only(render(item(), { action, override: "not_for_sale" }));
    assert.deepEqual([control.text, control.action, control.disabled], ["Not for sale", null, true]);
    assert.equal(control.title, NOT_FOR_SALE_CARD_COPY);
    assert.deepEqual(catalogSecondaryActions({ action, override: "not_for_sale" }), []);
  }
});

test("an item whose pool is not connected offers the default pool connect action", () => {
  for (const action of ["buy", "open"]) {
    const found = elements(render(item(), { action, override: "custody_elsewhere" }));
    assert.equal(found[0].tag, "span");
    assert.equal(found[0].text, "Pool not connected");
    assert.equal(found[0].title, CUSTODY_ELSEWHERE_COPY.replace(/'/g, "&#039;"));
    assert.ok(found.some((element) =>
      element.text === "Connect default hosting pool" && element.action === "connect-default-pool"),
    );
    assert.ok(!found.some((element) => ["buy-listing", "open-catalog-item"].includes(element.action)));
  }
});

test("an audio-only MP4 is distinct from a video on the Feed", () => {
  assert.equal(formatBadge({ mimeType: "audio/mp4" }), "AUDIO");
  assert.equal(formatBadge({ mimeType: "audio/mp4" }, "recording.mp4"), "AUDIO");
  assert.equal(formatBadge({ mimeType: "video/mp4" }), "MP4");
  assert.equal(formatBadge({ mimeType: "audio/mp4" }, "recording.m4a"), "M4A");
});

// PR5 point 2: a catalog item is told only its kind (`video/*`).
test("the format badge names a wildcard MIME's kind, and keeps concrete badges", () => {
  const badge = (mimeType) => formatBadge({ mimeType });
  assert.deepEqual(
    ["video/*", "image/*", "audio/*", "application/*", "*/*"].map(badge),
    ["VIDEO", "IMAGE", "AUDIO", "FILE", "FILE"],
  );
  assert.deepEqual(
    ["video/mp4", "video/quicktime", "audio/mpeg", "image/jpeg", "application/epub+zip", ""].map(badge),
    ["MP4", "MOV", "MP3", "JPG", "EPUB", "FILE"],
  );
});

test("incompatible catalog items render Details (view-offers) instead of Buy", () => {
  for (const playbackCompatibility of ["incompatible_lit", "incompatible"]) {
    const control = only(render({ ...item(), playbackCompatibility }));
    assert.deepEqual([control.text, control.action, control.disabled], ["Details", "view-offers", false]);
    const actions = catalogSecondaryActions({ action: "buy", compatibility: playbackCompatibility });
    assert.deepEqual(
      actions.map((entry) => [entry.action, entry.label]),
      [["view-offers", "Details"]],
    );
  }
  for (const playbackCompatibility of ["elastos", "unknown", undefined]) {
    const control = only(render({ ...item(), playbackCompatibility }));
    assert.deepEqual([control.text, control.action, control.disabled], ["Buy", "buy-listing", false]);
    const actions = catalogSecondaryActions({ action: "buy", compatibility: playbackCompatibility });
    assert.deepEqual(
      actions.map((entry) => [entry.action, entry.label]),
      [["buy-listing", "Buy"]],
    );
  }
});
