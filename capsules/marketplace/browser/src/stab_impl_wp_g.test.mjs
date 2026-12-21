// STAB-IMPL WP-G: Explore cards for an item this Home holds, and Explore's
// market read over a long-open page.
//
// STAB-04 (J2-F1): a copy a download built opens in the viewer its kind names.
// STAB-27 (J2-F3): a local card the catalog says this account may open
// opens, by its own mint, instead of offering Buy.
// J2-F9: Explore reads the market again when it is looked at after its last
// read went stale.
//
// Drives the page's own functions, taken verbatim from marketplace.js (they
// live inside its closure), and the real card control.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { RUNTIME_CUSTODY_MINT_ID, viewerForListing } from "./listing.js";
import { parseBuyOfferAnswer } from "./market-listing.js";
import { publicPreview } from "./listing-preview.js";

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

// A page constant, exactly as written.
function pageConstant(name) {
  const match = PAGE_JS.match(new RegExp(`const ${name} = ([^;]+);`));
  assert.ok(match, `marketplace.js defines ${name}`);
  return new Function(`return ${match[1]};`)();
}

const MINT = "4c1e5a7d".padEnd(64, "0");
const LEDGER = `0x${"ab".repeat(20)}`;
const TOKEN = "0xad527f81";
const KEY = `${LEDGER}|${TOKEN}`;

// STAB-04. A bought copy is on no shelf (the shelf leaves Granted and Asset
// listings out): the kind its download named opens it in the right viewer.
test("stab_04 a downloaded copy opens in the viewer its kind names", () => {
  const posted = [];
  const state = { mediaListings: [] };
  const names = ["state", "viewerForListing", "RUNTIME_CUSTODY_MINT_ID", "window", "homeParentOrigin", "homeToken", "showToast"];
  const body = ["openMintInViewer", "openMedia"].map(pageFunction).join("\n");
  const api = new Function(...names, `${body}\nreturn { openMintInViewer };`)(
    state, viewerForListing, RUNTIME_CUSTODY_MINT_ID,
    { top: { postMessage: (message) => posted.push(message) } }, "https://home.local", "home-token",
    () => assert.fail("no toast"),
  );
  api.openMintInViewer(MINT, "media");
  assert.equal(posted.at(-1).target, "elacity-player", "a video opens in the Player");
  assert.deepEqual(posted.at(-1).query, { mint_id: MINT });
  api.openMintInViewer(MINT, "object");
  assert.equal(posted.at(-1).target, "elacity-reader", "an object opens in the Reader");
});

// STAB-27. A listing this Home holds that this person has not bought: the
// chain may still grant it (a channel subscription). The catalog row for the
// same item says so, and the card acts on the listing's own mint.
const local = { ledger: LEDGER, tokenId: TOKEN, accessState: "available", mintId: MINT };
const mediaActionButton = new Function("pendingMediaBuys", "escapeAttr", "catalogActionButton",
  `${pageFunction("mediaActionButton")}\nreturn mediaActionButton;`)(new Map(), String, () => assert.fail("not a catalog card"));

test("stab_27 a local card the catalog says this account may open opens by its mint", () => {
  const markup = mediaActionButton({ ...local, cardAction: "open" });
  assert.match(markup, /data-action="open-media"/, markup);
  assert.match(markup, new RegExp(`data-mint="${MINT}"`), markup);
  assert.match(markup, />Open</, markup);
});

test("stab_27 a local card the catalog does not grant keeps its own Buy, by its mint", () => {
  for (const cardAction of [undefined, "buy"]) {
    const markup = mediaActionButton({ ...local, cardAction });
    assert.match(markup, /data-action="buy-media"/, markup);
    assert.match(markup, new RegExp(`data-mint="${MINT}"`), markup);
    assert.match(markup, />Buy</, markup);
  }
});

// J2-F9. Explore read the market once per page: a page left open never saw
// what was minted since unless the person pressed Refresh.
function tabData(stateOverrides) {
  const reads = [];
  const state = {
    destination: "media",
    mediaTab: "explore",
    catalogLoaded: true,
    catalogLoading: false,
    catalogReadAt: 0,
    shopsLoaded: true,
    shopsLoading: false,
    ...stateOverrides,
  };
  const ensure = new Function(
    "state", "loadCatalogItems", "loadShopsData", "render", "CATALOG_STALE_MS",
    `${pageFunction("ensureMediaTabData")}\nreturn ensureMediaTabData;`,
  )(
    state,
    (options) => {
      reads.push(options);
      return Promise.resolve();
    },
    () => Promise.resolve(),
    () => {},
    pageConstant("CATALOG_STALE_MS"),
  );
  return { ensure, reads, state };
}

test("j2_f9 Explore asks the market again when it is looked at after its read went stale", () => {
  const stale = pageConstant("CATALOG_STALE_MS");
  const fresh = tabData({ catalogReadAt: Date.now() });
  fresh.ensure();
  assert.equal(fresh.reads.length, 0, "a current read is not repeated");

  const old = tabData({ catalogReadAt: Date.now() - stale - 1 });
  old.ensure();
  assert.equal(old.reads.length, 1, "a stale read is asked again");

  const busy = tabData({ catalogReadAt: Date.now() - stale - 1, catalogLoading: true });
  busy.ensure();
  assert.equal(busy.reads.length, 0, "a read in flight is not doubled");
});

test("j2_f9 a page coming back into view asks what its surface needs", () => {
  const calls = [];
  const document = { hidden: false };
  const onVisibilityChange = new Function(
    "document", "ensureMediaTabData", "reloadMyListings", "previewDialog",
    `let shellVisible = true, pageVisible = true;\n${pageFunction("onVisibilityChange")}\nreturn onVisibilityChange;`,
  )(document, () => calls.push("ensure"), () => calls.push("reload"), { close: () => calls.push("close") });
  document.hidden = true;
  onVisibilityChange();
  assert.deepEqual(calls, ["close"], "a hidden tab reads nothing and closes preview");
  calls.length = 0;
  document.hidden = false;
  onVisibilityChange();
  onVisibilityChange();
  assert.deepEqual(calls, ["reload", "ensure"], "back in sight, the surface's reads are checked once");
});

// D4-A guard (ADV-19, DKMS-14): a row without a proven KID-to-item binding
// is never bought. Since #781 the card shows the catalog's answer and the
// check runs at Confirm: Runtime refuses such an item `unbound` (or
// `asset_mismatch`) before any payment, and the sheet says so plainly.
test("guard_an_unbound_item_is_refused_at_confirm_with_a_clear_message", () => {
  assert.deepEqual(parseBuyOfferAnswer({ code: "unbound" }), { kind: "unbound" });
  const source = pageFunction("buyOffer");
  assert.match(source, /outcome\.kind === "unbound"/);
  const message = new Function("buyRefusalCopy", "payTokenSymbol", "marketListingErrorMessage",
    `${pageFunction("offerBareOutcomeMessage")}\nreturn offerBareOutcomeMessage;`,
  )(() => null, () => "", (code) => (code === "unbound" ? "This isn’t an item this market can sell." : ""));
  assert.equal(message("unbound"), "This isn’t an item this market can sell.");
  assert.equal(message("asset_mismatch"), "This listing no longer matches the item.");
});
