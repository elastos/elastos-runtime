import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { ACCESS_STATES, uint256Decimal } from "./listing.js";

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

function harness({ mediaTab = "explore", showUnavailable = false, accessStates = {}, noHolder = {} } = {}) {
  const state = {
    mediaTab,
    mediaListings: [],
    catalog: [],
    catalogReady: true,
    catalogLoaded: true,
    catalogNeedsApproval: false,
    catalogFailed: false,
    catalogLoading: false,
    exploreFilter: "all",
    exploreSort: "newest",
    exploreGroup: "",
    showUnavailable,
    search: "",
    apps: [],
  };
  const els = {
    mediaChips: { innerHTML: "" },
    storeSections: { innerHTML: "" },
  };
  const functions = [
    "catalogLedgerKey",
    "exploreSourceItems",
    "filteredMediaListings",
    "formatMoney",
    "compactUnits",
    "cardStateName",
    "isSoldOut",
    "ownedLabel",
    "ownedHolding",
    "cardTitle",
    "sortExploreListings",
    "exploreSplitListings",
    "exploreLocalSectionMarkup",
    "exploreGroupFor",
    "exploreGroupId",
    "groupExploreListings",
    "renderExploreChips",
    "renderExploreSections",
  ].map(pageFunction).join("\n");

  const rendered = [];
  const api = new Function(
    "state",
    "els",
    "ACCESS_STATES",
    "uint256Decimal",
    "accessWatch",
    "listingMetadata",
    "EXPLORE_GROUPS",
    "icons",
    "escapeHtml",
    "escapeAttr",
    "emptyState",
    "bindAppActions",
    "requestListingMetadata",
    "shelfNotice",
    "marketNotice",
    "marketPendingMarkup",
    "addCardTile",
    "renderMediaCard",
    `
    const payTokens = new Map();
    const NATIVE_PAY_TOKEN = "0x0000000000000000000000000000000000000000";
    const CREATOR_CAPSULE_ID = "elastos.creator";
    const EXPLORE_ROW_LIMIT = 8;
    const itemKey = (listing) => listing.mintId || (listing.ledger + "|" + listing.tokenId);
    ${functions}
    return { renderExploreSections };
    `,
  )(
    state,
    els,
    ACCESS_STATES,
    uint256Decimal,
    {
      state: (key) => accessStates[key] || "unknown",
      listing: (key) => (noHolder[key] ? { noReachableHolder: true } : null),
    },
    new Map(),
    [
      { id: "videos", title: "Videos", shape: "video", limit: 12, matches: (mime) => mime.startsWith("video/") },
      { id: "documents", title: "Documents", shape: "page", limit: 12, matches: (mime) => mime.startsWith("application/") },
      { id: "other", title: "Other", shape: "video", limit: 12, matches: () => true },
    ],
    { media: "<svg/>" },
    String,
    String,
    (title, detail) => `<div class="empty"><h3>${title}</h3><p>${detail}</p></div>`,
    () => {},
    () => {},
    () => "",
    () => "",
    () => "",
    () => "",
    (listing) => {
      rendered.push(listing.displayName);
      return `<article data-id="${listing.tokenId || listing.mintId}">${listing.displayName}</article>`;
    },
  );
  return { state, els, rendered, ...api };
}

test("Explore hides settled unavailable and no-holder catalog items by default while preserving held and checking items", () => {
  const dead = { catalogOnly: true, ledger: "0xabc", tokenId: "0x1", displayName: "Dead Video", mimeType: "video/mp4", publishedAt: 4 };
  const noHolder = { catalogOnly: true, ledger: "0xabc", tokenId: "0x2", displayName: "No Holder Video", mimeType: "video/mp4", publishedAt: 3 };
  const checking = { catalogOnly: true, ledger: "0xabc", tokenId: "0x3", displayName: "Checking Video", mimeType: "video/mp4", publishedAt: 2 };
  const heldDead = { catalogOnly: false, mintId: "m1", ledger: "0xabc", tokenId: "0x4", displayName: "Local Held", mimeType: "video/mp4", accessState: "purchased", publishedAt: 1 };

  const h = harness({
    accessStates: { "0xabc|0x1": "unavailable", "0xabc|0x2": "available", "0xabc|0x3": "retrying", "0xabc|0x4": "unavailable" },
    noHolder: { "0xabc|0x2": true },
  });
  h.state.mediaListings = [heldDead];
  h.state.catalog = [dead, noHolder, checking];

  h.renderExploreSections();

  assert.deepEqual(h.rendered, ["Checking Video", "Local Held"]);
  assert.match(h.els.mediaChips.innerHTML, /data-action="toggle-unavailable"/);
  assert.match(h.els.mediaChips.innerHTML, /Show 2 unavailable/);

  h.rendered.length = 0;
  h.state.showUnavailable = true;
  h.renderExploreSections();
  assert.deepEqual(h.rendered, ["Dead Video", "No Holder Video", "Checking Video", "Local Held"]);
  assert.match(h.els.mediaChips.innerHTML, /Hide unavailable/);
});

test("Explore shows clear toggle empty state when every catalog item is hidden as unavailable", () => {
  const dead = { catalogOnly: true, ledger: "0xabc", tokenId: "0x1", displayName: "Dead Video", mimeType: "video/mp4", publishedAt: 1 };
  const h = harness({ accessStates: { "0xabc|0x1": "unavailable" } });
  h.state.catalog = [dead];

  h.renderExploreSections();
  assert.deepEqual(h.rendered, []);
  assert.match(h.els.storeSections.innerHTML, /No available items right now/);
  assert.match(h.els.storeSections.innerHTML, /1 unavailable item is hidden\./);
  assert.match(h.els.storeSections.innerHTML, /data-action="toggle-unavailable"/);
});

test("My listings is never filtered by unavailable catalog hiding", () => {
  const own = { catalogOnly: true, ledger: "0xabc", tokenId: "0x1", displayName: "Own Listing", mimeType: "video/mp4", accessState: "creator", publishedAt: 1 };
  const h = harness({ mediaTab: "mine", accessStates: { "0xabc|0x1": "unavailable" } });
  h.state.mediaListings = [own];
  h.renderExploreSections();
  assert.deepEqual(h.rendered, ["Own Listing"]);
  assert.doesNotMatch(h.els.mediaChips.innerHTML, /toggle-unavailable/);
});

test("Show N unavailable scopes count to active kind filter, clears on empty search, and keeps hidden items watched", () => {
  const docDead = { catalogOnly: true, ledger: "0xabc", tokenId: "0x1", displayName: "Dead Doc", mimeType: "application/pdf", price: "", quantity: "0x1", publishedAt: 2 };
  const vidLive = { catalogOnly: true, ledger: "0xabc", tokenId: "0x2", displayName: "Live Video", mimeType: "video/mp4", price: "", quantity: "0x1", publishedAt: 1 };
  const h = harness({ accessStates: { "0xabc|0x1": "unavailable", "0xabc|0x2": "available" } });
  h.state.catalog = [docDead, vidLive];

  // Under Videos filter, the unavailable Document must not trigger "Show 1 unavailable".
  h.state.exploreFilter = "videos";
  h.renderExploreSections();
  assert.deepEqual(h.rendered, ["Live Video"]);
  assert.doesNotMatch(h.els.mediaChips.innerHTML, /Show 1 unavailable/);
  // Hidden catalog item key remains retained for background recovery watch.
  assert.deepEqual(h.state.hiddenExploreAccessKeys, ["0xabc|0x1"]);

  // Empty search clears stale unavailable chip and hidden key tracking.
  h.state.exploreFilter = "all";
  h.state.search = "no-such-item-xyz";
  h.renderExploreSections();
  assert.match(h.els.storeSections.innerHTML, /No results/);
  assert.doesNotMatch(h.els.mediaChips.innerHTML, /toggle-unavailable/);
  assert.deepEqual(h.state.hiddenExploreAccessKeys, []);
});

test("catalogMimeType preserves valid MIME strings and falls back safely for categories or invalid strings", () => {
  const fnSource = pageFunction("catalogMimeType");
  const catalogMimeType = new Function(`${fnSource}; return catalogMimeType;`)();
  assert.equal(catalogMimeType("video/mp4"), "video/mp4");
  assert.equal(catalogMimeType("AUDIO/MPEG"), "audio/mpeg");
  assert.equal(catalogMimeType("image/png"), "image/png");
  assert.equal(catalogMimeType("application/pdf"), "application/pdf");
  assert.equal(catalogMimeType("video"), "video/*");
  assert.equal(catalogMimeType("unknown"), "application/octet-stream");
  assert.equal(catalogMimeType("video/mp4; bad"), "application/octet-stream");
});

test("exploreSourceItems inherits catalog publishedAt onto local adopted/granted listings without timestamp", () => {
  const fnSource = pageFunction("exploreSourceItems");
  const build = (state) => new Function("state", `${fnSource}; return exploreSourceItems();`)(state);
  const byMint = build({
    mediaTab: "explore",
    mediaListings: [
      { mintId: "m-new", ledger: "0xL", tokenId: "0x9", publishedAt: null, views: 0 },
      { mintId: "m-old", ledger: "0xL", tokenId: "0x1", publishedAt: 100, views: 5 },
    ],
    catalog: [
      { catalogOnly: true, mintId: "m-new", ledger: "0xL", tokenId: "0x9", publishedAt: 500, views: 12 },
      { catalogOnly: true, mintId: "m-old", ledger: "0xL", tokenId: "0x1", publishedAt: 100, views: 5 },
    ],
  });
  const byMintSorted = [...byMint].sort((a, b) => b.publishedAt - a.publishedAt);
  assert.equal(byMintSorted[0].mintId, "m-new");
  assert.equal(byMintSorted[0].publishedAt, 500);
  assert.equal(byMintSorted[0].views, 12);

  // Also matches by (ledger, tokenId) when catalog entry carries no mintId.
  const byItem = build({
    mediaTab: "explore",
    mediaListings: [
      { mintId: "m-adopted", ledger: "0xAbC", tokenId: "0x77", publishedAt: 0, views: 0 },
      { mintId: "m-older", ledger: "0xAbC", tokenId: "0x10", publishedAt: 200, views: 1 },
    ],
    catalog: [
      { catalogOnly: true, mintId: "", ledger: "0xabc", tokenId: "0x77", publishedAt: 900, views: 4 },
    ],
  });
  const byItemSorted = [...byItem].sort((a, b) => b.publishedAt - a.publishedAt);
  assert.equal(byItemSorted[0].mintId, "m-adopted");
  assert.equal(byItemSorted[0].publishedAt, 900);
});

test("hidden Explore no_holder item stays watched and reappears after 10 simulated minutes when holder returns", async () => {
  const {
    ACCESS_SETTLED_TTL_MS,
    createAccessWatch,
    createReadSlots,
    listingReadOutcome,
  } = await import("./market-access.js");

  let nowMs = 0;
  let calls = 0;
  const timers = [];
  const item = { catalogOnly: true, ledger: "0xabc", tokenId: "0x1", displayName: "Recovering Video", mimeType: "video/mp4", publishedAt: 10 };
  const answers = [
    listingReadOutcome({ code: "no_holder" }),
    listingReadOutcome({ code: "no_holder" }),
    listingReadOutcome({ listing: { accessState: "available", item: { ledger: "0xabc", tokenId: "0x1" } } }),
  ];

  const accessWatch = createAccessWatch({
    read: async () => answers[Math.min(calls++, answers.length - 1)],
    onChange: () => renderAndSync(),
    slots: createReadSlots(8),
    now: () => nowMs,
    setTimer: (fn, delay) => {
      const entry = { fn, at: nowMs + delay, active: true };
      timers.push(entry);
      return entry;
    },
    clearTimer: (entry) => {
      if (entry) entry.active = false;
    },
  });

  const rendered = [];
  const state = {
    destination: "media",
    mediaTab: "explore",
    mediaListings: [],
    catalog: [item],
    catalogReady: true,
    catalogLoaded: true,
    catalogNeedsApproval: false,
    catalogFailed: false,
    catalogLoading: false,
    exploreFilter: "all",
    exploreSort: "newest",
    exploreGroup: "",
    showUnavailable: false,
    hiddenExploreAccessKeys: [],
    search: "",
    apps: [],
  };
  const els = { mediaChips: { innerHTML: "" }, storeSections: { innerHTML: "" } };
  const functions = [
    "catalogLedgerKey", "exploreSourceItems", "filteredMediaListings", "formatMoney", "compactUnits",
    "cardStateName", "isSoldOut", "ownedLabel", "ownedHolding", "cardTitle", "sortExploreListings",
    "exploreSplitListings", "exploreLocalSectionMarkup", "exploreGroupFor", "exploreGroupId",
    "groupExploreListings", "renderExploreChips", "renderExploreSections",
  ].map(pageFunction).join("\n");
  const { renderExploreSections } = new Function(
    "state", "els", "ACCESS_STATES", "uint256Decimal", "accessWatch", "listingMetadata",
    "EXPLORE_GROUPS", "icons", "escapeHtml", "escapeAttr", "emptyState", "bindAppActions",
    "requestListingMetadata", "shelfNotice", "marketNotice", "marketPendingMarkup", "addCardTile", "renderMediaCard",
    `const payTokens = new Map();
     const NATIVE_PAY_TOKEN = "0x0000000000000000000000000000000000000000";
     const CREATOR_CAPSULE_ID = "elastos.creator";
     const EXPLORE_ROW_LIMIT = 8;
     const itemKey = (listing) => listing.mintId || (listing.ledger + "|" + listing.tokenId);
     ${functions}
     return { renderExploreSections };`,
  )(
    state, els, ACCESS_STATES, uint256Decimal, accessWatch, new Map(),
    [{ id: "videos", title: "Videos", shape: "video", limit: 12, matches: (m) => m.startsWith("video/") }],
    { media: "<svg/>" }, String, String,
    (title, detail) => `<div>${title}:${detail}</div>`, () => {}, () => {}, () => "", () => "", () => "", () => "",
    (listing) => {
      rendered.push(listing.displayName);
      return `<article>${listing.displayName}</article>`;
    },
  );

  function renderAndSync() {
    rendered.length = 0;
    renderExploreSections();
    const visibleOrHidden = rendered.length ? ["0xabc|0x1"] : state.hiddenExploreAccessKeys;
    accessWatch.show(visibleOrHidden);
  }

  renderAndSync();
  for (let i = 0; i < 4; i++) await new Promise((r) => setImmediate(r));
  assert.equal(calls, 1);
  assert.deepEqual(rendered, []);
  assert.deepEqual(state.hiddenExploreAccessKeys, ["0xabc|0x1"]);

  // 5 simulated minutes: still no_holder
  nowMs += ACCESS_SETTLED_TTL_MS;
  for (const t of timers.splice(0)) if (t.active) t.fn();
  for (let i = 0; i < 4; i++) await new Promise((r) => setImmediate(r));
  assert.equal(calls, 2);
  assert.deepEqual(rendered, []);

  // 10 simulated minutes: holder returns and Explore shows the listing automatically
  nowMs += ACCESS_SETTLED_TTL_MS;
  for (const t of timers.splice(0)) if (t.active) t.fn();
  for (let i = 0; i < 4; i++) await new Promise((r) => setImmediate(r));
  assert.equal(calls, 3);
  assert.deepEqual(rendered, ["Recovering Video"]);
  assert.deepEqual(state.hiddenExploreAccessKeys, []);
});

test("Marketplace categorizes parameterized or plural videos under Videos and preserves category and order on open", () => {
  const functions = ["catalogMimeType", "exploreGroupFor", "exploreSourceItems"].map(pageFunction).join("\n");
  const groupsStart = page.indexOf("const EXPLORE_GROUPS = [");
  const groupsEnd = page.indexOf("];", groupsStart);
  const groupsDecl = page.slice(groupsStart, groupsEnd + 2);
  const state = {
    mediaTab: "explore",
    catalog: [
      {
        catalogOnly: true,
        ledger: "0xabc",
        tokenId: "0x9",
        mimeType: "video/mp4",
        contentKind: "media",
        publishedAt: 1700000500,
        views: 12,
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
  const { catalogMimeType, exploreGroupFor, exploreSourceItems } = new Function(
    "state",
    `${groupsDecl}\n${functions}\nreturn { catalogMimeType, exploreGroupFor, exploreSourceItems };`,
  )(state);

  assert.equal(catalogMimeType('video/mp4; codecs="avc1.640028"'), "video/mp4");
  assert.equal(catalogMimeType("Videos"), "video/*");
  assert.equal(catalogMimeType("Audio"), "audio/*");
  assert.equal(exploreGroupFor({ mimeType: 'video/mp4; codecs="avc1.640028"' }).id, "videos");
  assert.equal(exploreGroupFor({ mimeType: "application/octet-stream", contentKind: "media" }).id, "videos");

  const merged = exploreSourceItems();
  assert.equal(merged.length, 1);
  assert.equal(merged[0].mimeType, "video/mp4");
  assert.equal(merged[0].publishedAt, 1700000500);
  assert.equal(merged[0].views, 12);
});
