#!/usr/bin/env node

// Every state an Explore card's control can be in, rendered into a real
// browser DOM and read back the way a person meets it: what the control
// says, whether it can be pressed, and what pressing it does. The markup
// comes from the page's own module (`src/market-card.js`), so this checks
// exactly what Marketplace renders.

import { createServer } from "node:http";
import { requireProductSmokePlaywright, productSmokeLaunchOptions } from "./product-smoke-browser.mjs";
import { readFile } from "node:fs/promises";
import { extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(fileURLToPath(new URL("../", import.meta.url)));
const browserRoot = join(repoRoot, "capsules/marketplace/browser");
const { chromium } = requireProductSmokePlaywright();

function assert(condition, message, details = undefined) {
  if (!condition) {
    throw new Error(`${message}${details ? `\n${JSON.stringify(details, null, 2)}` : ""}`);
  }
}

// An ordinary Home: raw `/ipfs/` reads are refused, and `/content` answers
// only a request that carries the Home token.
const HOME_TOKEN = "fixture-home-token";
const COVER_CID = `bafy${"c".repeat(55)}`;
const METADATA_CID = `bafy${"d".repeat(55)}`;
const COVER_PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
  "base64",
);
const contentReads = [];

function serveHomeContent(url, request, response) {
  if (url.pathname.startsWith("/ipfs/")) {
    response.writeHead(404).end();
    return true;
  }
  if (!url.pathname.startsWith("/content/")) {
    return false;
  }
  const token = request.headers["x-elastos-home-token"] || "";
  contentReads.push({ path: url.pathname, token });
  if (token !== HOME_TOKEN) {
    response.writeHead(404).end();
  } else if (url.pathname === `/content/${COVER_CID}`) {
    response.writeHead(200, { "content-type": "image/png" }).end(COVER_PNG);
  } else if (url.pathname === `/content/${METADATA_CID}/metadata.json`) {
    response.writeHead(200, { "content-type": "application/json" })
      .end(JSON.stringify({ name: "Harbor at dawn", image: `ipfs://${COVER_CID}` }));
  } else {
    response.writeHead(404).end();
  }
  return true;
}

const types = { ".js": "text/javascript", ".mjs": "text/javascript", ".html": "text/html", ".css": "text/css" };

function startServer() {
  const server = createServer(async (request, response) => {
    const url = new URL(request.url, "http://localhost");
    if (serveHomeContent(url, request, response)) {
      return;
    }
    if (url.pathname === "/") {
      response.writeHead(200, { "content-type": "text/html" });
      response.end('<!doctype html><html><head><link rel="stylesheet" href="/elastos-ui.css"><link rel="stylesheet" href="/marketplace.css"><link rel="stylesheet" href="/media-studio.css"></head><body><div id="card"></div><main class="media-studio"><div class="grid videos" id="videos" style="width:640px"></div></main></body></html>');
      return;
    }
    const path = join(browserRoot, url.pathname);
    if (!path.startsWith(browserRoot)) {
      response.writeHead(403).end();
      return;
    }
    try {
      const body = await readFile(path);
      response.writeHead(200, { "content-type": types[extname(path)] || "application/octet-stream" });
      response.end(body);
    } catch {
      response.writeHead(404).end();
    }
  });
  return new Promise((resolveServer) => {
    server.listen(0, "127.0.0.1", () => resolveServer(server));
  });
}

const LEDGER = `0x${"e".repeat(40)}`;
// A catalog card's state comes only from the catalog's `cardAction` and what
// a click on that card learned (`card-overrides.js`). The card never waits
// for a read, so there is no "Checking…", "Try again" or "View" state.
const cases = [
  {
    name: "an item the catalog says this person may buy",
    row: { cardAction: "buy" },
    ctx: {},
    expect: { text: "Buy", enabled: true, action: "buy-listing" },
    menu: ["Buy"],
  },
  {
    name: "a Buy click reading its listing",
    row: { cardAction: "buy" },
    ctx: { busy: true },
    expect: { text: "Buy", enabled: true, action: "buy-listing", busy: true },
    menu: ["Buy"],
  },
  {
    name: "an item the catalog says this person can open",
    row: { cardAction: "open" },
    ctx: {},
    expect: { text: "Open", enabled: true, action: "open-catalog-item" },
    menu: ["Open", "Download", "List"],
  },
  {
    name: "an item this person can open, with a copy here",
    row: { cardAction: "open" },
    ctx: { hasLocalCopy: true },
    expect: { text: "Open", enabled: true, action: "open-catalog-item" },
    menu: ["Open", "Download", "List"],
  },
  {
    name: "an owned copy being built",
    row: { cardAction: "open" },
    ctx: { downloading: true },
    expect: { text: "Opening…", enabled: false, action: "open-catalog-item" },
    menu: ["Open", "Download", "List"],
  },
  {
    name: "a Buy click found the item already owned",
    row: { cardAction: "buy" },
    ctx: { override: "already_owned" },
    expect: { text: "Open", enabled: true, action: "open-catalog-item" },
    menu: ["Open", "Download", "List"],
  },
  {
    name: "an Open click found no access",
    row: { cardAction: "open" },
    ctx: { override: "no_access" },
    expect: { text: "Buy", enabled: true, action: "buy-listing" },
    menu: ["Buy"],
  },
  {
    name: "no reachable Home serves the item",
    row: { cardAction: "open" },
    ctx: { override: "unavailable" },
    expect: { text: "Unavailable", enabled: false, action: null },
    menu: [],
  },
  {
    name: "an item whose pool is not connected to this Home",
    row: { cardAction: "buy" },
    ctx: { override: "custody_elsewhere" },
    expect: { text: "Pool not connected", enabled: null, action: null },
    menu: [],
  },
  {
    name: "an owned item whose pool is not connected to this Home",
    row: { cardAction: "open" },
    ctx: { override: "custody_elsewhere" },
    expect: { text: "Pool not connected", enabled: null, action: null },
    menu: [],
  },
  {
    name: "an item that opens on ela.city",
    row: { cardAction: "open" },
    ctx: { override: "foreign" },
    expect: { text: "Opens on ela.city", enabled: null, action: null },
    menu: [],
  },
  {
    name: "no wallet account to buy with",
    row: { cardAction: "buy" },
    ctx: { override: "no_wallet" },
    expect: { text: "Add a Wallet account", enabled: true, action: "open-wallet" },
    menu: [],
  },
];

// States the catalog-first card no longer has: none of these may appear on
// any card, whatever its state.
const RETIRED_LABELS = ["Checking…", "Try again", "View", "Purchased", "Get", "Details", "Download copy"];
const RETIRED_ACTIONS = ["retry-access", "view-listing", "download-market-copy", "listing-details"];

async function run() {
  const server = await startServer();
  const origin = `http://127.0.0.1:${server.address().port}`;
  const browser = await chromium.launch({ ...productSmokeLaunchOptions(), headless: true });
  try {
    const page = await browser.newPage();
    const pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(String(error)));
    await page.goto(`${origin}/`);
    for (const entry of cases) {
      const seen = await page.evaluate(async ({ entry, ledger }) => {
        const { catalogCardControl, catalogSecondaryActions, cardMenuMarkup } = await import("/src/market-card.js");
        const { effectiveCardAction } = await import("/src/card-overrides.js");
        const listing = { ledger, tokenId: "0x3e", ...entry.row };
        const override = entry.ctx.override || "";
        const action = effectiveCardAction(listing, override);
        const item = `data-ledger="${ledger}" data-token="0x3e"`;
        const card = document.querySelector("#card");
        // Rendered the way the page renders a catalog card: main control,
        // then its "More actions" menu.
        card.innerHTML = catalogCardControl(listing, {
          size: "",
          override,
          action,
          downloading: Boolean(entry.ctx.downloading),
          busy: Boolean(entry.ctx.busy),
        }) + cardMenuMarkup(catalogSecondaryActions({
          action,
          override,
          hasLocalCopy: Boolean(entry.ctx.hasLocalCopy),
          downloading: Boolean(entry.ctx.downloading),
          buying: Boolean(entry.ctx.busy),
        }).map((menuEntry) => ({ ...menuEntry, attrs: item })), { trigger: `data-catalog-key="${ledger}:0x3e"`, size: "" });
        const first = card.firstElementChild;
        const connect = card.querySelector('button[data-action="connect-default-pool"]');
        const pressed = [];
        card.addEventListener("click", (event) => pressed.push(event.target.dataset.action || null), { once: true });
        first.click();
        const pressedMain = [...pressed];
        const menuItems = [...card.querySelectorAll('[role="menuitem"]')].map((button) => ({
          text: button.textContent,
          action: button.dataset.action || null,
          disabled: button.getAttribute("aria-disabled") === "true" || button.disabled,
          title: button.getAttribute("title") || "",
        }));
        const pressedMenu = [];
        card.addEventListener("click", (event) => pressedMenu.push(event.target.closest("[data-action]")?.dataset.action || null));
        for (const button of card.querySelectorAll('[role="menuitem"][aria-disabled="true"]')) {
          button.click();
        }
        return {
          tag: first.tagName.toLowerCase(),
          text: first.textContent,
          visible: first.getBoundingClientRect().width > 0,
          enabled: first.tagName === "BUTTON" ? !first.disabled : null,
          busy: first.getAttribute("aria-busy") === "true",
          action: first.dataset.action || null,
          pressed: pressedMain,
          canConnect: connect?.textContent === "Connect default hosting pool"
            && !connect.disabled && connect.getAttribute("aria-disabled") !== "true",
          hasMenuTrigger: Boolean(card.querySelector('[data-action="card-menu"]')),
          menuItems,
          pressedDisabledMenu: pressedMenu,
          controlLabels: [...card.querySelectorAll("button, span")].map((node) => node.textContent.trim()),
          actions: [...card.querySelectorAll("[data-action]")].map((node) => node.dataset.action),
          accessKeys: card.querySelectorAll("[data-access-key]").length,
          buyOnCard: [...card.querySelectorAll("button")].some((button) => button.textContent === "Buy"),
        };
      }, { entry, ledger: LEDGER });
      assert(seen.visible, `${entry.name}: the control is shown`, seen);
      assert(seen.text === entry.expect.text, `${entry.name}: it says ${entry.expect.text}`, seen);
      assert(seen.enabled === entry.expect.enabled, `${entry.name}: pressable is ${entry.expect.enabled}`, seen);
      assert(seen.action === entry.expect.action, `${entry.name}: it does ${entry.expect.action}`, seen);
      assert(seen.busy === Boolean(entry.expect.busy || entry.ctx.downloading),
        `${entry.name}: the control is busy only while its click works`, seen);
      if (entry.expect.enabled === false) {
        assert(seen.pressed.length === 0, `${entry.name}: a disabled control does nothing when pressed`, seen);
      }
      assert(seen.canConnect === (entry.ctx.override === "custody_elsewhere"),
        `${entry.name}: only an unconnected pool offers the connection action`, seen);
      if (entry.expect.action !== "buy-listing" && !entry.menu.includes("Buy")) {
        assert(!seen.buyOnCard, `${entry.name}: no Buy anywhere on the card`, seen);
      }
      // The ⋯ menu follows what this person holds, and an out-of-reach card
      // has none.
      assert(seen.hasMenuTrigger === entry.menu.length > 0,
        `${entry.name}: a "More actions" menu only when it has something to offer`, seen);
      assert(JSON.stringify(seen.menuItems.map((menuItem) => menuItem.text)) === JSON.stringify(entry.menu),
        `${entry.name}: the menu offers ${entry.menu.join(", ") || "nothing"}`, seen);
      if (entry.menu.includes("List")) {
        const list = seen.menuItems.find((menuItem) => menuItem.text === "List");
        assert(list.disabled && list.action === null && list.title === "Listing is coming soon",
          `${entry.name}: List is shown but disabled until listing exists`, seen);
        const download = seen.menuItems.find((menuItem) => menuItem.text === "Download");
        if (entry.ctx.hasLocalCopy) {
          assert(download.disabled && download.action === null && download.title === "Already in this Home",
            `${entry.name}: Download is disabled once this Home holds a copy`, seen);
        } else {
          assert(download.action === "download-catalog-copy" && download.disabled === Boolean(entry.ctx.downloading),
            `${entry.name}: Download fetches a copy unless one is being built`, seen);
        }
        assert(seen.pressedDisabledMenu.every((pressedAction) => pressedAction === null || pressedAction === "card-menu"),
          `${entry.name}: a disabled menu entry does nothing when pressed`, seen);
      }
      // Retired states: no waiting, retry, view or purchased label, and no
      // card is named for an access watch.
      const retired = seen.controlLabels.filter((label) => RETIRED_LABELS.includes(label));
      assert(retired.length === 0, `${entry.name}: no retired label on the card`, { retired, seen });
      const retiredActions = seen.actions.filter((action) => RETIRED_ACTIONS.includes(action));
      assert(retiredActions.length === 0, `${entry.name}: no retired action on the card`, { retiredActions, seen });
      assert(seen.accessKeys === 0, `${entry.name}: no card is named for an access watch`, seen);
    }
    // Covers and titles on an ordinary Home come from the token-carrying
    // content store; the raw `/ipfs/` route is refused.
    const cover = await page.evaluate(async ({ token, coverCid, metadataCid }) => {
      const { createContentReader, hydrateContentImages } = await import("/src/content-reads.js");
      const reader = createContentReader({ token });
      const metadata = await reader.json(metadataCid, "metadata.json");
      const card = document.querySelector("#card");
      card.innerHTML = `<div class="thumb app-icon-raster"><img class="app-icon-img" data-content-cid="${coverCid}" alt=""></div>
        <img class="raw" src="/ipfs/${coverCid}" alt="">`;
      const image = card.querySelector("img[data-content-cid]");
      const loaded = new Promise((resolve) => {
        image.addEventListener("load", () => resolve(true), { once: true });
        image.addEventListener("error", () => resolve(false), { once: true });
      });
      const raw = card.querySelector("img.raw");
      const rawSettled = raw.complete ? Promise.resolve() : new Promise((resolve) => {
        raw.addEventListener("load", resolve, { once: true });
        raw.addEventListener("error", resolve, { once: true });
      });
      hydrateContentImages(card, reader);
      const shown = await loaded;
      await rawSettled;
      return {
        title: metadata && metadata.name,
        shown,
        width: image.naturalWidth,
        blob: image.src.startsWith("blob:"),
        rawWidth: raw.naturalWidth,
      };
    }, { token: HOME_TOKEN, coverCid: COVER_CID, metadataCid: METADATA_CID });
    assert(cover.title === "Harbor at dawn", "The item title comes from its metadata read with the Home token", cover);
    assert(cover.shown && cover.width === 1 && cover.blob, "The cover renders from a blob URL", cover);
    assert(cover.rawWidth === 0, "The raw /ipfs/ route stays refused on an ordinary Home", cover);
    assert(contentReads.length === 2 && contentReads.every((read) => read.token === HOME_TOKEN),
      "Every content read carries the Home token, once per CID", contentReads);
    // PR5 point 2: a video card with no cover keeps its full-width 16:9
    // picture area under the shipping CSS, and its placeholder glyph shows.
    const coverless = await page.evaluate(async () => {
      const { formatBadge } = await import("/src/market-card.js");
      const grid = document.querySelector("#videos");
      grid.innerHTML = `<article class="card video store-row-media">
        <div class="thumb app-icon-raster">
          <div class="video-fallback app-icon-glyph"><svg class="icon" viewBox="0 0 24 24"></svg></div>
          <span class="tag left">${formatBadge({ mimeType: "video/*" })}</span>
        </div>
        <div class="card-body"><h3 class="card-title">No cover</h3></div>
      </article>`;
      const card = grid.querySelector(".card");
      const thumb = card.querySelector(".thumb").getBoundingClientRect();
      const glyph = getComputedStyle(card.querySelector(".video-fallback")).color;
      const surface = getComputedStyle(card.querySelector(".thumb")).backgroundColor;
      return {
        card: card.getBoundingClientRect().width,
        width: thumb.width,
        height: thumb.height,
        glyph,
        surface,
        badge: card.querySelector(".tag").textContent,
      };
    });
    assert(coverless.width > 200 && Math.abs(coverless.width - coverless.card) <= 2,
      "A coverless video card keeps its full-width picture area", coverless);
    assert(Math.abs(coverless.width / coverless.height - 16 / 9) < 0.05,
      "A coverless video card keeps its 16:9 picture area", coverless);
    assert(coverless.glyph !== "rgb(58, 62, 74)" && coverless.glyph !== coverless.surface,
      "The placeholder glyph is drawn in the theme's secondary text colour", coverless);
    assert(coverless.badge === "VIDEO", "A wildcard MIME's badge names its kind", coverless);
    await page.evaluate(() => document.querySelector("#card").replaceChildren());
    // A state's text and button stay inside the card, beside or under the
    // price, on the narrowest shelf cards (marketplace.js SHELF_CARD_WIDTH).
    for (const [kind, width, formFactor] of [
      ["video", 300, "desktop"], ["doc", 196, "desktop"], ["video", 300, "phone"], ["doc", 196, "phone"],
    ]) {
      for (const entry of cases) {
        const fit = await page.evaluate(async ({ entry, ledger, kind, width, formFactor }) => {
          const { catalogCardControl, catalogSecondaryActions, cardMenuMarkup } = await import("/src/market-card.js");
          const { effectiveCardAction } = await import("/src/card-overrides.js");
          const listing = { ledger, tokenId: "0x3e", ...entry.row };
          const override = entry.ctx.override || "";
          const action = effectiveCardAction(listing, override);
          const size = kind === "doc" ? "btn-sm" : "";
          document.documentElement.dataset.elFormFactor = formFactor;
          const grid = document.querySelector("#videos");
          grid.className = `grid shelf ${kind}s`;
          grid.style.width = `${width}px`;
          grid.innerHTML = `<article class="card ${kind} store-row-media">
            <div class="card-foot">
              <div><div class="price">0.1654 <small>USDC</small></div>${kind === "doc" ? "" : '<div class="stock">10 available</div>'}</div>
              <div class="card-actions">${cardMenuMarkup(catalogSecondaryActions({ action, override }), { trigger: "", size })}${
                catalogCardControl(listing, { ...entry.ctx, size, override, action })}</div>
            </div>
          </article>`;
          await document.fonts.ready;
          const card = grid.querySelector(".card").getBoundingClientRect();
          const parts = [...grid.querySelectorAll(".card-foot .price, .card-actions > *")].map((node) => {
            const box = node.getBoundingClientRect();
            return {
              text: node.textContent.trim().slice(0, 40),
              left: Math.round(box.left - card.left),
              right: Math.round(card.right - box.right),
              clipped: node.scrollWidth > node.clientWidth + 1 || node.scrollHeight > node.clientHeight + 1,
            };
          });
          return { width: card.width, parts };
        }, { entry, ledger: LEDGER, kind, width, formFactor });
        assert(fit.width === width, `${entry.name}: the ${kind} card is ${width}px wide`, fit);
        assert(fit.parts.every((part) => part.left >= 0 && part.right >= 0 && !part.clipped),
          `${entry.name}: nothing is cut off on a ${formFactor} ${kind} card`, fit);
      }
    }
    await page.evaluate(() => delete document.documentElement.dataset.elFormFactor);
    assert(pageErrors.length === 0, "The card module must render without page errors.", pageErrors);
  } finally {
    await browser.close();
    server.close();
  }
  console.log(`marketplace-card-states-dom-smoke: OK (${cases.length} catalog card states with their menus, token cover and title, coverless card layout)`);
}

await run();
