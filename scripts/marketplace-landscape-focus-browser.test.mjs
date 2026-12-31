import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { importProductSmokePlaywright, productSmokeLaunchOptions } from "./product-smoke-browser.mjs";
import { windowTestOptions } from "./lib/walletconnect-window-resources.mjs";

const repoRoot = resolve(fileURLToPath(new URL("../", import.meta.url)));
const browserRoot = join(repoRoot, "capsules/marketplace/browser");
const homeNavPath = join(repoRoot, "capsules/home/browser/home-navigation-client.js");

const MIME = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
};

const LEDGER = `0x${"aa".repeat(20)}`;
const SELLER = `0x${"bb".repeat(20)}`;
const USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const ASSET_CID = "bafybeigvnnulsmbnexrvyspkzpem6qjcgsbu4zjkefisghju6vuo7c7rs4";
const TOKEN_ID = "0x1";
const SUBJECT = "11".repeat(16);

function makeCatalogItems() {
  return [1, 2, 3, 4].map((n) => ({
    chainNamespace: "eip155:8453",
    network: "base-mainnet",
    ledger: LEDGER,
    tokenId: `0x${n}`,
    operative: `0x${"cc".repeat(20)}`,
    displayName: `Landscape Item ${n}`,
    channelName: "Test Channel",
    contentCategory: "video",
    price: "1000000",
    payToken: USDC,
    quantity: 3,
    assetUri: `elastos://${ASSET_CID}`,
    playbackCompatibility: "elastos",
    item: {
      chain_namespace: "eip155:8453",
      network: "base-mainnet",
      ledger: LEDGER,
      token_id: `0x${n}`,
    },
    offers: n === 1 ? [] : [{ seller: SELLER, price: "0xf4240", payToken: USDC, quantity: "0x3" }],
    cardAction: "buy",
  }));
}

async function startFixtureServer() {
  let listingMode = "empty";
  const server = createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    const json = (status, body) => {
      res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(body));
    };
    if (url.pathname === "/api/capsules/catalog") {
      return json(200, { schema: "elastos.capsules.catalog/v1", policy: { protected_content: true }, model_catalog_state: "unconfigured", capsules: [] });
    }
    if (url.pathname === "/api/capsules/interfaces") {
      return json(200, { interfaces: [] });
    }
    if (url.pathname === "/api/apps/marketplace/items") {
      return json(200, {
        asOf: Math.floor(Date.now() / 1000),
        unavailable: false,
        needsApproval: false,
        hasWalletAccount: true,
        chainNamespace: "eip155:8453",
        accessSubject: SUBJECT,
        items: makeCatalogItems(),
        offset: 0,
        nextOffset: null,
        total: 4,
        payTokens: [{ address: USDC, symbol: "USDC", decimals: 6 }],
        finalityLagSecs: 0,
      });
    }
    if (url.pathname === "/api/apps/marketplace/pay-tokens") {
      return json(200, { payTokens: [{ address: USDC, symbol: "USDC", decimals: 6 }] });
    }
    if (url.pathname === "/api/apps/marketplace/channels") {
      return json(200, { asOf: 1, stale: false, unavailable: false, needsApproval: false, channels: [] });
    }
    if (url.pathname === "/api/provider/object/list_runtime_custody") {
      return json(200, { status: "ok", data: { schema: "elastos.library.runtime-custody-listings/v1", truncated: false, listings: [] } });
    }
    if (url.pathname === "/favicon.ico") {
      res.writeHead(204);
      return res.end();
    }
    if (url.pathname === "/api/protected-content/default-pool/status") {
      return json(200, { state: "ready" });
    }
    if (url.pathname === "/api/apps/marketplace/listing") {
      const offers = listingMode === "available"
        ? [{ seller: SELLER, quantity: "0x2", price: "0xf4240", pay_token: USDC, payment_processor: `0x${"dd".repeat(20)}` }]
        : [];
      const accessUnknown = listingMode === "access-unknown";
      return json(200, {
        schema: "elastos.marketplace.listing/v1",
        item: {
          chain_namespace: "eip155:8453",
          network: "base-mainnet",
          ledger: LEDGER,
          token_id: TOKEN_ID,
          operative: `0x${"cc".repeat(20)}`,
          kid: `0x${"ee".repeat(16)}`,
        },
        asset: {
          uri: `elastos://${ASSET_CID}`,
          title: "Landscape Item 1",
          description: "",
          cover_cid: null,
          category: "video",
          mime_type: "video/mp4",
          readability: "verified",
        },
        access_state: "available",
        ...(accessUnknown ? { access_unknown: true } : {}),
        access_subject: SUBJECT,
        custody_route: "pool",
        playback_compatibility: "elastos",
        offers,
        source: { start: "item", read_at_block: "0x2a" },
      });
    }
    if (url.pathname.startsWith("/apps/home/home-navigation-client.js")) {
      const bytes = await readFile(homeNavPath);
      res.writeHead(200, { "content-type": MIME[".js"] });
      return res.end(bytes);
    }
    if (url.pathname.startsWith("/content/")) {
      res.writeHead(404);
      return res.end("not found");
    }
    if (url.pathname.startsWith("/apps/marketplace/")) {
      const rel = url.pathname.slice("/apps/marketplace/".length) || "index.html";
      const file = join(browserRoot, rel);
      try {
        const bytes = await readFile(file);
        res.writeHead(200, { "content-type": MIME[extname(file)] || "application/octet-stream" });
        return res.end(bytes);
      } catch {
        res.writeHead(404);
        return res.end("not found");
      }
    }
    res.writeHead(404);
    res.end("not found");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    setListingMode: (mode) => { listingMode = mode; },
    close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }),
  };
}

function columnCount(boxes) {
  if (boxes.length < 2) return boxes.length;
  const firstTop = boxes[0].top;
  return boxes.filter((b) => Math.abs(b.top - firstTop) <= 8).length;
}

const playwright = await importProductSmokePlaywright();

for (const engine of ["chromium", "webkit"]) {
  test(`Marketplace landscape layout and offer focus survive refresh and Escape in ${engine}`, windowTestOptions(engine, 45000), async (t) => {
    const fixture = await startFixtureServer();
    t.after(() => fixture.close());
    const browser = await playwright[engine].launch({
      headless: true,
      ...(engine === "chromium" ? { channel: "chromium", ...productSmokeLaunchOptions() } : {}),
    });
    try {
      const page = await browser.newPage({ viewport: { width: 844, height: 390 } });
      await page.goto(`${fixture.baseUrl}/apps/marketplace/?home_origin=${encodeURIComponent(fixture.baseUrl)}#home_token=test-token`, {
        waitUntil: "networkidle",
      });
      await page.locator(".pc2-card").first().waitFor();

      const checkGrid = async (label, { phoneMode, minCols, maxCols, maxFirstTop }) => {
        await page.evaluate((enabled) => {
          if (enabled) document.documentElement.setAttribute("data-el-form-factor", "phone");
          else document.documentElement.removeAttribute("data-el-form-factor");
        }, phoneMode);
        await page.waitForTimeout(80);
        const metrics = await page.evaluate(() => {
          const cards = [...document.querySelectorAll(".pc2-card")].map((el) => {
            const r = el.getBoundingClientRect();
            return { top: Math.round(r.top), bottom: Math.round(r.bottom), left: Math.round(r.left), width: Math.round(r.width) };
          });
          const firstThumb = document.querySelector(".pc2-card .thumb")?.getBoundingClientRect();
          return {
            cards,
            firstThumbTop: firstThumb ? Math.round(firstThumb.top) : null,
            overflowX: document.documentElement.scrollWidth > window.innerWidth + 1,
            scrollW: document.documentElement.scrollWidth,
            innerW: window.innerWidth,
          };
        });
        const cols = columnCount(metrics.cards);
        assert.equal(metrics.overflowX, false, `${engine} ${label}: horizontal overflow ${metrics.scrollW} > ${metrics.innerW}`);
        assert.ok(cols >= minCols && cols <= maxCols, `${engine} ${label}: expected ${minCols}..${maxCols} columns, got ${cols}`);
        assert.ok(metrics.firstThumbTop !== null && metrics.firstThumbTop <= maxFirstTop, `${engine} ${label}: first cover top=${metrics.firstThumbTop} > ${maxFirstTop}`);
        return { cols, ...metrics };
      };

      // Landscape phone (844x390 and 852x393)
      const l844 = await checkGrid("landscape-844x390-phone", { phoneMode: true, minCols: 3, maxCols: 4, maxFirstTop: 130 });
      assert.ok(l844.cards[0].bottom <= 390, `${engine} 844x390 first row bottom ${l844.cards[0].bottom} should fit above fold`);

      await page.setViewportSize({ width: 852, height: 393 });
      await checkGrid("landscape-852x393-phone", { phoneMode: true, minCols: 3, maxCols: 4, maxFirstTop: 130 });

      // Tablet (768x1024)
      await page.setViewportSize({ width: 768, height: 1024 });
      await checkGrid("tablet-768x1024", { phoneMode: false, minCols: 2, maxCols: 4, maxFirstTop: 420 });

      // Portrait phone (390x844)
      await page.setViewportSize({ width: 390, height: 844 });
      await checkGrid("portrait-390x844-phone", { phoneMode: true, minCols: 1, maxCols: 1, maxFirstTop: 130 });

      // Offer sheet keyboard focus: open -> detach trigger via re-render -> Check availability -> Check access -> Escape
      await page.setViewportSize({ width: 844, height: 390 });
      await page.evaluate(() => document.documentElement.setAttribute("data-el-form-factor", "phone"));
      const trigger = page.locator(`.pc2-card .card-actions > button[data-ledger="${LEDGER}"][data-token="${TOKEN_ID}"]`).first();
      await trigger.focus();
      await page.keyboard.press("Enter");
      await page.locator("#detail-modal.active [data-action='refresh-availability']").waitFor();

      // Simulate a background re-render replacing the card DOM while the sheet is open.
      await page.evaluate(({ ledger, tokenId }) => {
        const old = document.querySelector(`.pc2-card .card-actions > button[data-ledger="${ledger}"][data-token="${tokenId}"]`);
        if (old) old.replaceWith(old.cloneNode(true));
      }, { ledger: LEDGER, tokenId: TOKEN_ID });

      // Refresh availability (stays in offer sheet and retains focus inside sheet).
      fixture.setListingMode("access-unknown");
      await page.locator("#detail-modal.active [data-action='refresh-availability']").focus();
      await page.keyboard.press("Enter");
      await page.locator("#detail-modal.active [data-action='check-access']").waitFor();
      assert.equal(
        await page.evaluate(() => Boolean(document.querySelector("#detail-content")?.contains(document.activeElement))),
        true,
        `${engine}: focus must stay inside offer sheet after Check availability`,
      );

      // Check access (stays in offer sheet and retains focus inside sheet).
      fixture.setListingMode("available");
      await page.locator("#detail-modal.active [data-action='check-access']").focus();
      await page.keyboard.press("Enter");
      await page.locator("#detail-modal.active .offer-row button[data-action='buy-offer']").waitFor();
      assert.equal(
        await page.evaluate(() => Boolean(document.querySelector("#detail-content")?.contains(document.activeElement))),
        true,
        `${engine}: focus must stay inside offer sheet after Check access`,
      );

      // Escape dismisses and returns focus to the live re-rendered card button (not document.body).
      await page.keyboard.press("Escape");
      await page.waitForFunction(() => !document.querySelector("#detail-modal")?.classList.contains("active"));
      const restored = await page.evaluate(({ ledger, tokenId }) => {
        const el = document.activeElement;
        return {
          tag: el?.tagName || "",
          ledger: el?.dataset?.ledger || "",
          token: el?.dataset?.token || "",
          isBody: el === document.body,
          matchesItem: el?.dataset?.ledger === ledger && el?.dataset?.token === tokenId,
        };
      }, { ledger: LEDGER, tokenId: TOKEN_ID });
      assert.equal(restored.isBody, false, `${engine}: Escape must not drop focus to document.body`);
      assert.equal(restored.matchesItem, true, `${engine}: Escape must return focus to live card button (${JSON.stringify(restored)})`);
    } finally {
      await browser.close();
    }
  });
}
