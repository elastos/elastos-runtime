import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { productSmokeLaunchOptions, requireProductSmokePlaywright } from "./product-smoke-browser.mjs";

const repoRoot = resolve(fileURLToPath(new URL("../", import.meta.url)));
const browserRoot = join(repoRoot, "capsules/marketplace/browser");
const homeNavPath = join(repoRoot, "capsules/home/browser/home-navigation-client.js");
const { chromium } = requireProductSmokePlaywright();

const HOME_TOKEN = "marketplace-revert-recovery-token";
const LEDGER = `0x${"14".repeat(20)}`;
const OPERATIVE = `0x${"24".repeat(20)}`;
const SELLER = `0x${"34".repeat(20)}`;
const PROCESSOR = `0x${"44".repeat(20)}`;
const USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const TOKEN_ID = "0x7";
const CID = "bafybeigvnnulsmbnexrvyspkzpem6qjcgsbu4zjkefisghju6vuo7c7rs4";
const KID = `0x${"9a".repeat(16)}`;
const MIME_TYPES = {
  ".css": "text/css",
  ".html": "text/html",
  ".js": "text/javascript",
  ".mjs": "text/javascript",
  ".svg": "image/svg+xml",
};

function listingResponse(offers) {
  return {
    schema: "elastos.marketplace.listing/v1",
    item: {
      chain_namespace: "eip155:8453",
      network: "base-mainnet",
      ledger: LEDGER,
      token_id: TOKEN_ID,
      operative: OPERATIVE,
      kid: KID,
    },
    asset: {
      uri: `elastos://${CID}`,
      title: "Last Copy Film",
      description: "",
      cover_cid: null,
      category: "video",
      mime_type: "video/mp4",
      readability: "verified",
    },
    offers,
    access_state: "available",
    source: { start: "item", read_at_block: "0x100" },
  };
}

function catalogRow() {
  return {
    ledger: LEDGER,
    tokenId: TOKEN_ID,
    operative: OPERATIVE,
    sellerAddress: SELLER,
    metadataCid: CID,
    displayName: "Last Copy Film",
    contentCategory: "video",
    price: "150000",
    payToken: USDC,
    quantity: 1,
    opType: 2,
    views: 4,
    publishedAt: 1_790_000_000,
    playbackCompatibility: "elastos",
    protectionTypes: ["cenc:elastos-pq-hybrid-threshold-v1"],
    item: {
      chain_namespace: "eip155:8453",
      network: "base-mainnet",
      ledger: LEDGER,
      token_id: TOKEN_ID,
      kid: KID,
    },
    assetUri: `elastos://${CID}`,
    offers: [{ seller: SELLER, price: "0x249f0", payToken: USDC, quantity: "0x1", paymentProcessor: PROCESSOR }],
    cardAction: "buy",
  };
}

function sendJson(res, payload, status = 200) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(payload));
}

test("transaction_reverted invalidates stale Buy, refreshes live sold-out state, and completes after restock", async () => {
  const events = { listingRequests: 0, buyRequests: 0 };
  let liveOffers = [];
  let revertNextBuy = true;

  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    if (url.pathname === "/apps/home/home-navigation-client.js") {
      res.writeHead(200, { "content-type": "text/javascript" });
      res.end(await readFile(homeNavPath));
      return;
    }
    if (url.pathname === "/api/apps/marketplace/items") {
      sendJson(res, {
        asOf: 1_790_000_000,
        unavailable: false,
        needsApproval: false,
        items: [catalogRow()],
        total: 1,
        offset: 0,
        nextOffset: null,
        finalityLagSecs: 0,
      });
      return;
    }
    if (url.pathname === "/api/apps/marketplace/pay-tokens") {
      sendJson(res, { tokens: [{ symbol: "USDC", address: USDC, decimals: 6 }] });
      return;
    }
    if (url.pathname === "/api/apps/marketplace/channels") {
      sendJson(res, { channels: [] });
      return;
    }
    if (url.pathname === "/favicon.ico") {
      res.writeHead(204).end();
      return;
    }
    if (url.pathname === "/api/provider/object/list_runtime_custody") {
      sendJson(res, {
        status: "ok",
        data: {
          schema: "elastos.library.runtime-custody-listings/v1",
          truncated: false,
          listings: [],
        },
      });
      return;
    }
    if (url.pathname === "/api/protected-content/default-pool/status") {
      sendJson(res, { connected: true, configured: true });
      return;
    }
    if (url.pathname === "/api/capsules/catalog") {
      sendJson(res, {
        schema: "elastos.capsules.catalog/v1",
        capsules: [],
        model_catalog_state: "verified",
        policy: { protected_content: true },
      });
      return;
    }
    if (url.pathname === "/api/capsules/interfaces") {
      sendJson(res, { interfaces: [] });
      return;
    }
    if (url.pathname === "/api/apps/services/summary") {
      sendJson(res, { remote_services: [] });
      return;
    }
    if (url.pathname === "/api/provider/model/offers_list") {
      sendJson(res, { status: "ok", data: { offers: [] } });
      return;
    }
    if (url.pathname === "/api/apps/marketplace/listing") {
      events.listingRequests += 1;
      sendJson(res, listingResponse(liveOffers));
      return;
    }
    if (url.pathname === "/api/provider/object/buy_offer") {
      events.buyRequests += 1;
      if (revertNextBuy) {
        revertNextBuy = false;
        sendJson(res, {
          status: "error",
          code: "transaction_reverted",
          message: "The purchase transaction reverted on chain.",
        });
        return;
      }
      sendJson(res, {
        status: "ok",
        data: {
          schema: "elastos.marketplace.buy-offer-complete/v1",
          item: {
            chain_namespace: "eip155:8453",
            network: "base-mainnet",
            ledger: LEDGER,
            token_id: TOKEN_ID,
            operative: OPERATIVE,
            kid: KID,
          },
          asset_uri: `elastos://${CID}`,
          adoption: "adopted",
        },
      });
      return;
    }
    if (url.pathname.startsWith("/content/") || url.pathname.startsWith("/ipfs/")) {
      res.writeHead(404).end();
      return;
    }
    const rel = url.pathname === "/" ? "/index.html" : url.pathname;
    const filePath = join(browserRoot, rel);
    if (!filePath.startsWith(browserRoot)) {
      res.writeHead(403).end();
      return;
    }
    try {
      const content = await readFile(filePath);
      res.writeHead(200, { "content-type": MIME_TYPES[extname(filePath)] || "application/octet-stream" });
      res.end(content);
    } catch {
      res.writeHead(404).end();
    }
  });

  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  const { port } = server.address();
  const origin = `http://127.0.0.1:${port}`;
  let browser;
  try {
    browser = await chromium.launch({ headless: true, ...productSmokeLaunchOptions() });
    const page = await browser.newPage({ viewport: { width: 1280, height: 860 } });
    page.setDefaultTimeout(8000);
    await page.goto(`${origin}/?home_origin=${encodeURIComponent(origin)}#home_token=${HOME_TOKEN}`);

    const cardBuy = page.locator(`button.btn-primary[data-action="buy-listing"][data-ledger="${LEDGER}"][data-token="${TOKEN_ID}"]`);
    await cardBuy.waitFor();
    await cardBuy.click();

    const activeBuy = page.locator('[data-action="buy-offer"]');
    await activeBuy.waitFor();
    assert.equal(events.listingRequests, 0, "initial catalog-first sheet uses cached offer");
    await activeBuy.click();

    const refreshBtn = page.locator('[data-action="refresh-availability"]');
    await refreshBtn.waitFor();
    assert.equal(await page.locator('[data-action="buy-offer"]').count(), 0, "stale Buy must be disabled after revert");
    assert.equal(await page.locator(".offer-row-action button[disabled]").count(), 1);
    assert.equal(events.buyRequests, 1);

    // Sold out on first live check: real HTTP request sent, zero active Buy buttons, refresh stays available.
    liveOffers = [];
    await refreshBtn.click();
    await page.locator(".offer-row-empty").filter({ hasText: "No live offers." }).waitFor();
    assert.equal(events.listingRequests, 1, "Check availability must issue a live listing read");
    assert.equal(await page.locator('[data-action="buy-offer"]').count(), 0);
    await refreshBtn.waitFor();

    // Creator restocks 1 copy; second live check brings fresh active Buy and completes purchase.
    liveOffers = [{
      seller: SELLER,
      quantity: "0x1",
      price: "0x30d40",
      pay_token: USDC,
      payment_processor: PROCESSOR,
    }];
    await refreshBtn.click();
    await page.locator('[data-action="buy-offer"]').waitFor();
    assert.equal(events.listingRequests, 2, "second Check availability must fetch restocked offer");
    await page.locator('[data-action="buy-offer"]').click();
    await page.locator("#toast").filter({ hasText: /Bought\. The item is in your Library\./ }).waitFor();
    assert.equal(events.buyRequests, 2);
  } finally {
    await browser?.close();
    server.close();
  }
});
