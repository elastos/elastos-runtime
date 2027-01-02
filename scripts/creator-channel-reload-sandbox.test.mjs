import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { productSmokeLaunchOptions, requireProductSmokePlaywright } from "./product-smoke-browser.mjs";
import { windowTestOptions } from "./lib/walletconnect-window-resources.mjs";
import { setPhoneFormFactor } from "./lib/phone-drawer-assert.mjs";

const ROOT = resolve(fileURLToPath(new URL("../", import.meta.url)));
const CREATOR_DIR = join(ROOT, "capsules/creator/browser");
const HOME_NAV = join(ROOT, "capsules/home/browser/home-navigation-client.js");
const MIME = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
};

function sendJson(res, body, status = 200) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "access-control-allow-origin": "*",
    "access-control-allow-headers": "accept, content-type, x-elastos-home-token",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(payload),
    "cache-control": "no-store",
  });
  res.end(payload);
}

async function startCreatorReloadFixture() {
  const createCalls = [];
  const effectsByKey = new Map();
  let effectSeq = 0;

  const server = createServer(async (req, res) => {
    res.setHeader("connection", "close");
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "access-control-allow-origin": "*",
        "access-control-allow-headers": "accept, content-type, x-elastos-home-token",
        "access-control-allow-methods": "GET, POST, OPTIONS",
      });
      res.end();
      return;
    }
    const url = new URL(req.url || "/", "http://127.0.0.1");
    if (url.pathname === "/host.html") {
      const origin = `http://127.0.0.1:${server.address().port}`;
      const html = `<!doctype html><html><body style="margin:0">
        <iframe id="creator" title="Creator" sandbox="allow-scripts allow-forms" style="width:100vw;height:100vh;border:0"
          src="/apps/creator/?home_origin=${encodeURIComponent(origin)}#home_token=fixture-creator"></iframe>
        <script>
          window.reloadCreator = () => {
            const frame = document.getElementById("creator");
            frame.src = "/apps/creator/?home_origin=${encodeURIComponent(origin)}&reload=" + Date.now() + "#home_token=fixture-creator";
          };
        </script>
      </body></html>`;
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(html);
      return;
    }
    if (url.pathname === "/apps/home/home-navigation-client.js") {
      const body = await readFile(HOME_NAV);
      res.writeHead(200, {
        "access-control-allow-origin": "*",
        "content-type": "application/javascript; charset=utf-8",
      });
      res.end(body);
      return;
    }
    if (url.pathname.startsWith("/apps/creator/")) {
      const origin = `http://127.0.0.1:${server.address().port}`;
      const rel = url.pathname.slice("/apps/creator/".length) || "index.html";
      if (rel.includes("..")) return sendJson(res, {}, 404);
      const body = await readFile(join(CREATOR_DIR, rel));
      const headers = {
        "access-control-allow-origin": "*",
        "content-type": MIME[extname(rel)] || "application/octet-stream",
        "cache-control": "no-store",
      };
      if (rel === "index.html") {
        headers["content-security-policy"] =
          `sandbox allow-scripts allow-forms allow-downloads; default-src ${origin}; media-src blob:; script-src 'self' 'wasm-unsafe-eval' ${origin}; style-src ${origin} 'unsafe-inline'; img-src ${origin} blob: data:; connect-src ${origin} ${origin.replace(/^http/, "ws")}; frame-src ${origin}; object-src 'none'; base-uri 'none'; form-action ${origin}`;
      }
      res.writeHead(200, headers);
      res.end(body);
      return;
    }
    if (url.pathname === "/api/creator/channels") {
      return sendJson(res, {
        channels: [],
        payTokens: [{ symbol: "ETH", decimals: 18, address: "0x0000000000000000000000000000000000000000" }],
        pools: [],
      });
    }
    if (url.pathname === "/api/apps/creator/public-ipfs") {
      return sendJson(res, { state: "ready", ready: true });
    }
    if (url.pathname === "/api/apps/creator/recovery") {
      return sendJson(res, { available: true, status: "ready" });
    }
    if (url.pathname === "/api/creator/channels/create") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body = raw ? JSON.parse(raw) : {};
      createCalls.push(body);
      // Mirror Runtime-authoritative reconciliation keyed by channel terms, not client request_id.
      const key = `${String(body.name || "").trim()}\0${String(body.uri || "").trim()}`;
      if (!effectsByKey.has(key)) {
        effectSeq += 1;
        effectsByKey.set(key, `transaction-effect:sha256:${String(effectSeq).padStart(64, "0")}`);
      }
      return sendJson(res, {
        status: "awaiting_approval",
        effect_id: effectsByKey.get(key),
        fee_wei: "5000000000000000",
        fee_display: "0.005 ETH",
        network_label: "Base",
        approval_summary: `Create private channel '${body.name}' on Base · Channel fee: 0.005 ETH (plus network gas)`,
        external_signer: false,
        connector_id: null,
      });
    }
    return sendJson(res, {}, 200);
  });

  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  return {
    origin: `http://127.0.0.1:${server.address().port}`,
    createCalls,
    effectsByKey,
    close: () => new Promise((ok) => {
      server.closeAllConnections?.();
      server.close(ok);
    }),
  };
}

const playwright = requireProductSmokePlaywright();

for (const engine of ["chromium", "webkit"]) {
  test(`Creator keeps file actions and the next step in view in ${engine}`,
    windowTestOptions(engine, 45000), async () => {
      const fixture = await startCreatorReloadFixture();
      let browser;
      try {
        browser = await playwright[engine].launch({
          headless: true,
          ...(engine === "chromium" ? productSmokeLaunchOptions() : {}),
        });
        const page = await browser.newPage({ viewport: { width: 1040, height: 604 }, reducedMotion: "reduce" });
        page.setDefaultTimeout(8000);
        await page.goto(`${fixture.origin}/host.html`);
        const frame = await (await page.waitForSelector("#creator")).contentFrame();
        await frame.locator("#drop").waitFor();
        const checkBounds = async (selector, vertical = false) => {
          const box = await frame.locator(selector).evaluate((node) => {
            const { left, right, top, bottom, width } = node.getBoundingClientRect();
            return { left, right, top, bottom, width, viewport: innerWidth, height: innerHeight };
          });
          const label = `${selector} ${JSON.stringify(box)}`;
          assert.ok(box.width > 0 && box.left >= 0 && box.right <= box.viewport, label);
          if (vertical) assert.ok(box.top >= 0 && box.bottom <= box.height, label);
        };
        await checkBounds("#btn-to-step-2", true);
        await page.setViewportSize({ width: 844, height: 390 });
        await setPhoneFormFactor(frame);
        await checkBounds("#drop-title", true);
        await frame.locator("#file-input").setInputFiles({
          name: "2026_Studio_Annual_Report_Production_Ready_Final_Revision_A.pdf",
          mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.7\n%%EOF"),
        });
        await frame.locator("#file-remove-button").waitFor();
        for (const [width, height] of [[1040, 604], [390, 844], [320, 640], [844, 390]]) {
          await page.setViewportSize({ width, height });
          await setPhoneFormFactor(frame, width !== 1040);
          for (const selector of ["#drop", "#drop-title", "#btn-create-channel", "#file-remove-button", "#btn-to-step-2"]) {
            await checkBounds(selector);
          }
        }
        await frame.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
        await frame.locator("#btn-to-step-2").click();
        await checkBounds("#title", true);
        await frame.locator("#title").fill("Studio report");
        assert.equal(await frame.locator("#title").evaluate((node) => node === document.activeElement), true);
        await frame.locator("#btn-to-step-3").click();
        await checkBounds("#review-title", true);
      } finally {
        await browser?.close();
        await fixture.close();
      }
    });

  test(`Creator starts a new channel request only after a definite failure in ${engine}`,
    windowTestOptions(engine, 45000), async () => {
      const fixture = await startCreatorReloadFixture();
      let browser;
      try {
        browser = await playwright[engine].launch({
          headless: true,
          ...(engine === "chromium" ? productSmokeLaunchOptions() : {}),
        });
        const page = await browser.newPage();
        page.setDefaultTimeout(7500);
        await page.goto(`${fixture.origin}/host.html`, { waitUntil: "domcontentloaded" });
        const creator = page.frameLocator('iframe[title="Creator"]');
        await creator.locator("#btn-create-channel").click();
        await creator.locator("#new-channel-name").fill("Retry channel");
        const attempts = [];
        let response;
        await page.route("**/api/creator/channels/create", async route => {
          if (route.request().method() !== "POST") return route.continue();
          attempts.push(route.request().postDataJSON().request_id);
          await route.fulfill({ status: response.status, json: response.body,
            headers: { "access-control-allow-origin": "*" } });
        });
        const submit = creator.locator("#btn-deploy-channel");
        async function attempt(status, body, message) {
          const count = attempts.length;
          response = { status, body };
          await submit.click();
          await creator.locator("#channel-create-status").filter({ hasText: message }).waitFor();
          assert.equal(attempts.length, count + 1);
          assert.ok(attempts[count]);
          return attempts[count];
        }
        const uncertain = await attempt(502, { code: "channel_create_receipt_failed", error: "Receipt unknown" }, "Receipt unknown");
        const reverted = await attempt(400, { code: "channel_create_reverted", error: "Transaction reverted" }, "Transaction reverted");
        assert.equal(reverted, uncertain, "an unknown result must resume the existing request");
        const spent = await attempt(409, { code: "transaction_cannot_land", error: "Nonce already used" }, "Nonce already used");
        assert.notEqual(spent, reverted, "retry after a reverted transaction needs a fresh request");
        const expired = await attempt(200, { status: "expired" }, /expired/i);
        assert.notEqual(expired, spent, "a spent nonce ends the previous request");
        const retry = await attempt(409, { code: "approval_not_visible", error: "Wait for Inbox" }, "Wait for Inbox");
        assert.notEqual(retry, expired, "an expired unsigned approval needs a fresh request");
        const resumed = await attempt(502, { error: "Network unavailable" }, "Network unavailable");
        assert.equal(resumed, retry, "a pending approval must be reused");
      } finally {
        await browser?.close();
        await fixture.close();
      }
  });

  test(
    `Creator opaque-sandbox reload keeps channel creation reconciled in ${engine}`,
    windowTestOptions(engine, 45000),
    async () => {
      const fixture = await startCreatorReloadFixture();
      let browser;
      let context;
      let page;
      try {
        browser = await playwright[engine].launch({
          headless: true,
          ...(engine === "chromium" ? productSmokeLaunchOptions() : {}),
        });
        context = await browser.newContext({
          viewport: { width: 1280, height: 900 },
          reducedMotion: "reduce",
        });
        page = await context.newPage();
        page.setDefaultTimeout(10000);
      await page.goto(`${fixture.origin}/host.html`, { waitUntil: "domcontentloaded" });
      const creator = page.frameLocator('iframe[title="Creator"]');

      await creator.locator("#creator-shell").waitFor({ state: "visible" });
      await creator.locator("#btn-create-channel").click();
      await creator.locator("#new-channel-name").fill("Reload Test Channel");
      await creator.locator("#btn-deploy-channel").click();
      await creator.locator("#channel-create-status").filter({
        hasText: "Channel fee: 0.005 ETH plus network gas",
      }).waitFor();

      const firstRequestId = fixture.createCalls[0].request_id;
      assert.ok(firstRequestId, "first request sends request_id");

      // Reload inside opaque sandbox: sessionStorage is unavailable so Creator generates a new request_id.
      const callsBeforeReload = fixture.createCalls.length;
      await page.evaluate(() => window.reloadCreator());
      await creator.locator("#creator-shell").waitFor({ state: "visible" });
      await creator.locator("#btn-create-channel").click();
      await creator.locator("#new-channel-name").fill("Reload Test Channel");
      await creator.locator("#btn-deploy-channel").click();
      await creator.locator("#channel-create-status").filter({
        hasText: "Channel fee: 0.005 ETH plus network gas",
      }).waitFor();

      const afterReloadCall = fixture.createCalls[callsBeforeReload];
      assert.ok(afterReloadCall.request_id, "post-reload request sends request_id");
      assert.notEqual(
        afterReloadCall.request_id,
        firstRequestId,
        `${engine}: opaque sandbox reload generates a new request_id`,
      );
      assert.equal(fixture.effectsByKey.size, 1, "Runtime reconciles to one effect");
    } finally {
      await page?.close();
      await context?.close();
      await browser?.close();
      await fixture.close();
    }
  });
}
