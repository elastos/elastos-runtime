#!/usr/bin/env node

import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { productSmokeLaunchOptions, requireProductSmokePlaywright } from "./product-smoke-browser.mjs";
import { PHONE_VIEWPORT, setPhoneFormFactor } from "./lib/phone-drawer-assert.mjs";

const repoRoot = resolve(fileURLToPath(new URL("../", import.meta.url)));
const browserRoot = join(repoRoot, "capsules/creator/browser");
const homeNavigationClientPath = join(repoRoot, "capsules/home/browser/home-navigation-client.js");
const { chromium } = requireProductSmokePlaywright();

const PHONE_TOUCH_TARGET_PX = 44;
const MIME = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
};

function json(res, body, status = 200) {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    "access-control-allow-origin": "null",
    "access-control-allow-headers": "accept, content-type, x-elastos-home-token",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(text),
    "cache-control": "no-store",
  });
  res.end(text);
}

async function readJsonBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  if (!chunks.length) return {};
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

async function run() {
  const token = "creator-dialog-layout-token";
  const channel = "0x" + "1".repeat(40);
  const mint_id = "b7".repeat(32);
  const asset_mime = "video/mp4";
  const listing_uri = "elastos://QmcHh9eQuLiisfxZo4m4TxaVTSYzs4AF4LaVcmkd2o2Y76";
  const publishes = [];
  const progressStarted = Promise.withResolvers();
  const finishProgress = Promise.withResolvers();
  const server = createServer(async (req, res) => {
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "access-control-allow-origin": "null",
        "access-control-allow-headers": "accept, content-type, x-elastos-home-token",
        "access-control-allow-methods": "GET, POST, OPTIONS",
        "content-length": 0,
      });
      res.end();
      return;
    }
    const url = new URL(req.url || "/", "http://127.0.0.1");
    if (url.pathname === "/host.html") {
      const origin = `http://127.0.0.1:${server.address().port}`;
      const html = `<!doctype html><html><body>
        <iframe id="creator" sandbox="allow-scripts allow-forms allow-modals" style="width:100vw;height:100vh;border:0"
          src="/apps/creator/?library_uri=localhost%3A%2F%2FUsers%2Ftest%2Fdemo.mp4&library_revision=rev1&home_origin=${encodeURIComponent(origin)}#home_token=${encodeURIComponent(token)}"></iframe>
      </body></html>`;
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(html);
      return;
    }
    if (url.pathname === "/apps/home/home-navigation-client.js") {
      const body = await readFile(homeNavigationClientPath);
      res.writeHead(200, {
        "access-control-allow-origin": "null",
        "content-type": "application/javascript; charset=utf-8",
      });
      res.end(body);
      return;
    }
    if (url.pathname.startsWith("/apps/creator/")) {
      const rel = url.pathname.slice("/apps/creator/".length) || "index.html";
      if (rel.includes("..")) {
        res.writeHead(404);
        res.end();
        return;
      }
      const target = join(browserRoot, rel === "" ? "index.html" : rel);
      try {
        const body = await readFile(target);
        res.writeHead(200, {
          "access-control-allow-origin": "null",
          "content-type": MIME[extname(target)] || "application/octet-stream",
        });
        res.end(body);
      } catch {
        res.writeHead(404);
        res.end();
      }
      return;
    }
    if (url.pathname === "/api/apps/creator/public-ipfs") {
      json(res, { gate_open: false });
      return;
    }
    if (url.pathname === "/api/apps/creator/recovery") {
      json(res, {
        recovery_configured: true,
        creator_kit_coverage: { status: "outdated", missing_count: 1, finalized_count: 1, unavailable_count: 0 },
      });
      return;
    }
    if (url.pathname === "/api/creator/channels") {
      json(res, {
        channels: [{ name: "Studio", address: channel }],
        payTokens: [{ symbol: "ETH", decimals: 18, address: "0x" + "0".repeat(40) }],
        pools: [{ pool_did: "did:key:fixture", label: "Test pool" }],
      });
      return;
    }
    if (url.pathname === "/api/provider/object/roots") {
      json(res, { status: "ok", data: { roots: ["localhost://Users/test"] } });
      return;
    }
    if (url.pathname === "/api/provider/object/list") {
      json(res, { status: "ok", data: { objects: [] } });
      return;
    }
    if (url.pathname === "/api/provider/object/unfinished_protections") {
      const body = await readJsonBody(req);
      const isCreator = body?.uri === "localhost://Users/test/Creator";
      json(res, {
        status: "ok",
        data: {
          schema: "elastos.library.unfinished-protections/v1",
          unfinished: isCreator
            ? [
              {
                uri: "localhost://Users/test/Creator/sample.mp4",
                name: "sample.mp4",
                mint_id: "",
                stage: "escrow_incomplete",
                recoverable: true,
                resume: "recorded_terms",
                can_start_over: true,
                terms: { copies: "0x1", price: "0x0", channel: "elacity", royalties: [] },
              },
            ]
            : [],
        },
      });
      return;
    }
    if (url.pathname === "/api/provider/object/stat") {
      json(res, { status: "ok", data: { object: { revision: "rev1" } } });
      return;
    }
    if (url.pathname === "/api/provider/object/publish_progress") {
      progressStarted.resolve();
      await finishProgress.promise;
      json(res, { status: "ok", data: { progress: { stages: [{ id: "listing", state: "active" }] } } });
      return;
    }
    if (url.pathname === "/api/provider/object/publish") {
      publishes.push(await readJsonBody(req));
      await progressStarted.promise;
      json(res, { status: "ok", data: {
        listing_uri, content_security: { mint_id, asset_mime, status: "runtime_custody_available" },
        object: { uri: "localhost://Users/test/Videos/demo.ddrm", metadata: { protected_content: { mint_id, asset_mime } } },
      } });
      return;
    }
    if (url.pathname.startsWith("/api/provider/object/")) {
      json(res, { status: "ok", data: {} });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const browser = await chromium.launch(productSmokeLaunchOptions());
  try {
    const context = await browser.newContext({ viewport: PHONE_VIEWPORT });
    const page = await context.newPage();
    const pageErrors = [];
    page.on("pageerror", (err) => pageErrors.push(String(err)));

    await page.goto(`http://127.0.0.1:${port}/host.html`);
    const frameHandle = await page.waitForSelector("#creator");
    const frame = await frameHandle.contentFrame();
    assert(frame, "creator frame should mount");

    await frame.locator("#unfinished-dialog").waitFor({ state: "visible" });
    await setPhoneFormFactor(frame, true);

    const dialogButtons = await frame.locator("#unfinished-dialog .btn").evaluateAll((btns) =>
      btns.map((btn) => ({ text: btn.textContent.trim(), height: Math.round(btn.getBoundingClientRect().height) })),
    );
    assert(
      dialogButtons.length >= 3 && dialogButtons.every((b) => b.height >= PHONE_TOUCH_TARGET_PX),
      `Expected >= 44px phone buttons in #unfinished-dialog: ${JSON.stringify(dialogButtons)}`,
    );
    await frame.locator("#unfinished-close").click();

    await frame.evaluate(() => {
      const fee = document.querySelector("#fee-replacement");
      if (fee) fee.hidden = false;
    });
    const summaryHeight = await frame.locator("#fee-replacement > summary").evaluate((node) => Math.round(node.getBoundingClientRect().height));
    assert(summaryHeight >= PHONE_TOUCH_TARGET_PX, `Expected #fee-replacement summary >= 44px, got ${summaryHeight}`);
    await frame.locator("#fee-replacement > summary").click();
    const feeInput = await frame.locator("#fee-replacement-hash").evaluate((node) => ({
      height: Math.round(node.getBoundingClientRect().height),
      fontSize: getComputedStyle(node).fontSize,
    }));
    const feeSubmitHeight = await frame.locator("#fee-replacement .btn").evaluate((node) => Math.round(node.getBoundingClientRect().height));
    assert(
      feeInput.height >= PHONE_TOUCH_TARGET_PX && feeInput.fontSize === "16px",
      `Expected #fee-replacement-hash >= 44px & 16px font on phone: ${JSON.stringify(feeInput)}`,
    );
    assert(feeSubmitHeight >= PHONE_TOUCH_TARGET_PX, `Expected #fee-replacement button >= 44px, got ${feeSubmitHeight}`);

    const hintText = await frame.locator("#mint-permanence-hint").textContent();
    assert.match(hintText || "", /Minting on Base is permanent/);
    const nudgeText = await frame.locator("#recovery-bundle-nudge-text").textContent();
    assert.match(nudgeText || "", /1 minted item/);
    // Publish the file handed off by Library. Let an older progress reply
    // arrive after success, then try a refused viewer launch and retry.
    await page.evaluate(() => {
      window.viewerRequests = [];
      window.addEventListener("message", ({ source, data }) => {
        if (data?.type !== "home:open-target") return;
        window.viewerRequests.push(data);
        source.postMessage({
          type: "home:open-target-result", requestId: data.requestId,
          target: data.target, ok: window.viewerRequests.length > 1,
        }, "*");
      });
    });
    await frame.locator("#channel").selectOption(channel);
    await frame.locator("#title").fill("Studio demo");
    await frame.locator('[data-method="free"]').click();
    await frame.locator("#legal-attest").check();
    await frame.locator("#submit-button").click();
    const play = frame.getByRole("button", { name: "Play", exact: true });
    await play.waitFor({ state: "visible", timeout: 12000 });
    const progress = page.waitForResponse((res) =>
      res.url().endsWith("/publish_progress") && res.request().method() === "POST");
    finishProgress.resolve();
    await (await progress).finished();
    await play.click();
    await frame.locator("#status-text.err").filter({ hasText: /Try again/ }).waitFor();
    await play.click();
    await frame.waitForFunction(() => !document.querySelector("#open-viewer-button").disabled);
    assert.equal(publishes.length, 1);
    assert.equal(publishes[0].protection.copies, "0x0");
    assert.equal(await frame.locator("#success-title").innerText(), "Published.");
    assert.equal(publishes[0].uri, "localhost://Users/test/demo.mp4");
    assert.equal(publishes[0].if_revision, "rev1");
    const requests = await page.evaluate(() => window.viewerRequests);
    assert.equal(requests.length, 2);
    assert.notEqual(requests[0].requestId, requests[1].requestId);
    for (const request of requests) {
      assert.equal(request.target, "elacity-player");
      assert.deepEqual(request.query, { mint_id });
      assert.equal(request.homeToken, token);
    }
    assert.equal(await frame.locator("#progress-steps li.done:visible").count(), 5);
    assert.equal(await frame.locator('[data-stage="public_metadata"]').isVisible(), false);
    assert.equal(await frame.locator("#listing-uri-text").innerText(), listing_uri);
    for (const width of [390, 320]) {
      await page.setViewportSize({ width, height: PHONE_VIEWPORT.height });
      assert(await frame.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
        `Creator overflow at ${width}px`);
      assert((await play.boundingBox()).height >= PHONE_TOUCH_TARGET_PX);
    }
    await frame.locator("#reset-button").click();
    assert.equal(await play.isVisible(), false);
    assert.equal(pageErrors.length, 0, `Unexpected page errors: ${pageErrors.join("; ")}`);
    console.log("creator-dialog-layout-smoke: OK");
  } finally {
    progressStarted.resolve();
    finishProgress.resolve();
    await browser.close();
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
  }
}

run().catch((err) => {
  console.error(err.stack || String(err));
  process.exitCode = 1;
});
