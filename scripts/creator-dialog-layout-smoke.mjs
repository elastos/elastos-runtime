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
          src="/apps/creator/?home_origin=${encodeURIComponent(origin)}#home_token=${encodeURIComponent(token)}"></iframe>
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
      json(res, { channels: [], payTokens: [], pools: [] });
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
    assert.equal(pageErrors.length, 0, `Unexpected page errors: ${pageErrors.join("; ")}`);
    console.log("creator-dialog-layout-smoke: OK");
  } finally {
    await browser.close();
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
  }
}

run().catch((err) => {
  console.error(err.stack || String(err));
  process.exitCode = 1;
});
