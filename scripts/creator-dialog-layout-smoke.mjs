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

// Mono PCM silence, playable by the browser without external codecs.
function wavFixture(seconds) {
  const size = 8000 * seconds;
  const buffer = Buffer.alloc(44 + size, 128);
  buffer.write("RIFF", 0);
  buffer.writeUInt32LE(size + 36, 4);
  buffer.write("WAVEfmt ", 8);
  buffer.writeUInt32LE(16, 16);
  buffer.writeUInt16LE(1, 20);
  buffer.writeUInt16LE(1, 22);
  buffer.writeUInt32LE(8000, 24);
  buffer.writeUInt32LE(8000, 28);
  buffer.writeUInt16LE(1, 32);
  buffer.writeUInt16LE(8, 34);
  buffer.write("data", 36);
  buffer.writeUInt32LE(size, 40);
  return buffer;
}

function json(res, body, status = 200) {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    "access-control-allow-origin": "null",
    "access-control-allow-headers": "accept, content-type, x-elastos-home-token",
    "access-control-allow-methods": "GET, POST, PUT, OPTIONS",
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
  const drafts = new Map();
  const uploads = [];
  let revision = 0;
  let fileRevision = "rev1";
  const originalToken = { symbol: "ETH", decimals: 18, address: "0x" + "0".repeat(40) };
  let payTokens = [originalToken];
  const progressStarted = Promise.withResolvers();
  const finishProgress = Promise.withResolvers();
  let publicIpfsStatus = { gate_open: false };
  let customPublishHandler = null;
  let customChannelsHandler = null;
  const server = createServer(async (req, res) => {
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "access-control-allow-origin": "null",
        "access-control-allow-headers": "accept, content-type, x-elastos-home-token",
        "access-control-allow-methods": "GET, POST, PUT, OPTIONS",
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
    if (url.pathname === "/api/apps/creator/drafts") {
      if (req.headers["x-elastos-home-token"] !== token) return json(res, {}, 403);
      if (req.method === "GET") return json(res, { schema: "elastos.creator.drafts/v1", drafts: [...drafts.values()] });
      const { id, if_revision, draft } = await readJsonBody(req);
      if ((drafts.get(id)?.revision ?? 0) !== if_revision) return json(res, {}, 409);
      revision++;
      if (draft) drafts.set(id, { id, revision, draft });
      else drafts.delete(id);
      return json(res, { revision });
    }
    if (url.pathname === "/api/provider/object/upload") {
      uploads.push(url.searchParams.get("uri"));
      req.resume();
      return json(res, { status: "ok", data: { object: { revision: fileRevision } } });
    }
    if (url.pathname === "/api/apps/creator/public-ipfs") {
      json(res, publicIpfsStatus);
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
      if (customChannelsHandler) {
        await customChannelsHandler(req, res);
        return;
      }
      if (!payTokens) return json(res, {}, 503);
      json(res, {
        channels: [{ name: "Studio", address: channel }],
        payTokens,
        pools: [{ pool_did: "did:key:fixture", label: "Test pool" }],
      });
      return;
    }
    if (url.pathname === "/api/provider/object/roots") {
      json(res, { status: "ok", data: { roots: [{ id: "home", uri: "localhost://Users/test" }] } });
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
      if (!fileRevision) return json(res, { status: "error", message: "Library object not found" }, 404);
      json(res, { status: "ok", data: { object: { revision: fileRevision } } });
      return;
    }
    if (url.pathname === "/api/provider/object/publish_progress") {
      progressStarted.resolve();
      await finishProgress.promise;
      json(res, { status: "ok", data: { progress: { stages: [{ id: "listing", state: "active" }] } } });
      return;
    }
    if (url.pathname === "/api/provider/object/publish") {
      const body = await readJsonBody(req);
      if (customPublishHandler) {
        await customPublishHandler(body, req, res);
        return;
      }
      publishes.push(body);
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

    await frame.locator('[data-step-target="step-publish"]').click();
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
    await frame.locator("#btn-back-to-2").click();
    await frame.locator("#btn-back-to-1").click();
    assert.equal(await frame.locator("#step-choose").isVisible(), true);
    assert.equal(await frame.locator("#step-describe").isVisible(), false);
    assert.equal(await frame.locator("#step-publish").isVisible(), false);
    // Saving a partial form is separate from uploading or publishing.
    const save = frame.locator("#save-draft-button");
    const browse = frame.locator("#drafts-button");
    const saved = frame.locator("#draft-status").filter({ hasText: /Draft saved/ });
    const open = frame.locator('[data-action="open-draft"]');
    const discard = frame.locator('[data-action="delete-draft"]');
    const recover = frame.getByRole("button", { name: "Recover details" });
    const handoff = (name) => frame.evaluate(({ homeToken, name }) => {
      const query = { library_uri: `localhost://Users/test/${name}`, library_revision: "rev1" };
      const data = { type: "elastos.creator.navigate/v1", homeToken, query };
      window.dispatchEvent(new MessageEvent("message", { source: window.parent, origin: "null", data }));
    }, { homeToken: token, name });
    assert(await save.isEnabled(), "The initial Library selection enables Save draft immediately");
    await frame.locator("#price-input").fill("0.");
    await frame.locator("#btn-to-step-2").click();
    assert.equal(await frame.locator("#step-describe").isVisible(), true);
    assert.equal(await frame.locator("#step-choose").isVisible(), false);
    await frame.locator("#title").fill("Partial film");
    await save.click();
    await saved.waitFor({ timeout: 5000 });
    assert.equal(drafts.size, 1);
    assert.equal(uploads.length, 0);
    assert.equal(publishes.length, 0);
    await frame.locator("#btn-back-to-1").click();
    await frame.locator("#channel").selectOption(channel);
    await frame.locator("#btn-to-step-2").click();
    await frame.locator("#desc").fill("Updated once");
    const poster = {
      name: "poster.png", mimeType: "image/png",
      buffer: Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII=", "base64"),
    };
    const coverInput = frame.locator("#thumb-input");
    const previewSummary = frame.locator("#review-preview-value");
    await coverInput.setInputFiles(poster);
    await frame.locator("#btn-to-step-3").click();
    assert.equal(await previewSummary.innerText(), "Cover image only");
    await frame.locator("#btn-back-to-2").click();
    await frame.locator("#thumb-remove").click();
    await frame.locator("#btn-to-step-3").click();
    assert.equal(await previewSummary.innerText(), "Off");
    await frame.locator("#btn-back-to-2").click();
    await coverInput.setInputFiles(poster);
    await frame.locator("#btn-to-step-3").click();
    await frame.locator("#legal-attest").check();
    await frame.locator("#btn-back-to-2").click();
    await frame.locator("#btn-back-to-1").click();
    await frame.locator("#preview-enabled").check();
    await frame.locator("#preview-duration").press("Home");
    await frame.locator("#preview-duration").press("ArrowRight");
    await save.click();
    await saved.waitFor({ timeout: 5000 });
    assert.equal(drafts.size, 1);
    const record = [...drafts.values()][0];
    assert.equal(record.draft.fields.description, "Updated once");
    assert.equal(record.draft.source.revision, "rev1");
    assert.equal(record.draft.preview_seconds, 10);
    record.revision = ++revision;
    record.draft.fields.description = "Another window";
    await save.click();
    await frame.locator("#draft-status.err").filter({ hasText: /changed/ }).waitFor();
    assert.equal(record.draft.fields.description, "Another window");
    const reopened = new URL(frame.url());
    reopened.searchParams.delete("library_uri");
    reopened.searchParams.delete("library_revision");
    await frame.goto(reopened.href);
    await frame.locator("#unfinished-close").click();
    await setPhoneFormFactor(frame, true);
    assert(await save.isDisabled());
    await handoff("another.mp4");
    assert(await save.isEnabled(), "A warm Library selection enables Save draft before editing");
    await frame.locator("#preview-enabled").check();
    await frame.locator('[data-step-target="step-publish"]').click();
    await frame.locator("#legal-attest").check();
    await frame.locator('[data-step-target="step-choose"]').click();
    await browse.click();
    await open.waitFor();
    assert(await recover.isHidden());
    for (const control of [open, discard]) assert((await control.boundingBox()).height >= PHONE_TOUCH_TARGET_PX);
    assert(await frame.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    fileRevision = "changed";
    await open.click();
    await frame.locator("#draft-dialog-status.err").filter({ hasText: /file changed/ }).waitFor();
    assert(await recover.isVisible());
    assert.equal(await frame.locator("#drop-title").innerText(), "another.mp4");
    fileRevision = "";
    await open.click();
    await frame.locator("#draft-dialog-status.err").filter({ hasText: /check the Library file/ }).waitFor({ timeout: 5000 });
    await recover.click();
    await frame.locator("#drafts-dialog").waitFor({ state: "hidden" });
    assert.equal(await frame.locator("#drop-title").innerText(), "Drop a file here or browse");
    // Missing-file guard: Continue without a file stays on Step 1 and focuses #drop.
    await frame.locator("#btn-to-step-2").click();
    assert.equal(await frame.locator("#step-choose").isVisible(), true);
    assert.equal(await frame.locator("#status-text.err").innerText(), "Choose a file before continuing.");
    assert.equal(await frame.evaluate(() => document.activeElement?.id), "drop");
    // Details-only recovery kept title/desc/cover; verify after choosing a replacement file.
    fileRevision = "rev1";
    await handoff("details-check.mp4");
    await frame.locator('[data-step-target="step-describe"]').click();
    assert.equal(await frame.locator("#title").inputValue(), "Partial film");
    assert.equal(await frame.locator("#desc").inputValue(), "Another window");
    assert(await frame.locator("#thumb-preview-img").isVisible());
    await frame.locator('[data-step-target="step-publish"]').click();
    assert.equal(await frame.locator("#legal-attest").isChecked(), false);
    assert(await frame.locator("#submit-button").isDisabled(), "Unchecked rights confirmation must disable submit");
    await frame.locator('[data-step-target="step-choose"]').click();
    assert.equal(await frame.locator("#price-input").inputValue(), "0.");
    assert.equal(await frame.locator("#channel").inputValue(), channel);
    assert.equal(await frame.locator("#preview-enabled").isChecked(), false);
    await frame.locator("#file-remove-button").click();
    assert(await frame.locator("#preview-panel").isHidden());
    assert.equal(await frame.locator("#drop-title").innerText(), "Drop a file here or browse");
    assert(await save.isDisabled() && await frame.locator("#submit-button").isDisabled());
    assert.equal(drafts.size, 1);
    fileRevision = "rev1";
    await handoff("replacement.mp4");
    await save.click();
    await saved.waitFor({ timeout: 5000 });
    assert.equal(drafts.size, 2);
    assert.equal(drafts.get(record.id), record);
    const replacement = [...drafts.values()].find(({ id }) => id !== record.id);
    assert.equal(replacement.draft.source.name, "replacement.mp4");
    assert.equal(replacement.draft.preview_seconds, 0);
    assert.equal(replacement.draft.thumbnail.bytes_base64, record.draft.thumbnail.bytes_base64);
    await browse.click();
    const removeReplacement = frame.locator("#draft-list li").filter({ hasText: "replacement.mp4" })
      .locator('[data-action="delete-draft"]');
    await removeReplacement.click();
    await removeReplacement.click();
    await removeReplacement.waitFor({ state: "detached" });
    assert.equal(drafts.size, 1);
    payTokens = null;
    await open.click();
    await frame.locator("#draft-status.err").filter({ hasText: /Channel list unavailable/ }).waitFor();
    assert(await frame.locator("#channel-approve").isVisible());
    assert(await save.isEnabled());
    await frame.locator('[data-step-target="step-describe"]').click();
    assert.equal(await frame.locator("#title").inputValue(), "Partial film");
    await frame.locator('[data-step-target="step-choose"]').click();
    const replacementToken = { ...originalToken, address: "0x" + "2".repeat(40) };
    payTokens = [replacementToken, originalToken];
    await browse.click();
    await open.click();
    await frame.locator("#drafts-dialog").waitFor({ state: "hidden" });
    assert.equal(await frame.locator("#currency").inputValue(), "", "A duplicate symbol cannot reprice the saved amount");
    assert(await frame.locator("#submit-button").isDisabled());
    await frame.locator('[data-method="free"]').click();
    assert(await frame.locator("#submit-button").isDisabled(), "Free waits for rights confirmation");
    await frame.locator('[data-step-target="step-publish"]').click();
    await frame.locator("#legal-attest").check();
    assert(await frame.locator("#submit-button").isEnabled(), "Free can use a current token");
    await frame.locator('[data-step-target="step-choose"]').click();
    assert.equal(await frame.locator("#price-input").inputValue(), "");
    record.draft.fields.access_method = "free";
    payTokens = [replacementToken];
    await browse.click();
    await open.click();
    await frame.locator("#drafts-dialog").waitFor({ state: "hidden" });
    await frame.locator('[data-step-target="step-publish"]').click();
    assert.equal(await frame.locator("#legal-attest").isChecked(), false);
    assert(await frame.locator("#submit-button").isDisabled(), "Free draft must wait for rights confirmation");
    await frame.locator("#legal-attest").check();
    assert(await frame.locator("#submit-button").isEnabled(), "A saved Free draft can continue when the token changed");
    record.draft.fields.access_method = "buy_once";
    payTokens = [originalToken];
    await browse.click();
    await open.click();
    await frame.locator("#drafts-dialog").waitFor({ state: "hidden" });
    assert.equal(await frame.locator("#price-input").inputValue(), "0.");
    assert.equal(await frame.locator("#channel").inputValue(), channel);
    assert.equal(await frame.locator("#preview-enabled").isChecked(), true);
    assert.equal(await frame.locator("#preview-duration").inputValue(), "10");
    await frame.locator('[data-step-target="step-describe"]').click();
    assert.equal(await frame.locator("#title").inputValue(), "Partial film");
    assert.equal(await frame.locator("#desc").inputValue(), "Another window");
    await frame.locator('[data-step-target="step-publish"]').click();
    assert.equal(await frame.locator("#legal-attest").isChecked(), false);
    assert.equal(publishes.length, 0);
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
    await frame.locator('[data-step-target="step-choose"]').click();
    await frame.locator("#channel").selectOption(channel);
    await frame.locator('[data-method="free"]').click();
    await frame.locator('[data-step-target="step-describe"]').click();
    await frame.locator("#title").fill("Studio demo");
    await frame.locator('[data-step-target="step-publish"]').click();
    await frame.locator("#legal-attest").check();
    // A second change after restore must fail before the first publish
    // request. Retrying never adopts a different revision silently.
    fileRevision = "changed-after-open";
    await frame.locator("#submit-button").click();
    await frame.locator("#status-text.err").filter({ hasText: /file changed/ }).waitFor({ timeout: 5000 });
    assert.equal(publishes.length, 0);
    assert.equal(drafts.size, 1);
    fileRevision = "rev1";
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
    assert.equal(drafts.size, 0, "Success clears the published draft");
    assert.equal(publishes[0].protection.copies, "0x0");
    assert.equal(publishes[0].protection.listing.preview_seconds, 10);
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
    assert.equal(await frame.locator("#step-done").isVisible(), true);
    assert.equal(await frame.locator("#step-publish").isVisible(), false);
    assert.equal(await frame.locator("#progress-steps li.done:not([hidden])").count(), 5);
    assert.equal(await frame.locator('[data-stage="public_metadata"]').isVisible(), false);
    assert.equal(await frame.locator(".listing-uri-details").evaluate((el) => el.open), false);
    await frame.locator(".listing-uri-details > summary").click();
    assert.equal(await frame.locator("#listing-uri-text").innerText(), listing_uri);
    for (const width of [390, 320]) {
      await page.setViewportSize({ width, height: PHONE_VIEWPORT.height });
      assert(await frame.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
        `Creator overflow at ${width}px`);
      assert((await play.boundingBox()).height >= PHONE_TOUCH_TARGET_PX);
    }
    await frame.locator("#reset-button").click();
    assert.equal(await play.isVisible(), false);
    assert.equal(await frame.locator("#step-choose").isVisible(), true);
    // Test against a real local media element. Only an intentional choice
    // can share the opening, and a new source always resets that choice.
    await frame.locator("#file-input").setInputFiles({
      name: "opening.wav", mimeType: "audio/wav", buffer: wavFixture(8),
    });
    const enableClip = frame.locator("#preview-enabled");
    assert.equal(await enableClip.isChecked(), false);
    await enableClip.check();
    await frame.locator("#preview-note.err").filter({ hasText: /shorter/ }).waitFor({ timeout: 5000 });
    await save.click();
    await frame.locator("#draft-status.err").filter({ hasText: /shorter/ }).waitFor({ timeout: 5000 });
    assert.equal(uploads.length, 0, "A known overlong preview must stop before upload");
    assert.equal(drafts.size, 0);
    await frame.locator("#preview-duration").press("Home");
    assert.equal(await frame.locator("#preview-note.err").count(), 0);
    const audio = frame.locator("#preview-player audio");
    await audio.evaluate(async (player) => {
      player.muted = true;
      await player.play();
      player.currentTime = 5.5;
    });
    await frame.waitForFunction(() => {
      const player = document.querySelector("#preview-player audio");
      return player.paused && player.currentTime === 0;
    }, null, { timeout: 5000 });
    await save.click();
    await saved.waitFor({ timeout: 5000 });
    await frame.locator("#preview-duration").press("End");
    await frame.locator("#preview-note.err").filter({ hasText: /shorter/ }).waitFor({ timeout: 5000 });
    await save.click();
    await frame.locator("#draft-status.err").filter({ hasText: /shorter/ }).waitFor({ timeout: 5000 });
    await browse.click();
    await open.click();
    await frame.locator("#drafts-dialog").waitFor({ state: "hidden" });
    assert.equal(await frame.locator("#preview-duration").inputValue(), "5",
      "Reopening keeps the last valid clip after an invalid update");
    await browse.click();
    await discard.click();
    await discard.click();
    await discard.waitFor({ state: "detached" });
    await frame.locator("#drafts-close").click();
    assert.equal(uploads.length, 1);
    await frame.locator("#file-input").setInputFiles({
      name: "paper.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-"),
    });
    assert.equal(await audio.count(), 0);
    assert.equal(await enableClip.isChecked(), false);
    assert.equal(await enableClip.isVisible(), false);
    // A picked source gets its own Library copy. Updating and discarding
    // the draft leave the uploaded object alone.
    await frame.locator("#file-input").setInputFiles({
      name: "demo.mp4", mimeType: "video/mp4", buffer: Buffer.from("fixture"),
    });
    await frame.locator("#preview-enabled").check();
    await frame.locator("#preview-duration").press("Home");
    await frame.locator("#btn-to-step-2").click();
    await frame.locator("#title").fill("My picked file");
    await save.click();
    await saved.waitFor({ timeout: 5000 });
    assert.equal(uploads.length, 2);
    assert.equal([...drafts.values()][0].draft.fields.title, "My picked file");
    assert.equal([...drafts.values()][0].draft.preview_seconds, 5);
    await frame.locator("#btn-back-to-1").click();
    assert.equal(await frame.locator("#preview-duration").inputValue(), "5");
    assert.equal(await frame.locator("#preview-player video").count(), 1);
    assert.match(uploads[1], /^localhost:\/\/Users\/test\/Creator\/demo \([a-f0-9]{32}\)\.mp4$/);
    await frame.locator("#btn-to-step-2").click();
    await frame.locator("#title").fill("My new copy");
    await save.click();
    await saved.waitFor({ timeout: 5000 });
    assert.equal(uploads.length, 2);
    assert.equal(drafts.size, 1);
    await browse.click();
    await discard.click();
    assert.equal(drafts.size, 1);
    await discard.click();
    await frame.locator("#draft-dialog-status").filter({ hasText: /no saved drafts/ }).waitFor();
    assert.equal(drafts.size, 0);
    assert.equal(publishes.length, 1);
    await frame.locator("#drafts-close").click();
    await frame.locator("#file-input").setInputFiles({
      name: "Archive.TAR.GZ", mimeType: "application/gzip", buffer: Buffer.from("fixture"),
    });
    await save.click();
    await saved.waitFor({ timeout: 5000 });
    assert.match(uploads.at(-1), /\/Archive \([a-f0-9]{32}\)\.TAR\.GZ$/);

    // Verify Step 1 drop position on 390px phone with compact Recovery Kit nudge.
    await frame.locator('[data-step-target="step-choose"]').click();
    await page.setViewportSize({ width: 390, height: 844 });
    for (const width of [320, 390, 1280, 390]) {
      await page.setViewportSize({width, height:844});
      await frame.waitForFunction(expected => innerWidth === expected, width);
      const header = await frame.evaluate(() => {
        const rect = id => document.querySelector(id).getBoundingClientRect();
        const save = rect("#save-draft-button"), drafts = rect("#drafts-button"), drop = rect("#drop");
        return save.width > 0 && drafts.width > 0 && save.left >= 0 && drafts.right <= innerWidth
          && save.right <= drafts.left && save.bottom <= drop.top && document.documentElement.scrollWidth <= innerWidth;
      });
      assert(header, "Creator draft actions should fit together above file selection at " + width);
      if (process.env.PROOF_DIR) await page.screenshot({ path: process.env.PROOF_DIR + "/creator-" + width + ".png" });
    }
    const dropBox = await frame.locator("#drop").boundingBox();
    assert(dropBox && dropBox.y < 430, `Expected Step 1 drop near top on 390px phone, got y=${dropBox?.y}`);
    console.log(`creator step-1 dropBox.y at 390px = ${dropBox.y}`);

    // Verify recovery controls stay clickable during finalityPending (not trapped in inert #creator-form).
    const effectId = `transaction-effect:sha256:${"b".repeat(64)}`;
    let pendingPublishCalls = 0;
    customPublishHandler = async (_body, _req, res) => {
      pendingPublishCalls += 1;
      if (pendingPublishCalls <= 2) {
        json(res, {
          status: "error",
          code: "library_error",
          message: "Waiting for network confirmation",
          effect_pending: {
            schema: "elastos.protected-content.effect-pending/v1",
            reason: "chain_settlement",
            awaits_person: false,
            wait: "finality",
            fee_replacement: { effect_id: effectId },
          },
        });
        return;
      }
      json(res, {
        status: "ok",
        data: {
          listing_uri,
          terms: { access_method: "free", copies: "0x0", price: "0x0" },
          content_security: { mint_id, asset_mime, status: "runtime_custody_available" },
          object: { uri: "localhost://Users/test/Videos/demo.ddrm", metadata: { protected_content: { mint_id, asset_mime } } },
        },
      });
    };
    await frame.locator("#reset-button").click().catch(() => {});
    await frame.locator('[data-step-target="step-choose"]').click();
    await frame.locator("#file-input").setInputFiles({
      name: "timeout-free.mp4", mimeType: "video/mp4", buffer: Buffer.from("fixture"),
    });
    await frame.locator("#channel").selectOption(channel);
    await frame.locator('[data-method="free"]').click();
    await frame.locator("#btn-to-step-2").click();
    await frame.locator("#title").fill("Timeout Free Resume");
    await frame.locator("#btn-to-step-3").click();
    await frame.locator("#legal-attest").check();
    // Simulate clock jump past polling deadline using Date.now override inside frame.
    await frame.evaluate(() => {
      const origNow = Date.now.bind(Date);
      let calls = 0;
      Date.now = () => {
        calls += 1;
        return origNow() + (calls >= 2 ? 35 * 60 * 1000 : 0);
      };
    });
    await frame.locator("#submit-button").click();
    const checkAgainBtn = frame.locator("#recovery-actions").getByRole("button", { name: "Check again" });
    await checkAgainBtn.waitFor({ state: "visible", timeout: 10000 });
    const feeSummary = frame.locator("#fee-replacement summary");
    await feeSummary.waitFor({ state: "visible", timeout: 5000 });
    const inertCheck = await frame.evaluate(() => ({
      recoveryInert: Boolean(document.querySelector("#recovery-actions")?.closest("[inert]")),
      feeInert: Boolean(document.querySelector("#fee-replacement")?.closest("[inert]")),
      formInert: Boolean(document.querySelector("#creator-form")?.inert),
    }));
    assert.deepEqual(inertCheck, { recoveryInert: false, feeInert: false, formInert: false });
    await feeSummary.click();
    assert(await frame.locator("#fee-replacement-hash").isVisible(), "Fee replacement input must open during finalityPending");
    await checkAgainBtn.click();
    await checkAgainBtn.click().catch(() => {});
    await frame.locator("#step-done.active #success-title").waitFor({ state: "visible", timeout: 10000 });
    assert.equal(await frame.locator("#success-title").innerText(), "Published.");
    const receiptText = await frame.locator("#receipt-summary-grid").innerText();
    assert(receiptText.includes("Free") && !receiptText.includes("copies ·"), `Expected Free receipt, got: ${receiptText}`);

    // PC2 restoration + realistic >2.4 MB cover resize (no gateway body-limit widening).
    await frame.locator("#reset-button").click();
    await frame.locator("#file-input").setInputFiles({
      name: "large-cover-report.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"),
    });
    await frame.locator("#channel").selectOption(channel);
    await frame.locator('[data-method="free"]').click();
    await page.setViewportSize({ width: 1040, height: 720 });
    const headerCheckDesktop = await frame.evaluate(() => {
      const h = document.querySelector(".creator-header");
      const stepper = document.querySelector("#studio-stepper");
      const poolReadiness = document.querySelector("#pool-readiness");
      const hOverflow = h ? h.scrollWidth > h.clientWidth + 1 : true;
      const sOverflow = stepper ? stepper.scrollWidth > stepper.clientWidth + 1 : true;
      return {
        hasStudioEyebrow: document.body.innerText.includes("Elacity Studio"),
        hOverflow,
        sOverflow,
        poolHidden: Boolean(poolReadiness?.classList.contains("hidden")),
      };
    });
    assert.deepEqual(headerCheckDesktop, {
      hasStudioEyebrow: false,
      hOverflow: false,
      sOverflow: false,
      poolHidden: true,
    });
    await frame.locator("#btn-to-step-2").click();
    await frame.locator("#title").fill("Large Cover Report");
    // Synthesize a noisy 2000x1500 PNG (>2.4 MB) inside the browser page and feed it to #thumb-input.
    const rawCoverBytes = await frame.evaluate(async () => {
      const c = document.createElement("canvas");
      c.width = 2000;
      c.height = 1500;
      const ctx = c.getContext("2d");
      const img = ctx.createImageData(c.width, c.height);
      const data = img.data;
      let seed = 0x12345678;
      for (let i = 0; i < data.length; i += 4) {
        seed = (seed * 1664525 + 1013904223) >>> 0;
        data[i] = seed & 255;
        data[i + 1] = (seed >>> 8) & 255;
        data[i + 2] = (seed >>> 16) & 255;
        data[i + 3] = 255;
      }
      ctx.putImageData(img, 0, 0);
      const blob = await new Promise((r) => c.toBlob(r, "image/png"));
      const buf = new Uint8Array(await blob.arrayBuffer());
      const dt = new DataTransfer();
      dt.items.add(new File([buf], "noisy-cover.png", { type: "image/png" }));
      const input = document.querySelector("#thumb-input");
      input.files = dt.files;
      input.dispatchEvent(new Event("change", { bubbles: true }));
      return buf.length;
    });
    assert(rawCoverBytes > 2_400_000, `Expected synthetic PNG cover > 2.4 MB, got ${rawCoverBytes} bytes`);
    await frame.locator("#thumb-preview-wrap").waitFor({ state: "visible", timeout: 15000 });
    const preparedMeta = await frame.evaluate(async () => {
      const img = document.querySelector("#thumb-preview-img");
      if (!img.complete) await new Promise((r) => { img.onload = r; });
      return { width: img.naturalWidth, height: img.naturalHeight };
    });
    assert(
      Math.max(preparedMeta.width, preparedMeta.height) <= 1280,
      `Expected resized cover <= 1280px, got ${JSON.stringify(preparedMeta)}`,
    );
    await frame.locator("#btn-to-step-3").click();
    const reviewCheck = await frame.evaluate(() => {
      const summaryText = document.querySelector("#review-summary")?.innerText || "";
      const tech = document.querySelector("#review-technical-details");
      const progress = document.querySelector("#publish-progress-panel");
      return {
        channelText: document.querySelector("#review-channel")?.innerText || "",
        hasHexInSummary: /0x[0-9a-fA-F]{4}/.test(summaryText),
        hasPoolInSummary: /hosting pool|pool\s/i.test(summaryText),
        techCollapsed: tech ? !tech.open : false,
        progressHidden: Boolean(progress?.classList.contains("hidden")),
      };
    });
    assert.deepEqual(reviewCheck, {
      channelText: "Studio",
      hasHexInSummary: false,
      hasPoolInSummary: false,
      techCollapsed: true,
      progressHidden: true,
    });
    const publishCountBefore = publishes.length;
    customPublishHandler = null;
    await frame.locator("#legal-attest").check();
    await frame.locator("#submit-button").click();
    await frame.locator("#step-done.active #success-title").waitFor({ state: "visible", timeout: 10000 });
    assert.equal(publishes.length, publishCountBefore + 1);
    const largeCoverPayload = publishes.at(-1)?.protection?.listing?.thumbnail;
    assert.equal(largeCoverPayload?.mime, "image/jpeg", `Expected JPEG cover payload, got ${largeCoverPayload?.mime}`);
    assert(
      typeof largeCoverPayload?.bytes_base64 === "string" && largeCoverPayload.bytes_base64.length < 1_700_000,
      `Expected base64 cover payload < 1.7 MB, got ${largeCoverPayload?.bytes_base64?.length}`,
    );
    const decodedCoverBytes = Buffer.from(largeCoverPayload.bytes_base64, "base64").length;
    console.log(`large cover resize check: ${rawCoverBytes}B PNG -> ${decodedCoverBytes}B JPEG (${largeCoverPayload.bytes_base64.length} base64 chars, ${preparedMeta.width}x${preparedMeta.height})`);

    // Clutter checks: single pool selector hidden, clean channel option (no hex), OBJECT badge hidden, draft save and status hidden on Step 4.
    const clutterCheck = await frame.evaluate(() => {
      const chOpt = [...document.querySelectorAll("#channel option")].find((o) => o.value && o.value !== "__manual__");
      return {
        poolRowHidden: Boolean(document.querySelector("#pool-row")?.classList.contains("hidden")),
        channelOptionText: chOpt?.textContent || "",
        dropBadgeHidden: Boolean(document.querySelector("#drop-badge")?.classList.contains("hidden")),
        draftControlsHiddenOnDone: ["#save-draft-button", "#draft-status"].every(selector =>
          document.querySelector(selector)?.getClientRects().length === 0),
      };
    });
    assert.deepEqual(clutterCheck, {
      poolRowHidden: true,
      channelOptionText: "Studio",
      dropBadgeHidden: true,
      draftControlsHiddenOnDone: true,
    });

    // Regression #2: Saving a draft while cover preparation is still running must await prep & preserve artwork across reopen/resave.
    drafts.clear();
    await frame.locator("#reset-button").click();
    await frame.evaluate(({ homeToken }) => {
      const query = { library_uri: "localhost://Users/test/delayed-cover.pdf", library_revision: "rev1" };
      window.dispatchEvent(new MessageEvent("message", {
        source: window.parent,
        origin: "null",
        data: { type: "elastos.creator.navigate/v1", homeToken, query },
      }));
    }, { homeToken: token });
    await frame.locator("#btn-to-step-2").click();
    await frame.locator("#title").fill("Delayed Cover Draft");
    await frame.evaluate(() => {
      const origToBlob = HTMLCanvasElement.prototype.toBlob;
      HTMLCanvasElement.prototype.toBlob = function (cb, type, quality) {
        setTimeout(() => origToBlob.call(this, cb, type, quality), 350);
      };
    });
    const draftSavedBanner = frame.locator("#draft-status").filter({ hasText: /Draft saved/ });
    await frame.locator("#thumb-input").setInputFiles({
      name: "delayed-cover.png",
      mimeType: "image/png",
      buffer: Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII=", "base64"),
    });
    await frame.locator("#save-draft-button").click();
    await draftSavedBanner.waitFor({ timeout: 5000 });
    assert.equal(drafts.size, 1, "Expected 1 saved draft after delayed cover prep");
    const firstSavedCover = [...drafts.values()][0]?.draft?.thumbnail?.bytes_base64 || "";
    assert(firstSavedCover.length > 0, "First draft save lost artwork while cover preparation was running");
    await frame.locator("#drafts-button").click();
    await frame.locator('[data-action="open-draft"]').first().click();
    await frame.locator("#btn-to-step-2").click();
    await frame.locator("#thumb-preview-img").waitFor({ state: "visible", timeout: 5000 });
    await frame.locator("#save-draft-button").click();
    await draftSavedBanner.waitFor({ timeout: 5000 });
    const resavedCover = [...drafts.values()][0]?.draft?.thumbnail?.bytes_base64 || "";
    assert.equal(resavedCover, firstSavedCover, "Reopening and re-saving draft altered or dropped cover artwork");

    // Regression #1: Empty pool list + failed background refresh must expose BOTH recovery controls and recover cleanly when Refresh succeeds.
    let poolCalls = 0;
    let servePoolNow = false;
    customChannelsHandler = async (_req, res) => {
      poolCalls += 1;
      if (servePoolNow) {
        json(res, {
          channels: [{ name: "Studio", address: channel }],
          payTokens,
          pools: [{ pool_did: "did:key:fixture", label: "Test pool" }],
          poolStartupState: "connected",
        });
        return;
      }
      if (poolCalls === 1) {
        json(res, {
          channels: [{ name: "Studio", address: channel }],
          payTokens,
          pools: [],
          poolStartupState: "connecting",
        });
        return;
      }
      json(res, { error: "temporary failure" }, 503);
    };
    const reloadUrl = new URL(frame.url());
    reloadUrl.searchParams.delete("library_uri");
    reloadUrl.searchParams.delete("library_revision");
    reloadUrl.searchParams.set("reload", "pool-recovery");
    await frame.goto(reloadUrl.href);
    const unfinishedShown = await frame.locator("#unfinished-dialog").waitFor({ state: "visible", timeout: 5000 }).then(() => true).catch(() => false);
    if (unfinishedShown) {
      await frame.locator("#unfinished-close").click();
    } else if (pageErrors.length) {
      throw new Error(`pageErrors on reload: ${pageErrors.join("; ")}`);
    }
    await frame.locator("#pool-readiness:not(.hidden)").waitFor({ state: "visible", timeout: 8000 });
    await frame.locator("#pool-refresh:not(.hidden)").waitFor({ state: "visible", timeout: 5000 });
    assert.equal(await frame.locator("#pool-connect-button").isVisible(), true, "Connect hosting pool must stay visible after failed refresh");
    assert.equal(await frame.locator("#pool-refresh-button").isVisible(), true, "Refresh hosting pools must stay visible after failed refresh");
    await frame.locator("#file-input").setInputFiles({
      name: "pool-recovery.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.4\n%%EOF\n"),
    });
    await frame.locator('[data-method="free"]').click();
    await frame.locator("#btn-to-step-2").click();
    await frame.locator("#title").fill("Pool Recovery Check");
    await frame.locator("#btn-to-step-3").click();
    await frame.locator("#legal-attest").check();
    assert.equal(await frame.locator("#submit-button").isDisabled(), true, "Publish must stay disabled with no connected pool");
    await frame.locator("#btn-back-to-2").click();
    await frame.locator("#btn-back-to-1").click();
    servePoolNow = true;
    await frame.locator("#pool-refresh-button").click();
    await frame.locator("#pool-readiness.hidden").waitFor({ state: "attached", timeout: 5000 });
    await frame.locator("#pool-refresh.hidden").waitFor({ state: "attached", timeout: 5000 });
    assert.equal(await frame.locator("#pool-row").evaluate((el) => el.classList.contains("hidden")), true, "Single default pool selector must stay hidden");
    await frame.locator("#btn-to-step-2").click();
    await frame.locator("#btn-to-step-3").click();
    assert.equal(await frame.locator("#submit-button").isEnabled(), true, "Publish must unlock after pool refresh recovers");
    customChannelsHandler = null;

    // Regression #3: USDC "Listed for sale." receipt must mark Choose, Describe, Publish, and Done
    // all complete even when Library handoff source is cleared or channel/pool state changes after
    // listing, while preserving real validation in failed/retry cases and reset/next item.
    const usdcToken = { symbol: "USDC", decimals: 6, address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913" };
    payTokens = [usdcToken, originalToken];
    let usdcChannelsMode = "ready";
    customChannelsHandler = async (_req, res) => {
      if (usdcChannelsMode === "empty") {
        json(res, { channels: [], payTokens: [originalToken], pools: [], poolStartupState: "inactive" });
        return;
      }
      json(res, {
        channels: [{ name: "Studio", address: channel }],
        payTokens,
        pools: [{ pool_did: "did:key:fixture", label: "Test pool" }],
        poolStartupState: "connected",
      });
    };
    const readStepperState = () => frame.evaluate(() => {
      const nav = document.querySelector("#studio-stepper");
      const items = [...(nav?.querySelectorAll(".stepper-item") || [])].map((btn) => {
        const target = btn.dataset.stepTarget;
        const card = target ? document.getElementById(target) : null;
        const num = btn.querySelector(".stepper-num");
        const label = btn.querySelector(".stepper-label")?.textContent?.trim() || "";
        return {
          target,
          label,
          done: btn.classList.contains("done"),
          active: btn.classList.contains("active"),
          disabled: btn.disabled,
          ariaCurrent: btn.getAttribute("aria-current"),
          cardComplete: Boolean(card?.classList.contains("step-complete")),
          cardActive: Boolean(card?.classList.contains("active")),
          numBg: num ? getComputedStyle(num).backgroundColor : "",
        };
      });
      return {
        ariaLabel: nav?.getAttribute("aria-label") || "",
        items,
      };
    });

    const usdcUrl = new URL(frame.url());
    usdcUrl.searchParams.set("library_uri", "localhost://Users/test/usdc-release.pdf");
    usdcUrl.searchParams.set("library_revision", "rev1");
    usdcUrl.searchParams.set("reload", "usdc-stepper-success");
    fileRevision = "rev1";
    await frame.goto(usdcUrl.href);
    const usdcUnfinishedShown = await frame.locator("#unfinished-dialog").waitFor({ state: "visible", timeout: 5000 }).then(() => true).catch(() => false);
    if (usdcUnfinishedShown) {
      await frame.locator("#unfinished-close").click();
    }
    await frame.locator("#channel").selectOption(channel);
    await frame.locator('[data-method="buy_once"]').click();
    await frame.locator("#currency").selectOption("USDC");
    await frame.locator("#price-input").fill("5");
    await frame.locator("#copies-input").fill("3");

    // Pre-publish real validation: Choose done, Describe incomplete (blank title), Publish incomplete, Done disabled.
    const preDescribeState = await readStepperState();
    assert.equal(preDescribeState.ariaLabel, "Creator steps");
    assert.deepEqual(
      preDescribeState.items.map((s) => s.label),
      ["Choose", "Describe", "Publish", "Done"],
    );
    assert.deepEqual(
      preDescribeState.items.map((s) => [s.target, s.done, s.disabled, s.ariaCurrent]),
      [
        ["step-choose", true, false, "step"],
        ["step-describe", false, false, null],
        ["step-publish", false, false, null],
        ["step-done", false, true, null],
      ],
    );

    await frame.locator("#btn-to-step-2").click();
    await frame.locator("#title").fill("USDC Paid Release");
    await frame.locator("#btn-to-step-3").click();
    await frame.locator("#legal-attest").check();

    // Failed attempt first: step-done must stay incomplete & disabled, and invalidating Choose must clear done.
    let usdcPublishAttempts = 0;
    customPublishHandler = async (_body, _req, res) => {
      usdcPublishAttempts += 1;
      if (usdcPublishAttempts === 1) {
        json(res, { status: "error", code: "library_error", message: "Simulated wallet rejection" }, 400);
        return;
      }
      json(res, {
        status: "ok",
        data: {
          listing_uri,
          terms: {
            access_method: "buy_once",
            copies: "0x3",
            price: "5000000",
            pay_token: usdcToken.address,
            channel,
          },
          content_security: {
            mint_id,
            asset_mime: "application/pdf",
            status: "runtime_custody_available",
            terms: {
              copies: "0x3",
              price: "5000000",
              pay_token: usdcToken.address,
            },
          },
          object: {
            uri: "localhost://Users/test/Creator/usdc-release.ddrm",
            metadata: { protected_content: { mint_id, asset_mime: "application/pdf" } },
          },
        },
      });
    };

    await frame.locator("#submit-button").click();
    await frame.locator("#status-text.err").filter({ hasText: /wallet rejection/i }).waitFor({ timeout: 5000 });
    const afterFailureState = await readStepperState();
    assert.deepEqual(
      afterFailureState.items.map((s) => [s.target, s.done, s.disabled, s.ariaCurrent]),
      [
        ["step-choose", true, false, null],
        ["step-describe", true, false, null],
        ["step-publish", true, false, "step"],
        ["step-done", false, true, null],
      ],
    );

    // Real validation during retry: invalid price clears Choose & Publish done state; fixing restores them.
    await frame.locator('[data-step-target="step-choose"]').click();
    await frame.locator("#price-input").fill("0.");
    const invalidRetryState = await readStepperState();
    assert.deepEqual(
      invalidRetryState.items.map((s) => [s.target, s.done]),
      [
        ["step-choose", false],
        ["step-describe", true],
        ["step-publish", false],
        ["step-done", false],
      ],
    );
    await frame.locator("#price-input").fill("5");
    await frame.locator('[data-step-target="step-publish"]').click();

    // Retry succeeds: publishWithProgress clears resumeTarget before showSuccess ("Listed for sale.").
    await frame.locator("#submit-button").click();
    await frame.locator("#step-done.active #success-title").waitFor({ state: "visible", timeout: 10000 });
    assert.equal(await frame.locator("#success-title").innerText(), "Listed for sale.");

    const assertAllStepsGreenAndAccessible = async (contextLabel) => {
      const state = await readStepperState();
      assert.equal(state.ariaLabel, "Creator steps", `${contextLabel}: aria-label`);
      assert.deepEqual(
        state.items.map((s) => s.label),
        ["Choose", "Describe", "Publish", "Done"],
        `${contextLabel}: labels`,
      );
      assert.deepEqual(
        state.items.map((s) => [s.target, s.done, s.cardComplete, s.disabled, s.ariaCurrent]),
        [
          ["step-choose", true, true, false, null],
          ["step-describe", true, true, false, null],
          ["step-publish", true, true, false, null],
          ["step-done", true, true, false, "step"],
        ],
        `${contextLabel}: all four steps must be complete with Done active`,
      );
      const doneBg = state.items[3].numBg;
      assert(doneBg && doneBg !== "rgba(0, 0, 0, 0)", `${contextLabel}: Done pill should have green fill, got ${doneBg}`);
      for (const item of state.items) {
        assert.equal(
          item.numBg,
          doneBg,
          `${contextLabel}: ${item.target} num background (${item.numBg}) must match Done green (${doneBg})`,
        );
      }
    };

    await assertAllStepsGreenAndAccessible("USDC receipt immediately after listing");

    // Simulate post-success channel/pool state change and blanked title; success state must stay consistent.
    usdcChannelsMode = "empty";
    await frame.evaluate(() => {
      const ch = document.querySelector("#channel");
      if (ch) {
        ch.value = "";
        ch.dispatchEvent(new Event("change", { bubbles: true }));
      }
      const title = document.querySelector("#title");
      if (title) {
        title.value = "";
        title.dispatchEvent(new Event("input", { bubbles: true }));
      }
      const poolRefresh = document.querySelector("#pool-refresh-button");
      if (poolRefresh) poolRefresh.click();
    });
    await frame.waitForTimeout(250);
    assert.equal(await frame.locator("#success-title").innerText(), "Listed for sale.");
    await assertAllStepsGreenAndAccessible("USDC receipt after channel/pool/title state change");

    // Check 320px, 390px, and desktop (1040px) layout on the "Listed for sale." receipt.
    for (const [label, viewport] of [
      ["320px", { width: 320, height: PHONE_VIEWPORT.height }],
      ["390px", { width: 390, height: PHONE_VIEWPORT.height }],
      ["desktop", { width: 1040, height: 720 }],
    ]) {
      await page.setViewportSize(viewport);
      await setPhoneFormFactor(frame, viewport.width <= 430);
      await assertAllStepsGreenAndAccessible(`USDC receipt at ${label}`);
      const layout = await frame.evaluate(() => {
        const nav = document.querySelector("#studio-stepper");
        const navRect = nav?.getBoundingClientRect();
        const rects = [...(nav?.querySelectorAll(".stepper-item") || [])].map((el) => {
          const r = el.getBoundingClientRect();
          return {
            target: el.dataset.stepTarget,
            left: r.left,
            right: r.right,
            width: r.width,
            height: r.height,
          };
        });
        let overlaps = false;
        for (let i = 1; i < rects.length; i += 1) {
          if (rects[i].left < rects[i - 1].right - 1) overlaps = true;
        }
        return {
          docOverflow: document.documentElement.scrollWidth > window.innerWidth + 1,
          stepperOverflow: nav ? nav.scrollWidth > nav.clientWidth + 1 : true,
          stepperFitsViewport: Boolean(navRect && navRect.right <= window.innerWidth + 1),
          allVisible: rects.length === 4 && rects.every((r) => r.width > 0 && r.height > 0),
          overlaps,
        };
      });
      assert.deepEqual(
        layout,
        {
          docOverflow: false,
          stepperOverflow: false,
          stepperFitsViewport: true,
          allVisible: true,
          overlaps: false,
        },
        `Stepper layout check failed at ${label}: ${JSON.stringify(layout)}`,
      );
    }

    // Reset / next item must clear all completed steps and re-disable Done.
    usdcChannelsMode = "ready";
    await frame.locator("#reset-button").click();
    const afterResetState = await readStepperState();
    assert.deepEqual(
      afterResetState.items.map((s) => [s.target, s.done, s.cardComplete, s.disabled, s.ariaCurrent]),
      [
        ["step-choose", false, false, false, "step"],
        ["step-describe", false, false, false, null],
        ["step-publish", false, false, false, null],
        ["step-done", false, false, true, null],
      ],
      "Reset for another file must clear all done flags and return to Choose",
    );
    customPublishHandler = null;
    customChannelsHandler = null;

    // With consent pending, only real recovery content should expose the Publish card.
    publicIpfsStatus = { gate_open: true, admin: true, consent_enabled: false };
    await frame.goto(reloadUrl.href);
    await frame.locator("#unfinished-close").click();
    const inbox = frame.getByRole("button", { name: "Open Inbox" });
    await inbox.waitFor();
    for (const viewport of [PHONE_VIEWPORT, { width: 1040, height: 720 }]) {
      await page.setViewportSize(viewport);
      await setPhoneFormFactor(frame, viewport.width === PHONE_VIEWPORT.width);
      assert(await frame.locator("#step-publish").isHidden(), `Empty Publish card at ${viewport.width}px`);
    }
    await inbox.click();
    await page.waitForFunction(() => window.viewerRequests.some((request) => request.target === "inbox"));
    assert.deepEqual(await page.evaluate(() => window.viewerRequests.findLast(request => request.target === "inbox").query),
      { notification_id: "public-metadata" }, "Open the exact listing permission, including after Stop sharing");
    await frame.locator("#fee-replacement").evaluate((node) => { node.hidden = false; });
    assert(await frame.locator("#fee-replacement > summary").isVisible());
    assert(await frame.locator("#submit-button").isHidden());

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
