// DEMO-ISSUES A: the Elacity Player in a real browser, under the document
// policy Runtime serves for it.
//
// The Player attaches every protected video through
// `URL.createObjectURL(MediaSource)` (player.js). Whether the browser lets a
// `blob:` URL load is decided by the document's `media-src`, which Runtime
// sets in `shell_content_security_policy` (browser_capsules.rs). This test
// builds that exact policy from the Runtime source, serves the real Player
// files under it, and plays a real DASH v2 item (avc1.640028 + mp4a.40.2,
// the Player's pinned pair) through stub `/api/provider/object/*` routes.
//
// The control serves the same Player and media under the same policy with
// only `blob:` added to `media-src`, so nothing else on the client path
// (open parse, MediaSource, append, play) is left unproven.
//
// The product smoke browser must decode H.264/AAC. The synthetic item is
// checked in so a missing encoder can never turn playback into a skipped test.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { readDashItem } from "./lib/elacity-player-dash-fixture/item.mjs";
import { importProductSmokePlaywright, productSmokeLaunchOptions } from "./product-smoke-browser.mjs";

const repoRoot = fileURLToPath(new URL("../", import.meta.url));
const playerRoot = join(repoRoot, "capsules/elacity-player/browser");
const capsulePolicySource = join(
  repoRoot,
  "elastos/crates/elastos-server/src/api/browser_capsules.rs",
);
const MINT = "4".repeat(64);
const HANDLE = "5".repeat(64);

/**
 * The policy `shell_content_security_policy` returns for the
 * `elacity-player` document, read from the Runtime source so this test
 * follows the code rather than a copy of it.
 */
function runtimePlayerPolicy(homeSource) {
  const source = readFileSync(capsulePolicySource, "utf8");
  const media = source.match(/"elacity-player" => Some\(\("", "", format!\("([^"]+)"\)\)\)/);
  const template = source.match(
    /"(sandbox allow-scripts allow-forms allow-downloads; default-src \{home_source\};[^"]*\{media\}[^"]*)"/,
  );
  assert.ok(media, "browser_capsules.rs: the elacity-player media directive was not found");
  assert.ok(template, "browser_capsules.rs: the viewer policy template was not found");
  return template[1]
    .replaceAll("{script_extra}", "")
    .replaceAll("{img_extra}", "")
    .replaceAll("{media}", media[1])
    .replaceAll("{home_source}", homeSource);
}

function withBlobMedia(policy) {
  return policy.replace(/media-src ([^;]+)/, "media-src $1 blob:");
}

const CONTENT_TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".png": "image/png" };

function pendingOpen(stage) {
  const awaitingWallet = stage === "rights_approval";
  const now = Math.floor(Date.now() / 1000);
  return {
    status: "error",
    code: "library_error",
    message: "Runtime custody viewer release is pending",
    open_progress: {
      schema: "elastos.protected-content.open-progress/v1",
      stage,
      resumable: true,
      awaits_person: awaitingWallet,
      connector_id: awaitingWallet ? "metamask" : null,
      approval_request_id: awaitingWallet ? "approval-7" : null,
      expires_at: awaitingWallet ? now + 290 : null,
      ready_at: awaitingWallet ? null : now + 15,
    },
  };
}

/** The Player's own files under `policy`, and a provider that serves `item`. */
async function startPlayerHome(item, policyFor, waitForFinality, canOpen = () => true) {
  const calls = { open_viewer: 0, read_viewer: 0, close_viewer: 0 };
  const openRequests = [];
  let nextPart = 0;
  const server = createServer((req, res) => {
    const url = new URL(req.url, "http://placeholder");
    const cors = {
      "access-control-allow-origin": "*",
      "access-control-allow-headers": "content-type, x-elastos-home-token",
      "access-control-allow-methods": "GET, POST",
      "cache-control": "no-store",
    };
    if (req.method === "OPTIONS") {
      res.writeHead(204, cors);
      res.end();
      return;
    }
    const send = (status, type, body, extra = {}) => {
      res.writeHead(status, { ...cors, "content-type": type, ...extra });
      res.end(body);
    };
    if (url.pathname.startsWith("/api/provider/object/")) {
      const op = url.pathname.slice("/api/provider/object/".length);
      let body = "";
      req.on("data", (chunk) => (body += chunk));
      req.on("end", () => {
        calls[op] = (calls[op] ?? 0) + 1;
        const json = (data) => send(200, "application/json", JSON.stringify({ status: "ok", data }));
        if (op === "open_viewer") {
          openRequests.push(JSON.parse(body));
          if (!canOpen()) {
            // Object provider returns a typed refusal in a successful HTTP response.
            return send(200, "application/json", JSON.stringify({
              status: "error",
              code: "library_error",
              message: "Runtime custody open is denied before purchase",
              detail: "This account no longer holds access to this item",
              open_progress: {
                schema: "elastos.protected-content.open-progress/v1",
                stage: "denied", resumable: false, awaits_person: false,
              },
            }));
          }
          const stage = waitForFinality && ["finalizing", "rights_approval"][openRequests.length - 1];
          if (stage) return send(409, "application/json", JSON.stringify(pendingOpen(stage)));
          if (nextPart === item.parts.length) nextPart = 0;
          return json(item.open);
        }
        if (op === "close_viewer") return json({ closed: true });
        if (op === "read_viewer") {
          const request = JSON.parse(body);
          const part = item.parts[nextPart];
          const asked = request.segment_index ?? null;
          if (request.viewer_session_handle !== item.open.viewer_session_handle || !part || asked !== part.segmentIndex) {
            return send(409, "application/json", JSON.stringify({ status: "error", message: "out of order" }));
          }
          nextPart += 1;
          return json({
            schema: "elastos.library.runtime-custody-viewer-part/v1",
            mint_id: MINT,
            viewer_session_handle: item.open.viewer_session_handle,
            encoding: "base64",
            data: part.bytes.toString("base64"),
          });
        }
        send(404, "application/json", "{}");
      });
      return;
    }
    if (url.pathname === "/apps/home/home-navigation-client.js") {
      send(200, "text/javascript", "export function createHomeNavigationClient() { return { setQuery() {} }; }");
      return;
    }
    if (url.pathname.startsWith("/apps/elacity-player/")) {
      const relative = url.pathname.slice("/apps/elacity-player/".length) || "index.html";
      try {
        const bytes = readFileSync(join(playerRoot, relative));
        const extension = relative.slice(relative.lastIndexOf("."));
        const extra = relative === "index.html" ? { "content-security-policy": policyFor(origin) } : {};
        send(200, CONTENT_TYPES[extension] ?? "application/octet-stream", bytes, extra);
      } catch {
        send(404, "text/plain", "not found");
      }
      return;
    }
    send(404, "text/plain", "not found");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  return { origin, calls, openRequests, partsTotal: item.parts.length, partsRead: () => nextPart, close: () => server.close() };
}

/** Opens the Player as Home launches it and reports where playback ended. */
async function playUnder(policyFor, { waitForFinality = false, replay = false, audioOnly = false } = {}) {
  let home;
  let browser;
  const consoleLines = [];
  try {
    const item = readDashItem(MINT, HANDLE);
    if (audioOnly) {
      // Filter the interleaved fixture by track, including its last AAC-only segment.
      item.open.renditions = item.open.renditions.filter((r) => r.rendition === "audio");
      item.parts = item.parts.filter((part) => part.track === "audio");
    }
    home = await startPlayerHome(item, policyFor, waitForFinality);
    const { chromium } = await importProductSmokePlaywright();
    browser = await chromium.launch({ ...productSmokeLaunchOptions(), headless: true });
    const page = await browser.newPage();
    page.on("console", (message) => consoleLines.push(`${message.type()}: ${message.text()}`));
    await page.goto(`${home.origin}/apps/elacity-player/?mint_id=${MINT}#home_token=demo-home-token`);
    if (waitForFinality) {
      const overlay = page.locator("#player-overlay-text");
      await overlay.filter({ hasText: /Your media is confirmed\. It plays on its own when it is ready/ }).waitFor({ timeout: 5_000 });
      assert.equal(home.calls.open_viewer, 1);
      assert.equal(home.calls.read_viewer, 0);
      assert.equal(await page.locator(".player-action:visible").count(), 0);

      await overlay.filter({ hasText: /approve playing this in metamask/i }).waitFor({ timeout: 20_000 });
      assert.equal(home.calls.open_viewer, 2);
      assert.equal(home.calls.read_viewer, 0);
      assert.equal(await page.locator(".player-action:visible").count(), 0);
    }
    // Chromium can refuse unprompted playback. Follow the visible Player
    // control in that case. The Wallet journey must still start on its own.
    const deadline = Date.now() + (replay ? 35_000 : 20_000);
    const remaining = () => Math.max(1, deadline - Date.now());
    if (!waitForFinality) {
      const status = page.locator('#player-status:is([data-state="ready"], [data-state="error"])');
      await status.waitFor({ timeout: remaining() });
      const prompt = page.locator('#player-status[data-state="ready"]').filter({ hasText: /^Tap Play to start$/ });
      if (await prompt.isVisible()) {
        const controls = page.locator("#player-video[controls]");
        if (audioOnly) {
          // A click in the middle of the native audio controls seeks.
          // The Play button is at the start of Chromium's bottom row.
          const box = await controls.boundingBox();
          assert.ok(box && box.height >= 44);
          await controls.click({ position: { x: 27, y: box.height - 27 }, timeout: remaining() });
        } else {
          await controls.click({ timeout: remaining() });
        }
      }
    }
    await page
      .waitForFunction(
        () => {
          const status = document.getElementById("player-status")?.dataset.state;
          const video = document.getElementById("player-video");
          return status === "error" || (video && video.currentTime > 0.5);
        },
        undefined,
        { timeout: remaining() },
      )
      .catch(() => {});
    if (replay) {
      const video = page.locator("#player-video");
      await video.evaluate((v) => { v.pause(); v.currentTime = 1.25; });
      await page.waitForFunction(() => !document.querySelector("video").seeking, null, { timeout: remaining() });
      assert.equal(await video.evaluate((v) => v.paused && Math.abs(v.currentTime - 1.25) < 0.1), true);
      await video.evaluate((v) => { void v.play(); });
      await page.waitForFunction(() => document.querySelector("video").ended, null, { timeout: remaining() });
      const frames = await video.evaluate((v) => v.getVideoPlaybackQuality().totalVideoFrames);
      assert.ok(frames > 2);
      await video.evaluate((v) => { void v.play(); });
      await page.waitForFunction((previous) => {
        const v = document.querySelector("video");
        return !v.ended && v.currentTime > 0.5 && v.getVideoPlaybackQuality().totalVideoFrames > previous;
      }, frames, { timeout: remaining() });
      assert.equal(home.calls.close_viewer, 1);
      assert.equal(home.calls.open_viewer, 1);
    }
    const seen = await page.evaluate(() => {
      const video = document.getElementById("player-video");
      return {
        status: document.getElementById("player-status")?.textContent ?? "",
        state: document.getElementById("player-status")?.dataset.state ?? "",
        currentTime: video?.currentTime ?? 0,
        mediaError: video?.error ? video.error.code : null,
        audioOnly: video?.classList.contains("audio-only"),
        decodedAudio: video?.webkitAudioDecodedByteCount,
        src: video?.currentSrc ?? "",
      };
    });
    return { ...seen, calls: { ...home.calls }, openRequests: home.openRequests, partsRead: home.partsRead(), partsTotal: home.partsTotal, console: consoleLines };
  } finally {
    await browser?.close();
    home?.close();
  }
}

test("a simulated last-copy resale stops playback on reopen and lets the buyer play the same item", async (t) => {
  // Runtime responses are simulated. Each Home has its own origin, browser context and handle.
  let owner = "seller";
  const { chromium } = await importProductSmokePlaywright();
  const browser = await chromium.launch({ ...productSmokeLaunchOptions(), headless: true });
  t.after(() => browser.close());
  async function actor(name, handle, width) {
    const item = readDashItem(MINT, handle);
    const home = await startPlayerHome(item, runtimePlayerPolicy, false, () => owner === name);
    t.after(() => home.close());
    const url = `${home.origin}/apps/elacity-player/?mint_id=${MINT}#home_token=demo-home-token`;
    return { home, item, url, width };
  }
  async function playAll({ home, url, width }) {
    const page = await browser.newPage({ viewport: { width, height: 844 } });
    page.setDefaultTimeout(10_000);
    const before = { ...home.calls };
    await page.goto(url);
    const status = page.locator('#player-status:is([data-state="ready"], [data-state="error"])');
    await status.waitFor();
    assert.notEqual(await status.getAttribute("data-state"), "error", await status.innerText());
    if (await status.innerText() === "Tap Play to start") await page.locator("#player-video[controls]").click();
    await page.waitForFunction(() => document.querySelector("video").ended);
    const playback = await page.locator("video").evaluate(v => ({
      frames: v.getVideoPlaybackQuality().totalVideoFrames,
      audio: v.webkitAudioDecodedByteCount,
      rate: v.playbackRate,
    }));
    assert.equal(playback.rate, 1);
    assert.ok(playback.frames > 2 && playback.audio > 0, JSON.stringify(playback));
    assert.equal(home.partsRead(), home.partsTotal);
    assert.equal(home.calls.read_viewer - before.read_viewer, home.partsTotal);
    assert.equal(home.calls.close_viewer - before.close_viewer, 1);
    return page;
  }

  const seller = await actor("seller", HANDLE, 1280);
  const buyer = await actor("buyer", "6".repeat(64), 390);
  const formerOwner = await playAll(seller);
  owner = "buyer";
  const before = { ...seller.home.calls };
  await formerOwner.reload();
  const refusal = formerOwner.locator("#player-overlay-text");
  await refusal.filter({ hasText: "This account no longer holds access to this item" }).waitFor();
  const firstPlay = await playAll(buyer);
  await firstPlay.close();
  // A clean Player context must request a new session for the same mint.
  buyer.item.open.viewer_session_handle = "7".repeat(64);
  await playAll(buyer);
  assert.equal(await refusal.isVisible(), true);
  assert.equal(await formerOwner.locator(".player-action:visible").count(), 0);
  assert.deepEqual(await formerOwner.locator("video").evaluate(v => ({
    frames: v.getVideoPlaybackQuality().totalVideoFrames, source: v.currentSrc, controls: v.controls,
  })), { frames: 0, source: "", controls: false });
  assert.deepEqual(seller.home.calls, { ...before, open_viewer: before.open_viewer + 1 });
  assert.deepEqual(buyer.home.openRequests, [{ mint_id: MINT }, { mint_id: MINT }]);
});

test("a paused viewer can seek beyond the first buffered fragment", async () => {
  const item = readDashItem(MINT, HANDLE);
  const home = await startPlayerHome(item, runtimePlayerPolicy, false);
  const release = Promise.withResolvers();
  let browser;
  try {
    const { chromium } = await importProductSmokePlaywright();
    browser = await chromium.launch({ ...productSmokeLaunchOptions(), headless: true });
    const page = await browser.newPage();
    // Hold the second video read so the browser cannot learn the duration
    // from endOfStream. Discard it once the seek repositions inside the active session.
    let held = false;
    await page.route("**/read_viewer", async (route) => {
      const request = route.request();
      if (!held && request.method() === "POST" && request.postDataJSON().segment_index === 1) {
        held = true;
        await release.promise;
        return route.abort();
      }
      return route.continue();
    });
    const pending = page.waitForRequest((r) => r.url().endsWith("/read_viewer") &&
      r.method() === "POST" && r.postDataJSON().segment_index === 1);
    await page.goto(`${home.origin}/apps/elacity-player/?mint_id=${MINT}#home_token=demo-home-token`);
    await pending;
    const video = page.locator("video");
    const timeline = await video.evaluate((v) => {
      v.pause();
      return { end: v.buffered.end(0), seekable: v.seekable.end(0) };
    });
    assert.ok(timeline.end < 1.1 && timeline.seekable >= 2.5, JSON.stringify(timeline));
    await video.evaluate((v) => new Promise((resolve) => {
      v.addEventListener("seeking", () => resolve(), { once: true });
      v.currentTime = 2.5;
    }));
    release.resolve();
    await page.waitForFunction(() => !document.querySelector("video").seeking, null, { timeout: 10000 });
    assert.equal(await video.evaluate((v) => v.paused && Math.abs(v.currentTime - 2.5) < 0.1), true);
    assert.equal(home.calls.open_viewer, 1);
  } finally {
    release.resolve();
    await browser?.close();
    home.close();
  }
});

test("the Player pauses, seeks and replays DASH v2 under the Runtime policy", async () => {
  const seen = await playUnder(runtimePlayerPolicy, { replay: true });
  assert.notEqual(
    seen.status,
    "Playback failed.",
    `the Player failed before reading any media: ${JSON.stringify(seen, null, 2)}`,
  );
  assert.equal(seen.partsRead, seen.partsTotal, JSON.stringify(seen, null, 2));
  assert.ok(seen.currentTime > 0.5, JSON.stringify(seen, null, 2));
});

test("control: the same Player and item play once media-src also allows blob:", async () => {
  const seen = await playUnder((origin) => withBlobMedia(runtimePlayerPolicy(origin)));
  assert.equal(seen.mediaError, null, JSON.stringify(seen, null, 2));
  assert.equal(seen.calls.open_viewer, 1);
  assert.equal(seen.partsRead, seen.partsTotal, JSON.stringify(seen, null, 2));
  assert.ok(seen.currentTime > 0.5, JSON.stringify(seen, null, 2));
});

test("the Player retries after chain finality and plays once Wallet approval is ready", async () => {
  const seen = await playUnder(runtimePlayerPolicy, { waitForFinality: true });
  assert.deepEqual(seen.openRequests, Array.from({ length: 3 }, () => ({ mint_id: MINT })));
  assert.equal(seen.partsRead, seen.partsTotal, JSON.stringify(seen, null, 2));
  assert.ok(seen.currentTime > 0.5, JSON.stringify(seen, null, 2));
});

test("an audio-only listing plays the complete AAC track with visible controls", async () => {
  const seen = await playUnder(runtimePlayerPolicy, { audioOnly: true });
  assert.equal(seen.mediaError, null);
  assert.equal(seen.audioOnly, true);
  assert.equal(seen.partsRead, seen.partsTotal);
  assert.ok(seen.currentTime > 0.5 && seen.decodedAudio > 0, JSON.stringify(seen));
});
