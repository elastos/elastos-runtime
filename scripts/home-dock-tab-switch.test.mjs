import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import test from "node:test";
import {
  importProductSmokePlaywright,
  productSmokeLaunchOptions,
} from "./product-smoke-browser.mjs";

const root = new URL("../", import.meta.url);
const playwright = await importProductSmokePlaywright();

function extractBlock(source, marker, endMarker) {
  const start = source.indexOf(marker);
  assert.ok(start >= 0, `expected marker ${marker}`);
  const end = source.indexOf(endMarker, start);
  assert.ok(end > start, `expected end marker ${endMarker}`);
  return source.slice(start, end);
}

test("opaque-shell dock clicks survive resize and tab switch without weakening sandbox", { timeout: 30_000 }, async () => {
  const homeHtml = await readFile(new URL("capsules/home/browser/index.html", root), "utf8");
  const hostJs = await readFile(new URL("capsules/home/browser/home-shell-host.js", root), "utf8");
  const shellJs = await readFile(new URL("capsules/home-gui/browser/home-gui-shell.js", root), "utf8");

  const sandboxMatch = homeHtml.match(/id="active-shell-frame"[\s\S]*?sandbox="([^"]+)"/);
  assert.ok(sandboxMatch, "Home index.html must declare #active-shell-frame sandbox");
  const sandboxAttr = sandboxMatch[1];
  assert.equal(sandboxAttr.split(/\s+/).includes("allow-same-origin"), false, "sandbox must remain opaque");
  for (const token of ["allow-downloads", "allow-forms", "allow-modals", "allow-pointer-lock", "allow-scripts"]) {
    assert.ok(sandboxAttr.split(/\s+/).includes(token), `sandbox keeps ${token}`);
  }

  const fallbackStart = hostJs.indexOf('  if (!shellState.pointerFallbackBound) {');
  assert.ok(fallbackStart >= 0, "home-shell-host.js must bind pointerFallbackBound");
  const fallbackEnd = hostJs.indexOf("\n}\n", fallbackStart);
  assert.ok(fallbackEnd > fallbackStart);
  const hostSnippet = hostJs.slice(fallbackStart, fallbackEnd);

  const shellFallbackBlock = extractBlock(
    shellJs,
    '  if (message.type === "home:shell-pointer-fallback") {',
    '  if (message.type === "home:gui-command") {',
  );

  // Strip only the script/link imports from Home's index.html so the exact
  // #active-shell-frame DOM and sandbox attribute mount cleanly in isolation.
  const hostPageHtml = `<!doctype html>
<html>
<head><meta charset="utf-8"><style>
  html, body { margin: 0; padding: 0; width: 100%; height: 100%; overflow: hidden; }
  .active-shell-root { position: fixed; inset: 0; }
  .active-shell-frame { display: block; width: 100%; height: 100%; border: 0; }
</style></head>
<body>
  <section id="active-shell-root" class="active-shell-root">
    <iframe id="active-shell-frame" class="active-shell-frame" title="Active Home shell" sandbox="${sandboxAttr}" src="/shell"></iframe>
  </section>
  <script>
    const activeShellFrame = document.querySelector("#active-shell-frame");
    const shellState = { pointerFallbackBound: false };
    window.fallbackCount = 0;
    function postToActiveShell(message) {
      window.fallbackCount += 1;
      activeShellFrame.contentWindow.postMessage(message, "*");
    }
    ${hostSnippet}
  </script>
</body>
</html>`;

  const shellPageHtml = `<!doctype html>
<html>
<head><meta charset="utf-8"><style>
  html, body { margin: 0; width: 100%; height: 100vh; background: #111; color: #fff; font: 15px system-ui; }
  .dock { position: fixed; left: 0; right: 0; bottom: 0; display: flex; justify-content: center; padding: 12px; }
  button { padding: 14px 28px; font-size: 16px; }
  iframe { width: 120px; height: 48px; border: 0; position: fixed; top: 8px; left: 8px; }
</style></head>
<body>
  <iframe id="nested" src="/nested"></iframe>
  <div class="dock"><button id="library-btn" type="button">Library</button></div>
  <script>
    window.libraryClicks = 0;
    document.getElementById("library-btn").addEventListener("click", () => { window.libraryClicks += 1; });
    window.addEventListener("message", (event) => {
      if (event.source !== window.parent) return;
      const message = event.data && typeof event.data === "object" ? event.data : null;
      if (!message) return;
      ${shellFallbackBlock}
    });
  </script>
</body>
</html>`;

  const server = createServer((request, response) => {
    const path = new URL(request.url, "http://127.0.0.1").pathname;
    response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    if (path === "/shell") {
      response.end(shellPageHtml);
    } else if (path === "/nested") {
      response.end(`<!doctype html><body><button id="nested-btn">Nested</button><script>window.nestedClicks=0;document.getElementById("nested-btn").addEventListener("click",()=>window.nestedClicks++);</script></body>`);
    } else {
      response.end(hostPageHtml);
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  let browser;
  try {
    browser = await playwright.chromium.launch({
      headless: true,
      ...productSmokeLaunchOptions(),
    });
    const context = await browser.newContext({ viewport: { width: 1040, height: 820 } });
    const page = await context.newPage();
    await page.goto(origin);
    const frame = page.frames().find((f) => f.url().endsWith("/shell"));
    assert.ok(frame, "sandboxed shell frame must mount");
    await frame.locator("#library-btn").waitFor();

    const clickLibraryTwice = async () => {
      const box = await frame.locator("#library-btn").boundingBox();
      assert.ok(box, "Library dock button must have a bounding box");
      for (let i = 0; i < 2; i++) {
        await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
        await page.waitForTimeout(50);
      }
    };
    const libraryClicks = () => frame.evaluate(() => window.libraryClicks);

    await clickLibraryTwice();
    assert.equal(await libraryClicks(), 2, "baseline clicks reach Library without double-fire");

    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(80);
    await page.setViewportSize({ width: 1040, height: 820 });
    await page.waitForTimeout(80);
    await clickLibraryTwice();
    assert.equal(await libraryClicks(), 4, "post-resize clicks reach Library without double-fire");

    const tab2 = await context.newPage();
    await tab2.goto("about:blank");
    await tab2.bringToFront();
    await tab2.waitForTimeout(150);
    await page.bringToFront();
    await page.waitForTimeout(150);
    await clickLibraryTwice();
    assert.equal(await libraryClicks(), 6, "post-tab-switch clicks reach Library via host fallback if OOPIF drops them");

    await page.setViewportSize({ width: 1039, height: 820 });
    await page.waitForTimeout(80);
    await page.setViewportSize({ width: 1040, height: 820 });
    await page.waitForTimeout(80);
    await clickLibraryTwice();
    assert.equal(await libraryClicks(), 8, "post-recovery clicks reach Library without double-fire");

    // Synthetic fallback messages targeting a nested iframe coordinate must never click into nested app frames.
    const nested = page.frames().find((f) => f.url().endsWith("/nested"));
    assert.ok(nested);
    const nestedBox = await nested.locator("#nested-btn").boundingBox();
    await page.evaluate(({ x, y }) => {
      document.querySelector("#active-shell-frame").contentWindow.postMessage(
        { type: "home:shell-pointer-fallback", x, y },
        "*",
      );
    }, { x: nestedBox.x + nestedBox.width / 2, y: nestedBox.y + nestedBox.height / 2 });
    await page.waitForTimeout(50);
    assert.equal(await nested.evaluate(() => window.nestedClicks), 0, "fallback must not forward clicks into nested app iframes");
  } finally {
    await browser?.close();
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
});
