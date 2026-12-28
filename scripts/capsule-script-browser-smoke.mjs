#!/usr/bin/env node
// Run against the source Home served by content_sandbox_browser_capsule_scripts.
// Documents and headers come from the product gateway, with no route fulfillment.
import assert from 'node:assert/strict';
import { describe } from 'node:test';
import { createServer } from 'node:http';
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { importProductSmokePlaywright, productSmokeLaunchOptions } from './product-smoke-browser.mjs';

const playwright = await importProductSmokePlaywright();
const origin = process.env.ELASTOS_CAPSULE_SCRIPT_URL;
const token = process.env.ELASTOS_CAPSULE_SCRIPT_TOKEN;
assert.ok(origin && token, 'the Rust source Home supplies its URL and disposable session');
const engines = (process.env.ELASTOS_CAPSULE_SCRIPT_ENGINES || 'chromium,webkit').split(',');
const failures = [];
let foreignRequests = 0;
const foreign = createServer((_request, response) => {
  foreignRequests++;
  response.writeHead(200, {
    'content-type': 'text/javascript',
    'access-control-allow-origin': '*',
    'cross-origin-resource-policy': 'cross-origin',
  });
  response.end('globalThis.foreignScriptExecuted = true;');
});
await new Promise(resolve => foreign.listen(0, '127.0.0.1', resolve));
const foreignUrl = `http://127.0.0.1:${foreign.address().port}/foreign.js`;
try {
  for (const engine of engines) {
    assert.ok(['chromium', 'webkit'].includes(engine), `supported engine: ${engine}`);
    const browser = await playwright[engine].launch({ headless: true,
      ...(engine === 'chromium' ? { channel: 'chromium', ...productSmokeLaunchOptions() } : {}) });
    try {
      const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
      context.setDefaultTimeout(10_000);
      context.setDefaultNavigationTimeout(15_000);
      await context.addCookies([{
        name: process.env.ELASTOS_CAPSULE_SCRIPT_COOKIE_NAME,
        value: token, url: origin, httpOnly: false, sameSite: 'Lax',
      }]);
      // Positive control: this origin really serves an executable script.
      const control = await context.newPage();
      await control.goto(`${origin}/healthz`);
      await control.addScriptTag({ url: foreignUrl });
      assert.equal(await control.evaluate(() => globalThis.foreignScriptExecuted), true);
      await control.close();
      const page = await context.newPage();
      const policies = new Map();
      page.on('response', response => {
        if (response.request().resourceType() === 'document') {
          policies.set(new URL(response.url()).pathname, response.headers()['content-security-policy']);
        }
      });
      const host = await page.goto(`${origin}/home/`, { waitUntil: 'domcontentloaded' });
      assert.equal(host.status(), 200);
      assert.equal(host.headers()['content-security-policy'], "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
      for (const app of ['home-gui', 'documents', 'library', 'gba-emulator', 'elacity-player', 'elacity-reader', 'creator', 'custody', 'marketplace']) {
        try {
          if (app !== 'home-gui') {
            const route = await page.evaluate(async ({ app, token, origin }) => {
              const response = await fetch('/api/apps/home/launch', {
                method: 'POST', signal: AbortSignal.timeout(10_000),
                headers: { 'content-type': 'application/json', 'x-elastos-home-token': token },
                body: JSON.stringify({ target: app, query: { home_origin: origin } }),
              });
              if (!response.ok) throw new Error(`launch ${app}: HTTP ${response.status}`);
              return (await response.json()).route;
            }, { app, token, origin });
            // Preserve the product's nested opaque ancestors even if GUI
            // scripts cannot boot, so a failure still reports every app.
            const gui = page.frames().find(frame => frame.url().startsWith(`${origin}/apps/home-gui/`));
            assert.ok(gui, 'Home GUI is the app frame owner');
            await gui.evaluate(({ app, route }) => {
              const iframe = document.createElement('iframe');
              iframe.id = `script-check-${app}`;
              iframe.style = 'position:fixed;inset:0;width:100%;height:100%;z-index:2147483647';
              iframe.setAttribute('sandbox', 'allow-downloads allow-forms allow-modals allow-pointer-lock allow-scripts');
              iframe.src = route;
              document.body.append(iframe);
            }, { app, route });
          }
          const frameDeadline = Date.now() + 10_000;
          let frame;
          while (!frame && Date.now() < frameDeadline) {
            frame = page.frames().find(frame => frame.url().startsWith(`${origin}/apps/${app}/`));
            if (!frame) await new Promise(resolve => setTimeout(resolve, 50));
          }
          assert.ok(frame, `${app}: product frame exists`);
          await frame.waitForLoadState('domcontentloaded');
          assert.equal(await frame.evaluate(() => self.origin), 'null', `${app}: opaque origin`);
          const policy = policies.get(`/apps/${app}/`);
          assert.ok(policy?.startsWith('sandbox allow-scripts allow-forms allow-downloads; '), `${app}: real sandbox header`);
          assert.ok(!policy.includes('allow-same-origin'), `${app}: sandbox keeps origin isolation`);
          // Observe a CSP violation as well as the absence of script effects.
          // CORS, COEP or an unavailable server alone cannot satisfy this check.
          const before = foreignRequests;
          const blocked = await frame.evaluate(url => new Promise(resolve => {
            const timer = setTimeout(() => resolve(null), 5000);
            document.addEventListener('securitypolicyviolation', event => {
              if ([url, new URL(url).origin].includes(event.blockedURI) && event.effectiveDirective.startsWith('script-src')) {
                clearTimeout(timer);
                resolve({ directive: event.effectiveDirective, executed: !!globalThis.foreignScriptExecuted });
              }
            });
            const script = document.createElement('script');
            script.src = url;
            document.body.append(script);
          }), foreignUrl);
          assert.ok(blocked, `${app}: foreign script refused by script-src`);
          assert.equal(blocked.executed, false);
          assert.equal(foreignRequests, before, `${app}: foreign server received no script request`);
          console.log(`BOUNDARY ${engine} ${app}: origin null; foreign script blocked`);
          const metaAndStyles = await frame.evaluate(() => {
            const metaCsp = document.querySelectorAll('meta[http-equiv="Content-Security-Policy" i]').length;
            const declared = document.querySelectorAll('link[rel="stylesheet"]').length;
            const loaded = [...document.styleSheets].filter(sheet => !sheet.disabled).length;
            const loadedHrefs = [...document.styleSheets].map(sheet => sheet.href || '').filter(Boolean);
            return { metaCsp, declared, loaded, loadedHrefs };
          });
          assert.equal(metaAndStyles.metaCsp, 0, `${app}: no duplicate meta CSP element`);
          assert.ok(metaAndStyles.declared >= 1, `${app}: declares stylesheet(s)`);
          assert.ok(
            metaAndStyles.loaded >= metaAndStyles.declared,
            `${app}: all ${metaAndStyles.declared} stylesheet(s) loaded (got ${metaAndStyles.loaded})`,
          );
          await frame.waitForFunction(app => {
            if (app === 'home-gui') return document.body.dataset.homeStatus === 'ready' && !!document.querySelector('#desktop');
            if (app === 'documents') return !!document.querySelector('#documents-shell') && !document.querySelector('#documents-shell').classList.contains('hidden');
            if (app === 'gba-emulator') return document.body.dataset.emulatorAccessMode === 'shell' && document.body.dataset.emulatorHostMode === 'embedded';
            // Launched with nothing chosen: the Player settles in its neutral
            // state, which names where media comes from (not an error).
            if (app === 'elacity-player') return document.querySelector('#player-status')?.dataset.state === 'info';
            if (app === 'elacity-reader') {
              const direct = document.querySelector('#reader-direct-launch');
              return Boolean(direct && !direct.hidden);
            }
            if (app === 'creator') {
              const shell = document.querySelector('#creator-shell');
              const locked = document.querySelector('#locked-shell');
              return Boolean(
                (shell && !shell.classList.contains('hidden'))
                || (locked && !locked.classList.contains('hidden')),
              );
            }
            if (app === 'custody') {
              const shell = document.querySelector('#custody-shell');
              const locked = document.querySelector('#locked-shell');
              return Boolean(
                (shell && !shell.classList.contains('hidden'))
                || (locked && !locked.classList.contains('hidden')),
              );
            }
            if (app === 'marketplace') {
              const loading = document.querySelector('#loading-state');
              const loadError = document.querySelector('#load-error');
              const sections = document.querySelector('#store-sections');
              const categories = document.querySelector('#category-list');
              return Boolean(
                categories && categories.children.length > 0
                && (
                  (loading && loading.hidden)
                  || (loadError && !loadError.classList.contains('hidden'))
                  || (sections && sections.children.length > 0)
                ),
              );
            }
            return typeof window.__libraryPerf === 'object' && !!document.querySelector('#library-shell') && !document.querySelector('#library-shell').classList.contains('hidden');
          }, app);
          if (app === 'documents') {
            await frame.locator('#new-document').click();
            await frame.locator('#title-input').waitFor({ state: 'visible' });
          }
          if (app === 'elacity-player') {
            assert.equal(await frame.locator('#player-status').textContent(), 'Open something from your Library to play it here.');
          }
          if (app === 'elacity-reader') {
            assert.ok((await frame.locator('#reader-direct-launch-copy').textContent() || '').length > 0, 'Reader shows settled empty launch guidance');
          }
          // DEMO-ISSUES A: under the policy Runtime serves, the Player's own
          // attach opens a MediaSource. Chromium takes it only as a blob: URL,
          // which the Player's media-src must allow.
          if (app === 'elacity-player' && engine === 'chromium') {
            const attached = await frame.evaluate(async () => {
              const { attachMediaSource } = await import(document.querySelector('script[type="module"]').src);
              const video = document.createElement('video');
              const mediaSource = new MediaSource();
              const objectUrl = attachMediaSource(video, mediaSource, URL);
              const opened = await new Promise(resolve => {
                const timer = setTimeout(() => resolve(false), 5000);
                mediaSource.addEventListener('sourceopen', () => { clearTimeout(timer); resolve(true); }, { once: true });
              });
              if (objectUrl) URL.revokeObjectURL(objectUrl);
              return { opened, blob: objectUrl.startsWith('blob:'), srcObject: video.srcObject === mediaSource };
            });
            assert.deepEqual(attached, { opened: true, blob: true, srcObject: false }, `${app}: MediaSource opens under the served policy`);
            console.log(`MEDIA ${engine} ${app}: MediaSource opened through blob:`);
          }
          assert.equal(await frame.evaluate(() => self.origin), 'null');
          console.log(`PASS ${engine} ${browser.version()} ${app}: scripts run; origin null; foreign script blocked`);
        } catch (error) {
          // Playwright errors can include frame URLs; keep launch tokens private.
          failures.push(`${engine} ${app}: ${String(error.message).replace(/home_token=[^\s"'&]+/g, 'home_token=<redacted>')}`);
          console.error(`FAIL ${engine} ${app}: script/isolation regression`);
        }
      }
      if (process.env.ELASTOS_CAPSULE_SCRIPT_SCREENSHOTS) {
        await mkdir(process.env.ELASTOS_CAPSULE_SCRIPT_SCREENSHOTS, { recursive: true });
        for (const width of [1280, 390]) {
          await page.setViewportSize({ width, height: 900 });
          await page.screenshot({ path: join(process.env.ELASTOS_CAPSULE_SCRIPT_SCREENSHOTS, `${engine}-${width}.png`) });
        }
      }
      await context.close();
    } finally {
      await browser.close();
    }
  }
} finally {
  await new Promise(resolve => foreign.close(resolve));
}
assert.deepEqual(failures, [], failures.join('\n'));
// Each imported test owns its fixtures and contexts. Overlap two top-level
// tests so the layout and paint sweeps share the bounded harness time.
process.env.WALLET_VIEW_BROWSER_SMOKE='1';
await describe('capsule script browser regressions', { concurrency: 2 }, async () => {
  await import('./home-fullscreen-browser.test.mjs');

  // The Rust content-sandbox harness installs and requires Chromium and WebKit.
  await import('./wallet-connection-view-layout.test.mjs');
  // The bounded Rust smoke and standalone default run 48 origin cases.
  // WALLET_VIEW_FULL_MATRIX=1 runs all 480; add WALLET_VIEW_EXHAUSTIVE_PAINT=1 for every paint check.
  await import('./wallet-connection-view-origin.test.mjs');

  await import('./wallet-connection-view-round4.test.mjs');
  await import('./wallet-connection-view-live-needs.test.mjs');

  await import('./wallet-connection-view-round5.test.mjs');
});
