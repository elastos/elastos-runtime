import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";
import {
  chromium,
  jsonResponse,
  makeAppearanceRecord,
  makeSystemSummary,
  startSystemFixtureServer,
} from "./system-uiux-fixture.mjs";
import { productSmokeLaunchOptions } from "./product-smoke-browser.mjs";

const setupSource = readFileSync(
  new URL("../capsules/home-gui/browser/shell-setup-sheet.js", import.meta.url),
  "utf8",
);

function extractFunction(source, name) {
  const start = source.search(new RegExp(`(?:export )?(?:async )?function ${name}\\(`));
  assert(start >= 0, `missing function ${name}`);
  return source.slice(start, source.indexOf("\n}", start) + 2).replace(/^export /, "");
}

test("first-run Save Recovery Kit opens System Security focused on password with zero auto-export", { timeout: 30000 }, async () => {
  let exportCalls = 0;
  let lastExportBody = null;
  let exported = false;
  let downloads = 0;

  const summary = {
    authority: { signed_in: true },
    identity: {
      profile_readiness: { schema: "elastos.profile.readiness/v1", status: "ready" },
      recovery_readiness: { schema: "elastos.recovery.readiness/v1", status: "setup_required" },
    },
  };
  const classes = new Set();
  const openedTargets = [];
  const sheet = {
    hidden: false,
    inert: false,
    setAttribute() {},
    classList: {
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      contains: (c) => classes.has(c),
    },
  };
  const card = {
    style: {},
    classList: { add() {}, remove() {} },
    setAttribute() {},
    removeAttribute() {},
  };
  let focusedSheetControl = "";
  const setupContext = vm.createContext({
    PROFILE_READINESS_SCHEMA: "elastos.profile.readiness/v1",
    RECOVERY_READINESS_SCHEMA: "elastos.recovery.readiness/v1",
    SETUP_REMINDER_ID: "home-setup:profile-and-recovery",
    shellState: { currentSummary: summary, shellLayoutState: {} },
    sheet,
    card,
    recoveryButton: { disabled: false, focus() { focusedSheetControl = "recovery"; } },
    closeButton: { focus() { focusedSheetControl = "close"; } },
    targetById: (s, id) => (id === "system" ? { target: "system" } : null),
    renderSetupSheet() {
      setupContext.recoveryButton.disabled = setupContext.setupFinished(summary);
    },
    forgetChromeNotification() {},
    rememberChromeNotification() {},
    showSetupSheet() {},
    openTarget: (target, options) => openedTargets.push({ target, options }),
  });
  vm.runInContext(
    [
      "typedReadinessStatus",
      "homeSetupStatus",
      "homeRecoveryStatus",
      "setupFinished",
      "homeSetupNeedsAct",
      "setupSheetOpen",
      "yieldSetupSheet",
      "restoreSetupSheetOverlay",
      "returnSetupSheet",
      "openRecoveryAct",
      "syncSetupSheet",
    ]
      .map((name) => extractFunction(setupSource, name))
      .join("\n"),
    setupContext,
  );

  // Simulate the first-run welcome sheet action.
  const previousSummary = structuredClone(summary);
  setupContext.openRecoveryAct();
  assert.equal(
    JSON.stringify(openedTargets),
    JSON.stringify([{ target: "system", options: { query: { settings: "security" } } }]),
  );
  assert.equal(classes.has("is-yielded"), true, "setup sheet yields behind System Security");

  const server = await startSystemFixtureServer({
    title: "First-run Recovery Kit routing regression",
    hostScript: `window.__summaryRefreshes = 0;
      addEventListener('message', event => {
        if (event.data?.type === 'elastos.home.passkey-step-up.request/v1') {
          event.source.postMessage({
            type: 'elastos.home.passkey-step-up.result/v1',
            requestId: event.data.requestId,
            stepUpToken: 'fixture-step-up',
          }, '*');
        }
        if (event.data?.type === 'home:refresh-summary') {
          window.__summaryRefreshes += 1;
        }
      });`,
    onApiRequest: async ({ request, response, url }) => {
      if (url.pathname === "/api/apps/system/summary") {
        const s = makeSystemSummary(makeAppearanceRecord());
        s.identity.profile_readiness.status = "ready";
        s.identity.recovery_readiness = {
          schema: "elastos.recovery.readiness/v1",
          status: exported ? "ready" : "setup_required",
        };
        jsonResponse(response, s);
        return true;
      }
      if (url.pathname === "/api/auth/recovery/status") {
        jsonResponse(response, {
          principal_id: "person:fixture",
          localhost_root: "localhost://fixture",
          recovery_configured: true,
          recovery_download_available: true,
          protection_configured: true,
        });
        return true;
      }
      if (url.pathname === "/api/auth/recovery/full-export") {
        exportCalls += 1;
        let body = "";
        for await (const part of request) body += part;
        lastExportBody = JSON.parse(body);
        exported = true;
        jsonResponse(response, {
          schema: "elastos.full-recovery-bundle.package/v1",
          principal_id: "person:fixture",
          included: { people_identity: true },
          protection: { cipher: "aes-256-gcm" },
        });
        return true;
      }
      return false;
    },
  });

  const browser = await chromium.launch({ headless: true, ...productSmokeLaunchOptions() });
  try {
    const page = await browser.newPage({ viewport: { width: 1050, height: 900 } });
    page.on("download", () => { downloads += 1; });
    await page.route("**/fixture?*", async (route) => {
      const response = await route.fetch();
      await route.fulfill({
        response,
        body: (await response.text()).replace('sandbox="allow-forms', 'sandbox="allow-downloads allow-forms'),
      });
    });

    const route = openedTargets[0].options.query.settings;
    await page.goto(`${server.baseUrl}/fixture?settings=${encodeURIComponent(route)}`);
    const frame = page.frameLocator("#system-frame");
    await frame.locator("#recovery-download:not([disabled])").waitFor({ timeout: 5000 });
    await frame.locator(".pc2-card-sublabel").filter({ hasText: "Without a password, anyone with this file can restore your account and wallet." }).waitFor({ state: "visible" });

    assert.equal(
      await frame.locator(":focus").getAttribute("id"),
      "recovery-password",
      "System Security must focus the password field beneath the guidance copy",
    );
    assert.equal(exportCalls, 0, "opening System Security must not export automatically");
    assert.equal(downloads, 0, "opening System Security must not trigger a download automatically");

    await frame.locator("#recovery-password").fill("strong fixture passphrase");
    const downloadPromise = page.waitForEvent("download", { timeout: 10000 });
    await frame.locator("#recovery-download").click();
    await downloadPromise;
    await frame.locator('[data-field="recovery-note"]').filter({ hasText: "Store it offline." }).waitFor({ timeout: 5000 });
    await page.waitForFunction(() => window.__summaryRefreshes >= 1, null, { timeout: 5000 });

    assert.equal(exportCalls, 1, "explicit download must issue exactly one export request");
    assert.equal(lastExportBody?.download_password, "strong fixture passphrase");
    assert.equal(downloads, 1, "explicit download must save exactly one file");
    assert.equal(await frame.locator("#recovery-password").inputValue(), "");

    summary.identity.recovery_readiness.status = "ready";
    setupContext.syncSetupSheet(previousSummary, summary);
    assert.equal(classes.has("is-yielded"), false, "completing export brings the setup sheet back");
    assert.equal(setupContext.recoveryButton.disabled, true);
    assert.equal(focusedSheetControl, "close");
  } finally {
    await browser.close();
    await server.close();
  }
});
