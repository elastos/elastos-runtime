import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { importProductSmokePlaywright, productSmokeLaunchOptions } from "./product-smoke-browser.mjs";
import { formatTokenDecimal } from "../capsules/marketplace/browser/src/earnings-resale.js";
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
const GATEWAY = "0x1234567890abcdef1234567890abcdef12345678";
const OP_A = `0x${"cc".repeat(20)}`;
const OP_B = `0x${"dd".repeat(20)}`;
const ACCOUNT = `0x${"11".repeat(20)}`;
const USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const ETH = "0x0000000000000000000000000000000000000000";
const ASSET_CID = "bafybeigvnnulsmbnexrvyspkzpem6qjcgsbu4zjkefisghju6vuo7c7rs4";
const SUBJECT = "11".repeat(16);

async function readBodyJson(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
}

function makeCatalogItems() {
  return [
    // Token 0x1 is held locally and absent from this page of the public catalog.
    {
      chainNamespace: "eip155:8453",
      network: "base-mainnet",
      ledger: LEDGER,
      tokenId: "0x2",
      operative: OP_B,
      displayName: "Personal Doc",
      channelName: "Studio Channel",
      contentCategory: "video",
      price: "1000000",
      payToken: USDC,
      quantity: 1,
      assetUri: `elastos://${ASSET_CID}`,
      playbackCompatibility: "elastos",
      opType: 1,
      item: { chain_namespace: "eip155:8453", network: "base-mainnet", ledger: LEDGER, token_id: "0x2" },
      offers: [],
      cardAction: "open",
    },
  ];
}

async function startFixtureServer({ sold = false, revokePending = false, approved = false } = {}) {
  const calls = { earningsGet: 0, withdrawPost: 0, termsPost: 0, listPost: 0, cancelPost: 0, revokePost: 0, lastListBody: null };
  let withdrawState = "ready"; // ready | pending | done
  let approvedForAll = approved || sold || revokePending;
  let activeListing = null;
  let resalePending = null;

  const listingPayload = (tokenId, title) => ({
    schema: "elastos.marketplace.listing/v1",
    source: { start: "item", read_at_block: "0x2a" },
    item: {
      chain_namespace: "eip155:8453",
      network: "base-mainnet",
      ledger: LEDGER,
      token_id: tokenId,
      operative: tokenId === "0x1" ? OP_A : OP_B,
      kid: `0x${tokenId === "0x1" ? "11".repeat(16) : "22".repeat(16)}`,
    },
    asset: {
      uri: `elastos://${ASSET_CID}`,
      title,
      description: "Test description",
      cover_cid: null,
      category: "video",
      mime_type: "video/mp4",
      readability: "verified",
    },
    access_state: sold && tokenId === "0x1" ? "available" : "purchased",
    access_subject: SUBJECT,
    custody_route: "pool",
    playback_compatibility: "elastos",
    delivery_mode: "local_provider",
    offers: activeListing && tokenId === "0x1"
      ? [{ seller: ACCOUNT, quantity: activeListing.quantity, price: activeListing.price, pay_token: activeListing.pay_token, payment_processor: null }]
      : [],
  });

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
        total: 1,
        payTokens: [
          { address: ETH, symbol: "ETH", decimals: 18 },
          { address: USDC, symbol: "USDC", decimals: 6 },
        ],
        finalityLagSecs: 0,
      });
    }
    if (url.pathname === "/api/apps/marketplace/pay-tokens") {
      return json(200, {
        payTokens: [
          { address: ETH, symbol: "ETH", decimals: 18 },
          { address: USDC, symbol: "USDC", decimals: 6 },
        ],
      });
    }
    if (url.pathname === "/api/apps/marketplace/channels") {
      return json(200, { asOf: 1, stale: false, unavailable: false, needsApproval: false, channels: [] });
    }
    if (url.pathname === "/favicon.ico") {
      res.writeHead(204);
      return res.end();
    }
    if (url.pathname === "/api/apps/marketplace/earnings" && req.method === "GET") {
      calls.earningsGet += 1;
      const usdcAmt = withdrawState === "done" ? "0x0" : "0x1cfde0";
      const pending = withdrawState === "pending"
        ? { attempt_id: "att-1", effect_id: "eff-1", approval_request_id: "req-1", operative: OP_A, pay_token: USDC, symbol: "USDC", amount: "0x1cfde0", amount_display: "1.9 USDC", progress: "awaiting_approval" }
        : null;
      return json(200, {
        schema: "elastos.marketplace.earnings/v1",
        status: "ready",
        network: "base-mainnet",
        chain_namespace: "eip155:8453",
        account: ACCOUNT,
        pay_tokens: [
          { address: ETH, symbol: "ETH", decimals: 18 },
          { address: USDC, symbol: "USDC", decimals: 6 },
        ],
        totals: [
          { pay_token: ETH, symbol: "ETH", decimals: 18, amount: "0x21c0331d5dc000", amount_display: "0.0095 ETH" },
          ...(withdrawState === "done" ? [] : [{ pay_token: USDC, symbol: "USDC", decimals: 6, amount: "0x1cfde0", amount_display: "1.9 USDC" }]),
        ],
        positions: [
          {
            operative: OP_A,
            ledger: LEDGER,
            token_id: "0x1",
            title: "Resellable Feature",
            role: "Creator",
            royalty_units: 950,
            royalty_percent_display: "95%",
            has_claimable: true,
            rewards: [
              { pay_token: ETH, symbol: "ETH", decimals: 18, amount: "0x21c0331d5dc000", amount_display: "0.0095 ETH", claimable: true, pending_attempt: null },
              { pay_token: USDC, symbol: "USDC", decimals: 6, amount: usdcAmt, amount_display: withdrawState === "done" ? "0 USDC" : "1.9 USDC", claimable: withdrawState !== "done", pending_attempt: pending },
            ],
          },
        ],
        pending_attempts: pending ? [pending] : [],
      });
    }
    if (url.pathname === "/api/apps/marketplace/earnings/withdraw" && req.method === "POST") {
      calls.withdrawPost += 1;
      if (withdrawState === "ready") {
        withdrawState = "pending";
        return json(200, { status: "awaiting_approval", amount_display: "1.9 USDC", symbol: "USDC", effect_id: "eff-1" });
      }
      withdrawState = "done";
      return json(200, { status: "confirmed", withdrawn_display: "1.9 USDC", symbol: "USDC", remaining_amount: "0x0", effect_id: "eff-1" });
    }
    if (url.pathname === "/api/apps/marketplace/listing" && req.method === "POST") {
      const body = await readBodyJson(req);
      const tokenId = body.start?.item?.token_id || "0x1";
      return json(200, listingPayload(tokenId, tokenId === "0x1" ? "Resellable Feature" : "Personal Doc", tokenId === "0x1" ? 2 : 1));
    }
    if (url.pathname === "/api/apps/marketplace/resale/terms" && req.method === "POST") {
      calls.termsPost += 1;
      const body = await readBodyJson(req);
      if (body.token_id === "0x2") {
        return json(200, {
          schema: "elastos.marketplace.resale-terms/v1",
          status: "ready",
          op_type: 1,
          resellable: false,
          access_balance: "0x1",
          pay_tokens: [{ address: USDC, symbol: "USDC", decimals: 6 }],
          pending_attempt: null,
        });
      }
      return json(200, {
        schema: "elastos.marketplace.resale-terms/v1",
        status: "ready",
        account: ACCOUNT,
        ledger: LEDGER,
        token_id: "0x1",
        authority_gateway: GATEWAY,
        operative: OP_A,
        op_type: 2,
        resellable: true,
        reseller_cut: 900,
        royalty_cut: 100,
        reseller_percent_display: "90%",
        royalty_percent_display: "10%",
        settlement_mode: "earnings_claim",
        access_balance: sold ? "0x0" : "0x1",
        approved_for_all: approvedForAll,
        active_listing: activeListing,
        pay_tokens: [
          { address: USDC, symbol: "USDC", decimals: 6 },
          { address: ETH, symbol: "ETH", decimals: 18 },
        ],
        pending_attempt: resalePending,
      });
    }
    if (url.pathname === "/api/apps/marketplace/resale/list" && req.method === "POST") {
      calls.listPost += 1;
      const body = await readBodyJson(req);
      calls.lastListBody = body;
      if (!approvedForAll && !resalePending) {
        resalePending = {
          attempt_id: "ra-1",
          kind: "list",
          stage: "operator_approval",
          step: 1,
          total_steps: 2,
          effect_id: "re-1",
          progress: "awaiting_approval",
          quantity: body.quantity,
          price: body.price,
          pay_token: body.pay_token,
          symbol: "USDC",
        };
        return json(200, { status: "awaiting_approval", stage: "operator_approval", step: 1, total_steps: 2 });
      }
      approvedForAll = true;
      resalePending = null;
      const updating = activeListing !== null;
      activeListing = {
        quantity: body.quantity, price: body.price, pay_token: body.pay_token,
        symbol: "USDC", decimals: 6, price_display: `${formatTokenDecimal(body.price, 6)} USDC`,
      };
      return json(200, { status: "confirmed", updating_existing: updating, active_listing: activeListing });
    }
    if (url.pathname === "/api/apps/marketplace/resale/cancel" && req.method === "POST") {
      calls.cancelPost += 1;
      activeListing = null;
      resalePending = null;
      return json(200, { status: "confirmed", active_listing: null });
    }
    if (url.pathname === "/api/apps/marketplace/resale/revoke" && req.method === "POST") {
      calls.revokePost += 1;
      if (activeListing !== null) {
        return json(409, { status: "error", code: "active_listing_exists", message: "Cancel your active resale listing before revoking transfer permission." });
      }
      if (revokePending && !resalePending) {
        resalePending = { kind: "revoke", stage: "revoke", progress: "awaiting_approval", step: 1, total_steps: 1 };
        return json(200, { status: "awaiting_approval" });
      }
      approvedForAll = false;
      resalePending = null;
      return json(200, { status: "confirmed", approved_for_all: false });
    }
    if (url.pathname === "/api/provider/object/list_runtime_custody") {
      return json(200, {
        status: "ok",
        data: {
          schema: "elastos.library.runtime-custody-listings/v1",
          truncated: false,
          listings: [
            {
              schema: "elastos.library.runtime-custody-listing/v1",
              mint_id: "1".repeat(64),
              display_name: "Resellable Feature",
              listing_uri: `elastos://${ASSET_CID}`,
              metadata_cid: ASSET_CID,
              content_kind: "media",
              mime_type: "video/mp4",
              codecs: "avc1.640028",
              quantity: "0x1",
              price: "0x1e8480",
              pay_token: USDC,
              seller_address: `0x${"22".repeat(20)}`,
              chain_namespace: "eip155:8453",
              ledger: LEDGER,
              token_id: "0x1",
              published_at: 1_760_000_000,
              purchase_in_flight: false,
              access_state: "purchased",
              availability: {
                schema: "elastos.library.runtime-custody-availability-summary/v1",
                status: "last_verified_fetch",
                checked_at: 1_760_000_000,
                required_replicas: 1,
                observed_replicas: 0,
                receipt_digest: "",
                recheck_before_buy: true,
                recheck_before_open: true,
              },
            },
          ],
        },
      });
    }
    if (url.pathname === "/api/protected-content/default-pool/status") {
      return json(200, { configured: true, state: "ready", can_connect_default: false, startup_in_progress: false });
    }
    if (url.pathname === "/apps/home/home-navigation-client.js") {
      const content = await readFile(homeNavPath);
      res.writeHead(200, { "content-type": MIME[".js"] });
      return res.end(content);
    }
    if (url.pathname.startsWith("/apps/marketplace/")) {
      const rel = url.pathname.slice("/apps/marketplace/".length) || "index.html";
      const filePath = join(browserRoot, rel);
      try {
        const content = await readFile(filePath);
        res.writeHead(200, { "content-type": MIME[extname(filePath)] || "application/octet-stream" });
        return res.end(content);
      } catch {
        res.writeHead(404);
        return res.end("not found");
      }
    }
    res.writeHead(404);
    res.end("not found");
  });

  await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const address = server.address();
  return { server, baseUrl: `http://127.0.0.1:${address.port}`, calls };
}

const playwright = await importProductSmokePlaywright();

for (const engineName of ["chromium", "webkit"]) {
  test(`Marketplace binds withdrawals to the displayed account in ${engineName}`, windowTestOptions(engineName, 45_000), async (t) => {
    const fixture = await startFixtureServer();
    t.after(() => new Promise((r) => { fixture.server.closeAllConnections?.(); fixture.server.close(r); }));
    const browser = await playwright[engineName].launch({
      headless: true,
      ...(engineName === "chromium" ? { channel: "chromium", ...productSmokeLaunchOptions() } : {}),
    });
    try {
      const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
      page.setDefaultTimeout(5000);
      const other = "0x" + "22".repeat(20);
      const requests = [];
      let account = ACCOUNT;
      await page.route("**/api/apps/marketplace/earnings", async route => {
        const data = await (await route.fetch()).json();
        const item = data.positions[0];
        data.account = account;
        if (account === other) {
          data.positions = [
            { ...item, title: "Asset 0xcccc…cccc" },
            { ...item, title: "", operative: OP_B, token_id: "0x2", rewards: [], has_claimable: false },
          ];
        }
        await route.fulfill({ json: data });
      });
      await page.route("**/api/apps/marketplace/earnings/withdraw", async route => {
        const body = route.request().postDataJSON();
        requests.push(body.expected_account);
        if (body.expected_account !== account) {
          return route.fulfill({ status: 409, json: { status: "error", code: "earnings_account_changed",
            message: "Your wallet account changed. Check the balance before withdrawing." } });
        }
        await route.continue();
      });
      await page.goto(`${fixture.baseUrl}/apps/marketplace/index.html?home_origin=${encodeURIComponent(fixture.baseUrl)}#home_token=test-token`);
      await page.locator('[data-media-tab="earnings"]').first().click();
      const view = page.locator(".earnings-view");
      const withdraw = view.getByRole("button", { name: "Withdraw 1.9 USDC" });
      await withdraw.waitFor();
      account = other; // Wallet changed without hiding Marketplace.
      await withdraw.click();
      await view.locator("details").filter({ hasText: other }).waitFor();
      assert.deepEqual(requests, [ACCOUNT], "Only the account shown can be requested");
      assert.equal(fixture.calls.withdrawPost, 0, "A stale request cannot reach the wallet");
      assert.match(await view.innerText(), /wallet account changed/i);
      assert.doesNotMatch(await view.innerText(), /0x[0-9a-f]{4}/i);
      assert.deepEqual(await view.locator(".earnings-item-title").allTextContents(), ["Untitled item 1", "Untitled item 2"]);
      const detail = view.locator(".earnings-item details").filter({ hasText: OP_B });
      await detail.locator("summary").press("Enter");
      assert((await view.innerText()).includes(OP_B));
      await withdraw.click();
      await view.getByRole("button", { name: "Resume withdrawal" }).waitFor();
      assert.deepEqual(requests, [ACCOUNT, other], "The new account needs a fresh action");
      assert.equal(fixture.calls.withdrawPost, 1);
    } finally {
      await browser.close();
    }
  });

  test(`Marketplace recovers a lost withdrawal response on phone in ${engineName}`, windowTestOptions(engineName, 45_000), async (t) => {
    const fixture = await startFixtureServer();
    t.after(() => new Promise((r) => { fixture.server.closeAllConnections?.(); fixture.server.close(r); }));
    const browser = await playwright[engineName].launch({
      headless: true,
      ...(engineName === "chromium" ? { channel: "chromium", ...productSmokeLaunchOptions() } : {}),
    });
    try {
      const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
      page.setDefaultTimeout(5_000);
      const url = `${fixture.baseUrl}/apps/marketplace/index.html?home_origin=${encodeURIComponent(fixture.baseUrl)}#home_token=test-token`;
      const tab = async (name) => {
        await page.click("#media-view-trigger");
        await page.click(`#media-view-menu [data-media-view="${name}"]`);
      };
      const enter = async () => {
        await page.goto(url, { waitUntil: "networkidle" });
        await page.evaluate(() => document.documentElement.setAttribute("data-el-form-factor", "phone"));
        await tab("earnings");
        await page.waitForSelector(".earnings-dashboard-cards");
      };
      const usdc = page.locator(`[data-action="withdraw-earnings"][data-pay-token="${USDC}"]`);
      const check = page.locator('[data-action="check-earnings-status"]');
      const endpoint = "**/api/apps/marketplace/earnings/withdraw";
      await enter();
      // Hold a read from before the withdrawal until Runtime has returned the pending attempt.
      const earnings = "**/api/apps/marketplace/earnings";
      await page.evaluate(() => {
        const original = window.fetch;
        const held = Promise.withResolvers();
        window.releaseBalance = held.resolve;
        window.fetch = async (...args) => {
          if (args[0] !== "/api/apps/marketplace/earnings") return original(...args);
          window.fetch = original;
          const response = await original(...args);
          await held.promise;
          return response;
        };
      });
      const oldBalance = page.waitForResponse(earnings);
      await page.click('[data-action="refresh-earnings"]');
      await (await oldBalance).finished();
      await page.route(endpoint, async route => {
        await route.fetch(); // The fixture saved the attempt. Only the reply is lost.
        await route.abort("failed");
      }, { times: 1 });
      await usdc.click();
      await page.locator(".earnings-view [role=status]").first().waitFor();
      assert.equal(fixture.calls.withdrawPost, 1);
      assert.equal(await check.count(), 1, "A lost response must leave a read-only status check");
      assert.equal(await usdc.innerText(), "Resume withdrawal");
      await page.evaluate(() => {
        window.releaseBalance();
        return new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      });
      assert.equal(await usdc.innerText(), "Resume withdrawal", "An older balance must not replace the saved request");
      const read = page.waitForResponse(earnings);
      await check.click();
      await (await read).finished();
      await page.getByRole("button", { name: "Resume withdrawal" }).waitFor();
      await page.goto("about:blank");
      // Saved withdrawals can outlive the set of positions in a balance read.
      const txHash = "0x" + "ab".repeat(32);
      await page.route(earnings, async route => {
        const response = await route.fetch();
        const data = await response.json();
        data.pending_attempts[0].progress = "awaiting_chain_settlement";
        data.pending_attempts[0].tx_hash = txHash;
        await route.fulfill({ response, json: { ...data, positions: [], totals: [] } });
      }, { times: 1 });
      await enter();
      const view = page.locator(".earnings-view");
      assert.equal(await check.count(), 1, "Saved withdrawal must survive a missing balance row");
      assert.match(await view.innerText(), /1\.9 USDC/);
      assert.match(await view.innerText(), /waiting for network confirmation/);
      assert.doesNotMatch(await view.innerText(), /No earnings|Withdrew|0x[0-9a-f]{4}/i);
      const details = view.locator(".earnings-item summary");
      await details.click();
      assert((await view.innerText()).includes(txHash));
      assert((await view.innerText()).includes(OP_A));
      await details.click();
      assert.equal(await view.locator('[data-action="open-wallet"]').count(), 1);
      assert.equal(await view.locator('[data-action="withdraw-earnings"]').count(), 0);
      assert.equal(await view.locator(".earnings-total-list").innerText(), "0");
      await check.click();
      await usdc.waitFor();
      assert.equal(await check.count(), 1, "A linked attempt should appear once");
      assert.equal(await usdc.innerText(), "Resume withdrawal");
      // Returning from another view must read current progress, even without a reload.
      await tab("explore");
      await page.route(earnings, async route => {
        const response = await route.fetch();
        const data = await response.json();
        data.pending_attempts[0].progress = "awaiting_external_wallet_result";
        data.positions[0].rewards.find(row => row.pay_token === USDC).pending_attempt = data.pending_attempts[0];
        await route.fulfill({ response, json: data });
      }, { times: 1 });
      await tab("earnings");
      await view.getByText(/Waiting for your connected wallet/).waitFor();
      assert.doesNotMatch(await view.innerText(), /Approve withdrawal/);
      // Simulate returning to this same document after opening Wallet.
      await page.evaluate(() => {
        Object.defineProperty(document, "hidden", { configurable: true, value: true });
        document.dispatchEvent(new Event("visibilitychange"));
        delete document.hidden;
        document.dispatchEvent(new Event("visibilitychange"));
      });
      await view.getByText(/Approve withdrawal/).waitFor();
      assert.doesNotMatch(await view.innerText(), /connected wallet/);
      assert.equal(fixture.calls.withdrawPost, 1, "Checking and reopening must not resubmit");
      await page.route(endpoint, async route => {
        const response = await route.fetch();
        await tab("explore");
        await page.locator(".pc2-card").first().waitFor();
        await route.fulfill({ response });
      }, { times: 1 });
      const refreshed = page.waitForResponse(r => new URL(r.url()).pathname === "/api/apps/marketplace/earnings");
      await usdc.click();
      await (await refreshed).finished();
      await page.waitForLoadState("networkidle");
      assert.equal(fixture.calls.withdrawPost, 2);
      assert.equal(await page.locator(".earnings-view").count(), 0, "A late withdrawal must leave the Feed in place");
      await tab("earnings");
      await view.locator(".earnings-dashboard-cards").waitFor();
      assert.equal(await usdc.count(), 0, "A completed withdrawal must have no second submission control");
      assert.equal(await view.locator('[data-action="withdraw-earnings"]').count(), 1, "The ETH reward stays available");
    } finally {
      await browser.close();
    }
  });

  test(`Marketplace follows connected wallet progress for resale in ${engineName}`, windowTestOptions(engineName, 45_000), async (t) => {
    const fixture = await startFixtureServer({ approved: true });
    t.after(() => new Promise(resolve => { fixture.server.closeAllConnections?.(); fixture.server.close(resolve); }));
    const browser = await playwright[engineName].launch({
      headless: true,
      ...(engineName === "chromium" ? { channel: "chromium", ...productSmokeLaunchOptions() } : {}),
    });
    t.after(() => browser.close());
    const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
    page.setDefaultTimeout(5_000);
    // Hold the last terms until the simulated wallet and network have both replied.
    let terms;
    let pending = null;
    await page.route("**/api/apps/marketplace/resale/*", async route => {
      const kind = route.request().url().split("/").pop();
      const response = await route.fetch();
      if (kind === "terms") {
        if (!pending) terms = await response.json();
        return route.fulfill({ response, json: { ...terms, pending_attempt: pending } });
      }
      const stage = { list: "list_resale", cancel: "cancel_resale", revoke: "revoke_approval" }[kind];
      pending = { kind, stage, progress: "awaiting_external_wallet_result", step: 1, total_steps: 1 };
      return route.fulfill({ response, json: { status: pending.progress, stage } });
    });
    await page.goto(`${fixture.baseUrl}/apps/marketplace/index.html?home_origin=${encodeURIComponent(fixture.baseUrl)}#home_token=test-token`, { waitUntil: "networkidle" });
    const card = page.locator(`.pc2-card[data-mint="${"1".repeat(64)}"]`);
    await card.locator('[data-action="card-menu"]').click();
    await card.locator('[data-action="list-catalog-item"]').click();
    const panel = page.locator("#detail-modal.active .resale-panel");
    const check = panel.locator('[data-action="check-resale-status"]');
    await page.fill("#resale-price-input", "6");
    for (const action of ['button[type="submit"]', '[data-action="cancel-resale-listing"]', '[data-action="revoke-resale-permission"]']) {
      await panel.locator(action).click();
      await panel.getByText(/Waiting for your connected wallet/).first().waitFor();
      assert.equal(await panel.locator('[role="alert"]').count(), 0, "Wallet is waiting, not failed");
      assert.equal(await panel.locator('[role="status"]').count(), 1);
      pending.progress = "awaiting_chain_settlement";
      await check.click();
      await panel.getByText(/waiting for network confirmation/).waitFor();
      assert.doesNotMatch(await panel.innerText(), /connected wallet/);
      pending = null;
      await check.click();
      await check.waitFor({ state: "detached" });
      assert.doesNotMatch(await panel.innerText(), /connected wallet|waiting for network confirmation/);
    }
    assert.deepEqual([fixture.calls.listPost, fixture.calls.cancelPost, fixture.calls.revokePost], [1, 1, 1]);
    assert.match(await panel.innerText(), /Requires 2 separate Wallet approvals/);
  });

  test(`Marketplace checks transfer permission after a confirmed revocation in ${engineName}`, windowTestOptions(engineName, 45_000), async (t) => {
    const browser = await playwright[engineName].launch({
      headless: true,
      ...(engineName === "chromium" ? { channel: "chromium", ...productSmokeLaunchOptions() } : {}),
    });
    t.after(() => browser.close());
    for (const [receipt, live, width, switchAccount] of [
      [true, true, 390], [null, false, 1280], [false, true, 1280], [null, false, 390, true],
    ]) {
      const fixture = await startFixtureServer({ sold: true });
      t.after(() => new Promise(resolve => { fixture.server.closeAllConnections?.(); fixture.server.close(resolve); }));
      const page = await browser.newPage({ viewport: { width, height: 844 } });
      page.setDefaultTimeout(5_000);
      await page.route("**/api/apps/marketplace/resale/revoke", async route => {
        const response = await route.fetch();
        await route.fulfill({ response, json: { status: "confirmed", approved_for_all: receipt } });
      });
      // The first terms read can disagree with the earlier observation in the receipt.
      let approval = live;
      await page.route("**/api/apps/marketplace/resale/terms", async route => {
        const response = await route.fetch();
        const terms = await response.json();
        if (fixture.calls.revokePost) {
          terms.approved_for_all = approval;
          if (switchAccount) terms.account = `0x${"66".repeat(20)}`;
        }
        await route.fulfill({ response, json: terms });
      });
      await page.goto(`${fixture.baseUrl}/apps/marketplace/index.html?home_origin=${encodeURIComponent(fixture.baseUrl)}#home_token=test-token`, { waitUntil: "networkidle" });
      if (width === 390) await page.evaluate(() => document.documentElement.setAttribute("data-el-form-factor", "phone"));
      const card = page.locator(`.pc2-card[data-mint="${"1".repeat(64)}"]`);
      await card.locator('[data-action="card-menu"]').click();
      await card.locator('[data-action="list-catalog-item"]').click();
      const panel = page.locator("#detail-modal.active .resale-panel");
      const revoke = panel.locator('[data-action="revoke-resale-permission"]');
      const check = panel.locator('[data-action="check-resale-status"]');
      await revoke.click();
      if (switchAccount) {
        await revoke.waitFor({ state: "detached" });
        assert.doesNotMatch(await panel.innerText(), /permission revoked|revocation confirmed/i);
        assert.doesNotMatch(await page.locator("#toast").innerText(), /permission revoked/i);
        assert.equal(fixture.calls.revokePost, 1);
        await page.close();
        continue;
      }
      await panel.getByText(/Transfer permission revoked|still appears active|verifying updated permission/).first().waitFor();
      if (live) {
        assert.match(await panel.innerText(), /still appears active/);
        assert.match(await panel.innerText(), /do not currently hold a transferable copy/);
        assert.equal(await check.count(), 1, "A confirmed transaction with active permission needs a read-only check");
        assert.match(await page.locator("#toast.error").innerText(), /still appears active/);
        const box = await check.boundingBox();
        assert.ok(box && box.height >= (width === 390 ? 44 : 32), "Match the dialog's touch target");
        assert.equal(await panel.locator("button").count(), 1, "Check status without another transaction action");
        const oldControl = await check.elementHandle();
        const read = page.waitForResponse("**/api/apps/marketplace/resale/terms");
        await check.click();
        await (await read).finished();
        await oldControl.waitForElementState("hidden");
        assert.equal(await check.count(), 1, "Keep the read control while permission is active");
        approval = false;
        await check.click();
      }
      await panel.getByText("Transfer permission revoked.", { exact: true }).waitFor();
      assert.doesNotMatch(await panel.innerText(), /still appears active|verifying updated permission/);
      assert.equal(await check.count() + await revoke.count(), 0);
      assert.equal(await page.locator("#toast.error").count(), 0);
      assert.equal(fixture.calls.revokePost, 1, "Refreshing permission must not repeat the revocation");
      await page.close();
    }
  });

  test(`Marketplace revokes after the final sale and recovers lost replies in ${engineName}`, windowTestOptions(engineName, 45_000), async (t) => {
    const browser = await playwright[engineName].launch({
      headless: true,
      ...(engineName === "chromium" ? { channel: "chromium", ...productSmokeLaunchOptions() } : {}),
    });
    t.after(() => browser.close());
    for (const [width, height, sold] of [[390, 844, true], [844, 390, true], [1280, 800, false]]) {
      const fixture = await startFixtureServer({ sold, revokePending: true });
      t.after(() => new Promise((resolve) => { fixture.server.closeAllConnections?.(); fixture.server.close(resolve); }));
      const page = await browser.newPage({ viewport: { width, height } });
      page.setDefaultTimeout(5_000);
      await page.goto(`${fixture.baseUrl}/apps/marketplace/index.html?home_origin=${encodeURIComponent(fixture.baseUrl)}#home_token=test-token`, { waitUntil: "networkidle" });
      if (width < 1000) await page.evaluate(() => document.documentElement.setAttribute("data-el-form-factor", "phone"));
      const card = page.locator(`.pc2-card[data-mint="${"1".repeat(64)}"]`);
      await card.locator('[data-action="card-menu"]').click();
      await card.locator('[data-action="list-catalog-item"]').click();
      const panel = page.locator("#detail-modal.active .resale-panel");
      const revoke = panel.locator('[data-action="revoke-resale-permission"]');
      await revoke.waitFor();
      if (sold) {
        assert.equal(await panel.locator("#resale-price-input").count(), 0);
        assert.doesNotMatch(await page.innerText("#detail-modal"), /You own this/);
      }
      // A pre-submit read can arrive after the recovery read. Hold it back.
      await page.evaluate(() => {
        const original = window.fetch;
        const held = Promise.withResolvers();
        window.releaseTerms = held.resolve;
        window.fetch = async (...args) => {
          if (args[0] !== "/api/apps/marketplace/resale/terms") return original(...args);
          window.fetch = original;
          const response = await original(...args);
          await held.promise;
          return response;
        };
      });
      const previous = page.waitForResponse("**/api/apps/marketplace/resale/terms");
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await (await previous).finished();
      await page.route("**/api/apps/marketplace/resale/revoke", async (route) => {
        await route.fetch();
        await route.abort("failed");
      }, { times: 1 });
      await revoke.click();
      const resume = panel.locator('[data-action="resume-resale-revoke"]');
      await resume.waitFor();
      await page.evaluate(() => {
        window.releaseTerms();
        return new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      });
      assert.equal(await resume.count(), 1, "old terms cannot replace a pending revocation");
      assert.equal(await panel.locator('[role="alert"]').count(), 0, "A recovered request supersedes a lost reply");
      assert.equal(fixture.calls.revokePost, 1);
      const read = page.waitForResponse("**/api/apps/marketplace/resale/terms");
      await panel.locator('[data-action="check-resale-status"]').click();
      await (await read).finished();
      assert.equal(fixture.calls.revokePost, 1, "Check status only reads terms");
      if (sold) {
        await page.reload({ waitUntil: "networkidle" });
        await page.evaluate(() => document.documentElement.setAttribute("data-el-form-factor", "phone"));
        await card.locator('[data-action="card-menu"]').click();
        await card.locator('[data-action="list-catalog-item"]').click();
        await resume.waitFor();
        assert.equal(fixture.calls.revokePost, 1, "reloading does not submit");
      }
      await resume.click();
      await panel.getByText("Transfer permission revoked.", { exact: true }).waitFor();
      assert.equal(fixture.calls.revokePost, 2, "only explicit Resume can retry");
      assert.equal(await revoke.count(), 0);
      assert.equal(fixture.calls.listPost + fixture.calls.cancelPost + fixture.calls.withdrawPost, 0);
      await page.close();
    }
  });

  test(`Marketplace Earnings tab and Resale sheet pass desktop, portrait, and landscape in ${engineName}`, windowTestOptions(engineName, 60_000), async (t) => {
    const fixture = await startFixtureServer();
    t.after(() => new Promise((r) => { fixture.server.closeAllConnections?.(); fixture.server.close(r); }));
    const browser = await playwright[engineName].launch({
      headless: true,
      ...(engineName === "chromium" ? { channel: "chromium", ...productSmokeLaunchOptions() } : {}),
    });
    try {
      const viewports = [
        { name: "desktop", width: 1280, height: 800, formFactor: "desktop" },
        { name: "phone", width: 390, height: 844, formFactor: "phone" },
        { name: "landscape", width: 844, height: 390, formFactor: "phone" },
      ];
      for (const vp of viewports) {
        const context = await browser.newContext({ viewport: { width: vp.width, height: vp.height } });
        const page = await context.newPage();
        page.setDefaultTimeout(12_000);
        await page.goto(`${fixture.baseUrl}/apps/marketplace/index.html?home_origin=${encodeURIComponent(fixture.baseUrl)}#home_token=test-token`, { waitUntil: "networkidle" });
        await page.locator(".pc2-card").first().waitFor();
        await page.evaluate((ff) => {
          if (ff === "phone") document.documentElement.setAttribute("data-el-form-factor", "phone");
          else document.documentElement.removeAttribute("data-el-form-factor");
        }, vp.formFactor);
        await page.waitForTimeout(80);
        const mediaTab = page.locator('[data-media-tab="earnings"]');
        if (vp.formFactor !== "phone") {
          await mediaTab.click();
        } else {
          await page.click("#media-view-trigger");
          await page.click('#media-view-menu [data-media-view="earnings"]');
        }
        await page.waitForSelector(".earnings-dashboard-cards");
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
        assert.equal(overflow, false, `${engineName} ${vp.name} Earnings horizontal overflow`);
        const earningsText = await page.textContent(".earnings-view");
        assert.match(earningsText, /0\.0095 ETH/);
        assert.match(earningsText, /1\.9 USDC/);
        assert.match(earningsText, /Creator/);
        const view = page.locator(".earnings-view");
        assert.doesNotMatch(await view.innerText(), /0x[0-9a-f]{4}|settle on chain|network gas/i);
        assert.match(await view.innerText(), /Network fees apply/);
        assert.equal(await view.getByRole("button", { name: "Withdraw 1.9 USDC" }).count(), 1);
        const wallet = view.locator("details").filter({ hasText: ACCOUNT });
        const item = view.locator(".earnings-item details").filter({ hasText: OP_A });
        const posts = fixture.calls.withdrawPost;
        for (const [details, address] of [[wallet, ACCOUNT], [item, OP_A]]) {
          const label = details.locator("summary");
          await label.focus();
          await label.press("Enter");
          assert((await view.innerText()).includes(address));
          assert(await view.evaluate(el => el.scrollWidth <= el.clientWidth + 1));
          await label.press("Enter");
          assert(!(await view.innerText()).includes(address));
        }
        assert.equal(fixture.calls.withdrawPost, posts, "Viewing details cannot start a withdrawal");
        await page.route("**/api/apps/marketplace/earnings", async route => {
          const data = await (await route.fetch()).json();
          await route.fulfill({ json: { ...data, positions: [], totals: [] } });
        }, { times: 1 });
        await view.locator('[data-action="refresh-earnings"]').click();
        await view.getByText("No earnings yet", { exact: true }).waitFor();
        assert.doesNotMatch(await view.innerText(), /0x[0-9a-f]{4}|gas|position|withdraw/i);
        assert.equal(await view.locator(".earnings-dash-card, [data-action=withdraw-earnings]").count(), 0);
        assert.equal(fixture.calls.withdrawPost, posts);
        await context.close();
      }

      // Mutating withdrawal + observational Check status flow on desktop
      {
        const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
        const page = await context.newPage();
        page.setDefaultTimeout(12_000);
        await page.goto(`${fixture.baseUrl}/apps/marketplace/index.html?home_origin=${encodeURIComponent(fixture.baseUrl)}#home_token=test-token`, { waitUntil: "networkidle" });
        await page.locator(".pc2-card").first().waitFor();
        await page.locator('[data-media-tab="earnings"]').click();
        await page.waitForSelector(".earnings-dashboard-cards");
        await page.getByRole("button", { name: "Withdraw 1.9 USDC", exact: true }).waitFor();
        const withdrawCallsBefore = fixture.calls.withdrawPost;
        await page.click('[data-action="withdraw-earnings"][data-pay-token="' + USDC + '"]');
        await page.waitForSelector('[data-action="check-earnings-status"]');
        assert.equal(fixture.calls.withdrawPost, withdrawCallsBefore + 1);
        const postsBeforeCheck = fixture.calls.withdrawPost;
        const earningsView = page.locator(".earnings-view");
        assert.equal(await earningsView.locator('[role="status"]').count(), 1);
        await page.route("**/api/apps/marketplace/earnings", async route => {
          const response = await route.fetch();
          const data = await response.json();
          data.pending_attempts[0].progress = "awaiting_chain_settlement";
          data.positions[0].rewards.find(row => row.pay_token === USDC).pending_attempt = null;
          await route.fulfill({ response, json: data });
        }, { times: 1 });
        await page.click('[data-action="check-earnings-status"]');
        await earningsView.getByText(/waiting for network confirmation/).waitFor();
        assert.doesNotMatch(await earningsView.innerText(), /Approve withdrawal|Withdraw 1\.9 USDC/);
        assert.equal(await earningsView.getByRole("button", { name: "Resume withdrawal" }).count(), 1);
        assert.equal(fixture.calls.withdrawPost, postsBeforeCheck, "Check status must stay observational");
        await page.click('[data-action="withdraw-earnings"][data-pay-token="' + USDC + '"]');
        await earningsView.getByText("Withdrawal transaction confirmed.", { exact: true }).waitFor();
        assert.equal(await earningsView.locator(`[data-action="withdraw-earnings"][data-pay-token="${USDC}"]`).count(), 0);
        assert.equal(await earningsView.locator(`[data-action="withdraw-earnings"][data-pay-token="${ETH}"]`).count(), 1);
        assert.equal(fixture.calls.withdrawPost, postsBeforeCheck + 1);
        // Older gateways echo the pre-approval quote as withdrawn_display.
        // A mined transaction alone cannot prove the quantity received.
        const confirmation = await earningsView.locator('[role="status"]').innerText();
        assert.equal(confirmation, "Withdrawal transaction confirmed.");
        await context.close();
      }

      const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
      const page = await context.newPage();
      page.setDefaultTimeout(12_000);
      await page.goto(`${fixture.baseUrl}/apps/marketplace/index.html?home_origin=${encodeURIComponent(fixture.baseUrl)}#home_token=test-token`, { waitUntil: "networkidle" });
      await page.locator(".pc2-card").first().waitFor();

      // Item 2 (opType=1): Personal license, zero Sell controls
      await page.locator('.pc2-card:has-text("Personal Doc") [data-action="card-menu"]').click();
      await page.locator('.pc2-card:has-text("Personal Doc") [role="menuitem"][data-action="list-catalog-item"]').click();
      await page.waitForSelector("#detail-modal.active .resale-panel");
      const op1Text = await page.textContent("#detail-modal .resale-panel");
      assert.match(op1Text, /Personal license — this item cannot be resold/);
      assert.equal(await page.locator("#resale-price-input").count(), 0);
      await page.click('#detail-modal [data-action="close-detail"]');
      await page.waitForSelector("#detail-modal:not(.active)");

      // Item 1 (opType=2): Sell copy -> live BigInt split -> 2-step approval -> observational Check status -> Resume -> Update -> Cancel
      const ownedCard = page.locator(`.pc2-card[data-mint="${"1".repeat(64)}"][data-state="owned"]`);
      assert.equal(await ownedCard.count(), 1, "Home must show its purchased copy without a catalog row");
      await ownedCard.locator('[data-action="card-menu"]').click();
      await ownedCard.locator('[role="menuitem"][data-action="list-catalog-item"]').click();
      await page.waitForSelector("#detail-modal.active #resale-price-input");
      assert.match(await page.textContent("#detail-modal .resale-panel"), /Requires 2 separate Wallet approvals/);
      const permission = page.locator("#detail-modal [data-resale-permission]");
      assert.match(await permission.innerText(), /all your tokens on this contract/i);
      assert.match(await permission.innerText(), /until you revoke/i);
      assert.match(await permission.innerText(), /0x1234…5678/);
      await page.fill("#resale-price-input", "0.000001");
      const smallest = await page.textContent("[data-resale-split]");
      assert.match(smallest, /per copy after rounding.*0 USDC to your Earnings/i);
      assert.doesNotMatch(smallest, /90%/);
      await page.fill("#resale-price-input", "6");
      assert.match(await page.textContent("[data-resale-split]"), /5\.4 USDC to your Earnings \(90%\) · 0\.6 USDC royalties \(10%\)/);
      await page.click('#detail-modal button[type="submit"]');
      await page.waitForSelector('[data-action="check-resale-status"]');
      assert.match(await permission.innerText(), /until you revoke/i);
      assert.equal(await page.locator('.resale-panel [role="status"]').count(), 1);
      assert.equal(fixture.calls.listPost, 1);
      assert.equal(fixture.calls.lastListBody.ledger, LEDGER);
      assert.equal(fixture.calls.lastListBody.token_id, "0x1");
      assert.equal(fixture.calls.lastListBody.price, "0x5b8d80");
      assert.equal(fixture.calls.lastListBody.quantity, "0x1");

      // A real Runtime error still matters when the saved attempt is present.
      await page.route("**/api/apps/marketplace/resale/list", route => route.fulfill({
        status: 409, json: { status: "error", code: "approval_not_visible", message: "Open Inbox to review this request." },
      }), { times: 1 });
      await page.click('[data-action="resume-resale-list"]');
      const alert = page.locator('.resale-panel [role="alert"]').filter({ hasText: "Open Inbox" });
      await alert.waitFor();

      // Observational Check status calls /resale/terms only (0 extra /resale/list calls)
      const termsBefore = fixture.calls.termsPost;
      await page.click('[data-action="check-resale-status"]');
      await alert.waitFor({ state: "detached" });
      assert.ok(fixture.calls.termsPost > termsBefore);
      assert.equal(fixture.calls.listPost, 1, "Check status must stay observational");

      // Resume confirms active listing
      await page.click('[data-action="resume-resale-list"]');
      await page.waitForSelector(".resale-active-summary");
      assert.equal(fixture.calls.listPost, 2);
      assert.match(await page.textContent(".resale-active-summary"), /6 USDC/);
      assert.match(await page.textContent(".resale-panel"), /per copy.*5\.4 USDC to your Earnings/i);

      // Edit opens Update form; cancel edit restores active summary
      await page.click('[data-action="edit-resale-listing"]');
      await page.waitForSelector('#detail-modal button[type="submit"]:has-text("Update listing")');
      await page.click('[data-action="cancel-resale-edit"]');
      await page.waitForSelector(".resale-active-summary");

      assert.equal(fixture.calls.listPost, 2, "Abandoning an edit must preserve the current offer");
      await page.click('[data-action="edit-resale-listing"]');
      await page.fill("#resale-price-input", "8");
      await page.click('#detail-modal button[type="submit"]');
      await page.waitForSelector('.resale-active-summary:has-text("8 USDC")');
      assert.equal(fixture.calls.listPost, 3);
      assert.equal(fixture.calls.lastListBody.price, "0x7a1200");

      // Cancel the updated offer: permission stays active, revoke button is offered.
      await page.click('[data-action="cancel-resale-listing"]');
      await page.waitForSelector("#detail-modal #resale-price-input");
      assert.equal(fixture.calls.cancelPost, 1);
      assert.match(await permission.innerText(), /already|still/i);
      assert.match(await permission.innerText(), /until you revoke/i);

      // Revoke transfer permission -> clears approval and returns to 2-approval state.
      await page.click('[data-action="revoke-resale-permission"]');
      await page.waitForSelector('.resale-panel:has-text("Requires 2 separate Wallet approvals")');
      assert.equal(fixture.calls.revokePost, 1);

      // Drop only the reply after the fixture records each action.
      const loseReply = action => page.route(`**/api/apps/marketplace/resale/${action}`, async route => {
        await route.fetch();
        await route.abort("failed");
      }, { times: 1 });
      await loseReply("list");
      await page.fill("#resale-price-input", "7");
      await page.click('#detail-modal button[type="submit"]');
      await page.waitForSelector('[data-action="resume-resale-list"]');
      assert.equal(fixture.calls.listPost, 4, "a lost listing response does not repeat the request");
      await page.click('[data-action="resume-resale-list"]');
      await page.waitForSelector('.resale-active-summary:has-text("7 USDC")');
      assert.equal(fixture.calls.listPost, 5);
      assert.equal(fixture.calls.lastListBody.price, "0x6acfc0");
      assert.equal(fixture.calls.lastListBody.ledger, LEDGER);
      assert.equal(fixture.calls.lastListBody.token_id, "0x1");

      await loseReply("cancel");
      await page.click('[data-action="cancel-resale-listing"]');
      await page.waitForSelector("#detail-modal #resale-price-input");
      const read = page.waitForResponse("**/api/apps/marketplace/resale/terms");
      await page.click('[data-action="check-resale-status"]');
      await (await read).finished();
      assert.equal(fixture.calls.cancelPost, 2, "a lost cancellation response does not repeat the request");
      assert.equal(fixture.calls.listPost, 5);
      await context.close();
    } finally {
      await browser.close();
    }
  });
}
