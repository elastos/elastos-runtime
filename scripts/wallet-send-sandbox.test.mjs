import assert from 'node:assert/strict';
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { productSmokeLaunchOptions, requireProductSmokePlaywright } from './product-smoke-browser.mjs';
import { windowTestOptions } from './lib/walletconnect-window-resources.mjs';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const BASE_ADDRESS = '0x42e8a1b23597c9d48605f162ab30cd84e9123a71';
const RECIPIENT = '0x2222222222222222222222222222222222222222';
const TX_HASH = `0x${'ab'.repeat(32)}`;
const SHORT_HASH = `${TX_HASH.slice(0, 6)}…${TX_HASH.slice(-4)}`;
const USDC_ADDRESS = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';

const CONTENT_TYPES = {
  '.js': 'text/javascript',
  '.mjs': 'text/javascript',
  '.html': 'text/html',
  '.css': 'text/css',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
  '.png': 'image/png',
  '.webp': 'image/webp',
};

async function startWalletSandboxFixture() {
  const state = {
    requests: [],
    sendCalls: [],
    reconcileCalls: [],
    resumeCalls: [],
    passkeyCalls: [],
    nextOutcome: 'confirmed',
    nextHash: TX_HASH,
    failNextSend: false,
    dropResponseAfterRecording: false,
    reconcileOutcome: 'confirmed',
    usdcRawHex: `0x${(5_000_000n).toString(16)}`,
  };
  let origin = '';
  let activeRequests = 0;
  const idleWaiters = [];
  const server = http.createServer(async (req, res) => {
    activeRequests += 1;
    let settled = false;
    const finishRequest = () => {
      if (settled) return;
      settled = true;
      activeRequests -= 1;
      if (activeRequests === 0) {
        while (idleWaiters.length) idleWaiters.shift()();
      }
    };
    res.once('close', finishRequest);
    res.setHeader('access-control-allow-origin', '*');
    res.setHeader('access-control-allow-headers', 'content-type,x-elastos-home-token');
    res.setHeader('access-control-allow-methods', 'GET,POST,OPTIONS');
    res.setHeader('access-control-max-age', '600');
    res.setHeader('connection', 'close');
    if (req.method === 'OPTIONS') {
      res.writeHead(204).end();
      return;
    }
    const url = new URL(req.url, origin);
    const path = url.pathname;
    const sendJson = (body, status = 200) => {
      const payload = JSON.stringify(body);
      res.writeHead(status, {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(payload),
      }).end(payload);
    };
    try {
      if (path.startsWith('/api/')) {
        let raw = '';
        for await (const chunk of req) raw += chunk;
        const body = raw ? JSON.parse(raw) : undefined;
        if (path === '/api/apps/wallet/wallet/summary') {
          return sendJson({
            wallet_accounts: {
              accounts: [
                {
                  account_id: 'home-base',
                  address: BASE_ADDRESS,
                  chain_namespace: 'eip155:8453',
                  proof_type: 'managed_evm',
                  label: 'Spending',
                  signing_available: true,
                  signing_status: 'managed_key_available',
                },
              ],
              default_accounts: [{ chain_namespace: 'eip155:8453', intent: 'default', account_id: 'home-base', set_at: 1 }],
            },
            wallet_approvals: {
              available: true,
              pending_count: 0,
              approval_requests: state.requests,
            },
            approval_methods: {},
          });
        }
        if (path === '/api/apps/wallet/wallet/inventory') {
          return sendJson({
            schema: 'elastos.wallet.inventory/v1',
            principal_id: 'principal:sandbox',
            account_name: 'Sandbox',
            apps_available: true,
            entries: [],
          });
        }
        if (path === '/api/wallet/prices') {
          return sendJson({ prices: {}, stale: false, unavailable: false });
        }
        if (path === '/api/provider/chain/balance') {
          const isBase = body?.network === 'base-mainnet';
          return sendJson({
            status: 'ok',
            data: {
              balance_hex: isBase ? `0x${(5n * 10n ** 17n).toString(16)}` : '0x0',
            },
          });
        }
        if (path === '/api/apps/wallet/wallet/token-balance') {
          if (body?.network !== 'base-mainnet' || String(body?.token_address || '').toLowerCase() !== USDC_ADDRESS) {
            return sendJson({ status: 'error', message: 'unsupported' }, 400);
          }
          return sendJson({
            status: 'ok',
            data: {
              network: 'base-mainnet',
              token_address: USDC_ADDRESS,
              address: body.address,
              balance_hex: state.usdcRawHex,
            },
          });
        }
        if (path === '/api/apps/wallet/wallet/send') {
          state.sendCalls.push(body);
          if (state.failNextSend) {
            state.failNextSend = false;
            const message = 'Wallet network service is temporarily unavailable.';
            res.writeHead(503, {
              'content-type': 'text/plain',
              'content-length': Buffer.byteLength(message),
            }).end(message);
            return;
          }
          const outcome = state.nextOutcome;
          const hash = outcome === 'approved' ? '' : state.nextHash;
          const reqId = `wallet-req-${state.sendCalls.length}`;
          const record = {
            request_id: reqId,
            capsule_id: 'wallet',
            intent: 'transaction_intent',
            status: outcome === 'confirmed' ? 'completed' : outcome === 'reverted' ? 'failed' : 'approved',
            effect_outcome: outcome,
            account_id: body.account_id,
            chain_namespace: body.chain_namespace,
            address: BASE_ADDRESS,
            reason: `Wallet sends ${body.amount} native units on base-mainnet`,
            transaction_hash: hash || undefined,
            created_at: Math.floor(Date.now() / 1000),
            expires_at: Math.floor(Date.now() / 1000) + 600,
            completed_at: outcome === 'confirmed' || outcome === 'reverted' ? Math.floor(Date.now() / 1000) : undefined,
            ...(['submitted', 'approved', 'unknown'].includes(outcome)
              ? {
                  client_intent_id: body.client_intent_id,
                  send_to: body.to,
                  send_value_hex: `0x${(BigInt(Math.round(Number(body.amount) * 1e6)) * 10n ** 12n).toString(16)}`,
                }
              : {}),
          };
          state.requests = [record, ...state.requests.filter((r) => r.request_id !== reqId)];
          if (state.dropResponseAfterRecording) {
            state.dropResponseAfterRecording = false;
            res.writeHead(200, { 'content-type': 'application/json', 'content-length': '128' });
            res.flushHeaders();
            res.write('{');
            req.socket.destroy();
            return;
          }
          return sendJson({
            schema: 'elastos.wallet.send-transaction-result/v1',
            request_id: reqId,
            transaction_hash: hash,
            approval_request: record,
            send_outcome: outcome,
            completion_status: outcome === 'confirmed' || outcome === 'reverted' ? 'complete' : 'pending',
          });
        }
        if (path === '/api/apps/wallet/wallet/send/reconcile') {
          state.reconcileCalls.push(body);
          const existing = state.requests.find((r) => r.client_intent_id === body.client_intent_id);
          if (!existing) {
            return sendJson('not found', 404);
          }
          if (state.failNextReconcile) {
            state.failNextReconcile = false;
            const message = 'Wallet network service is temporarily unavailable.';
            res.writeHead(503, {
              'content-type': 'text/plain',
              'content-length': Buffer.byteLength(message),
            }).end(message);
            return;
          }
          const outcome = state.reconcileOutcome;
          const updated = {
            ...existing,
            status: outcome === 'confirmed' ? 'completed' : outcome === 'reverted' ? 'failed' : 'approved',
            effect_outcome: outcome,
            completed_at: outcome === 'confirmed' || outcome === 'reverted' ? Math.floor(Date.now() / 1000) : undefined,
            client_intent_id: outcome === 'confirmed' || outcome === 'reverted' ? undefined : existing.client_intent_id,
            ...(outcome === 'approved' ? {} : { resume_send_available: false }),
          };
          state.requests = state.requests.map((r) => (r.request_id === existing.request_id ? updated : r));
          return sendJson({
            schema: 'elastos.wallet.send-transaction-result/v1',
            request_id: updated.request_id,
            transaction_hash: updated.transaction_hash || TX_HASH,
            approval_request: updated,
            send_outcome: outcome,
            completion_status: outcome === 'confirmed' || outcome === 'reverted' ? 'complete' : 'pending',
            resume_send_available: updated.resume_send_available === true,
            send_to: updated.send_to,
            send_value_hex: updated.send_value_hex,
            network: updated.send_network || 'base-mainnet',
            chain_namespace: updated.chain_namespace,
          });
        }
        if (path === '/api/apps/wallet/wallet/send/resume') {
          state.resumeCalls.push(body);
          const existing = state.requests.find((r) => r.client_intent_id === body.client_intent_id);
          if (!existing) {
            return sendJson('not found', 404);
          }
          if (state.failNextResume) {
            state.failNextResume = false;
            const uncertain = {
              ...existing,
              status: 'approved',
              effect_outcome: 'unknown',
              resume_send_available: false,
            };
            state.requests = state.requests.map((r) => (r.request_id === existing.request_id ? uncertain : r));
            const message = 'Wallet network service is temporarily unavailable.';
            res.writeHead(502, {
              'content-type': 'text/plain',
              'content-length': Buffer.byteLength(message),
            }).end(message);
            return;
          }
          if (state.dropNextResumeResponse) {
            state.dropNextResumeResponse = false;
            res.writeHead(200, { 'content-type': 'application/json', 'content-length': '128' });
            res.flushHeaders();
            res.write('{');
            req.socket.destroy();
            return;
          }
          const updated = {
            ...existing,
            status: 'approved',
            effect_outcome: 'submitted',
            resume_send_available: false,
          };
          state.requests = state.requests.map((r) => (r.request_id === existing.request_id ? updated : r));
          return sendJson({
            schema: 'elastos.wallet.send-transaction-result/v1',
            request_id: updated.request_id,
            transaction_hash: updated.transaction_hash || TX_HASH,
            approval_request: updated,
            send_outcome: 'submitted',
            completion_status: 'pending',
            resume_send_available: false,
            send_to: updated.send_to,
            send_value_hex: updated.send_value_hex,
            network: updated.send_network || 'base-mainnet',
            chain_namespace: updated.chain_namespace,
          });
        }
        return sendJson({}, 404);
      }

      if (path === '/home/') {
        const html = `<!doctype html>
<html><body style="margin:0">
<iframe id="wallet-frame" title="wallet" sandbox="allow-scripts allow-forms" style="width:100vw;height:100vh;border:0"
  src="/apps/wallet/?home_origin=${encodeURIComponent(origin)}#home_token=fixture-wallet"></iframe>
<script>
window.passkeyCalls = [];
// Wait for the new frame so Activity never opens on the outgoing Wallet.
window.reloadWallet = () => new Promise(resolve => {
  const frame = document.getElementById('wallet-frame');
  frame.addEventListener('load', () => resolve(), { once: true });
  frame.src = '/apps/wallet/?home_origin=${encodeURIComponent(origin)}&r=' + Date.now() + '#home_token=fixture-wallet';
});
window.addEventListener('message', (event) => {
  const data = event.data;
  if (data?.type === 'elastos.home.passkey-step-up.request/v1') {
    window.passkeyCalls.push({ operation: data.operation, request: data.request });
    event.source.postMessage({
      type: 'elastos.home.passkey-step-up.result/v1',
      requestId: data.requestId,
      stepUpToken: 'step-up-' + window.passkeyCalls.length,
    }, '*');
  }
});
</script>
</body></html>`;
        res.writeHead(200, {
          'content-type': 'text/html',
          'content-length': Buffer.byteLength(html),
        }).end(html);
        return;
      }

      const match = path.match(/^\/apps\/([a-z-]+)\/(.*)$/);
      if (!match) return sendJson({}, 404);
      const [, capsule, asset] = match;
      const file = resolve(ROOT, 'capsules', capsule, 'browser', asset || 'index.html');
      if (!file.startsWith(resolve(ROOT, 'capsules') + '/')) return sendJson({}, 404);
      const content = await readFile(file);
      res.writeHead(200, {
        'content-type': CONTENT_TYPES[extname(file)] || 'application/octet-stream',
        'content-length': content.length,
      }).end(content);
    } catch (error) {
      if (!res.headersSent) {
        const message = String(error);
        res.writeHead(500, {
          'content-type': 'text/plain',
          'content-length': Buffer.byteLength(message),
        }).end(message);
      } else {
        res.end();
      }
    }
  });
  await new Promise((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
  server.keepAliveTimeout = 60_000;
  server.headersTimeout = 65_000;
  origin = `http://127.0.0.1:${server.address().port}`;
  return {
    origin,
    state,
    async waitForIdle() {
      while (true) {
        if (activeRequests > 0) {
          await new Promise((resolveIdle) => idleWaiters.push(resolveIdle));
        }
        await new Promise((resolveSettle) => setTimeout(resolveSettle, 50));
        if (activeRequests === 0) return;
      }
    },
    async close() {
      server.closeAllConnections();
      await new Promise((resolveClose) => server.close(resolveClose));
    },
  };
}

async function assertRecipient(wallet, expected) {
  const modal = wallet.locator('#wallet-hero-back.is-flow:visible, #wallet-modal:visible');
  const value = modal.locator('.wallet-flow-row:has(> strong:text-is("To")) > span');
  await value.waitFor({ state: 'visible' });
  assert.equal(await value.innerText(), expected);
  for (const element of [value, modal]) {
    assert(await element.evaluate(node => node.scrollWidth <= node.clientWidth + 1),
      'The full destination must fit without horizontal scrolling');
  }
}

async function openSendAndSubmit(wallet, amount, { clickLabel = 'Sign' } = {}) {
  await wallet.locator('#wallet-send').click();
  await wallet.getByRole('button', { name: /0\.5 ETH/ }).click();
  await wallet.locator('.wallet-flow-form input[name="amount"]').fill(amount);
  await wallet.locator('.wallet-flow-form input[name="to"]').fill(RECIPIENT);
  await wallet.getByRole('button', { name: 'Review', exact: true }).click();
  await assertRecipient(wallet, RECIPIENT);
  await wallet.getByRole('button', { name: clickLabel, exact: true }).click();
}

for (const engine of ['chromium', 'webkit']) {
  test(`Wallet Send runs cleanly inside Home opaque sandbox in ${engine}`, windowTestOptions(engine, 45000), async () => {
    const fixture = await startWalletSandboxFixture();
    let browser;
    let context;
    let reloadedPage;
    try {
      browser = await requireProductSmokePlaywright()[engine].launch({
        headless: true,
        ...(engine === 'chromium' ? productSmokeLaunchOptions() : {}),
      });
      context = await browser.newContext({ viewport: { width: 1280, height: 900 }, reducedMotion: 'reduce' });
      const page = await context.newPage();
      page.setDefaultTimeout(10000);
      const errors = [];
      page.on('pageerror', (error) => errors.push(String(error)));

      await page.goto(`${fixture.origin}/home/`);
      let wallet = page.frameLocator('iframe[title="wallet"]');
      await wallet.locator('#wallet-account-state').filter({ hasText: '1 address' }).waitFor();
      await wallet.locator('.wallet-chip', { hasText: '5 USDC' }).waitFor();

      // USDC must not appear as a native send asset.
      await wallet.locator('#wallet-send').click();
      await wallet.getByRole('heading', { name: 'Send' }).waitFor();
      await wallet.getByRole('button', { name: /0\.5 ETH/ }).waitFor();
      assert.equal(
        await wallet.locator('#wallet-hero-back button', { hasText: 'USDC' }).count(),
        0,
        `${engine}: USDC must not be offered as a native Send asset`,
      );
      await wallet.getByRole('button', { name: /0\.5 ETH/ }).click();
      // Two recipients can have the same first and last characters.
      await page.setViewportSize({ width: 320, height: 568 });
      for (const recipient of [RECIPIENT, `0x2222${'a'.repeat(32)}2222`]) {
        await wallet.locator('.wallet-flow-form input[name="amount"]').fill('0.01');
        await wallet.locator('.wallet-flow-form input[name="to"]').fill(recipient);
        await wallet.getByRole('button', { name: 'Review', exact: true }).click();
        await assertRecipient(wallet, recipient);
        await wallet.getByRole('button', { name: 'Back', exact: true }).click();
      }
      assert.equal(fixture.state.sendCalls.length, 0);
      await wallet.getByRole('button', { name: 'Cancel', exact: true }).click();
      await page.setViewportSize({ width: 1280, height: 900 });

      // All 5 send outcomes render their exact messages and tone inside #wallet-status.
      const cases = [
        ['confirmed', '0.01', `Transaction confirmed: ${SHORT_HASH}`, 'success'],
        ['reverted', '0.02', `Transaction reverted: ${SHORT_HASH}`, 'error'],
        ['submitted', '0.03', `Transaction submitted: ${SHORT_HASH}`, 'muted'],
        ['approved', '0.04', 'Approved — awaiting broadcast.', 'muted'],
        ['unknown', '0.05', 'Transaction outcome unknown — check network status before retrying.', 'muted'],
      ];
      for (const [outcome, amount, expectedText, expectedTone] of cases) {
        fixture.state.requests = [];
        fixture.state.nextOutcome = outcome;
        await openSendAndSubmit(wallet, amount);
        await wallet.locator('#wallet-status').filter({ hasNotText: 'Confirm with your passkey to sign.' }).filter({ hasText: /./ }).waitFor();
        const statusInfo = await wallet.locator('#wallet-status').evaluate((el) => {
          const probe = (expr) => {
            const span = document.createElement('span');
            span.style.color = expr;
            document.body.append(span);
            const color = getComputedStyle(span).color;
            span.remove();
            return color;
          };
          return {
            text: (el.textContent || '').trim(),
            tone: el.dataset.tone || '',
            color: getComputedStyle(el).color,
            posColor: probe('var(--pos)'),
            negColor: probe('var(--neg)'),
          };
        });
        assert.equal(statusInfo.text, expectedText, `${engine}: outcome ${outcome}`);
        assert.equal(statusInfo.tone, expectedTone, `${engine}: tone for outcome ${outcome}`);
        if (expectedTone === 'muted') {
          assert.notEqual(statusInfo.color, statusInfo.posColor, `${engine}: pending ${outcome} must not render green`);
          assert.notEqual(statusInfo.color, statusInfo.negColor, `${engine}: pending ${outcome} must not render red`);
        }
        assert.notEqual(statusInfo.text, 'Wallet action could not be completed.');
        await wallet.locator('#wallet-hero-back').waitFor({ state: 'hidden' });
      }

      // Two deliberate identical sends emit two distinct client_intent_ids.
      fixture.state.requests = [];
      fixture.state.nextOutcome = 'confirmed';
      const beforeDup = fixture.state.sendCalls.length;
      await openSendAndSubmit(wallet, '0.06');
      await wallet.locator('#wallet-status').filter({ hasText: 'Transaction confirmed:' }).waitFor();
      await wallet.locator('#wallet-hero-back').waitFor({ state: 'hidden' });
      await openSendAndSubmit(wallet, '0.06');
      await wallet.locator('#wallet-status').filter({ hasText: 'Transaction confirmed:' }).waitFor();
      await wallet.locator('#wallet-hero-back').waitFor({ state: 'hidden' });
      assert.equal(fixture.state.sendCalls.length, beforeDup + 2);
      assert.notEqual(
        fixture.state.sendCalls[beforeDup].client_intent_id,
        fixture.state.sendCalls[beforeDup + 1].client_intent_id,
      );

      // Retrying inside the same review modal after a failed response reuses client_intent_id.
      fixture.state.requests = [];
      fixture.state.failNextSend = true;
      fixture.state.nextOutcome = 'submitted';
      const beforeRetry = fixture.state.sendCalls.length;
      await openSendAndSubmit(wallet, '0.07');
      await wallet.locator('#wallet-status').filter({ hasText: 'temporarily unavailable' }).waitFor();
      await wallet.getByRole('button', { name: 'Sign', exact: true }).click();
      await wallet.locator('#wallet-status').filter({ hasText: 'Transaction submitted:' }).waitFor();
      await wallet.locator('#wallet-hero-back').waitFor({ state: 'hidden' });
      assert.equal(fixture.state.sendCalls.length, beforeRetry + 2);
      const pendingIntentId = fixture.state.sendCalls[beforeRetry].client_intent_id;
      assert.equal(fixture.state.sendCalls[beforeRetry + 1].client_intent_id, pendingIntentId);

      // Reload opaque sandbox (zero storage): Runtime summary exposes pending send.
      await fixture.waitForIdle();
      const passkeyCountBeforeReload = await page.evaluate(() => window.passkeyCalls.length);
      assert.deepEqual(errors, [], `${engine}: unexpected sandbox page errors before reload`);
      await page.close();
      reloadedPage = await context.newPage();
      reloadedPage.setDefaultTimeout(10000);
      reloadedPage.on('pageerror', (error) => errors.push(String(error)));
      await reloadedPage.goto(`${fixture.origin}/home/`);
      wallet = reloadedPage.frameLocator('iframe[title="wallet"]');
      await wallet.locator('#wallet-account-state').filter({ hasText: '1 address' }).waitFor();
      await wallet.locator('#wallet-activity-open').click();
      const checkStatusButton = wallet.locator(`[data-wallet-reconcile-intent="${pendingIntentId}"]`);
      await checkStatusButton.waitFor();
      await wallet.locator('#wallet-activity-drawer [data-wallet-close-drawer]').click();
      await wallet.locator('#wallet-drawer-backdrop').waitFor({ state: 'hidden' });

      // Opening Send review for the same target warns and allows explicit new payment or status check.
      await wallet.locator('#wallet-send').click();
      await wallet.getByRole('button', { name: /0\.5 ETH/ }).click();
      await wallet.locator('.wallet-flow-form input[name="amount"]').fill('0.07');
      await wallet.locator('.wallet-flow-form input[name="to"]').fill(RECIPIENT);
      await wallet.getByRole('button', { name: 'Review', exact: true }).click();
      await wallet.getByText('An earlier identical send', { exact: false }).waitFor();
      await wallet.getByRole('button', { name: 'Send new payment', exact: true }).waitFor();
      await wallet.getByRole('button', { name: 'Check earlier send status', exact: true }).click();
      await wallet.locator('#wallet-status').filter({ hasText: 'Transaction confirmed:' }).waitFor();
      // Call #1 was the automatic safety reconcile (404) before retrying the 503 inside the modal;
      // call #2 is the explicit post-reload "Check earlier send status".
      assert.equal(fixture.state.reconcileCalls.length, 2);
      assert.ok(fixture.state.reconcileCalls.every((call) => call.client_intent_id === pendingIntentId));

      // Dropped HTTP response after server records payment: Back -> Cancel -> reopen Send
      // with identical details must reconcile before offering another ordinary Sign,
      // while preserving explicit intentional repeat payments.
      fixture.state.requests = [];
      fixture.state.nextOutcome = 'submitted';
      fixture.state.reconcileOutcome = 'submitted';
      fixture.state.dropResponseAfterRecording = true;
      const sendCallsBeforeDrop = fixture.state.sendCalls.length;
      const reconcileCallsBeforeDrop = fixture.state.reconcileCalls.length;
      await openSendAndSubmit(wallet, '0.08');
      await wallet.locator('#wallet-status').filter({
        hasText: 'Transaction outcome unknown — check network status before retrying.',
      }).waitFor();
      assert.equal(
        await wallet.locator('#wallet-status').getAttribute('data-tone'),
        'muted',
        `${engine}: dropped response unknown status must render muted`,
      );
      assert.equal(fixture.state.sendCalls.length, sendCallsBeforeDrop + 1);
      const droppedIntentId = fixture.state.sendCalls[sendCallsBeforeDrop].client_intent_id;

      await wallet.getByRole('button', { name: 'Back', exact: true }).click();
      await wallet.getByRole('button', { name: 'Cancel', exact: true }).click();
      await wallet.locator('#wallet-hero-back').waitFor({ state: 'hidden' });

      await wallet.locator('#wallet-send').click();
      await wallet.getByRole('button', { name: /0\.5 ETH/ }).click();
      await wallet.locator('.wallet-flow-form input[name="amount"]').fill('0.08');
      await wallet.locator('.wallet-flow-form input[name="to"]').fill(RECIPIENT);
      await wallet.getByRole('button', { name: 'Review', exact: true }).click();
      await wallet.getByText('An earlier identical send', { exact: false }).waitFor();
      assert.equal(fixture.state.reconcileCalls.length, reconcileCallsBeforeDrop + 1);
      assert.equal(fixture.state.reconcileCalls.at(-1).client_intent_id, droppedIntentId);
      assert.equal(await wallet.getByRole('button', { name: 'Sign', exact: true }).count(), 0);
      await wallet.getByRole('button', { name: 'Check earlier send status', exact: true }).waitFor();
      await wallet.getByRole('button', { name: 'Send new payment', exact: true }).waitFor();
      assert.equal(fixture.state.sendCalls.length, sendCallsBeforeDrop + 1);

      // Reconcile the original dropped submission to confirmed.
      fixture.state.reconcileOutcome = 'confirmed';
      await wallet.getByRole('button', { name: 'Check earlier send status', exact: true }).click();
      await wallet.locator('#wallet-status').filter({ hasText: 'Transaction confirmed:' }).waitFor();
      await wallet.locator('#wallet-hero-back').waitFor({ state: 'hidden' });
      assert.equal(fixture.state.reconcileCalls.at(-1).client_intent_id, droppedIntentId);
      assert.equal(fixture.state.sendCalls.length, sendCallsBeforeDrop + 1);

      // Explicit intentional repeat payment still works with a fresh client_intent_id.
      fixture.state.requests = [];
      fixture.state.nextOutcome = 'submitted';
      fixture.state.reconcileOutcome = 'submitted';
      fixture.state.dropResponseAfterRecording = true;
      const sendCallsBeforeRepeat = fixture.state.sendCalls.length;
      await openSendAndSubmit(wallet, '0.09');
      await wallet.locator('#wallet-status').filter({
        hasText: 'Transaction outcome unknown — check network status before retrying.',
      }).waitFor();
      const repeatDroppedId = fixture.state.sendCalls[sendCallsBeforeRepeat].client_intent_id;
      await wallet.getByRole('button', { name: 'Back', exact: true }).click();
      await wallet.getByRole('button', { name: 'Cancel', exact: true }).click();
      await wallet.locator('#wallet-hero-back').waitFor({ state: 'hidden' });
      await wallet.locator('#wallet-send').click();
      await wallet.getByRole('button', { name: /0\.5 ETH/ }).click();
      await wallet.locator('.wallet-flow-form input[name="amount"]').fill('0.09');
      await wallet.locator('.wallet-flow-form input[name="to"]').fill(RECIPIENT);
      await wallet.getByRole('button', { name: 'Review', exact: true }).click();
      await wallet.getByText('An earlier identical send', { exact: false }).waitFor();
      fixture.state.nextOutcome = 'confirmed';
      await wallet.getByRole('button', { name: 'Send new payment', exact: true }).click();
      await wallet.locator('#wallet-status').filter({ hasText: 'Transaction confirmed:' }).waitFor();
      assert.equal(fixture.state.sendCalls.length, sendCallsBeforeRepeat + 2);
      assert.notEqual(fixture.state.sendCalls[sendCallsBeforeRepeat + 1].client_intent_id, repeatDroppedId);

      // Signed native send awaiting broadcast: Check status & Review remain observational (0 resume calls),
      // and explicit Resume send shows original recipient/amount/network before POSTing /send/resume once.
      const signedIntentId = 'signed-awaiting-bcast-01';
      fixture.state.requests = [{
        request_id: 'req-signed-01',
        capsule_id: 'wallet',
        intent: 'transaction_intent',
        status: 'approved',
        effect_outcome: 'approved',
        account_id: 'home-base',
        chain_namespace: 'eip155:8453',
        send_network: 'base-mainnet',
        address: BASE_ADDRESS,
        reason: 'Wallet sends 0.05 native units on base-mainnet',
        transaction_hash: TX_HASH,
        client_intent_id: signedIntentId,
        send_to: RECIPIENT,
        send_value_hex: `0x${(50_000_000_000_000_000n).toString(16)}`,
        resume_send_available: true,
        created_at: Math.floor(Date.now() / 1000),
        expires_at: Math.floor(Date.now() / 1000) + 600,
      }];
      fixture.state.reconcileOutcome = 'approved';
      const resumeBefore = fixture.state.resumeCalls.length;
      const reconcileBeforeSigned = fixture.state.reconcileCalls.length;
      await reloadedPage.evaluate(() => window.reloadWallet());
      await wallet.locator('#wallet-account-state').filter({ hasText: '1 address' }).waitFor();
      await wallet.locator('#wallet-activity-open').click();
      await wallet.locator(`[data-wallet-reconcile-intent="${signedIntentId}"]`).click();
      await wallet.locator('#wallet-status').filter({ hasText: 'Approved — awaiting broadcast.' }).waitFor();
      assert.equal(fixture.state.reconcileCalls.length, reconcileBeforeSigned + 1);
      assert.equal(fixture.state.resumeCalls.length, resumeBefore);

      // Reopen Activity and click Resume send: modal shows original terms before broadcasting once.
      await wallet.locator(`[data-wallet-resume-intent="${signedIntentId}"]`).waitFor();
      await wallet.locator(`[data-wallet-resume-intent="${signedIntentId}"]`).click();
      await wallet.getByRole('heading', { name: 'Resume send' }).waitFor();
      await wallet.getByText('0.05 ETH', { exact: true }).waitFor();
      await wallet.getByText('base-mainnet', { exact: true }).waitFor();
      await assertRecipient(wallet, RECIPIENT);
      await wallet.locator('.wallet-modal-actions').getByRole('button', { name: 'Resume send', exact: true }).click();
      await wallet.locator('#wallet-status').filter({ hasText: `Transaction submitted: ${SHORT_HASH}` }).waitFor();
      assert.equal(fixture.state.resumeCalls.length, resumeBefore + 1);
      assert.equal(fixture.state.resumeCalls.at(-1).client_intent_id, signedIntentId);

      // Provider failure during Resume send: modal must switch to Delivery uncertain,
      // remove "has not been broadcast yet" copy and Resume send button, require reconciliation
      // before offering another send attempt, and reconcile cleanly.
      const refusedResumeId = 'signed-resume-refused-01';
      fixture.state.requests = [{
        request_id: 'req-resume-refused-01',
        capsule_id: 'wallet',
        intent: 'transaction_intent',
        status: 'approved',
        effect_outcome: 'approved',
        account_id: 'home-base',
        chain_namespace: 'eip155:8453',
        send_network: 'base-mainnet',
        address: BASE_ADDRESS,
        reason: 'Wallet sends 0.06 native units on base-mainnet',
        transaction_hash: TX_HASH,
        client_intent_id: refusedResumeId,
        send_to: RECIPIENT,
        send_value_hex: `0x${(60_000_000_000_000_000n).toString(16)}`,
        resume_send_available: true,
        created_at: Math.floor(Date.now() / 1000),
        expires_at: Math.floor(Date.now() / 1000) + 600,
      }];
      fixture.state.failNextResume = true;
      fixture.state.failNextReconcile = true;
      fixture.state.reconcileOutcome = 'unknown';
      const resumeBeforeRefused = fixture.state.resumeCalls.length;
      const reconcileBeforeRefused = fixture.state.reconcileCalls.length;
      await reloadedPage.evaluate(() => window.reloadWallet());
      await wallet.locator('#wallet-account-state').filter({ hasText: '1 address' }).waitFor();
      await wallet.locator('#wallet-activity-open').click();
      await wallet.locator(`[data-wallet-resume-intent="${refusedResumeId}"]`).click();
      await wallet.getByRole('heading', { name: 'Resume send' }).waitFor();
      await wallet.locator('.wallet-modal-actions').getByRole('button', { name: 'Resume send', exact: true }).click();
      await wallet.getByRole('heading', { name: 'Delivery uncertain' }).waitFor();
      await assertRecipient(wallet, RECIPIENT);
      const refusedModalText = await wallet.locator('.wallet-modal').innerText();
      assert.doesNotMatch(refusedModalText, /has not been broadcast/i);
      assert.equal(await wallet.locator('.wallet-modal-actions').getByRole('button', { name: 'Resume send', exact: true }).count(), 0);
      await wallet.locator('.wallet-modal-actions').getByRole('button', { name: 'Check status', exact: true }).waitFor();
      await wallet.locator('.wallet-modal-actions').getByRole('button', { name: 'Close', exact: true }).click();
      await wallet.locator('#wallet-activity-drawer').waitFor({ state: 'visible' });
      assert.equal(await wallet.locator(`[data-wallet-resume-intent="${refusedResumeId}"]`).count(), 0);
      await wallet.locator(`[data-wallet-reconcile-intent="${refusedResumeId}"]`).waitFor();
      assert.equal(fixture.state.resumeCalls.length, resumeBeforeRefused + 1);
      await wallet.locator('#wallet-activity-drawer [data-wallet-close-drawer]').click();
      await wallet.locator('#wallet-drawer-backdrop').waitFor({ state: 'hidden' });

      // Reopening Send -> Review for identical terms while reconcile fails must keep send disabled.
      await wallet.locator('#wallet-send').click();
      await wallet.getByRole('button', { name: /0\.5 ETH/ }).click();
      await wallet.locator('.wallet-flow-form input[name="amount"]').fill('0.06');
      await wallet.locator('.wallet-flow-form input[name="to"]').fill(RECIPIENT);
      await wallet.getByRole('button', { name: 'Review', exact: true }).click();
      await wallet.getByText('Reconcile the earlier uncertain send before sending again.', { exact: false }).waitFor();
      assert.equal(await wallet.getByRole('button', { name: 'Resume send', exact: true }).count(), 0);
      assert.equal(await wallet.getByRole('button', { name: 'Send new payment', exact: true }).isDisabled(), true);
      assert.equal(fixture.state.reconcileCalls.length, reconcileBeforeRefused + 1);

      // Explicit Check earlier send status reconciles cleanly (0 extra resume broadcasts).
      fixture.state.reconcileOutcome = 'submitted';
      await wallet.getByRole('button', { name: 'Check earlier send status', exact: true }).click();
      await wallet.locator('#wallet-status').filter({ hasText: `Transaction submitted: ${SHORT_HASH}` }).waitFor();
      assert.equal(fixture.state.resumeCalls.length, resumeBeforeRefused + 1);
      assert.equal(fixture.state.reconcileCalls.length, reconcileBeforeRefused + 2);

      // Lost response during Resume send: modal must switch to Delivery uncertain without
      // claiming "has not been broadcast yet" or leaving Resume send enabled; explicit Check status
      // reconciles (0 extra resume broadcasts).
      const lostResumeId = 'signed-resume-lost-01';
      fixture.state.requests = [{
        request_id: 'req-resume-lost-01',
        capsule_id: 'wallet',
        intent: 'transaction_intent',
        status: 'approved',
        effect_outcome: 'approved',
        account_id: 'home-base',
        chain_namespace: 'eip155:8453',
        send_network: 'base-mainnet',
        address: BASE_ADDRESS,
        reason: 'Wallet sends 0.07 native units on base-mainnet',
        transaction_hash: TX_HASH,
        client_intent_id: lostResumeId,
        send_to: RECIPIENT,
        send_value_hex: `0x${(70_000_000_000_000_000n).toString(16)}`,
        resume_send_available: true,
        created_at: Math.floor(Date.now() / 1000),
        expires_at: Math.floor(Date.now() / 1000) + 600,
      }];
      fixture.state.dropNextResumeResponse = true;
      fixture.state.reconcileOutcome = 'approved';
      const resumeBeforeLost = fixture.state.resumeCalls.length;
      const reconcileBeforeLost = fixture.state.reconcileCalls.length;
      await reloadedPage.evaluate(() => window.reloadWallet());
      await wallet.locator('#wallet-account-state').filter({ hasText: '1 address' }).waitFor();
      await wallet.locator('#wallet-activity-open').click();
      await wallet.locator(`[data-wallet-resume-intent="${lostResumeId}"]`).click();
      await wallet.getByRole('heading', { name: 'Resume send' }).waitFor();
      await wallet.locator('.wallet-modal-actions').getByRole('button', { name: 'Resume send', exact: true }).click();
      await wallet.getByRole('heading', { name: 'Delivery uncertain' }).waitFor();
      await assertRecipient(wallet, RECIPIENT);
      const lostModalText = await wallet.locator('.wallet-modal').innerText();
      assert.doesNotMatch(lostModalText, /has not been broadcast/i);
      assert.match(lostModalText, /connection was lost/i);
      assert.equal(await wallet.locator('.wallet-modal-actions').getByRole('button', { name: 'Resume send', exact: true }).count(), 0);
      await wallet.locator('.wallet-modal-actions').getByRole('button', { name: 'Check status', exact: true }).click();
      await wallet.locator('#wallet-status').filter({ hasText: 'Approved — awaiting broadcast.' }).waitFor();
      assert.equal(fixture.state.resumeCalls.length, resumeBeforeLost + 1);
      assert.equal(fixture.state.reconcileCalls.length, reconcileBeforeLost + 1);

      await fixture.waitForIdle();
      const passkeyCount = passkeyCountBeforeReload + await reloadedPage.evaluate(() => window.passkeyCalls.length);
      assert.ok(passkeyCount >= 8, `expected real passkey step-up calls, got ${passkeyCount}`);
      assert.deepEqual(errors, [], `${engine}: unexpected sandbox page errors`);
    } finally {
      await reloadedPage?.close();
      await context?.close();
      await browser?.close();
      await fixture.close();
    }
  });
}
