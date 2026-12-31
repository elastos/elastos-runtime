#!/usr/bin/env node
/**
 * Minimal Playwright Chromium driver for the isolated Base fork RC5 + RC4
 * compatibility test. No hardcoded machine paths or credentials.
 */
import assert from 'node:assert/strict';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const helperPath =
  process.env.ELASTOS_PLAYWRIGHT_HELPER ||
  path.resolve(__dirname, '../../product-smoke-browser.mjs');
const smokeHelper = await import(pathToFileURL(helperPath).href);
const { chromium } = smokeHelper.requireProductSmokePlaywright();
const { productSmokeLaunchOptions } = smokeHelper;

const pause = (ms) => new Promise((r) => setTimeout(r, ms));
const switchTo = async (frame, selector) => {
  const loc = frame.locator(selector).first();
  if (await loc.isVisible().catch(() => false)) {
    await loc.click();
    return true;
  }
  return false;
};

const browser = await chromium.launch({
  ...productSmokeLaunchOptions(),
  headless: process.env.HEADED !== '1',
  args: ['--disable-background-networking', '--no-proxy-server'],
});
const sessions = new Map();

async function register(role, base, credentials = null) {
  const prev = sessions.get(role);
  if (prev) {
    await prev.ctx.close().catch(() => {});
    sessions.delete(role);
  }
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  await ctx.route(/^https?:/i, (route) => {
    const target = new URL(route.request().url());
    if (
      target.origin === base ||
      target.origin === base.replace('localhost', '127.0.0.1')
    ) {
      return route.continue();
    }
    return route.abort('blockedbyclient');
  });
  const page = await ctx.newPage();
  page.setDefaultTimeout(15000);
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  if (Array.isArray(credentials) && credentials.length > 0) {
    for (const c of credentials) {
      await cdp.send('WebAuthn.addCredential', { authenticatorId, credential: c });
    }
  }
  await page.goto(`${base}/home/`, { waitUntil: 'domcontentloaded' });
  await page.waitForFunction(
    () =>
      document.body.dataset.homeStatus === 'ready' ||
      ['#home-unlock-create', '#home-unlock-primary', '#home-unlock-person'].some((sel) => {
        const el = document.querySelector(sel);
        return el && !el.hidden && !el.disabled && (el.offsetParent !== null || el.getBoundingClientRect().width > 0);
      }),
    undefined,
    { timeout: 35000 },
  );
  const alreadyReady = await page.evaluate(() => document.body.dataset.homeStatus === 'ready');
  if (!alreadyReady) {
    if (!credentials?.length) {
      await switchTo(page, '#home-unlock-create');
      await page.locator('#home-unlock-name').fill(`Compat ${role}`);
      await page.locator('#home-unlock-primary').click();
    } else {
      const clickUnlock = async () => {
        if (await switchTo(page, '#home-unlock-person')) return;
        await switchTo(page, '#home-unlock-primary');
      };
      await clickUnlock();
      let signedIn = await page
        .waitForFunction(
          () => document.body.dataset.homeAuthority === 'signed' && document.body.dataset.homeStatus === 'ready',
          undefined,
          { timeout: 6000 },
        )
        .then(() => true)
        .catch(() => false);
      for (const bump of [200, 1000, 10000]) {
        if (signedIn) break;
        await cdp.send('WebAuthn.clearCredentials', { authenticatorId });
        for (const c of credentials) {
          await cdp.send('WebAuthn.addCredential', {
            authenticatorId,
            credential: { ...c, signCount: (c.signCount || 0) + bump },
          });
        }
        await clickUnlock();
        signedIn = await page
          .waitForFunction(
            () => document.body.dataset.homeAuthority === 'signed' && document.body.dataset.homeStatus === 'ready',
            undefined,
            { timeout: 6000 },
          )
          .then(() => true)
          .catch(() => false);
      }
    }
  }
  await page.waitForFunction(
    () => document.body.dataset.homeAuthority === 'signed' && document.body.dataset.homeStatus === 'ready',
    undefined,
    { timeout: 35000 },
  );
  const gui = page.frameLocator('#active-shell-frame');
  await gui.locator('body').waitFor({ timeout: 30000 });
  for (let i = 0; i < 8; i++) {
    if (await switchTo(gui, '#setup-sheet-close')) break;
    await pause(200);
  }
  const s = { role, base, ctx, page, gui, cdp, authenticatorId, approvedIds: new Set(), enrolledContacts: null };
  sessions.set(role, s);
  return { registered: true, role, base };
}

async function exportWebAuthn(roles = null) {
  const out = {};
  const targets = Array.isArray(roles) ? roles : [...sessions.keys()];
  for (const role of targets) {
    const s = sessions.get(role);
    if (!s) continue;
    const { credentials } = await s.cdp.send('WebAuthn.getCredentials', { authenticatorId: s.authenticatorId });
    out[role] = credentials;
  }
  return out;
}

async function closeSession(role) {
  const s = sessions.get(role);
  if (s) {
    await s.ctx.close().catch(() => {});
    sessions.delete(role);
  }
  return { closed: true, role };
}

async function dismissLauncher(s) {
  await switchTo(s.gui, '#setup-sheet-close');
  if (await s.gui.locator('#launcher').isVisible().catch(() => false)) {
    await s.gui.locator('#launcher-toggle').click().catch(() => {});
  }
}

async function closeWalletRail(s) {
  const closeBtn = s.gui.locator('#wallet-rail-close:visible');
  if (await closeBtn.isVisible().catch(() => false)) {
    await closeBtn.click().catch(() => {});
    await pause(150);
  }
}

async function openApp(s, target) {
  await s.page.bringToFront().catch(() => {});
  if (target === 'wallet') {
    await dismissLauncher(s);
    const rail = s.gui.locator('#wallet-rail');
    if (!(await rail.isVisible().catch(() => false))) {
      await s.gui.locator('#toolbar-wallet:visible').click();
      await rail.waitFor({ state: 'visible', timeout: 15000 });
    }
    return s.gui.frameLocator('#wallet-rail-frame');
  }
  await dismissLauncher(s);
  await closeWalletRail(s);
  const inboxRail = s.gui.locator('#inbox-rail:not([hidden])');
  if (await inboxRail.isVisible().catch(() => false)) {
    await inboxRail.press('Escape').catch(() => {});
  }
  let win = s.gui.locator(`.window.window-active[data-target="${target}"]:not(.hidden)`).last();
  if (!(await win.isVisible().catch(() => false))) {
    const existing = s.gui.locator(`.window[data-target="${target}"]`).last();
    if (await existing.count()) {
      const isHidden = await existing.evaluate((el) => el.classList.contains('hidden')).catch(() => false);
      if (isHidden) {
        const dock = s.gui.locator(`#taskbar-targets [data-target="${target}"]`).first();
        if (await dock.isVisible().catch(() => false)) await dock.click();
      } else {
        await existing.dispatchEvent('pointerdown').catch(() => {});
      }
    } else {
      const dock = s.gui.locator(`#taskbar-targets [data-target="${target}"]`).first();
      if (await dock.isVisible().catch(() => false)) {
        await dock.click();
      } else {
        if (!(await s.gui.locator('#launcher').isVisible().catch(() => false))) {
          await s.gui.locator('#launcher-toggle').click();
        }
        await s.gui.locator(`#launcher-grid [data-target="${target}"]`).first().click();
      }
    }
    await win.waitFor({ state: 'visible', timeout: 20000 });
  }
  const f = win.frameLocator('iframe');
  await f.locator('body').waitFor({ state: 'visible', timeout: 15000 });
  return f;
}

async function approveInbox(s, pattern, button = 'Approve', ms = 15000) {
  const f = await openApp(s, 'inbox');
  const end = Date.now() + ms;
  while (Date.now() < end) {
    await switchTo(f, '#refresh');
    const row = f.locator('#entry-rows .entry-row').filter({ hasText: pattern }).first();
    if (await row.isVisible().catch(() => false)) {
      await row.click();
      const action = f.locator('#entry-detail').getByRole('button', { name: button, exact: true });
      if (await action.isVisible().catch(() => false)) {
        await action.click();
        await pause(250);
        return true;
      }
    }
    await pause(350);
  }
  return false;
}

async function approveWalletOnce(s, timeoutMs = 6000) {
  const w = await openApp(s, 'wallet');
  await pause(250);
  const closeAct = w.locator('[data-wallet-close-activity], .wallet-activity-close').first();
  if (await closeAct.isVisible().catch(() => false)) {
    await closeAct.click().catch(() => {});
    await pause(150);
  }
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const cards = w.locator('article[data-wallet-request-id]:visible');
    const count = await cards.count().catch(() => 0);
    for (let i = 0; i < count; i++) {
      const card = cards.nth(i);
      const reqId = await card.getAttribute('data-wallet-request-id').catch(() => null);
      if (!reqId || s.approvedIds.has(reqId)) continue;
      const btn = card.locator('[data-wallet-request-managed-approve]:visible').first();
      if (!(await btn.isVisible().catch(() => false)) || (await btn.isDisabled().catch(() => false))) continue;
      const waitRes = s.page
        .waitForResponse(
          (r) =>
            decodeURIComponent(new URL(r.url()).pathname).includes(`/managed-approvals/${reqId}/approve`) &&
            r.request().method() === 'POST',
          { timeout: 60000 },
        )
        .catch(() => null);
      const [res] = await Promise.all([waitRes, btn.click()]);
      const ok = res && res.ok();
      const body = ok ? await res.json().catch(() => ({})) : {};
      if (ok && body.status !== 'error') {
        s.approvedIds.add(reqId);
        await pause(600);
        await closeWalletRail(s);
        return { approved: true, request_id: reqId };
      }
    }
    await pause(300);
  }
  await closeWalletRail(s);
  return { approved: false };
}

async function localApi(frame, apiPath, body) {
  return frame.locator('body').evaluate(
    async (_, { apiPath, body }) => {
      const token = new URLSearchParams(location.hash.slice(1)).get('home_token');
      const res = await fetch(apiPath, {
        method: body === undefined ? 'GET' : 'POST',
        headers: { 'Content-Type': 'application/json', 'x-elastos-home-token': token },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(18000),
      });
      if (!res.ok) throw new Error(`${apiPath} HTTP ${res.status}`);
      return res.json();
    },
    { apiPath, body },
  );
}

async function walletInfo(s) {
  const w = await openApp(s, 'wallet');
  try {
    await pause(500);
    const create = w.locator('[data-wallet-create-account]:visible').first();
    if ((await create.isVisible().catch(() => false)) && !(await w.locator('[data-wallet-account-detail]').count())) {
      await create.click();
      await w.locator('.wallet-flow-row').filter({ hasText: 'EVM' }).click();
      await w.locator('.wallet-flow-form input[name=label]').fill(`Compat ${s.role}`);
      await w.locator('.wallet-modal-actions .wallet-button:not(.wallet-button-secondary)').click();
      await pause(500);
    }
    const addrCard = w.locator('#wallet-account-card-address');
    if (!(await addrCard.isVisible().catch(() => false))) {
      await w.locator('[data-wallet-account-detail]').first().click().catch(() => {});
    }
    const address = await addrCard.getAttribute('data-wallet-copy-address', { timeout: 15000 });
    assert(address && /^0x[0-9a-fA-F]{40}$/.test(address), 'Wallet address unavailable');
    return { address };
  } finally {
    await closeWalletRail(s);
  }
}

async function formCustodyPool() {
  const roles = ['custody-a', 'custody-b', 'custody-c'];
  const people = {};
  const contacts = {};
  for (const role of roles) {
    const s = sessions.get(role);
    const f = await openApp(s, 'people');
    const own = s.page.frames().find((fr) => {
      try {
        return new URL(fr.url()).pathname === '/apps/people/';
      } catch {
        return false;
      }
    });
    assert(own, `People frame missing for ${role}`);
    people[role] = own;
    let summary = await localApi(f, '/api/apps/people/summary');
    if (!summary.profile_id) {
      if (!(await f.locator('#profile-name').isVisible().catch(() => false))) {
        await f.locator('[data-section=profile],[data-section-target=profile]').first().click();
      }
      await f.locator('#profile-name').fill(`Compat ${role}`);
      await f.locator('#profile-submit').click();
      const end = Date.now() + 20000;
      while (Date.now() < end) {
        await pause(400);
        summary = await localApi(f, '/api/apps/people/summary');
        if (/^did:key:/.test(summary.profile_id || '')) break;
      }
    }
    assert(
      /^did:key:/.test(summary.profile_id || ''),
      `Profile DID missing for ${role}: ${JSON.stringify(summary).slice(0, 240)}`,
    );
    contacts[role] = summary.profile_id;
  }

  for (const role of roles) {
    const f = await openApp(sessions.get(role), 'custody');
    await f.locator('[data-section-target=nodes]').click();
    await f.locator('[data-action=offer-switch]').waitFor({ state: 'visible' });
    const msgBtn = f.locator('[data-action=offer-messages]');
    if (await msgBtn.isVisible().catch(() => false)) {
      await msgBtn.click();
      await msgBtn.waitFor({ state: 'hidden', timeout: 18000 });
    }
    if (role !== 'custody-a') {
      await f.locator('#offer-run-by').fill(`Compat ${role}`);
      await f.locator('#offer-location').fill(`Local ${role}`);
      const toggle = f.locator('[data-action=offer-switch]');
      if ((await toggle.getAttribute('aria-checked')) !== 'true') await toggle.click();
      await f.locator('[data-action=offer-switch][aria-checked=true]').waitFor({ state: 'visible', timeout: 20000 });
    }
  }

  for (const role of roles.slice(1)) {
    const a = await openApp(sessions.get('custody-a'), 'people');
    const reply = await localApi(a, '/api/apps/people/contacts/request', { profile_id: contacts[role] });
    assert(['requested', 'already_requested', 'already_contact'].includes(reply.status));
    if (reply.status === 'already_contact') continue;
    const b = await openApp(sessions.get(role), 'inbox');
    const end = Date.now() + 65000;
    let accepted = false;
    while (!accepted && Date.now() < end) {
      await localApi(people['custody-a'], '/api/apps/people/discovery/refresh', {});
      await localApi(people[role], '/api/apps/people/discovery/refresh', {});
      const data = await localApi(b, '/api/apps/inbox/summary');
      const find = (x) => {
        if (!x || typeof x !== 'object') return null;
        if (typeof x.action_id === 'string' && x.action_id.startsWith('contact-accept-request:')) return x.action_id;
        return Object.values(x).map(find).find(Boolean);
      };
      const id = find(data);
      if (id) {
        await localApi(b, '/api/apps/inbox/actions', { action_id: id });
        accepted = true;
      } else {
        await pause(650);
      }
    }
    assert(accepted, `Contact acceptance timed out for ${role}`);
  }

  const pending = new Set(roles.slice(1));
  const deadline = Date.now() + 70000;
  while (pending.size && Date.now() < deadline) {
    for (const role of roles) await localApi(people[role], '/api/apps/people/discovery/refresh', {});
    const own = await localApi(people['custody-a'], '/api/apps/people/summary');
    const list = own.people?.contacts || [];
    for (const role of [...pending]) {
      if (list.some((r) => r.relationship === 'connected' && r.display_name?.toLowerCase() === `compat ${role}`)) {
        pending.delete(role);
      }
    }
    if (pending.size) await pause(800);
  }
  assert(!pending.size, `Missing accepted contacts: ${[...pending].join(', ')}`);

  const owner = sessions.get('custody-a');
  const f = await openApp(owner, 'custody');
  await f.locator('[data-section-target=pools]').click();
  if (await f.locator('[data-action=create-key]').isVisible().catch(() => false)) {
    await f.locator('[data-action=create-key]').click({ timeout: 20000 });
  }
  await f.locator('[data-action=go][data-step=nodes]:enabled').first().waitFor({ state: 'visible', timeout: 20000 });
  await f.locator('[data-action=go][data-step=nodes]:enabled').first().click({ timeout: 20000 });

  // Slot 0: local owner node
  const slot0 = f.locator('.cp-slot[data-state=drop][data-slot="0"]');
  await slot0.locator('[data-action=include-open]').click().catch(() => {});
  await f.locator('#run-by-0').fill('Compat-0');
  await f.locator('#location-0').fill('Local node 0');
  await f.locator('[data-action=include-confirm][data-slot="0"]').click();
  await f.locator('.cp-slot').nth(0).filter({ hasText: /Local route: only one slot/ }).waitFor({ state: 'visible', timeout: 20000 });

  // Slots 1 and 2: consenting remote members
  for (const [idx, role] of [[1, 'custody-b'], [2, 'custody-c']]) {
    await f.locator(`[data-action=find-open][data-slot="${idx}"]`).click();
    const row = f.locator('.cp-row').filter({ hasText: `Compat ${role}` }).getByRole('button', { name: 'Ask to be a node' });
    await row.click({ timeout: 22000 });
    assert(
      await approveInbox(sessions.get(role), /asks this Home to hold custody|custody request/i, 'Approve', 32000),
      `Remote custody approval missing on ${role}`,
    );
    const slot = f.locator('.cp-slot').nth(idx);
    const use = slot.locator('[data-action=use-approval]');
    if (await use.isVisible().catch(() => false)) await use.click();
    await slot.filter({ hasText: /Approved|Compat custody|Local custody/i }).waitFor({ state: 'visible', timeout: 45000 });
    await pause(500);
  }

  await f.locator('[data-action=go][data-step=review]:enabled').first().click({ timeout: 20000 });
  await f.locator('[data-action=sign]:enabled').click({ timeout: 20000 });
  await f.locator('[data-action=open-pool]').click({ timeout: 45000 });
  const notify = f.locator('[data-action=notify-members]');
  if ((await notify.isVisible().catch(() => false)) && (await notify.isEnabled().catch(() => false))) {
    await notify.click();
  }
  const poolAddress = await f.locator('[data-purpose="custody.pool_address"]').getAttribute('data-value', { timeout: 20000 });
  assert(poolAddress && poolAddress.startsWith('elastos-pool:'), `Unexpected pool address: ${poolAddress}`);
  return { pool_address: poolAddress };
}

async function creatorPublish(s, a) {
  let f = await openApp(s, 'creator');
  await switchTo(f, '#recovery-bundle-dismiss');
  const gateDeadline = Date.now() + 90000;
  let agreed = false;
  while (Date.now() < gateDeadline) {
    if (await f.locator('#creator-shell:not(.gated)').isVisible().catch(() => false)) break;
    const openInbox = f.locator('#public-ipfs-gate-actions').getByRole('button', { name: 'Open Inbox' });
    if (!agreed && (await openInbox.isVisible().catch(() => false))) {
      await openInbox.click();
      agreed = await approveInbox(s, /Share your listing details publicly|Share minted assets.{0,6} metadata|public metadata|public IPFS/i, /^(?:Turn on sharing|Agree)$/, 12000);
      f = await openApp(s, 'creator');
      continue;
    }
    await pause(500);
  }
  const poolBtn = f.locator('#pool-connect-button');
  if (await poolBtn.isVisible().catch(() => false)) {
    await Promise.all([
      s.page.waitForResponse((r) => new URL(r.url()).pathname === '/api/protected-content/default-pool/connect', { timeout: 30000 }).catch(() => null),
      poolBtn.click(),
    ]);
  }
  if (await f.locator('#reset-button').isVisible().catch(() => false)) await f.locator('#reset-button').click();
  await f.locator('[data-step-target="step-choose"]').click().catch(() => {});
  await f.locator('#file-input').setInputFiles(a.file);
  await f.locator('#channel').selectOption('__manual__');
  await f.locator('#channel-manual-input').fill(a.channel);
  await f.locator(`#method-grid .method[data-method="${a.accessMethod || 'buy_once'}"]`).click();
  if (await f.locator('#price-input').isVisible().catch(() => false)) {
    await f.locator('#price-input').fill(String(a.price));
  }
  if (a.currency && (await f.locator('#currency').isVisible().catch(() => false))) {
    const sym = String(a.currency).toUpperCase();
    const end = Date.now() + 20000;
    let optVal = null;
    while (!optVal && Date.now() < end) {
      const opts = await f.locator('#currency option').evaluateAll((els) =>
        els.map((o) => ({ value: o.value, text: (o.textContent || '').trim() })),
      );
      const hit = opts.find((o) => o.value.toUpperCase() === sym || o.text.toUpperCase().startsWith(sym));
      if (hit?.value) optVal = hit.value;
      else await pause(300);
    }
    assert(optVal, `Currency ${sym} unavailable`);
    await f.locator('#currency').selectOption(optVal);
  }
  await f.locator('#copies-input').fill(String(a.copies ?? '2'));
  if (a.disablePreview && (await f.locator('#preview-enabled').isChecked().catch(() => false))) {
    await f.locator('#preview-enabled').uncheck();
  }
  if (await f.locator('#btn-to-step-2').isVisible().catch(() => false)) {
    await f.locator('#btn-to-step-2').click();
    await f.locator('#step-describe.active').waitFor({ state: 'visible', timeout: 10000 });
  }
  await f.locator('#title').fill(a.title);
  await f.locator('#desc').fill(a.description || 'RC5/RC4 compatibility test video');
  if (await f.locator('#category').isVisible().catch(() => false)) {
    await f.locator('#category').selectOption('video');
  }
  if (await f.locator('#btn-to-step-3').isVisible().catch(() => false)) {
    await f.locator('#btn-to-step-3').click();
    await f.locator('#step-publish.active').waitFor({ state: 'visible', timeout: 10000 });
  }
  const attest = f.locator('#legal-attest');
  if ((await attest.isVisible().catch(() => false)) && !(await attest.isChecked().catch(() => false))) {
    await attest.check();
  }

  let minted = null;
  const onPub = async (res) => {
    try {
      if (new URL(res.url()).pathname === '/api/provider/object/publish' && res.request().method() === 'POST') {
        const body = await res.json().catch(() => null);
        if (body && body.status !== 'error') minted = body.data ?? body;
      }
    } catch {}
  };
  s.page.on('response', onPub);
  try {
    await f.locator('#submit-button:enabled').click();
    const deadline = Date.now() + 240000;
    let approvedInbox = false;
    while (Date.now() < deadline) {
      f = await openApp(s, 'creator');
      if (await f.locator('#success-title').isVisible().catch(() => false)) {
        const txt = (await f.locator('#mint-id-text').textContent().catch(() => '')) || '';
        const m = txt.match(/Listing\s+([0-9a-f]{64})/i)?.[1];
        if (m) {
          const slink = (await f.locator('#share-link-text').innerText().catch(() => '')).trim();
          minted = { ...(minted || {}), mint_id: m, listing_uri: slink || minted?.listing_uri || '' };
          break;
        }
      }
      if (minted?.mint_id) break;
      const errText = await f.locator('#status-text.err').textContent().catch(() => '');
      if (errText && /refused|failed/i.test(errText)) throw new Error(`Publish error: ${errText.slice(0, 180)}`);
      if (!approvedInbox) {
        approvedInbox = await approveInbox(s, /Create protected-content creator listing|mint|protect and list/i, 'Approve', 2500);
        if (approvedInbox) continue;
      }
      const w = await approveWalletOnce(s, 2500);
      if (w.approved) continue;
      await pause(600);
    }
    assert(minted?.mint_id, `Publish did not complete for ${a.title}`);
    return minted;
  } finally {
    s.page.off('response', onPub);
  }
}

async function buyListing(s, a) {
  const f = await openApp(s, 'marketplace');
  await f.locator('[data-destination="media"]').first().click({ timeout: 20000 });
  await f.locator('[data-media-tab="explore"]').first().click({ timeout: 20000 });
  const input = f.locator('#import-listing-uri');
  const toggle = f.locator('#import-listing-toggle');
  await Promise.race([
    input.waitFor({ state: 'visible', timeout: 15000 }),
    toggle.waitFor({ state: 'visible', timeout: 15000 }),
  ]);
  if (!(await input.isVisible().catch(() => false))) {
    await toggle.click();
    await input.waitFor({ state: 'visible', timeout: 10000 });
  }
  await input.fill(a.link);
  await f.locator('#import-listing-submit').click();

  const modal = f.locator('#detail-modal.active');
  const card = f.locator(`article[data-mint="${a.mint}"], article`).filter({ hasText: a.title }).first();
  await Promise.race([
    modal.waitFor({ state: 'visible', timeout: 45000 }),
    card.waitFor({ state: 'visible', timeout: 45000 }),
  ]);

  const connectPoolBtn = modal.locator('[data-action="connect-default-pool"]:visible').first();
  if (await connectPoolBtn.isVisible().catch(() => false)) {
    const [poolRes] = await Promise.all([
      s.page.waitForResponse((r) => new URL(r.url()).pathname === '/api/protected-content/default-pool/connect', { timeout: 30000 }),
      connectPoolBtn.click(),
    ]);
    assert(poolRes.ok(), `Connect default hosting pool returned ${poolRes.status()}`);
    await Promise.race([
      modal.locator('button[data-action="buy-offer"]:visible, button[data-action="confirm-buy"]:visible').first().waitFor({ state: 'visible', timeout: 25000 }),
      card.waitFor({ state: 'visible', timeout: 25000 }),
    ]);
  }

  let complete = null;
  const onRes = async (res) => {
    try {
      const p = new URL(res.url()).pathname;
      if (['/api/provider/object/buy_offer', '/api/provider/object/buy', '/api/provider/object/download_owned_copy'].includes(p)) {
        const body = await res.json().catch(() => null);
        const d = body?.data ?? body;
        if (d && (d.adoption === 'adopted' || d.schema === 'elastos.marketplace.buy-offer-complete/v1' || d.availability?.status === 'buyer_owned' || d.complete === true)) {
          complete = d;
        }
      }
    } catch {}
  };
  s.page.on('response', onRes);
  try {
    if (!(await modal.isVisible().catch(() => false))) {
      const trigger = card.locator('button[data-action="buy-listing"]:visible, button[data-action="view-offers"]:visible, button[data-action="buy-media"]:visible, button[data-action="view-listing"]:visible').first();
      await trigger.waitFor({ state: 'visible', timeout: 30000 });
      await trigger.click();
      await modal.waitFor({ state: 'visible', timeout: 45000 });
    }
    const buyBtn = modal.locator('button[data-action="buy-offer"]:visible, button[data-action="confirm-buy"]:visible').first();
    await buyBtn.waitFor({ state: 'visible', timeout: 25000 });
    await buyBtn.click();

    const deadline = Date.now() + 180000;
    const approvals = [];
    while (Date.now() < deadline && !complete) {
      const openVisible = await f.locator(`article[data-mint="${a.mint}"] button[data-action="open-media"]:visible, article[data-mint="${a.mint}"] button[data-action="open-market-item"]:visible, #detail-modal.active button[data-action="open-media"]:visible, #detail-modal.active button[data-action="open-market-item"]:visible`).first().isVisible().catch(() => false);
      if (openVisible) {
        complete = { adoption: 'adopted', ui_open_visible: true };
        break;
      }
      const w = await approveWalletOnce(s, 3000);
      if (w.approved) {
        approvals.push(w.request_id);
        continue;
      }
      await pause(600);
    }
    assert(complete, `Purchase did not complete for ${a.title}`);
    return { purchased: true, adoption: complete.adoption || 'adopted', wallet_approvals_count: approvals.length };
  } finally {
    s.page.off('response', onRes);
    await closeWalletRail(s);
    await switchTo(f, '#detail-modal [data-action="close-detail"]');
  }
}

async function verifyPlayback(s, a) {
  assert.match(a.mint, /^[0-9a-f]{64}$/, 'Expected a valid purchase mint for playback');
  const existingWin = s.gui.locator('.window[data-target="elacity-player"]').last();
  if (await existingWin.isVisible().catch(() => false)) {
    const closeBtn = existingWin.locator('.window-control-close, [aria-label*="Close" i]').first();
    if (await closeBtn.isVisible().catch(() => false)) await closeBtn.click().catch(() => {});
    await pause(300);
  }
  const lib = await openApp(s, 'library');
  await lib.locator('.place[data-root-id="videos"]').click({ timeout: 20000 });
  const titlePattern = new RegExp(
    a.title.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\s+/g, '[\\s_-]+'),
    'i',
  );
  const item = lib.locator(`.item, [data-mint="${a.mint}"]`).filter({ hasText: titlePattern }).first();
  let found = false;
  const searchEnd = Date.now() + 30000;
  while (Date.now() < searchEnd && !found) {
    for (const sel of ['.place[data-root-id="videos"]', '.place[data-root-id="library"]', '[data-category="video"]']) {
      await switchTo(lib, sel);
      await switchTo(lib, '#refresh-button');
      if (await item.waitFor({ state: 'visible', timeout: 3000 }).then(() => true).catch(() => false)) {
        found = true;
        break;
      }
    }
    if (!found) await pause(400);
  }
  assert(found, `Item "${a.title}" not found in buyer Library`);
  const openBtn = item.locator('[data-action="open"], button:has-text("Open")').first();
  if (await openBtn.isVisible().catch(() => false)) await openBtn.click();
  else await item.dblclick({ timeout: 30000 });

  const playerWin = s.gui.locator('.window[data-target="elacity-player"]').last();
  await playerWin.waitFor({ state: 'visible', timeout: 35000 });
  let playerFrame = null;
  const frameDeadline = Date.now() + 35000;
  while (Date.now() < frameDeadline && !playerFrame) {
    for (const fr of s.page.frames().slice().reverse()) {
      try {
        const u = new URL(fr.url());
        if (
          (u.origin === s.base || u.origin === s.base.replace('localhost', '127.0.0.1')) &&
          u.pathname === '/apps/elacity-player/' &&
          u.searchParams.get('mint_id') === a.mint
        ) {
          playerFrame = fr;
          break;
        }
      } catch {}
    }
    if (!playerFrame) await pause(200);
  }
  const player = playerFrame || playerWin.frameLocator('iframe');
  await player.locator('video').waitFor({ state: 'attached', timeout: 20000 });

  const end = Date.now() + 90000;
  let previous = null;
  let lastSample = null;
  let lastStatus = '';
  while (Date.now() < end) {
    const m = await player.locator('video').first().evaluate((v, expectedMint) => {
      const q = v.getVideoPlaybackQuality ? v.getVideoPlaybackQuality() : {};
      return {
        mint_matches: new URLSearchParams(location.search).get('mint_id') === expectedMint,
        playing: !v.paused && !v.ended,
        paused: Boolean(v.paused),
        ended: Boolean(v.ended),
        decoded_frames: Math.max(0, Number(q.totalVideoFrames || 0) - Number(q.droppedVideoFrames || 0)),
        current_time: Number(v.currentTime || 0),
        audio_decoded_bytes: Number(v.webkitAudioDecodedByteCount || 0),
        ready_state: Number(v.readyState || 0),
      };
    }, a.mint);
    lastSample = m;
    // A Library title can match another purchase. Check the launch identity
    // before handling any approval and again on each playback sample.
    assert(m.mint_matches, 'Player opened a different mint than the requested purchase');
    if (m.decoded_frames > 0 && m.playing) {
      if (
        previous?.playing &&
        m.current_time > 0.3 &&
        m.current_time > previous.current_time &&
        m.decoded_frames > previous.decoded_frames
      ) {
        return {
          mint_matches: m.mint_matches,
          playing: m.playing,
          decoded_frames: m.decoded_frames,
          current_time: m.current_time,
          audio_decoded_bytes: m.audio_decoded_bytes,
          ready_state: m.ready_state,
        };
      }
      previous = m;
      await pause(150);
      continue;
    }
    previous = null;
    lastStatus = await player.locator('#player-status').innerText().catch(() => '');
    const lastOverlay = await player.locator('#player-overlay-text').innerText().catch(() => '');
    if (/tap play to start/i.test(lastStatus) || (m.decoded_frames > 0 && m.paused && !m.ended)) {
      await player.locator('#player-video[controls]').click().catch(() => {});
      await pause(200);
      continue;
    }
    if (m.ended) {
      await playerWin.dispatchEvent('pointerdown').catch(() => {});
      const replayBtn = player.locator('button.player-action').filter({ hasText: /replay/i }).first();
      if (await replayBtn.isVisible().catch(() => false)) {
        await replayBtn.click().catch(() => {});
        await pause(200);
        continue;
      }
    }
    if (m.ready_state === 0 && /approve|wallet|inbox/i.test(`${lastStatus} ${lastOverlay}`)) {
      const w = await approveWalletOnce(s, 1500);
      if (w.approved) {
        await pause(150);
        continue;
      }
      await approveInbox(s, /open|play|key release|protected/i, 'Approve', 1500).catch(() => false);
      await playerWin.dispatchEvent('pointerdown').catch(() => {});
      await pause(200);
      continue;
    }
    await pause(150);
  }
  const overlayText = await player.locator('#player-overlay-text').innerText().catch(() => '');
  assert.fail(
    `Playback frames and time did not advance for ${a.title}: sample=${JSON.stringify(lastSample)} status=${JSON.stringify(lastStatus)} overlay=${JSON.stringify(overlayText)}`,
  );
}

const handlers = {
  register: (a) => register(a.role, a.base, a.credentials || null),
  exportWebAuthn: (a) => exportWebAuthn(a.roles || null),
  closeSession: (a) => closeSession(a.role),
  walletInfo: (a) => walletInfo(sessions.get(a.role)),
  formCustodyPool: () => formCustodyPool(),
  creatorPublish: (a) => creatorPublish(sessions.get(a.role), a),
  buyListing: (a) => buyListing(sessions.get(a.role), a),
  verifyPlayback: (a) => verifyPlayback(sessions.get(a.role), a),
  close: async () => {
    for (const s of sessions.values()) await s.ctx.close().catch(() => {});
    await browser.close().catch(() => {});
    return { closed: true };
  },
};

for await (const line of readline.createInterface({ input: process.stdin, crlfDelay: Infinity })) {
  if (!line.trim()) continue;
  const req = JSON.parse(line);
  try {
    const result = await handlers[req.op](req);
    process.stdout.write(JSON.stringify({ ok: true, result }) + '\n');
  } catch (err) {
    process.stdout.write(JSON.stringify({ ok: false, error: err?.stack || String(err) }) + '\n');
  }
  if (req.op === 'close') break;
}
