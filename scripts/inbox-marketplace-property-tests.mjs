#!/usr/bin/env node
/**
 * Deterministic stateful property-based tests (zero external dependencies).
 *
 * Permanent PR gate (wired into scripts/test-source-gate.sh product_ui) covering:
 *   1. Exhaustive 64-subset Inbox / Control Centre / Home toolbar badge parity
 *   2. 200-seed Inbox & Control Centre pending-count/section state machine
 *   3. 200-seed Marketplace Explore pagination, within-page dedupe, faults & stale replies
 *   4. 180-seed Marketplace checkout controller (double-submit guard, delayed replies,
 *      account/price switches, and mismatched item/asset completion receipt hold)
 *   5. Player & Reader open_progress managed + external wallet instructions
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const REPO_ROOT = process.cwd();

function makeRng(seed) {
  let x = seed >>> 0;
  return () => {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    return (x >>> 0) / 0x100000000;
  };
}

function pick(rng, list) {
  return list[Math.floor(rng() * list.length)];
}

function extractFunction(filePath, name) {
  const source = readFileSync(filePath, "utf8");
  const match = source.match(new RegExp(`^( *)function ${name}\\(`, "m"));
  assert.ok(match, `Could not find function ${name} in ${filePath}`);
  const [head, indent] = match;
  const start = source.indexOf(head);
  const end = source.indexOf(`\n${indent}}`, start);
  assert.ok(start >= 0 && end >= 0, `Could not parse bounds for ${name}`);
  return new Function(
    "state",
    "summary",
    `${source.slice(start, end + 2 + indent.length)}; return ${name}(summary);`,
  );
}

function extractExportedFunction(filePath, name) {
  const source = readFileSync(filePath, "utf8");
  const match = source.match(new RegExp(`^( *)(?:export )?function ${name}\\(`, "m"));
  assert.ok(match, `Could not find function ${name} in ${filePath}`);
  const [head, indent] = match;
  const start = source.indexOf(head);
  const end = source.indexOf(`\n${indent}}`, start);
  assert.ok(start >= 0 && end >= 0, `Could not parse bounds for ${name}`);
  return source.slice(start, end + 2 + indent.length).replace("export function", "function");
}

const inboxPending = extractFunction(`${REPO_ROOT}/capsules/inbox/browser/inbox.js`, "pendingRequestEntries");
const centrePending = extractFunction(
  `${REPO_ROOT}/capsules/home-gui/browser/shell-control-centre.js`,
  "pendingApprovalEntries",
);
const renderToolbarBadge = new Function(
  "summary",
  `
  const targetById = () => true;
  const toolbarInboxButton = { hidden: false, disabled: false, title: "", setAttribute() {} };
  const toolbarInboxCount = { hidden: true, textContent: "" };
  const formatBadgeCount = (n) => (n ? String(n) : "");
  ${extractExportedFunction(`${REPO_ROOT}/capsules/home-gui/browser/shell-surface.js`, "renderInboxBadge")}
  renderInboxBadge(summary);
  return toolbarInboxButton.title;
`,
);

function testExhaustiveInboxTripleSurfaceParity() {
  const fixtures = [
    ["home_update_available", null, false],
    ["service_access_grant", "permission", true],
    ["browser_internet_decision", "history", true],
    ["service_access_request", "pending", false],
    ["wallet_approval_request", "pending", false],
    ["contact_request", "pending", false],
  ];
  for (let mask = 0; mask < 2 ** fixtures.length; mask += 1) {
    const selected = fixtures.filter((_, i) => mask & (1 << i));
    const entries = selected.map(([kind, section, read], i) => ({
      kind,
      read,
      id: String(i),
      severity: section === "pending" ? "attention" : "info",
      approval_section: section,
      action_ref: section ? { action_id: `${kind}:1` } : null,
    }));
    const want = selected.filter(([, section]) => section === "pending").length;
    const summary = {
      notifications: {
        entries,
        attention_count: want,
        unread_count: entries.filter((e) => !e.read).length,
        pending_count: want,
      },
    };
    const label = renderToolbarBadge(summary);
    const claimed = Number(label.match(/(\d+) pending/i)?.[1] || 0);
    assert.equal(inboxPending({ entries }, {}).length, want, `mask=${mask} Inbox mismatch`);
    assert.equal(centrePending({}, summary).length, want, `mask=${mask} Control Centre mismatch`);
    assert.equal(claimed, want, `mask=${mask} Home toolbar mismatch (${label})`);
  }

  // Minimized regression cases for custody/metadata actionability vs permissions.
  for (const pendingKind of ["custody_node_taken", "custody_node_incomplete", "public_metadata_stopping"]) {
    const entries = [{ id: pendingKind, kind: pendingKind, severity: "attention", read: false }];
    assert.equal(inboxPending({ entries }, {}).length, 1, `Inbox must keep ${pendingKind} pending`);
    assert.equal(centrePending({}, { notifications: { entries } }).length, 1, `Control Centre must keep ${pendingKind} pending`);
  }
  for (const permKind of ["public_metadata_off", "public_metadata_sharing", "public_metadata_paused", "public_metadata_unreadable"]) {
    // A permission with an action is still a permission without section hints.
    const entries = [{ id: permKind, kind: permKind, severity: "attention", read: false,
      action_ref: { action_id: permKind === "public_metadata_off" ? "public-metadata-enable" : "public-metadata-stop" } }];
    assert.equal(inboxPending({ entries }, {}).length, 0, `Inbox must not count ${permKind} pending`);
    assert.equal(centrePending({}, { notifications: { entries } }).length, 0, `Control Centre must not count ${permKind} pending`);
  }
  // Minimized counterexample: unread informational update notice with pending_count = 0.
  assert.equal(
    renderToolbarBadge({
      notifications: {
        entries: [{ id: "u1", kind: "home_update_available", read: false, severity: "info", approval_section: null }],
        attention_count: 0,
        unread_count: 1,
        pending_count: 0,
      },
    }),
    "Inbox",
  );
  console.log("PASS exhaustive 64-subset Inbox/Control-Centre/Home-toolbar parity");
}

async function testInboxControlCentreProperty() {
  let steps = 0;
  for (let seed = 1; seed <= 200; seed += 1) {
    const rng = makeRng(0x5a170000 + seed);
    let nextId = 1;
    const rows = new Map();
    const expectedPending = new Set();
    const expectedPermissions = new Set();
    const expectedHistory = new Set();

    const assertInvariants = () => {
      const entries = [...rows.values()];
      const inboxIds = inboxPending({ entries }, {}).map((e) => e.id).sort();
      const centreIds = centrePending({}, { notifications: { entries } }).map((e) => e.id).sort();
      const expected = [...expectedPending].sort();
      assert.deepEqual(inboxIds, expected, `seed=${seed} step=${steps} Inbox mismatch`);
      assert.deepEqual(centreIds, expected, `seed=${seed} step=${steps} Control Centre mismatch`);
      for (const id of expectedPermissions) {
        assert.ok(!expectedPending.has(id), `permission leaked into pending: ${id}`);
      }
      for (const id of expectedHistory) {
        assert.ok(!expectedPending.has(id), `history leaked into pending: ${id}`);
        assert.ok(!expectedPermissions.has(id), `history leaked into permissions: ${id}`);
      }
    };

    for (let step = 0; step < 30; step += 1) {
      steps += 1;
      const op = pick(rng, [
        "req_service",
        "req_wallet",
        "approve_service",
        "deny_service",
        "revoke_service",
        "approve_wallet",
        "decline_wallet",
        "expire_wallet",
        "home_update",
        "reload",
      ]);

      if (op === "req_service") {
        const key = String(nextId++);
        const id = `service-access-request:${key}`;
        rows.set(key, {
          id,
          kind: "service_access_request",
          action_ref: { app: "inbox", action_id: `service-approve-request:${key}` },
          read: false,
          severity: "attention",
        });
        expectedPending.add(id);
      } else if (op === "req_wallet") {
        const key = String(nextId++);
        const id = `wallet-approval-request:${key}`;
        rows.set(key, {
          id,
          kind: "wallet_approval_request",
          action_ref: { app: "wallet", action_id: `wallet-approve-request:${key}` },
          read: false,
          severity: "attention",
          approval_section: "pending",
          decision_status: "pending",
        });
        expectedPending.add(id);
      } else if (op === "approve_service") {
        const keys = [...rows.keys()].filter((k) => rows.get(k).kind === "service_access_request");
        if (keys.length) {
          const key = pick(rng, keys);
          expectedPending.delete(`service-access-request:${key}`);
          const id = `service-access-grant:${key}`;
          rows.set(key, {
            id,
            kind: "service_access_grant",
            read: true,
            severity: "info",
            action_ref: { app: "inbox", action_id: `service-deny-request:${key}` },
          });
          expectedPermissions.add(id);
        }
      } else if (op === "deny_service") {
        const keys = [...rows.keys()].filter((k) => rows.get(k).kind === "service_access_request");
        if (keys.length) {
          const key = pick(rng, keys);
          expectedPending.delete(`service-access-request:${key}`);
          const id = `service-access-history:${key}`;
          rows.set(key, {
            id,
            kind: "service_access_history",
            read: true,
            severity: "info",
            approval_section: "history",
            decision_status: "declined",
            action_ref: null,
          });
          expectedHistory.add(id);
        }
      } else if (op === "revoke_service") {
        const keys = [...rows.keys()].filter((k) => rows.get(k).kind === "service_access_grant");
        if (keys.length) {
          const key = pick(rng, keys);
          expectedPermissions.delete(`service-access-grant:${key}`);
          const id = `service-access-history:${key}`;
          rows.set(key, {
            id,
            kind: "service_access_history",
            read: true,
            severity: "info",
            approval_section: "history",
            decision_status: "revoked",
            action_ref: null,
          });
          expectedHistory.add(id);
        }
      } else if (op === "approve_wallet" || op === "decline_wallet" || op === "expire_wallet") {
        const keys = [...rows.keys()].filter((k) => rows.get(k).kind === "wallet_approval_request");
        if (keys.length) {
          const key = pick(rng, keys);
          expectedPending.delete(`wallet-approval-request:${key}`);
          const status = op === "approve_wallet" ? "approved" : op === "decline_wallet" ? "declined" : "expired";
          const id = `wallet-approval-history:${key}`;
          rows.set(key, {
            id,
            kind: "wallet_approval_history",
            read: true,
            severity: "info",
            approval_section: "history",
            decision_status: status,
            action_ref: null,
          });
          expectedHistory.add(id);
        }
      } else if (op === "home_update") {
        const key = `update-${nextId++}`;
        rows.set(key, {
          id: `home-update:${key}`,
          kind: "home_update_available",
          read: false,
          severity: "info",
          action_ref: null,
        });
      } else if (op === "reload") {
        for (const [key, value] of rows.entries()) {
          rows.set(key, JSON.parse(JSON.stringify(value)));
        }
      }
      assertInvariants();
    }
  }
  console.log(`PASS inbox/control-centre property machine (${steps} steps across 200 seeds)`);
}

async function testMarketplaceShelfProperty() {
  const url = pathToFileURL(`${REPO_ROOT}/capsules/marketplace/browser/src/explore-market-order.test.mjs`);
  const src = readFileSync(url, "utf8")
    .split("\ntest(")[0]
    .replaceAll("import.meta.url", JSON.stringify(url.href))
    .replace(/from "(\.\/[^"]+)"/g, (_, s) => `from ${JSON.stringify(new URL(s, url).href)}`);
  const { explorePage, LEDGER, CHAIN } = await import(
    `data:text/javascript;base64,${Buffer.from(`${src}\nexport { explorePage, LEDGER, CHAIN }`).toString("base64")}`
  );
  const wire = (n) => {
    const id = `0x${n.toString(16)}`;
    return {
      ledger: LEDGER,
      tokenId: id,
      displayName: `Episode ${n}`,
      cardAction: "buy",
      item: { chain_namespace: CHAIN, network: "base", ledger: LEDGER, token_id: id },
    };
  };

  let steps = 0;
  for (let seed = 1; seed <= 200; seed += 1) {
    const rng = makeRng(0xca7a1000 + seed);
    let response;
    const state = {
      exploreSort: "newest",
      exploreGroup: seed % 2 === 0 ? "" : "videos",
      mediaTab: "explore",
      mediaListings: [],
      catalog: [],
      catalogNextOffset: null,
      catalogReady: false,
      fetch: async () => response,
    };
    const page = explorePage(state);
    let expected = [];
    let offset = null;
    let actual = { items: [], ready: false, cursor: null };

    const randomPage = () => {
      const len = 1 + Math.floor(rng() * 5);
      const out = [];
      for (let i = 0; i < len; i += 1) out.push(Math.floor(rng() * 5));
      return out;
    };

    for (let step = 0; step < 25; step += 1) {
      steps += 1;
      const op = pick(rng, ["refresh", "append", "fail", "stale"]);
      const items = randomPage();
      if (op === "refresh") {
        expected = [...new Set(items)];
        offset = items.length;
        response = {
          ok: true,
          json: async () => ({ items: items.map(wire), nextOffset: offset, total: 1000 }),
        };
        await page.readCatalogOnce(() => true, { append: false });
      } else if (op === "append" && offset !== null) {
        const seen = new Set(expected);
        for (const item of items) {
          if (!seen.has(item)) {
            seen.add(item);
            expected.push(item);
          }
        }
        offset += items.length;
        response = {
          ok: true,
          json: async () => ({ items: items.map(wire), nextOffset: offset, total: 1000 }),
        };
        await page.readCatalogOnce(() => true, { append: true });
      } else if (op === "fail" && offset !== null) {
        response = { ok: false, json: async () => ({ items: [] }) };
        await page.readCatalogOnce(() => true, { append: true });
      } else {
        response = {
          ok: rng() > 0.5,
          json: async () => ({ items: items.map(wire), nextOffset: 999, total: 1000 }),
        };
        await page.readCatalogOnce(() => false, { append: rng() > 0.5 });
      }
      actual = {
        items: page.exploreSourceItems().map((x) => Number(BigInt(x.tokenId))),
        ready: state.catalogReady,
        cursor: state.catalogNextOffset,
      };
      assert.deepEqual(
        actual,
        { items: expected, ready: offset !== null, cursor: offset },
        `seed=${seed} step=${steps} op=${op} shelf mismatch`,
      );
    }
  }
  console.log(`PASS marketplace shelf property machine (${steps} steps across 200 seeds)`);
}

async function testMarketplaceCheckoutControllerProperty() {
  const page = readFileSync(`${REPO_ROOT}/capsules/marketplace/browser/marketplace.js`, "utf8");
  const marketUrl = pathToFileURL(`${REPO_ROOT}/capsules/marketplace/browser/src/market-listing.js`);
  const cardsUrl = pathToFileURL(`${REPO_ROOT}/capsules/marketplace/browser/src/card-overrides.js`);
  const market = await import(marketUrl.href);
  const cards = await import(cardsUrl.href);

  function extractMethod(name) {
    const start = page.match(new RegExp(`^  (?:async )?function ${name}\\(`, "m"))?.index;
    assert.notEqual(start, undefined, `Missing ${name} in marketplace.js`);
    const end = page.indexOf("\n  }", start);
    assert.ok(end > start, `Unclosed ${name} in marketplace.js`);
    return page.slice(start, end + 4);
  }

  const fnNames = [
    "purchaseSubject",
    "offerPurchaseKey",
    "offerItemPurchaseInProgress",
    "buyOfferRequestBody",
    "applyTermsChanged",
    "buyOffer",
    "openOfferSheet",
    "captureDetailReturnTarget",
    "offerSheetShowingItem",
    "buyStateNote",
  ];
  const fnSource = fnNames.map(extractMethod).join("\n");
  const addr = (i) => `0x${String(i).repeat(40)}`;
  const asset = "elastos://QmcHh9eQuLiisfxZo4m4TxaVTSYzs4AF4LaVcmkd2o2Y76";
  const noop = () => {};

  function createHarness() {
    let seq = 0;
    let clock = 0;
    let shown;
    let lastToast = null;
    const calls = [];
    const wakes = [];
    const faults = [];
    const overrides = cards.createCardOverrides();
    const pending = new Map();
    const recorded = new Map();
    const statusChecks = [];
    const env = {
      ...market,
      ...cards,
      knownAccessSubjects: new Map(),
      pendingOfferBuys: pending,
      recordedOfferAttempts: recorded,
      catalogQuoteInvalidated: new Set(),
      catalogRowFor: () => null,
      checkHeldOfferStatus: async (listing) => {
        statusChecks.push(listing.item);
      },
      state: { defaultPoolStatus: "ready", catalog: [] },
      catalogLedgerKey: (item) => `${item.ledger}|${item.tokenId}`,
      els: { detailContent: { querySelector: () => null }, detailModal: { classList: { add: noop, contains: () => true } } },
      document: { activeElement: null },
      setCardOverride: (item, value) => overrides.set(item, value),
      newActionId: () => ++seq,
      showToast: (text) => { lastToast = text; },
      render: noop,
      renderOfferSheetContent: noop,
      setListingPage: noop,
      renderOfferSheetIfShowing: noop,
      closeDetail: noop,
      loadMediaData: noop,
      loadCatalogItems: noop,
      MARKET_UNREACHABLE_COPY: "Unavailable",
      OFFER_IN_PROGRESS_COPY: "Pending",
      window: { setTimeout: (wake, ms) => wakes.push({ wake, ms }) },
      Date: { now: () => clock },
      postObjectProvider: (op, body, id) => new Promise((resolve, reject) => calls.push({ op, body, id, resolve, reject })),
      BUY_POLL_MS: 4000,
      BUY_POLL_BUDGET_MS: 900000,
    };
    const api = new Function(
      ...Object.keys(env),
      `let currentOfferListing, detailPreviousFocus, detailReturnTarget;\n${fnSource}\nreturn { buyOffer, openOfferSheet, offerPurchaseKey, buyStateNote };`,
    )(...Object.values(env));

    const display = (buyer, price) => {
      shown = {
        item: { chainNamespace: "eip155:8453", network: "base", ledger: addr(3), tokenId: "0x1f4", operative: addr(4) },
        asset: { uri: asset },
        accessState: "available",
        accessSubject: addr(buyer + 5),
        offers: [1, 2].map((i) => ({
          seller: addr(i),
          payToken: addr(8),
          price: `0x${price.toString(16)}`,
          quantity: "0x3",
          paymentProcessor: addr(2),
        })),
      };
      api.openOfferSheet(shown);
    };

    const answer = (kind) => {
      if (kind === "declined" || kind === "external_wallet_result" || kind.endsWith("_approval") || kind === "chain_settlement") {
        return {
          buy_progress: {
            schema: market.BUY_OFFER_PROGRESS_SCHEMA_V1,
            stage: kind,
            resumable: kind !== "declined",
            awaits_person: kind.endsWith("_approval"),
          },
        };
      }
      if (kind === "terms_changed") return { code: kind, current: null };
      if (kind === "complete" || kind === "other_item" || kind === "other_asset") {
        return {
          schema: market.BUY_OFFER_COMPLETE_SCHEMA_V1,
          item: {
            ledger: addr(3),
            chain_namespace: "eip155:8453",
            network: "base",
            operative: addr(4),
            token_id: kind === "other_item" ? "0x1f5" : "0x1f4",
          },
          asset_uri: kind === "other_asset" ? `${asset.slice(0, -1)}5` : asset,
          adoption: "adopted",
        };
      }
      if (kind === "malformed") return {};
      return { code: kind };
    };

    display(0, 1);
    return async (action) => {
      const before = calls.length;
      lastToast = null;
      if (action.press) api.buyOffer(shown, shown.offers[action.press - 1]).catch((e) => faults.push(String(e)));
      if (action.show) display(...action.show);
      if (action.reply) {
        const call = calls[action.index];
        assert.ok(call?.resolve, "missing live request");
        if (action.expired) clock += 901000;
        if (action.reply === "lost_response") {
          call.reject(new TypeError("Failed to fetch"));
        } else {
          call.resolve(answer(action.reply));
        }
        delete call.resolve;
        delete call.reject;
      }
      if (action.tick) {
        const timer = wakes.shift();
        assert.ok(timer, "missing timer");
        clock += timer.ms;
        timer.wake();
      }
      await new Promise((resolve) => setImmediate(resolve));
      assert.deepEqual(faults, []);
      const p = pending.get(api.offerPurchaseKey(shown));
      return {
        sent: calls.slice(before).map(({ op, body, id }) => ({
          op,
          id,
          seller: Number(body.seller.at(-1)),
          price: Number(BigInt(body.agreed.price)),
          quantity: body.agreed.quantity,
          token: body.agreed.pay_token,
          token_id: body.item.token_id,
          uri: body.asset_uri,
        })),
        open: calls.flatMap((c, i) => (c.resolve ? [i] : [])),
        paused: p?.paused === true,
        checkOnly: p?.checkOnly === true,
        uncertain: p?.uncertain === true,
        busy: Boolean(p),
        toast: lastToast,
        override: overrides.get(shown.item),
        timers: wakes.length,
        statusChecks: statusChecks.length,
        note: p ? api.buyStateNote(p) : "",
      };
    };
  }

  // Minimized regression: duplicate press must not dispatch twice; mismatched receipt holds checkOnly.
  {
    const run = createHarness();
    const first = await run({ press: 1 });
    assert.equal(first.sent.length, 1);
    const dup = await run({ press: 1 });
    assert.equal(dup.sent.length, 0);
    const bad = await run({ reply: "other_item", index: 0 });
    assert.equal(bad.checkOnly, true);
    assert.equal(bad.paused, true);
    assert.equal(bad.override, "");
    assert.notEqual(bad.toast, "Bought. The item is in your Library.");
    assert.equal(bad.note, "Check payment status before trying again.");
    const retry = await run({ press: 1 });
    assert.equal(retry.sent.length, 0);
    assert.equal(retry.statusChecks, 1);
  }

  // Minimized regression: approval -> lost response -> retry preserves intent and completes.
  {
    const run = createHarness();
    const first = await run({ press: 1 });
    assert.equal(first.sent.length, 1);
    const waitingRes = await run({ reply: "allowance_approval", index: 0 });
    assert.equal(waitingRes.busy, true);
    const poll = await run({ tick: true });
    assert.equal(poll.sent.length, 1);
    const lost = await run({ reply: "lost_response", index: 1 });
    assert.equal(lost.paused, true);
    assert.equal(lost.uncertain, true);
    assert.notEqual(lost.toast, "The purchase did not finish.");
    const retry = await run({ press: 1 });
    assert.equal(retry.sent.length, 1);
    assert.deepEqual(retry.sent[0].seller, first.sent[0].seller);
    assert.deepEqual(retry.sent[0].price, first.sent[0].price);
    const done = await run({ reply: "complete", index: 2 });
    assert.equal(done.override, "already_owned");
  }

  const waiting = ["allowance_approval", "purchase_approval", "chain_settlement"];
  const answers = ["complete", "declined", "malformed", "terms_changed", "unavailable", "lost_response", "external_wallet_result", "other_item", "other_asset", ...waiting];
  let steps = 0;
  for (let seed = 1; seed <= 180; seed += 1) {
    const rng = makeRng(0xc010a000 + seed);
    const run = createHarness();
    let view = 0;
    let price = 1;
    let bought = false;
    const intents = new Map();
    const waits = [];
    const callsMeta = new Map();
    let callSeq = 0;
    const ids = new Set();
    const removed = new Set();

    const checkSnap = (res, intent = null) => {
      assert.equal(res.sent.length, intent ? 1 : 0, `seed=${seed} step=${steps} unexpected dispatch`);
      if (intent) {
        const req = res.sent[0];
        assert.equal(req.op, "buy_offer");
        assert.equal(req.seller, intent.seller);
        assert.equal(req.price, intent.price);
        assert.equal(req.quantity, "0x1");
        assert.equal(req.token, `0x${"8".repeat(40)}`);
        assert.equal(req.token_id, "0x1f4");
        assert.equal(req.uri, asset);
        if (intent.id) assert.equal(req.id, intent.id);
        else {
          assert.ok(!ids.has(req.id), `seed=${seed} duplicate action id`);
          ids.add(req.id);
          intent.id = req.id;
        }
        callsMeta.set(callSeq++, [view, intent]);
      }
    };

    for (let step = 0; step < 20; step += 1) {
      steps += 1;
      const op = pick(rng, ["show", "press", "answer", "tick"]);
      if (op === "show") {
        const account = rng() < 0.5 ? 0 : 1;
        const nextPrice = 1 + Math.floor(rng() * 5);
        if (account !== view && intents.has(view)) intents.get(view).paused = true;
        view = account;
        price = nextPrice;
        removed.clear();
        checkSnap(await run({ show: [account, nextPrice] }));
      } else if (op === "press" && !bought && removed.size < 2) {
        const desired = rng() < 0.5 ? 1 : 2;
        const seller = removed.has(desired) ? 3 - desired : desired;
        const prev = intents.get(view);
        const res = await run({ press: seller });
        if (prev && (prev.hold || !prev.paused || prev.seller !== seller)) {
          checkSnap(res);
        } else {
          const next = { seller, price: prev ? prev.price : price, id: 0, paused: false, hold: false, inFlight: prev ? prev.inFlight : false };
          intents.set(view, next);
          checkSnap(res, next);
        }
      } else if (op === "answer" && callsMeta.size > 0) {
        const openSlots = [...callsMeta.keys()];
        const slot = pick(rng, openSlots);
        const [owner, intent] = callsMeta.get(slot);
        callsMeta.delete(slot);
        const kind = pick(rng, answers);
        const expired = rng() < 0.15;
        const res = await run({ reply: kind, index: slot, expired });
        const current = owner === view && intents.get(view) === intent && !intent.paused;
        if (!current) {
          assert.equal(res.toast, null, `seed=${seed} step=${steps} stale result reached UI`);
          checkSnap(res);
          continue;
        }
        if (kind === "lost_response" || (intent.inFlight && (kind === "unavailable" || kind === "malformed"))) {
          intent.paused = true;
          assert.equal(res.paused, true, `seed=${seed} step=${steps} uncertain reply dropped intent`);
          assert.equal(res.uncertain, true, `seed=${seed} step=${steps} missing uncertain marker`);
          assert.notEqual(res.toast, "The purchase did not finish.");
          checkSnap(res);
        } else if (kind === "other_item" || kind === "other_asset") {
          intent.paused = true;
          intent.hold = true;
          assert.equal(res.checkOnly, true);
          assert.equal(res.override, "");
          assert.notEqual(res.toast, "Bought. The item is in your Library.");
          checkSnap(res);
        } else if (waiting.includes(kind)) {
          intent.inFlight = true;
          if (expired) {
            intent.paused = true;
            assert.equal(res.paused, true);
          } else {
            waits.push([owner, intent]);
          }
          checkSnap(res);
        } else if (kind === "external_wallet_result") {
          intent.inFlight = true;
          intent.paused = true;
          assert.equal(res.paused, true);
          checkSnap(res);
        } else {
          intents.delete(view);
          if (kind === "complete") {
            bought = true;
            assert.equal(res.override, "already_owned");
            assert.equal(res.toast, "Bought. The item is in your Library.");
          } else if (kind === "terms_changed") {
            removed.add(intent.seller);
          }
          checkSnap(res);
        }
      } else if (op === "tick" && waits.length > 0) {
        const [owner, intent] = waits.shift();
        const current = owner === view && intents.get(view) === intent && !intent.paused;
        checkSnap(await run({ tick: true }), current ? intent : null);
      }
    }
  }
  console.log(`PASS marketplace checkout controller property machine (${steps} steps across 180 seeds, incl. mismatch holds)`);
}

async function testViewerApprovalMessages() {
  for (const viewer of ["player", "reader"]) {
    const api = await import(
      pathToFileURL(`${REPO_ROOT}/capsules/elacity-${viewer}/browser/${viewer}.js`).href
    );
    // Minimized fc16b3b7d counterexample: managed wallet approval must direct to Inbox or Wallet.
    for (const [external, connector] of [
      [false, null],
      [true, "metamask"],
      [true, "walletconnect"],
      [true, null],
    ]) {
      const step = api.readOpenProgress({
        open_progress: {
          schema: api.OPEN_PROGRESS_SCHEMA,
          stage: "rights_approval",
          resumable: true,
          awaits_person: true,
          external_signer: external,
          connector_id: connector,
        },
      });
      const msg = api.waitingMessage(step);
      assert.match(msg, /approve/i, `${viewer} must ask person to approve: ${msg}`);
      assert.doesNotMatch(msg, /your wallet is approving/i, `${viewer} must not claim passive wait: ${msg}`);
      if (!external) {
        assert.match(msg, /Inbox or Wallet/, `${viewer} managed wallet must direct to Inbox or Wallet: ${msg}`);
      }
    }
  }
  console.log("PASS player/reader approval message properties");
}

async function testWalletCanonicalSendIntentProperty() {
  const wallet = await import(
    pathToFileURL(`${REPO_ROOT}/capsules/wallet/browser/wallet-send-flow.js`).href
  );
  const account = {
    account_id: "wallet:eip155:8453:0x1111111111111111111111111111111111111111",
    chain_namespace: "eip155:8453",
  };
  const toLower = "0x2222222222222222222222222222222222222222";
  const toUpper = "0x2222222222222222222222222222222222222222".toUpperCase().replace("0X", "0x");
  const equivGroups = [
    ["1", "1.0", "1.000", "01", "001.000000000000000000"],
    [".5", "0.5", "0.50", "00.50000"],
    ["0.000000000000000001", ".000000000000000001", "00.000000000000000001"],
    ["12.340", "12.34", "012.3400"],
  ];
  const groupKeys = new Set();
  for (const spellings of equivGroups) {
    const baseWei = wallet.canonicalSendAmountWei(spellings[0]);
    const baseKey = wallet.canonicalSendIntentKey(account, spellings[0], toLower);
    assert.ok(baseWei && /^[1-9]\d*$/.test(baseWei), `Expected canonical wei for ${spellings[0]}`);
    for (const alt of spellings) {
      assert.equal(wallet.canonicalSendAmountWei(alt), baseWei, `wei mismatch: ${spellings[0]} vs ${alt}`);
      assert.equal(wallet.canonicalSendIntentKey(account, alt, toUpper), baseKey, `intent key mismatch: ${alt}`);
    }
    assert.ok(!groupKeys.has(baseKey), `distinct amounts collided: ${baseKey}`);
    groupKeys.add(baseKey);
  }
  for (const invalid of ["", "0", "0.0", "-1", "1e2", "1.0000000000000000001"]) {
    assert.equal(wallet.canonicalSendAmountWei(invalid), null, `invalid amount accepted: ${invalid}`);
  }
  console.log("PASS wallet canonical send-intent identity properties");
}

async function testMarketplacePlaybackCapabilityProperty() {
  const ml = await import(
    pathToFileURL(`${REPO_ROOT}/capsules/marketplace/browser/src/market-listing.js`).href
  );
  const mc = await import(
    pathToFileURL(`${REPO_ROOT}/capsules/marketplace/browser/src/market-card.js`).href
  );
  const ci = await import(
    pathToFileURL(`${REPO_ROOT}/capsules/marketplace/browser/src/catalog-item.js`).href
  );
  const compatibilities = ["elastos", "elastos_legacy", "incompatible_lit", "incompatible", "unknown"];
  const readabilities = ["verified", "unverified", "foreign", "unknown"];
  const opTypes = [0, 1, 2];
  const deliveryModes = ["local_provider", "pool_served", undefined];
  let checked = 0;
  for (const compatibility of compatibilities) {
    const row = {
      ledger: `0x${"e".repeat(40)}`,
      tokenId: "0x3e",
      playbackCompatibility: compatibility,
    };
    const cardHtml = mc.catalogCardControl(row, { action: "buy" });
    const secondary = mc.catalogSecondaryActions({ action: "buy", compatibility });
    const catalogCid = "bafybeigvnnulsmbnexrvyspkzpem6qjcgsbu4zjkefisghju6vuo7c7rs4";
    const seller = `0x${"c".repeat(40)}`;
    const payToken = `0x${"d".repeat(40)}`;
    const catalogRow = ci.catalogItemFromAnswer({
      ledger: row.ledger,
      tokenId: row.tokenId,
      operative: `0x${"3".repeat(40)}`,
      displayName: "Property Test Item",
      contentCategory: "video",
      price: "1000000",
      payToken,
      quantity: 1,
      playbackCompatibility: compatibility,
      item: { chain_namespace: "eip155:8453", network: "base", ledger: row.ledger, token_id: row.tokenId },
      assetUri: `elastos://${catalogCid}`,
      offers: [{ seller, price: "0xf4240", payToken, quantity: "0x1" }],
      cardAction: "buy",
    });
    const offerListing = ci.offerListingFromCatalogRow(catalogRow);
    const blockedCompat = compatibility === "incompatible_lit"
      || compatibility === "incompatible"
      || compatibility === "elastos_legacy";
    if (compatibility === "unknown") {
      assert.equal(ci.catalogNeedsListingRead(catalogRow), true, "unknown must require listing read before Buy");
      assert.equal(offerListing, null, "unknown must not open offer sheet straight from catalog row");
    } else if (blockedCompat) {
      assert.equal("custodyRoute" in offerListing, false, `${compatibility} must omit custodyRoute`);
      assert.equal(ml.buyOpenWarning(offerListing), "", `${compatibility} must omit availability warning`);
    } else {
      assert.equal(offerListing.custodyRoute, "unknown", `${compatibility} must mark custodyRoute unknown`);
      assert.equal(
        ml.buyOpenWarning(offerListing),
        ml.BUY_OPEN_UNKNOWN_WARNING,
        `${compatibility} must emit BUY_OPEN_UNKNOWN_WARNING`,
      );
    }
    if (blockedCompat) {
      assert.doesNotMatch(cardHtml, /data-action="buy-listing"|>Buy</, `${compatibility} card offered Buy: ${cardHtml}`);
      assert.ok(
        secondary.every((entry) => entry.action !== "buy-listing" && entry.label !== "Buy"),
        `${compatibility} menu offered Buy: ${JSON.stringify(secondary)}`,
      );
    } else {
      assert.match(cardHtml, /data-action="buy-listing"|>Buy</, `${compatibility} card missing Buy: ${cardHtml}`);
      assert.ok(
        secondary.some((entry) => entry.action === "buy-listing" && entry.label === "Buy"),
        `${compatibility} menu missing Buy: ${JSON.stringify(secondary)}`,
      );
    }
    for (const readability of readabilities) {
      for (const opType of opTypes) {
        for (const deliveryMode of deliveryModes) {
          const summary = ml.offerRightsSummary({ compatibility, readability, opType, deliveryMode });
          const note = ml.offerSheetReadabilityCopy(readability, compatibility);
          const blocked = ml.isMarketplaceOfferBuyBlocked({ compatibility });
          checked += 1;
          if (blockedCompat) {
            assert.equal(blocked, true, `${compatibility} must block fresh Buy`);
            assert.doesNotMatch(summary, /Opens (?:on your Home|in ElastOS)/i, `${compatibility} promised authorized playback`);
            if (compatibility === "elastos_legacy") {
              assert.match(note, /not eligible for new purchases in ElastOS/i, `${compatibility} missing warning: ${note}`);
            } else {
              assert.match(note, /not playable in ElastOS/i, `${compatibility} missing warning: ${note}`);
            }
          } else {
            assert.equal(blocked, false, `${compatibility} must not block Buy`);
          }
          if (compatibility === "elastos_legacy" || readability !== "verified") {
            assert.doesNotMatch(
              summary,
              /Opens (?:on your Home|in ElastOS)/i,
              `false authorized promise for ${JSON.stringify({ compatibility, readability, opType, deliveryMode })}: ${summary}`,
            );
          }
          if (readability === "verified" && (compatibility === "elastos" || compatibility === "unknown")) {
            if (deliveryMode === "local_provider") assert.match(summary, /^Opens on your Home\./);
            if (deliveryMode === "pool_served") assert.match(summary, /^Opens in ElastOS through the hosting pool\./);
            if (deliveryMode === undefined) assert.match(summary, /^Opens in ElastOS\./);
          }
          if (readability === "unknown" && (compatibility === "elastos" || compatibility === "unknown")) {
            assert.equal(note, "", "R46 unknown readability stays silent in header");
          }
        }
      }
    }
  }
  console.log(`PASS marketplace playback capability matrix (${checked} combinations)`);
}

testExhaustiveInboxTripleSurfaceParity();
await testInboxControlCentreProperty();
await testMarketplaceShelfProperty();
await testMarketplaceCheckoutControllerProperty();
await testViewerApprovalMessages();
await testWalletCanonicalSendIntentProperty();
await testMarketplacePlaybackCapabilityProperty();
