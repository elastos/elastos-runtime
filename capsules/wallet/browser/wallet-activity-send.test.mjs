import assert from "node:assert/strict";
import test from "node:test";

import { activityIcon, activityOutcome, activityTitle, isReconcilableNativeSend, isResumableSignedNativeSend } from "./wallet-activity.js";
import { publicWalletText } from "./wallet-render.js";
import { createSendIntentId, resolveSendOutcome, sendOutcomeStatus } from "./wallet-send-flow.js";
import { shortAddress } from "./wallet-format.js";

test("unexpected wallet outcomes fail closed to unknown instead of confirmed", () => {
  const base = {
    request_id: "req-unexpected",
    capsule_id: "wallet",
    intent: "transaction_intent",
    status: "completed",
    transaction_hash: "0x" + "cd".repeat(32),
  };
  assert.equal(activityOutcome({ ...base, effect_outcome: "mystery_state" }), "unknown");
  assert.equal(activityIcon({ ...base, effect_outcome: "mystery_state" }), "?");
  assert.match(activityTitle({ ...base, effect_outcome: "mystery_state" }), /Outcome unknown/);

  const resolved = resolveSendOutcome(
    { send_outcome: "unexpected_backend_status", transaction_hash: base.transaction_hash },
    base.transaction_hash,
  );
  assert.equal(resolved, "unknown");
  assert.deepEqual(
    sendOutcomeStatus(resolved, base.transaction_hash, (h) => h.slice(0, 6)),
    ["Transaction outcome unknown — check network status before retrying.", "muted"],
  );
});

test("wallet activity distinguishes confirmed, submitted, approved, reverted, and unknown outcomes", () => {
  const base = {
    request_id: "req-1",
    capsule_id: "wallet",
    intent: "transaction_intent",
    status: "completed",
    transaction_hash: "0x" + "ab".repeat(32),
  };

  assert.equal(activityOutcome({ ...base, effect_outcome: "confirmed" }), "confirmed");
  assert.equal(activityIcon({ ...base, effect_outcome: "confirmed" }), "✓");
  assert.match(activityTitle({ ...base, effect_outcome: "confirmed" }), /Confirmed transaction/);

  assert.equal(activityOutcome({ ...base, effect_outcome: "submitted" }), "submitted");
  assert.equal(activityIcon({ ...base, effect_outcome: "submitted" }), "…");
  assert.match(activityTitle({ ...base, effect_outcome: "submitted" }), /Submitted — awaiting confirmation/);

  assert.equal(activityOutcome({ ...base, effect_outcome: "approved", transaction_hash: "" }), "approved");
  assert.equal(activityIcon({ ...base, effect_outcome: "approved", transaction_hash: "" }), "…");
  assert.match(activityTitle({ ...base, effect_outcome: "approved", transaction_hash: "" }), /Approved — awaiting broadcast/);

  // Nested EVM receipt revert (`receipt.receipt.status === "0x0"`) must never render as ✓ Sent.
  const nestedRevert = { ...base, receipt: { receipt: { status: "0x0" } } };
  assert.equal(activityOutcome(nestedRevert), "reverted");
  assert.equal(activityIcon(nestedRevert), "×");
  assert.match(activityTitle(nestedRevert), /Transaction reverted/);

  assert.equal(activityOutcome({ ...base, effect_outcome: "unknown" }), "unknown");
  assert.equal(activityIcon({ ...base, effect_outcome: "unknown" }), "?");
  assert.match(activityTitle({ ...base, effect_outcome: "unknown" }), /Outcome unknown/);
});

test("wallet activity keeps completed WalletConnect transaction pending until mined outcome", () => {
  const base = {
    request_id: "req-wc-1",
    capsule_id: "creator",
    intent: "transaction_intent",
    connector_id: "wallet-walletconnect",
    status: "completed",
    transaction_hash: "0x" + "ef".repeat(32),
  };

  assert.equal(activityOutcome({ ...base, effect_outcome: "submitted" }), "submitted");
  assert.equal(activityIcon({ ...base, effect_outcome: "submitted" }), "…");
  assert.match(activityTitle({ ...base, effect_outcome: "submitted" }), /Submitted — awaiting confirmation/);

  assert.equal(activityOutcome({ ...base, effect_outcome: "confirmed" }), "confirmed");
  assert.equal(activityIcon({ ...base, effect_outcome: "confirmed" }), "✓");
  assert.match(activityTitle({ ...base, effect_outcome: "confirmed" }), /Confirmed transaction/);

  assert.equal(activityOutcome({ ...base, effect_outcome: "reverted" }), "reverted");
  assert.equal(activityIcon({ ...base, effect_outcome: "reverted" }), "×");
  assert.match(activityTitle({ ...base, effect_outcome: "reverted" }), /Transaction reverted/);
});

test("publicWalletText preserves all five sendOutcomeStatus messages with and without hashes", () => {
  const hash = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
  for (const outcome of ["confirmed", "reverted", "submitted", "approved", "unknown"]) {
    for (const txHash of ["", hash]) {
      const [message] = sendOutcomeStatus(outcome, txHash, shortAddress);
      assert.equal(
        publicWalletText(message),
        message,
        `publicWalletText must preserve ${outcome} message (hash=${Boolean(txHash)})`,
      );
      assert.notEqual(publicWalletText(message), "Wallet action could not be completed.");
    }
  }
  assert.equal(
    publicWalletText("request failed: 409 This send request does not match an earlier send with the same intent."),
    "This send request does not match an earlier send with the same intent.",
  );
  assert.equal(
    publicWalletText("request failed: 400 Invalid send intent identifier."),
    "Invalid send intent identifier.",
  );
  assert.equal(
    publicWalletText("No earlier payment was recorded. You can send again."),
    "No earlier payment was recorded. You can send again.",
  );
});

test("isReconcilableNativeSend and createSendIntentId enforce distinct restart-safe intents", () => {
  const idA = createSendIntentId();
  const idB = createSendIntentId();
  assert.match(idA, /^[A-Za-z0-9_-]{16,64}$/);
  assert.match(idB, /^[A-Za-z0-9_-]{16,64}$/);
  assert.notEqual(idA, idB);

  const base = { capsule_id: "wallet", client_intent_id: idA };
  assert.equal(isReconcilableNativeSend({ ...base, effect_outcome: "submitted" }), true);
  assert.equal(isReconcilableNativeSend({ ...base, effect_outcome: "approved" }), true);
  assert.equal(isReconcilableNativeSend({ ...base, effect_outcome: "unknown" }), true);
  assert.equal(isReconcilableNativeSend({ ...base, effect_outcome: "confirmed" }), false);
  assert.equal(isReconcilableNativeSend({ ...base, effect_outcome: "reverted" }), false);
  assert.equal(isReconcilableNativeSend({ capsule_id: "wallet", effect_outcome: "submitted" }), false);
  assert.equal(isReconcilableNativeSend({ ...base, capsule_id: "marketplace", effect_outcome: "submitted" }), false);

  assert.equal(
    isResumableSignedNativeSend({ ...base, effect_outcome: "approved", resume_send_available: true }),
    true,
  );
  assert.equal(
    isResumableSignedNativeSend({ ...base, effect_outcome: "approved", resume_send_available: false }),
    false,
  );
  assert.equal(
    isResumableSignedNativeSend({ ...base, effect_outcome: "submitted", resume_send_available: true }),
    false,
  );
  assert.equal(
    isResumableSignedNativeSend({ ...base, effect_outcome: "approved" }),
    false,
  );
  assert.equal(activityOutcome({ ...base, effect_outcome: "expired" }), "expired");
  assert.equal(activityIcon({ ...base, effect_outcome: "expired" }), "×");
  assert.match(activityTitle({ ...base, effect_outcome: "expired" }), /Superseded — no transaction executed/);
  assert.equal(isReconcilableNativeSend({ ...base, effect_outcome: "expired" }), false);
  assert.equal(
    isResumableSignedNativeSend({ ...base, effect_outcome: "expired", resume_send_available: true }),
    false,
  );
});

test("resolveSendOutcome requires send_outcome or receipt before reporting submitted", () => {
  const hash = "0x" + "aa".repeat(32);
  assert.equal(resolveSendOutcome({ transaction_hash: hash }, hash), "unknown");
  assert.equal(resolveSendOutcome({ transaction_hash: hash, completion_status: "pending" }, hash), "unknown");
  assert.equal(resolveSendOutcome({ send_outcome: "submitted", transaction_hash: hash }, hash), "submitted");
  assert.equal(resolveSendOutcome({ transaction_hash: hash, receipt: { transaction: { hash } } }, hash), "submitted");
  assert.equal(resolveSendOutcome({ transaction_hash: hash, receipt: { receipt: { status: "0x1" } } }, hash), "confirmed");
  assert.equal(resolveSendOutcome({ transaction_hash: hash, receipt: { receipt: { status: "0x0" } } }, hash), "reverted");
});

test("accountDisplayBalance never shows partial USD or mixes symbols across EVM chains", async () => {
  const { accountDisplayBalance } = await import("./wallet-format.js");
  const partial = {
    balanceAvailable: true,
    priceAvailable: false,
    usd: 3,
    symbol: "",
    amount: 0,
    assets: [
      { symbol: "ELA", amount: 1.5, rawValue: 15n * 10n ** 17n, available: true, priceAvailable: true, usd: 3 },
      { symbol: "ETH", amount: 9.997858, rawValue: 9997858n * 10n ** 12n, available: true, priceAvailable: false, usd: 0 },
    ],
  };
  assert.equal(accountDisplayBalance(partial, { ELA: { usd: 2 } }, "usd"), "1.5 ELA · 9.997858 ETH");

  const ethOnly = {
    balanceAvailable: true,
    priceAvailable: false,
    usd: 0,
    symbol: "ETH",
    amount: 0.5,
    assets: [
      { symbol: "ETH", amount: 0.5, rawValue: 5n * 10n ** 17n, available: true, priceAvailable: false, usd: 0 },
    ],
  };
  assert.equal(accountDisplayBalance(ethOnly, {}, "usd"), "0.5 ETH");

  const allPriced = {
    balanceAvailable: true,
    priceAvailable: true,
    usd: 1503,
    symbol: "",
    amount: 0,
    assets: [
      { symbol: "ELA", amount: 1.5, rawValue: 15n * 10n ** 17n, available: true, priceAvailable: true, usd: 3 },
      { symbol: "ETH", amount: 0.5, rawValue: 5n * 10n ** 17n, available: true, priceAvailable: true, usd: 1500 },
    ],
  };
  assert.equal(accountDisplayBalance(allPriced, { ELA: { usd: 2 }, ETH: { usd: 3000 } }, "usd"), "$1,503");

  const escUnavailable = {
    balanceAvailable: true,
    priceAvailable: true,
    hasUnavailableAssets: true,
    usd: 1525,
    symbol: "",
    amount: 0,
    unavailableAssets: [{ symbol: "ELA", network: "Elastos Smart Chain", available: false, unavailable: true }],
    assets: [
      { symbol: "ETH", amount: 0.5, rawValue: 5n * 10n ** 17n, available: true, priceAvailable: true, usd: 1500 },
      { symbol: "USDC", amount: 25, rawValue: 25n * 10n ** 6n, available: true, priceAvailable: true, usd: 25 },
      { symbol: "ELA", amount: 0, rawValue: 0n, available: false, unavailable: true, network: "Elastos Smart Chain" },
    ],
  };
  assert.equal(
    accountDisplayBalance(escUnavailable, { ETH: { usd: 3000 }, USDC: { usd: 1 } }, "usd"),
    "0.5 ETH · 25 USDC · ELA unavailable",
  );

  const usdcUnavailable = {
    balanceAvailable: true,
    priceAvailable: true,
    hasUnavailableAssets: true,
    usd: 1500,
    symbol: "",
    amount: 0,
    unavailableAssets: [{ symbol: "USDC", network: "Base", available: false, unavailable: true }],
    assets: [
      { symbol: "ETH", amount: 0.5, rawValue: 5n * 10n ** 17n, available: true, priceAvailable: true, usd: 1500 },
      { symbol: "USDC", amount: 0, rawValue: 0n, available: false, unavailable: true, network: "Base" },
    ],
  };
  assert.equal(
    accountDisplayBalance(usdcUnavailable, { ETH: { usd: 3000 } }, "usd"),
    "0.5 ETH · USDC unavailable",
  );

  const noneLoaded = {
    balanceAvailable: false,
    priceAvailable: false,
    hasUnavailableAssets: true,
    usd: 0,
    symbol: "ELA",
    amount: 0,
    unavailableAssets: [{ symbol: "ELA", network: "Elastos Smart Chain", available: false, unavailable: true }],
    assets: [{ symbol: "ELA", amount: 0, rawValue: 0n, available: false, unavailable: true }],
  };
  assert.equal(accountDisplayBalance(noneLoaded, {}, "usd"), "ELA unavailable");

  const multiNoneLoaded = {
    ...noneLoaded,
    unavailableAssets: [
      { symbol: "ELA", available: false, unavailable: true },
      { symbol: "USDC", available: false, unavailable: true },
    ],
    assets: [
      { symbol: "ELA", amount: 0, rawValue: 0n, available: false, unavailable: true },
      { symbol: "USDC", amount: 0, rawValue: 0n, available: false, unavailable: true },
    ],
  };
  assert.equal(accountDisplayBalance(multiNoneLoaded, {}, "usd"), "Unavailable");
});

test("activityTitle names confirmed product operations while preserving generic send label", () => {
  const base = {
    request_id: "req-op-1",
    capsule_id: "marketplace",
    requesting_app_name: "Marketplace",
    intent: "transaction_intent",
    status: "completed",
    effect_outcome: "confirmed",
    transaction_hash: "0x" + "12".repeat(32),
  };
  assert.equal(
    activityTitle({ ...base, product_operation: "protected_content_earnings_withdraw" }),
    "Marketplace · Withdraw earnings confirmed",
  );
  assert.equal(
    activityTitle({ ...base, product_operation: "protected_content_resale_revoke" }),
    "Marketplace · Revoke resale approval confirmed",
  );
  assert.equal(
    activityTitle({ ...base, product_operation: "protected_content_purchase_buy" }),
    "Marketplace · Purchase payment confirmed",
  );
  assert.equal(
    activityTitle({ ...base, capsule_id: "wallet", requesting_app_name: "Wallet" }),
    "Wallet · Confirmed transaction",
  );
});

test("requestTitle reuses Inbox operation labels for protected-content requests", async () => {
  const { requestTitle } = await import("./wallet-format.js");
  assert.equal(
    requestTitle({ intent: "transaction_intent", product_operation: "protected_content_purchase_approval" }),
    "Spending limit",
  );
  assert.equal(
    requestTitle({ intent: "transaction_intent", product_operation: "protected_content_purchase_buy" }),
    "Purchase payment",
  );
  assert.equal(
    requestTitle({ intent: "transaction_intent", product_operation: "protected_content_creator_mint" }),
    "Publish release",
  );
  assert.equal(
    requestTitle({ intent: "transaction_intent", product_operation: "protected_content_channel_create" }),
    "Create channel",
  );
  assert.equal(
    requestTitle({ intent: "transaction_intent", product_operation: "protected_content_earnings_withdraw" }),
    "Withdraw earnings",
  );
  assert.equal(
    requestTitle({ intent: "transaction_intent", product_operation: "protected_content_resale_approval" }),
    "Resale approval",
  );
  assert.equal(
    requestTitle({ intent: "transaction_intent", product_operation: "protected_content_resale_list" }),
    "List for resale",
  );
  assert.equal(
    requestTitle({ intent: "transaction_intent", product_operation: "protected_content_resale_cancel" }),
    "Cancel resale listing",
  );
  assert.equal(
    requestTitle({ intent: "protected_content_rights_signature" }),
    "Playback access",
  );
  assert.equal(
    requestTitle({ intent: "other", resource: "elastos://protected-content/rights-signature" }),
    "Playback access",
  );
  assert.equal(requestTitle({ intent: "transaction_intent" }), "Send transaction");
  assert.equal(requestTitle({ intent: "transaction_intent", product_operation: "constructor" }), "Send transaction");
  assert.equal(requestTitle({ intent: "constructor" }), "Review request");
});

test("approved transaction_intent without effect_outcome stays neutral awaiting broadcast", () => {
  const req = {
    request_id: "req-approved-tx",
    capsule_id: "marketplace",
    intent: "transaction_intent",
    status: "approved",
  };
  assert.equal(activityOutcome(req), "approved");
  assert.equal(activityIcon(req), "…");
  assert.match(activityTitle(req), /Approved — awaiting broadcast/);
});

test("transaction hash alone or completed tx without confirmation evidence never shows confirmed", () => {
  const hash = "0x" + "12".repeat(32);
  const completedWithHashOnly = {
    request_id: "req-hash-only",
    capsule_id: "wallet",
    intent: "transaction_intent",
    status: "completed",
    transaction_hash: hash,
  };
  assert.equal(activityOutcome(completedWithHashOnly), "submitted");
  assert.equal(activityIcon(completedWithHashOnly), "…");
  assert.match(activityTitle(completedWithHashOnly), /Submitted — awaiting confirmation/);

  const completedWithoutHash = {
    request_id: "req-tx-no-hash",
    capsule_id: "wallet",
    intent: "transaction_intent",
    status: "completed",
  };
  assert.equal(activityOutcome(completedWithoutHash), "approved");
  assert.equal(activityIcon(completedWithoutHash), "…");
  assert.match(activityTitle(completedWithoutHash), /Approved — awaiting broadcast/);

  // Non-transaction completed request still shows confirmed checkmark.
  const nonTxCompleted = {
    request_id: "req-sign-in",
    capsule_id: "browser",
    intent: "auth_challenge",
    status: "completed",
  };
  assert.equal(activityIcon(nonTxCompleted), "✓");

  // Dismissed with late hash: unmined, confirmed, reverted; and without hash; and expired after handoff.
  const dismissedBase = {
    request_id: "req-dismissed",
    capsule_id: "creator",
    requesting_app_name: "Creator",
    intent: "transaction_intent",
    connector_id: "wallet-walletconnect",
    status: "rejected",
    approved_at: 100,
  };
  assert.equal(activityIcon(dismissedBase), "·");
  assert.match(activityTitle(dismissedBase), /Dismissed transaction request/);

  const dismissedLateUnmined = { ...dismissedBase, transaction_hash: hash };
  assert.equal(activityOutcome(dismissedLateUnmined), "submitted");
  assert.equal(activityIcon(dismissedLateUnmined), "…");
  assert.match(activityTitle(dismissedLateUnmined), /Dismissed, but your wallet reported it as sent/);

  const dismissedLateConfirmed = { ...dismissedBase, transaction_hash: hash, effect_outcome: "confirmed" };
  assert.equal(activityOutcome(dismissedLateConfirmed), "confirmed");
  assert.equal(activityIcon(dismissedLateConfirmed), "✓");
  assert.equal(activityTitle(dismissedLateConfirmed), "Creator · Transaction confirmed (request was dismissed)");

  const dismissedLateConfirmedNoHash = { ...dismissedBase, effect_outcome: "confirmed" };
  assert.equal(activityOutcome(dismissedLateConfirmedNoHash), "confirmed");
  assert.equal(activityIcon(dismissedLateConfirmedNoHash), "✓");
  assert.equal(activityTitle(dismissedLateConfirmedNoHash), "Creator · Transaction confirmed (request was dismissed)");

  const dismissedLateReverted = { ...dismissedBase, transaction_hash: hash, effect_outcome: "reverted" };
  assert.equal(activityOutcome(dismissedLateReverted), "reverted");
  assert.equal(activityIcon(dismissedLateReverted), "×");
  assert.equal(activityTitle(dismissedLateReverted), "Creator · Transaction reverted (request was dismissed)");

  const dismissedLateRevertedNoHash = { ...dismissedBase, effect_outcome: "reverted" };
  assert.equal(activityOutcome(dismissedLateRevertedNoHash), "reverted");
  assert.equal(activityIcon(dismissedLateRevertedNoHash), "×");
  assert.equal(activityTitle(dismissedLateRevertedNoHash), "Creator · Transaction reverted (request was dismissed)");

  const expiredAfterHandoff = {
    request_id: "req-expired-handoff",
    capsule_id: "marketplace",
    requesting_app_name: "Marketplace",
    intent: "transaction_intent",
    connector_id: "wallet-walletconnect",
    status: "expired",
    approved_at: 100,
  };
  assert.match(activityTitle(expiredAfterHandoff), /Expired after handoff/);
  assert.equal(
    activityTitle({ ...expiredAfterHandoff, effect_outcome: "confirmed" }),
    "Marketplace · Transaction confirmed (request expired after handoff)",
  );
  assert.equal(
    activityTitle({ ...expiredAfterHandoff, effect_outcome: "reverted" }),
    "Marketplace · Transaction reverted (request expired after handoff)",
  );

  // resolveSendOutcome must not infer confirmed or submitted from a bare hash
  // without explicit send_outcome or verified receipt/chain observation.
  assert.equal(
    resolveSendOutcome({ completion_status: "complete", transaction_hash: hash }, hash),
    "unknown",
  );
  assert.equal(
    resolveSendOutcome({ completion_status: "complete", transaction_hash: hash, receipt: { receipt: { status: "0x1" } } }, hash),
    "confirmed",
  );
  assert.equal(
    resolveSendOutcome({ completion_status: "complete", transaction_hash: hash, receipt: { receipt: { status: "0x0" } } }, hash),
    "reverted",
  );
});

test("wallet-requests never lets local dismissed acknowledgement override verified confirmed or reverted outcome", async (t) => {
  const { createWalletRequests } = await import("./wallet-requests.js");
  class FakeEl {
    children = []; dataset = {}; hidden = false; textContent = "";
    classList = { toggle() {} };
    constructor(tag) { this.tagName = tag; }
    append(...kids) { this.children.push(...kids); }
    replaceChildren(...kids) { this.children = kids; }
    closest(sel) {
      return sel === "[data-wallet-request-reject]" && this.dataset.walletRequestReject ? this : null;
    }
  }
  const prevDoc = globalThis.document;
  globalThis.document = { createElement: (tag) => new FakeEl(tag) };
  t.after(() => { globalThis.document = prevDoc; });

  for (const terminal of ["confirmed", "reverted"]) {
    const req = {
      request_id: `req-override-${terminal}`,
      status: "approved",
      intent: "transaction_intent",
      connector_id: "wallet-walletconnect",
      capsule_id: "creator",
      address: `0x${"12".repeat(20)}`,
      approved_at: 100,
      created_at: 90,
      expires_at: 9999999999,
      reason: "Send tx",
    };
    const root = new FakeEl("section");
    const panel = new FakeEl("section");
    const api = createWalletRequests({
      requestsNode: root,
      requestsPanelNode: panel,
      shellHeaders: (h) => h,
      fetchJson: async () => ({ receipt_status: "dismissed" }),
      notifyHomeSummaryChanged() {},
      openApprovalMethod() {},
      requestPasskeyStepUp: async () => "",
      showStatus() {},
      refreshWalletState: async () => {},
    });
    api.renderRequests([req]);
    const findButtons = (node) => [
      ...(node.tagName === "button" ? [node] : []),
      ...node.children.flatMap(findButtons),
    ];
    const dismissBtn = findButtons(root)[0];
    await api.onRequestClick({ target: dismissBtn });
    assert.equal(root.children.length, 1, "local dismissal acknowledgement appears");

    const verified = { ...req, status: "rejected", effect_outcome: terminal };
    const merged = api.requestsWithDecisions([verified]);
    assert.equal(merged[0].effect_outcome, terminal);
    api.renderRequests([verified]);
    assert.equal(root.children.length, 1);
    assert.equal(
      root.children[0].children.some((c) => String(c.textContent || "").includes("Request dismissed.")),
      false,
      `verified ${terminal} outcome must clear local dismissal acknowledgement`,
    );
  }
});

test("wallet browser index and modules share one unified cache tag", async () => {
  const { readdirSync, readFileSync } = await import("node:fs");
  const { fileURLToPath } = await import("node:url");
  const dir = fileURLToPath(new URL(".", import.meta.url));
  const indexHtml = readFileSync(new URL("./index.html", import.meta.url), "utf8");
  const styleMatch = indexHtml.match(/href="\.\/style\.css\?v=([^"]+)"/);
  const scriptMatch = indexHtml.match(/src="\.\/wallet\.js\?v=([^"]+)"/);
  assert.ok(styleMatch?.[1], "index.html must version ./style.css");
  assert.ok(scriptMatch?.[1], "index.html must version ./wallet.js");
  assert.equal(styleMatch[1], scriptMatch[1], "style.css and wallet.js must share one cache tag");
  const expectedTag = scriptMatch[1];

  const prodJs = readdirSync(dir).filter((name) => name.endsWith(".js"));
  assert.ok(prodJs.length > 0);
  const specRe = /from\s+["'](\.\/wallet-[^"']+)["']/g;
  for (const file of prodJs) {
    const content = readFileSync(new URL(`./${file}`, import.meta.url), "utf8");
    for (const match of content.matchAll(specRe)) {
      assert.match(
        match[1],
        new RegExp(`^\\./wallet-[a-z0-9-]+\\.js\\?v=${expectedTag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`),
        `${file} imports ${match[1]} instead of unified ?v=${expectedTag}`,
      );
    }
  }
});
