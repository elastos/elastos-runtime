import assert from "node:assert/strict";
import test from "node:test";

import { activityIcon, activityOutcome, activityTitle, isReconcilableNativeSend } from "./wallet-activity.js";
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
