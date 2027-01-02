import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { runAllGuardrails } from "./check-ux-guardrails.mjs";
import { shopActionMarkup } from "../capsules/marketplace/browser/src/shop-card.js";
import { resolveUploadCollisionName } from "../capsules/library/browser/src/actions.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), "utf8");

function extractFunction(source, signatureStart) {
  const start = source.indexOf(signatureStart);
  assert.notEqual(start, -1, `Could not find ${signatureStart}`);
  let braceStart = source.indexOf("{", start);
  let depth = 0;
  for (let i = braceStart; i < source.length; i += 1) {
    if (source[i] === "{") depth += 1;
    else if (source[i] === "}") {
      depth -= 1;
      if (depth === 0) return source.slice(start, i + 1);
    }
  }
  throw new Error(`Unclosed function ${signatureStart}`);
}

test("UX guardrails pass on current repository", () => {
  assert.deepEqual(runAllGuardrails(ROOT), []);
});

test("Marketplace offers native Subscribe only for subscribable plans while keeping Yours and Subscribed", () => {
  const addr = "0x0000000000000000000000000000000000000001";
  const plan = { planId: 1, label: "Month", price: "0x4c4b40", payToken: addr };
  assert.equal(shopActionMarkup({ address: addr, state: "none", plans: [] }), "");
  const subscribe = shopActionMarkup({ address: addr, state: "none", plans: [plan] });
  assert.match(subscribe, /data-action="subscribe-channel"/);
  assert.doesNotMatch(subscribe, /ela\.city/);
  assert.match(shopActionMarkup({ address: addr, state: "owned", plans: [plan] }), />Yours</);
  assert.match(shopActionMarkup({ address: addr, state: "subscribed", plans: [plan] }), />Subscribed</);
});

test("Inbox inboxEntryText preserves ordinary wallet approval prices and titles", () => {
  const inboxJs = read("capsules/inbox/browser/inbox.js");
  const fnPublic = extractFunction(inboxJs, "function publicInboxText(");
  const fnEntry = extractFunction(inboxJs, "function inboxEntryText(");
  const inboxEntryText = new Function(
    "isCustodyRequest",
    "custodyStepUpRequest",
    `${fnPublic}\n${fnEntry}\nreturn inboxEntryText;`,
  )(() => false, () => null);

  for (const text of [
    "Approve 0.450 USDC spending allowance",
    "Buy album for 500 USDC",
    "Play Track 404",
    "Play Forbidden Planet",
  ]) {
    assert.equal(
      inboxEntryText({ kind: "wallet_approval_request", body: text }, "body", ""),
      text,
    );
  }
});

test("Inbox remainingDecisionWork ignores unrelated CoinGecko prompts for app-scoped approvals", () => {
  const inboxJs = read("capsules/inbox/browser/inbox.js");
  const fn = extractFunction(inboxJs, "function remainingDecisionWork(");
  const pending = [
    { id: "n-wallet-price", kind: "external_http_request", source_app: "wallet" },
  ];
  const remainingDecisionWork = new Function(
    "pendingRequestEntries",
    `${fn}\nreturn remainingDecisionWork;`,
  )(() => pending);

  assert.deepEqual(
    remainingDecisionWork({ entryId: "n-play", review: { sourceApp: "elacity-player" } }),
    [],
  );
  // Another pending request from the same app keeps Inbox open.
  pending.push({ id: "n-play-2", kind: "wallet_approval_request", source_app: "elacity-player" });
  assert.equal(
    remainingDecisionWork({ entryId: "n-play", review: { sourceApp: "elacity-player" } }).length,
    1,
  );
});

test("Inbox question mode and Home askInNotice contract stay wired", () => {
  const inboxJs = read("capsules/inbox/browser/inbox.js");
  const questionJs = read("capsules/home-gui/browser/shell-window-question.js");
  const surfaceJs = read("capsules/home-gui/browser/shell-surface.js");
  assert.match(inboxJs, /\["rail",\s*"question"\]\.includes\(launchParams\.get\("presentation"\)\)/);
  assert.match(inboxJs, /postQuestionState\(\{\s*state:\s*"busy",\s*busy:\s*true\s*\}\)/);
  assert.match(questionJs, /export function askInNotice\(/);
  assert.match(questionJs, /route\.searchParams\.set\("presentation",\s*"question"\)/);
  assert.match(surfaceJs, /noticeQuestionBusy/);
  assert.match(surfaceJs, /waitsForIconPress\(renderTaskbar\)/);
});

test("Wallet merges duplicate built-in eip155 entries, clears selection on approve, and supports WalletConnect", () => {
  const walletPrefs = read("capsules/wallet/browser/wallet-preferences.js");
  const walletReqs = read("capsules/wallet/browser/wallet-requests.js");
  assert.match(walletPrefs, /merged_namespaces/);
  assert.match(walletPrefs, /"Built-in wallet"/);
  assert.match(walletReqs, /clearRequestSelection\(\);\s*\n\s*notifyHomeSummaryChanged\(\);/);
  assert.match(walletReqs, /connectorId === "wallet-walletconnect" && readText\(request\.intent\) !== "browser_typed_data_sign"/);
});

test("Creator resets rights on file change, hides free-release proceeds, and validates before advancing", () => {
  const creatorJs = read("capsules/creator/browser/creator.js");
  const creatorCss = read("capsules/creator/browser/style.css");
  assert.match(creatorJs, /if \(els\.legalAttest\) els\.legalAttest\.checked = false;/);
  assert.match(creatorJs, /if \(!listed && !validateStepChoose\(\)\)/);
  assert.match(creatorCss, /\.proceeds-box\[hidden\]\s*\{\s*display:\s*none;\s*\}/);
  assert.match(creatorCss, /\.stepper-item\.done:not\(\.active\)/);
});

test("Library collision naming preserves existing files without overwriting", () => {
  const existing = new Set(["report.pdf", "report (2).pdf", "readme"]);
  assert.equal(resolveUploadCollisionName("fresh.pdf", existing), "fresh.pdf");
  assert.equal(resolveUploadCollisionName("report.pdf", existing), "report (3).pdf");
  assert.equal(resolveUploadCollisionName("REPORT.PDF", existing), "REPORT (3).PDF");
  assert.equal(resolveUploadCollisionName("readme", existing), "readme (2)");
});
