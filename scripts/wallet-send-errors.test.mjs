import assert from "node:assert/strict";
import test from "node:test";
import { publicWalletText } from "../capsules/wallet/browser/wallet-render.js";
import { createWalletSendFlow } from "../capsules/wallet/browser/wallet-send-flow.js";
import { isPasskeyManagedAccount, validateAddress } from "../capsules/wallet/browser/wallet-format.js";

test("publicWalletText strips request failed status prefixes and surfaces actionable send errors", () => {
  assert.equal(
    publicWalletText("request failed: 400 chain_rpc_failed: eth_estimateGas: code -32003: EVM error: OutOfFunds"),
    "Not enough funds to cover this amount plus network gas.",
  );
  assert.equal(
    publicWalletText("request failed: 400 Insufficient funds for transfer"),
    "Not enough funds to cover this amount plus network gas.",
  );
  assert.equal(
    publicWalletText("request failed: 400 amount is too large"),
    "Amount is too large.",
  );
  assert.equal(
    publicWalletText("request failed: 400 amount must be greater than zero"),
    "Enter a valid amount greater than zero.",
  );
  assert.equal(
    publicWalletText("request failed: 400 gas required exceeds allowance (0)"),
    "Network fee estimate failed. Try a smaller amount or try again.",
  );
  assert.equal(
    publicWalletText("request failed: 400 chain_rpc_failed: nonce too low"),
    "A pending transaction is already in progress. Wait a moment and try again.",
  );
  assert.equal(
    publicWalletText("Passkey verification timed out."),
    "Passkey verification timed out.",
  );
  assert.equal(
    publicWalletText("NotAllowedError: The operation was aborted."),
    "Passkey confirmation was cancelled.",
  );
  for (const passkeyMsg of [
    "Passkey verification is unavailable in this browser.",
    "Passkey verification returned an invalid challenge.",
    "Passkey verification did not return step-up proof.",
  ]) {
    assert.equal(publicWalletText(passkeyMsg), passkeyMsg);
  }
  for (const [status, publicMessage] of [
    [400, "Not enough funds to cover this amount plus network gas."],
    [400, "Network fee estimate failed. Try a smaller amount or try again."],
    [400, "A pending transaction is already in progress. Wait a moment and try again."],
    [400, "Wallet send currently supports EVM accounts on ESC and Base."],
    [400, "Enter a valid destination address."],
    [400, "Amount is too large."],
    [400, "Amount supports at most 18 decimal places."],
    [400, "Enter a valid amount greater than zero."],
    [400, "Selected wallet address is not linked on this Home."],
    [400, "This address requires passkey signing on this device."],
    [503, "Wallet network service is temporarily unavailable."],
    [400, "Wallet action could not be completed."],
  ]) {
    assert.equal(publicWalletText(`request failed: ${status} ${publicMessage}`), publicMessage);
  }
  assert.equal(
    publicWalletText("request failed: 503 Wallet network service is temporarily unavailable. upstream=http://127.0.0.1:8545"),
    "Wallet action could not be completed.",
  );
});

test("publicWalletText hides unrecognized HTTP failures, JSON-RPC phrases, and internal jargon", () => {
  for (const internal of [
    "",
    "request failed: 500 Internal Server Error",
    "request failed: 403 Forbidden",
    "request failed: 400 JSON-RPC error -32000",
    "request failed: 502 Bad Gateway: upstream failure",
    "request failed: 400 launch token invalid for capability schema",
    "Bad Gateway: upstream failure",
    "chain-provider adapter engine_missing failed",
    "request failed: 400 chain_rpc_failed: eth_estimateGas internal fault",
    "JSON RPC unavailable",
    "upstream connection reset",
    "HTTP transport failed",
    "This request is unavailable. private upstream detail",
    "Wallet could not connect to upstream.",
    "internal error renamed.",
    "This EVM address can receive assets on supported EVM networks. extra stack trace",
  ]) {
    assert.equal(publicWalletText(internal), "Wallet action could not be completed.", internal);
  }
  assert.equal(publicWalletText("Transaction sent: 0x1234…abcd"), "Transaction sent: 0x1234…abcd");
  assert.equal(publicWalletText("Request rejected."), "Request rejected.");
  assert.equal(publicWalletText("Confirm with your passkey to sign."), "Confirm with your passkey to sign.");
  assert.equal(publicWalletText("Wallet could not load your requests."), "Wallet could not load your requests.");
  assert.equal(publicWalletText("Nothing to copy."), "Nothing to copy.");
  assert.equal(
    publicWalletText("request failed: 500 Wallet could not load your requests."),
    "Wallet action could not be completed.",
  );
});

test("wallet-send-flow validates decimal amount at submit before Review or Touch ID", async () => {
  let stepUpCalled = 0;
  let openedTitle = "";
  const statusCalls = [];
  const originalDocument = globalThis.document;
  const originalFormData = globalThis.FormData;

  function makeElement(tagName) {
    const listeners = new Map();
    return {
      tagName: tagName.toUpperCase(),
      className: "",
      innerHTML: "",
      children: [],
      append(...nodes) {
        this.children.push(...nodes);
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      async triggerSubmit() {
        for (const fn of listeners.get("submit") || []) {
          await fn({ preventDefault() {} });
        }
      },
    };
  }

  let capturedForm = null;
  let currentAmount = "";
  globalThis.document = {
    createElement(tag) {
      const el = makeElement(tag);
      if (tag === "form") capturedForm = el;
      return el;
    },
  };
  globalThis.FormData = class {
    get(key) {
      if (key === "amount") return currentAmount;
      if (key === "to") return "0x7204edc117392562baf5afa485d10a6c9771313b";
      return "";
    }
  };

  try {
    const account = {
      account_id: "acct:1",
      name: "Spending",
      chain_namespace: "eip155:8453",
      network: "base-mainnet",
      method: "passkey",
      proof_type: "managed_evm",
      signing_available: true,
      assets: [{ symbol: "ETH", amount: "1.0", chain_namespace: "eip155:8453", network: "base-mainnet" }],
    };
    const flow = createWalletSendFlow({
      METHOD_LABELS: { passkey: "Passkey" },
      accountDisplayBalance: () => "1.0 ETH",
      buildViewAccounts: () => [account],
      closeModal: () => {},
      flowRow: (title, _sub, onClick) => ({ onClick, title }),
      flowStaticRow: () => ({}),
      formatAmount: (v) => v,
      getCurrentPrices: () => ({}),
      getCurrentRequests: () => [],
      getDisplayCurrency: () => "USD",
      isPasskeyManagedAccount,
      modalButton: (label, onClick) => ({ label, onClick }),
      notifyHomeSummaryChanged: () => {},
      openFlowModal: (title, subtitle, nodes) => {
        openedTitle = title;
        if (subtitle === "Choose an asset") {
          return nodes[0].onClick();
        }
      },
      openInfoModal: () => {},
      readText: (v) => String(v ?? "").trim(),
      refreshWalletState: async () => {},
      renderActivity: () => {},
      requestPasskeyStepUp: async () => {
        stepUpCalled += 1;
        return "tok";
      },
      fetchJson: async () => ({}),
      selectedOrDefaultAccount: () => account,
      setBusy: () => {},
      setCurrentRequests: () => {},
      shellHeaders: () => ({}),
      shortAddress: (a) => a,
      showStatus: (msg, tone) => statusCalls.push([msg, tone]),
      textNode: () => ({}),
      validateAddress,
    });

    flow.openSendFlow();
    assert.ok(capturedForm, "expected send form element");

    for (const [amount, expectedMessage] of [
      ["0,01", "Use a dot (.) for decimals."],
      ["0", "Enter a valid amount greater than zero."],
      ["0.000", "Enter a valid amount greater than zero."],
      ["abc", "Enter a valid amount greater than zero."],
      ["0.1234567890123456789", "Amount supports at most 18 decimal places."],
      ["340282366920938463464", "Amount is too large."],
      ["9".repeat(200), "Amount is too large."],
      ["0".repeat(500) + "9".repeat(25), "Amount is too large."],
    ]) {
      currentAmount = amount;
      openedTitle = "";
      await capturedForm.triggerSubmit();
      assert.equal(openedTitle, "", `amount ${amount} should not open Review`);
      assert.equal(stepUpCalled, 0);
      assert.equal(statusCalls.at(-1)?.[0], expectedMessage);
    }

    currentAmount = "0.0001";
    await capturedForm.triggerSubmit();
    assert.equal(openedTitle, "Review send");
    assert.equal(stepUpCalled, 0);

    openedTitle = "";
    currentAmount = "0".repeat(500) + "1";
    await capturedForm.triggerSubmit();
    assert.equal(openedTitle, "Review send");
    assert.equal(stepUpCalled, 0);
  } finally {
    globalThis.document = originalDocument;
    globalThis.FormData = originalFormData;
  }
});
