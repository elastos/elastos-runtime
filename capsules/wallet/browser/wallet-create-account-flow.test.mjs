import assert from "node:assert/strict";
import test from "node:test";

import { createWalletCreateAccountFlow } from "./wallet-create-account-flow.js";

function setupFlow() {
  const statuses = [];
  const listeners = new Map();
  let lastForm = null;
  let lastButtons = [];
  const capturedRows = [];

  globalThis.document = {
    createElement(tag) {
      assert.equal(tag, "form");
      lastForm = {
        className: "",
        innerHTML: "",
        values: new Map(),
        addEventListener(type, fn) {
          listeners.set(type, fn);
        },
        requestSubmit() {
          const fn = listeners.get("submit");
          return fn ? fn({ preventDefault() {} }) : undefined;
        },
      };
      return lastForm;
    },
  };
  globalThis.FormData = class {
    constructor(form) {
      this.form = form;
    }
    get(key) {
      return this.form.values.get(key) ?? null;
    }
  };

  const flow = createWalletCreateAccountFlow({
    MANAGED_CHAIN_NAMESPACES: ["eip155:8453", "bip122:000000000019d6689c085ae165831e93"],
    buildViewAccounts: () => [],
    closeModal() {},
    fetchJson: async () => ({ ok: true }),
    flowRow: (title, _desc, onSelect) => {
      const row = { title, onSelect };
      capturedRows.push(row);
      return row;
    },
    modalButton: (label, onClick, secondary = false) => ({ label, onClick, secondary }),
    modalNode: { querySelector: () => ({ disabled: false }) },
    nextAccountName: () => "Savings",
    notifyHomeSummaryChanged() {},
    openFlowModal(_title, _subtitle, _body, buttons) {
      lastButtons = buttons;
    },
    readText: (value) => (typeof value === "string" ? value.trim() : ""),
    refreshWalletState: async () => {},
    requestPasskeyStepUp: async () => "step-up-token",
    setBusy() {},
    shellHeaders: (extra) => extra,
    showStatus(message, tone) {
      statuses.push({ message, tone });
    },
  });

  const flush = () => new Promise((resolve) => setTimeout(resolve, 0));

  return {
    flow,
    statuses,
    capturedRows,
    flush,
    getLastForm: () => lastForm,
    getLastButtons: () => lastButtons,
  };
}

test("creating EVM or Bitcoin addresses reminds the owner to save a new Recovery Kit", async () => {
  const { flow, statuses, capturedRows, flush, getLastForm, getLastButtons } = setupFlow();

  await flow.onCreateManagedWallet({ preventDefault() {} });
  for (const row of capturedRows) {
    row.onSelect();
    getLastForm().values.set("label", row.title === "EVM" ? "Base" : "Vault");
    getLastButtons().find((button) => button.label === "Create").onClick();
    await flush();
  }

  assert.equal(statuses.length, 2);
  assert.match(statuses[0].message, /Base EVM address created\./);
  assert.match(statuses[0].message, /Save a new Recovery Kit in System to include this address\./);
  assert.match(statuses[1].message, /Vault created\./);
  assert.match(statuses[1].message, /Save a new Recovery Kit in System to include this address\./);
});

test("importing a Wallet recovery key reminds the owner to save a new Recovery Kit", async () => {
  const { flow, statuses, flush, getLastForm, getLastButtons } = setupFlow();

  flow.openImportRecoveryKeyFlow();
  getLastForm().values.set(
    "recovery_key",
    JSON.stringify({ schema: "elastos.wallet.recovery-key/v1", chain_namespace: "eip155:8453" }),
  );
  getLastForm().values.set("label", "Recovered");
  getLastButtons().find((button) => button.label === "Import").onClick();
  await flush();

  assert.equal(statuses.length, 1);
  assert.equal(statuses[0].tone, "success");
  assert.match(statuses[0].message, /Wallet recovery key imported\./);
  assert.match(statuses[0].message, /Save a new Recovery Kit in System to include this address\./);
});
