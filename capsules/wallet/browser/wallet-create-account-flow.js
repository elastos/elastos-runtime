export function createWalletCreateAccountFlow({
  MANAGED_CHAIN_NAMESPACES,
  buildViewAccounts,
  closeModal,
  fetchJson,
  flowRow,
  modalButton,
  modalNode,
  nextAccountName,
  notifyHomeSummaryChanged,
  openFlowModal,
  readText,
  refreshWalletState,
  requestPasskeyStepUp,
  setBusy,
  shellHeaders,
  showStatus,
}) {
  const evmChainNamespaces = MANAGED_CHAIN_NAMESPACES.filter((namespace) =>
    namespace.startsWith("eip155:"),
  );
  const bitcoinChainNamespace = MANAGED_CHAIN_NAMESPACES.find((namespace) =>
    namespace.startsWith("bip122:"),
  );

  async function onCreateManagedWallet(event) {
    event.preventDefault();
    openCreateAccountFlow();
  }

  function openCreateAccountFlow() {
    const rows = [];
    if (evmChainNamespaces.length > 0) {
      rows.push(
        flowRow(
          "EVM",
          "One passkey-controlled address for ESC, Base, and supported EVM networks.",
          () => openCreateAccountTypeForm("evm"),
        ),
      );
    }
    if (bitcoinChainNamespace) {
      rows.push(
        flowRow(
          "Bitcoin",
          "Native Bitcoin address controlled by this passkey.",
          () => openCreateAccountTypeForm("bitcoin"),
        ),
      );
    }
    openFlowModal(
      "Create address",
      "Choose the address type you want to create.",
      rows,
      [modalButton("Cancel", closeModal, true)],
    );
  }

  function openCreateAccountTypeForm(accountType) {
    const form = document.createElement("form");
    form.className = "wallet-flow-form";
    const defaultLabel = accountType === "bitcoin" ? "Savings" : "EVM address";
    form.innerHTML = `
      <label>Name <input name="label" autocomplete="off" maxlength="40" placeholder="${defaultLabel}"></label>
    `;
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      createManagedAccountFromForm(form, accountType).catch((error) =>
        showStatus(String(error.message || error), "error"),
      );
    });
    openFlowModal(
      "Create address",
      accountType === "bitcoin"
        ? "Create a native Bitcoin address."
        : "Create an EVM address for supported networks.",
      [form],
      [
        modalButton("Back", openCreateAccountFlow, true),
        modalButton("Create", () => form.requestSubmit()),
      ],
    );
  }

  async function createManagedAccountFromForm(form, accountType) {
    const data = new FormData(form);
    const targetNamespaces =
      accountType === "bitcoin"
        ? [bitcoinChainNamespace].filter(Boolean)
        : evmChainNamespaces.slice(0, 1);
    const firstNamespace = targetNamespaces[0];
    const label =
      readText(data.get("label")) ||
      (accountType === "bitcoin"
        ? nextAccountName(
            firstNamespace,
            buildViewAccounts().map((account) => account.name),
          )
        : "EVM address");
    if (targetNamespaces.length === 0) {
      showStatus("This address type is not available yet.", "error");
      return;
    }
    const submit = modalNode.querySelector(
      ".wallet-modal-actions .wallet-button:not(.wallet-button-secondary)",
    );
    setBusy(submit, true);
    try {
      for (const [index, chainNamespace] of targetNamespaces.entries()) {
        await fetchJson("/api/apps/wallet/wallet/managed", {
          method: "POST",
          headers: shellHeaders({ "content-type": "application/json" }),
          body: JSON.stringify({
            chain_namespace: chainNamespace,
            label,
            create_new: index === 0,
          }),
        });
      }
      closeModal();
      showStatus(
        accountType === "bitcoin"
          ? `${label} created. Save a new Recovery Kit in System to include this address.`
          : `${label} EVM address created. Save a new Recovery Kit in System to include this address.`,
        "success",
      );
      notifyHomeSummaryChanged();
      await refreshWalletState();
    } catch (error) {
      showStatus(String(error.message || error), "error");
    } finally {
      setBusy(submit, false);
    }
  }

  function openImportRecoveryKeyFlow() {
    const form = document.createElement("form");
    form.className = "wallet-flow-form";
    form.innerHTML = `
      <label>Wallet recovery key
        <textarea name="recovery_key" rows="8" spellcheck="false" placeholder="Paste your Wallet recovery key"></textarea>
      </label>
      <label>Name <input name="label" autocomplete="off" maxlength="40" placeholder="Recovered address"></label>
      <p class="wallet-flow-hint">Paste one Wallet recovery key. To restore from a Recovery Kit, open System and choose Import Recovery Kit. A Recovery Kit does not contain your files.</p>
    `;
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      importRecoveryKeyFromForm(form).catch((error) =>
        showStatus(String(error.message || error), "error"),
      );
    });
    openFlowModal(
      "Import recovery key",
      "Requires fresh passkey verification.",
      [form],
      [
        modalButton("Cancel", closeModal, true),
        modalButton("Import", () => form.requestSubmit()),
      ],
    );
  }

  async function importRecoveryKeyFromForm(form) {
    const data = new FormData(form);
    const recoveryKeyText = readText(data.get("recovery_key"));
    const label = readText(data.get("label"));
    if (!recoveryKeyText) {
      showStatus("Paste a Wallet recovery key.", "error");
      return;
    }
    let recoveryKey;
    try {
      recoveryKey = JSON.parse(recoveryKeyText);
    } catch {
      showStatus("Recovery key must be valid JSON.", "error");
      return;
    }
    if (!recoveryKey || recoveryKey.schema !== "elastos.wallet.recovery-key/v1") {
      showStatus("This is not a valid Wallet recovery key.", "error");
      return;
    }
    const submit = modalNode.querySelector(
      ".wallet-modal-actions .wallet-button:not(.wallet-button-secondary)",
    );
    setBusy(submit, true);
    try {
      const intent = {
        recovery_key: recoveryKey,
        label: label || null,
      };
      const stepUpToken = await requestPasskeyStepUp(
        "wallet.recovery-key.import",
        intent,
      );
      await fetchJson("/api/apps/wallet/wallet/accounts/import-recovery-key", {
        method: "POST",
        headers: shellHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({
          step_up_token: stepUpToken,
          ...intent,
        }),
      });
      closeModal();
      showStatus(
        "Wallet recovery key imported. Save a new Recovery Kit in System to include this address.",
        "success",
      );
      notifyHomeSummaryChanged();
      await refreshWalletState();
    } catch (error) {
      showStatus(String(error.message || error), "error");
    } finally {
      setBusy(submit, false);
    }
  }

  return {
    onCreateManagedWallet,
    openCreateAccountFlow,
    openImportRecoveryKeyFlow,
  };
}
