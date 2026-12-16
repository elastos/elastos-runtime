import {
  accountName,
  chainLabel,
  defaultIntentForAccount,
  defaultIntentLabel,
  isPasskeyManagedAccount,
  readText,
  shortAddress,
} from "./wallet-format.js?v=wallet-20260523a";
import { pulseCopied, setBusy, textNode } from "./wallet-render.js?v=wallet-20260523a";

export function createWalletAccountActions({
  buildViewAccounts,
  clearAccountSelection,
  closeModal,
  copyText,
  fetchJson,
  flowRow,
  flowStaticRow,
  getSelectedAccountId,
  modalButton,
  modalNode,
  notifyHomeSummaryChanged,
  openAccountDetail,
  openApprovalMethod,
  openFlowModal,
  openInfoModal,
  refreshWalletState,
  renderReceiveAddress,
  requestPasskeyStepUp,
  shellHeaders,
  showStatus,
}) {
  async function onAccountClick(event) {
    const menu = event.target && event.target.closest("[data-wallet-account-menu]");
    if (menu) {
      event.stopPropagation();
      openAccountMenu(menu.dataset.walletAccountMenu);
      return;
    }
    const copy = event.target && event.target.closest("[data-wallet-copy-address]");
    if (copy) {
      event.stopPropagation();
      await copyAddress(copy);
      return;
    }
    const detail = event.target && event.target.closest("[data-wallet-account-detail]");
    if (detail) {
      openAccountDetail(detail.dataset.walletAccountDetail);
    }
  }

  function openAccountMenu(accountId) {
    const account = buildViewAccounts().find((item) => item.account_id === accountId);
    if (!account) {
      return;
    }
    const grouped = groupedAccountRecords(account);
    const rows = [
      flowRow(
        getSelectedAccountId() === account.account_id ? "Show default wallet" : "Show in hero",
        account.network,
        () => {
          closeModal();
          if (getSelectedAccountId() === account.account_id) {
            clearAccountSelection();
          } else {
            openAccountDetail(account.account_id);
          }
        },
      ),
      flowRow("Rename", "Change display name", () => openRenameAccount(account)),
      flowRow("Receive", "Show QR code", () => renderReceiveAddress(account)),
      flowRow("Copy address", shortAddress(account.address), async () => {
        await copyText(account.address);
        closeModal();
        showStatus("Address copied.", "success");
      }),
      flowRow(
        "Use by default",
        grouped.length > 1 ? "Choose the exact network" : defaultIntentLabel(account),
        () => openDefaultAccountChoice(account),
      ),
    ];
    if (isPasskeyManagedAccount(account)) {
      rows.push(
        flowRow(
          "Show recovery key",
          grouped.length > 1 ? "Choose the exact network" : "Requires passkey",
          () => openRecoveryAccountChoice(account),
        ),
      );
    }
    rows.push(
      flowRow("Delete address", "Delete from Wallet", () => confirmDeleteAccount(account)),
    );
    openFlowModal("Address", account.name, rows);
  }

  function openRenameAccount(account) {
    const form = document.createElement("form");
    form.className = "wallet-flow-form";
    const field = document.createElement("label");
    field.append(document.createTextNode("Address name"));
    const input = document.createElement("input");
    input.name = "label";
    input.autocomplete = "off";
    input.maxLength = 80;
    input.value = account.name;
    field.append(input);
    form.append(field);
    if (groupedAccountRecords(account).length > 1) {
      form.append(
        textNode(
          "p",
          `This grouped card updates ${groupedAccountRecords(account).length} network records that share this address.`,
          "wallet-flow-hint",
        ),
      );
    }
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      renameAccountFromForm(account, form).catch((error) =>
        showStatus(String(error.message || error), "error"),
      );
    });
    openFlowModal("Rename address", account.network, [form], [
      modalButton("Cancel", closeModal, true),
      modalButton("Save", () => form.requestSubmit()),
    ]);
    input.focus();
    input.select();
  }

  async function renameAccountFromForm(account, form) {
    const data = new FormData(form);
    const label = readText(data.get("label"));
    if (!label) {
      showStatus("Enter an address name.", "error");
      return;
    }
    const button = modalNode.querySelector(
      ".wallet-modal-actions .wallet-button:not(.wallet-button-secondary)",
    );
    setBusy(button, true);
    try {
      await Promise.all(accountIds(account).map((accountId) =>
        fetchJson(`/api/apps/wallet/wallet/accounts/${encodeURIComponent(accountId)}`, {
          method: "PUT",
          headers: shellHeaders({ "content-type": "application/json" }),
          body: JSON.stringify({ label }),
        }),
      ));
      closeModal();
      showStatus(`${label} renamed.`, "success", { safe: true });
      await refreshWalletState();
    } catch (error) {
      showStatus(String(error.message || error), "error");
    } finally {
      setBusy(button, false);
    }
  }

  function confirmDeleteAccount(account) {
    const grouped = groupedAccountRecords(account);
    const warningText = grouped.length > 1
      ? `Delete ${account.name} from this Wallet. This grouped card removes ${grouped.length} network records that share this address. Export the recovery key first if you may need them later. Passkey confirmation is required for each record.`
      : `Delete ${account.name} from this Wallet. Export the recovery key first if this is a built-in address you may need later. Passkey confirmation is required.`;
    const warning = textNode(
      "p",
      warningText,
      "wallet-flow-hint",
    );
    openFlowModal("Delete address", account.network, [warning], [
      modalButton("Cancel", closeModal, true),
      modalButton("Delete", () => deleteAccount(account), true, true),
    ]);
  }

  async function deleteAccount(account) {
    const button = modalNode.querySelector(".wallet-modal-actions .wallet-button-danger");
    setBusy(button, true);
    try {
      for (const accountId of accountIds(account)) {
        const stepUpToken = await requestPasskeyStepUp(
          "wallet.account.delete",
          { account_id: accountId },
        );
        await fetchJson(`/api/apps/wallet/wallet/accounts/${encodeURIComponent(accountId)}`, {
          method: "DELETE",
          headers: shellHeaders({ "content-type": "application/json" }),
          body: JSON.stringify({ step_up_token: stepUpToken }),
        });
      }
      closeModal();
      clearAccountSelection();
      showStatus(`${account.name} deleted.`, "success", { safe: true });
      notifyHomeSummaryChanged();
      await refreshWalletState();
    } catch (error) {
      showStatus(String(error.message || error), "error");
    } finally {
      setBusy(button, false);
    }
  }

  async function showRecoveryKey(account) {
    if (!isPasskeyManagedAccount(account)) {
      openInfoModal(
        "Recovery",
        "This address is controlled by an external approval method. Recover it from that wallet.",
        { safe: true },
      );
      return;
    }
    openFlowModal("Passkey required", "Confirm with your passkey to view this address recovery key.", [
      textNode(
        "p",
        "The key is shown only after fresh passkey verification. Store it offline.",
        "wallet-flow-hint",
      ),
    ]);
    try {
      const stepUpToken = await requestPasskeyStepUp(
        "wallet.recovery-key.export",
        { account_id: account.account_id },
      );
      const payload = await fetchJson(
        `/api/apps/wallet/wallet/accounts/${encodeURIComponent(account.account_id)}/recovery-key`,
        {
          method: "POST",
          headers: shellHeaders({ "content-type": "application/json" }),
          body: JSON.stringify({ step_up_token: stepUpToken }),
        },
      );
      renderRecoveryKey(account, payload);
    } catch (error) {
      openInfoModal("Recovery", String(error.message || error));
    }
  }

  function renderRecoveryKey(account, payload) {
    const recoveryKey = {
      schema: "elastos.wallet.recovery-key/v1",
      account_id: readText(payload.account_id),
      chain_namespace: readText(payload.chain_namespace),
      address: readText(payload.address),
      secret_type: readText(payload.secret_type),
      private_key_hex: readText(payload.private_key_hex),
      note: readText(payload.note),
    };
    const recoveryKeyText = JSON.stringify(recoveryKey, null, 2);
    const note = textNode(
      "p",
      "Use the full Wallet recovery key JSON below to restore this built-in address.",
      "wallet-flow-hint",
    );
    const key = textNode("code", recoveryKeyText, "wallet-secret");
    const details = [
      flowStaticRow("Address", readText(account.name) || accountName(account)),
      flowStaticRow("Network", readText(account.network) || chainLabel(readText(account.chain_namespace))),
      flowStaticRow("Address", shortAddress(account.address)),
    ];
    const copy = modalButton("Copy key", async (button) => {
      await copyText(recoveryKeyText, "wallet.recovery-key");
      pulseCopied(button);
    });
    openFlowModal("Recovery key", "Keep this private.", [note, key, ...details], [
      modalButton("Done", closeModal, true),
      copy,
    ]);
  }

  async function setDefaultAccount(account, displayName = account.name) {
    await fetchJson("/api/apps/wallet/wallet/default", {
      method: "POST",
      headers: shellHeaders({ "content-type": "application/json" }),
      body: JSON.stringify({
        account_id: account.account_id,
        chain_namespace: account.chain_namespace,
        intent: defaultIntentForAccount(account),
      }),
    });
    closeModal();
    showStatus(
      `${readText(displayName) || accountName(account)} is now the default for ${defaultIntentLabel(account).toLowerCase()}.`,
      "success",
      { safe: true },
    );
    await refreshWalletState();
  }

  function accountIds(account) {
    return Array.isArray(account.account_ids) && account.account_ids.length > 0
      ? account.account_ids
      : [account.account_id];
  }

  function groupedAccountRecords(account) {
    if (Array.isArray(account.account_records) && account.account_records.length > 0) {
      return account.account_records;
    }
    return [account];
  }

  function exactRecordLabel(record) {
    return chainLabel(readText(record.chain_namespace));
  }

  function exactRecordDetail(record) {
    return shortAddress(readText(record.address));
  }

  function openDefaultAccountChoice(account) {
    const grouped = groupedAccountRecords(account);
    if (grouped.length <= 1) {
      return setDefaultAccount(account);
    }
    openFlowModal(
      "Use by default",
      "Choose the exact network",
      grouped.map((record) =>
        flowRow(
          exactRecordLabel(record),
          `${defaultIntentLabel(record)} · ${exactRecordDetail(record)}`,
          () => setDefaultAccount(record, account.name),
        )),
    );
  }

  function openRecoveryAccountChoice(account) {
    const grouped = groupedAccountRecords(account);
    if (grouped.length <= 1) {
      return showRecoveryKey(account);
    }
    openFlowModal(
      "Recovery key",
      "Choose the exact network",
      grouped.map((record) =>
        flowRow(
          exactRecordLabel(record),
          exactRecordDetail(record),
          () => showRecoveryKey(record),
        )),
    );
  }

  function onDocumentClick(event) {
    const openMethod = event.target && event.target.closest("[data-wallet-open-method]");
    if (openMethod) {
      openApprovalMethod(readText(openMethod.dataset.walletOpenMethod));
      return;
    }
    const copy = event.target && event.target.closest("[data-wallet-copy-address]");
    if (copy) {
      event.stopPropagation();
      copyAddress(copy);
    }
  }

  async function copyAddress(button) {
    const address = readText(button.dataset.walletCopyAddress);
    if (!address) {
      return;
    }
    setBusy(button, true);
    try {
      await copyText(address);
      pulseCopied(button);
      showStatus("Address copied.", "success");
    } catch (error) {
      showStatus(String(error.message || error), "error");
    } finally {
      setBusy(button, false);
    }
  }

  return {
    copyAddress,
    onAccountClick,
    onDocumentClick,
    openAccountMenu,
  };
}
