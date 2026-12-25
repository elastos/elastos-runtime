const KNOWN_SEND_OUTCOMES = new Set(["confirmed", "reverted", "submitted", "approved", "unknown"]);

export function resolveSendOutcome(payload, hash = "") {
  const rawOutcome = String(payload?.send_outcome ?? "").trim().toLowerCase();
  if (rawOutcome) {
    return KNOWN_SEND_OUTCOMES.has(rawOutcome) ? rawOutcome : "unknown";
  }
  if (payload?.completion_status === "complete") return "confirmed";
  if (payload?.completion_status === "pending" || hash) return "submitted";
  return "unknown";
}

export function sendOutcomeStatus(outcome, hash, shortAddress) {
  if (outcome === "reverted") {
    return [hash ? `Transaction reverted: ${shortAddress(hash)}` : "Transaction reverted.", "error"];
  }
  if (outcome === "submitted") {
    return [hash ? `Transaction submitted: ${shortAddress(hash)}` : "Transaction submitted — awaiting confirmation.", "muted"];
  }
  if (outcome === "approved") {
    return ["Approved — awaiting broadcast.", "muted"];
  }
  if (outcome === "confirmed") {
    return [hash ? `Transaction confirmed: ${shortAddress(hash)}` : "Transaction confirmed.", "success"];
  }
  return ["Transaction outcome unknown — check network status before retrying.", "muted"];
}

export function canonicalSendAmountWei(amount) {
  const value = String(amount ?? "").trim();
  if (!/^(?:\d+(?:\.\d+)?|\.\d+)$/.test(value) || /^0*(?:\.0*)?$/.test(value)) {
    return null;
  }
  const [whole = "", fraction = ""] = value.split(".");
  if (fraction.length > 18) {
    return null;
  }
  const significantWhole = whole.replace(/^0+/, "");
  if (significantWhole.length > 21) {
    return null;
  }
  const wei = BigInt(significantWhole || "0") * 10n ** 18n + BigInt(fraction.padEnd(18, "0"));
  if (wei <= 0n || wei > (1n << 128n) - 1n) {
    return null;
  }
  return wei.toString();
}

export function canonicalSendIntentKey(account, amount, to) {
  const canonicalAmount = canonicalSendAmountWei(amount) ?? String(amount ?? "").trim();
  return `elastos:wallet:send-intent:${account.account_id}:${account.chain_namespace}:${String(to || "").toLowerCase()}:${canonicalAmount}`;
}

export function createWalletSendFlow({
  METHOD_LABELS,
  accountDisplayBalance,
  buildViewAccounts,
  closeModal,
  fetchJson,
  flowRow,
  flowStaticRow,
  formatAmount,
  getCurrentPrices,
  getCurrentRequests,
  getDisplayCurrency,
  isPasskeyManagedAccount,
  modalButton,
  notifyHomeSummaryChanged,
  openFlowModal,
  readText,
  refreshWalletState,
  renderActivity,
  requestPasskeyStepUp,
  selectedOrDefaultAccount,
  setBusy,
  setCurrentRequests,
  shellHeaders,
  shortAddress,
  showStatus,
  textNode,
  validateAddress,
}) {
  function openSendFlow() {
    const accounts = buildViewAccounts();
    const selected = selectedOrDefaultAccount(accounts);
    const sendableAccounts = accounts.filter(canSendFromAccount);
    if (accounts.length === 0) {
      openFlowModal(
        "Send",
        "Create or import a Wallet address before sending funds.",
        [
          textNode(
            "p",
            "Create an EVM or Bitcoin address from Addresses, or import a Wallet key there.",
            "wallet-flow-hint",
          ),
        ],
        [modalButton("Done", closeModal)],
      );
      return;
    }
    if (sendableAccounts.length === 0) {
      const rows = accounts.length
        ? accounts.map((account) =>
            flowStaticRow(account.name, sendAccountStatusMessage(account)),
          )
        : [
            textNode(
              "p",
              "Create a passkey-managed EVM address before sending on an EVM chain.",
              "wallet-flow-hint",
            ),
          ];
      openFlowModal("Send", "No signing address available", rows, [
        modalButton("Done", closeModal),
      ]);
      return;
    }
    const fundedSendableAccounts = sendableAccounts.filter((account) => account.assets.length > 0);
    if (selected && canSendFromAccount(selected) && selected.assets.length > 0) {
      renderSendAssetStep(selected);
      return;
    }
    if ((!selected || !canSendFromAccount(selected) || selected.assets.length === 0)
      && fundedSendableAccounts.length === 1) {
      renderSendAssetStep(fundedSendableAccounts[0]);
      return;
    }
    const rows = [];
    if (selected) {
      rows.push(
        textNode(
          "p",
          `${selected.name}: ${sendAccountStatusMessage(selected)}`,
          "wallet-flow-hint",
        ),
      );
    }
    rows.push(
      ...sendableAccounts.map((account) =>
        flowRow(
          account.name,
          account.assets.length > 0
            ? accountDisplayBalance(account, getCurrentPrices(), getDisplayCurrency())
            : "Unfunded",
          () => renderSendAssetStep(account),
        ),
      ),
    );
    openFlowModal("Send", "Choose a signing address", rows);
  }

  function renderSendAssetStep(account) {
    if (account.assets.length === 0) {
      openFlowModal(
        "Send",
        account.name,
        [
          textNode(
            "p",
            "This address is unfunded. Receive assets before sending.",
            "wallet-flow-hint",
          ),
        ],
        [modalButton("Back", openSendFlow, true), modalButton("Done", closeModal)],
      );
      return;
    }
    openFlowModal(
      "Send",
      "Choose an asset",
      account.assets.map((asset) =>
        flowRow(
          `${formatAmount(asset.amount)} ${asset.symbol}`,
          asset.network || account.name,
          () => renderSendForm(account, asset),
        ),
      ),
    );
  }

  function renderSendForm(account, asset) {
    const sendAccount = accountForAsset(account, asset);
    const form = document.createElement("form");
    form.className = "wallet-flow-form";
    form.innerHTML = `
      <label>Amount <input name="amount" inputmode="decimal" autocomplete="off" maxlength="64" placeholder="0.00"></label>
      <label>To address <input name="to" autocomplete="off" placeholder="${sendAccount.chain_namespace.startsWith("eip155:") ? "0x..." : "bc1q..."}"></label>
    `;
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const data = new FormData(form);
      const amount = readText(data.get("amount"));
      const to = readText(data.get("to"));
      if (amount.includes(",")) {
        showStatus("Use a dot (.) for decimals.", "error");
        return;
      }
      if (!/^(?:\d+(?:\.\d+)?|\.\d+)$/.test(amount) || /^0*(?:\.0*)?$/.test(amount)) {
        showStatus("Enter a valid amount greater than zero.", "error");
        return;
      }
      const [whole = "", fraction = ""] = amount.split(".");
      if (fraction.length > 18) {
        showStatus("Amount supports at most 18 decimal places.", "error", { safe: true });
        return;
      }
      const significantWhole = whole.replace(/^0+/, "");
      if (significantWhole.length > 21) {
        showStatus("Amount is too large.", "error", { safe: true });
        return;
      }
      if (!canonicalSendAmountWei(amount)) {
        showStatus("Amount is too large.", "error", { safe: true });
        return;
      }
      if (!to || !validateAddress(to, sendAccount.chain_namespace)) {
        showStatus("Enter a valid amount and address.", "error");
        return;
      }
      renderSendReview(sendAccount, asset, amount, to);
    });
    const next = modalButton("Review", () => form.requestSubmit());
    openFlowModal(
      "Send",
      `${account.name} · ${asset.symbol}`,
      [form],
      [modalButton("Cancel", closeModal, true), next],
    );
  }

  function accountForAsset(account, asset) {
    return {
      ...account,
      account_id: asset.account_id || account.account_id,
      chain_namespace: asset.chain_namespace || account.chain_namespace,
      network: asset.network || account.network,
    };
  }

  function renderSendReview(account, asset, amount, to) {
    const rows = [
      flowStaticRow("From", account.name),
      flowStaticRow("To", shortAddress(to)),
      flowStaticRow("Amount", `${amount} ${asset.symbol}`),
      flowStaticRow("Network", account.network),
      flowStaticRow("Signer", METHOD_LABELS[account.method] || "Unknown"),
    ];
    const unavailableReason = sendUnavailableReason(account);
    if (unavailableReason) {
      rows.push(flowStaticRow("Status", unavailableReason));
    }
    const sign = modalButton("Sign", (button) =>
      sendTransactionFromReview(account, amount, to, button),
    );
    sign.disabled = Boolean(unavailableReason);
    openFlowModal("Review send", "Confirm details", rows, [
      modalButton("Back", () => renderSendForm(account, asset), true),
      sign,
    ]);
  }

  function sendUnavailableReason(account) {
    if (canSendFromAccount(account)) {
      return "";
    }
    if (!account.chain_namespace || !account.chain_namespace.startsWith("eip155:")) {
      return "Sending currently supports built-in EVM addresses protected by your passkey.";
    }
    if (!["eip155:20", "eip155:8453"].includes(account.chain_namespace)) {
      return "This EVM network is not available yet.";
    }
    if (!isPasskeyManagedAccount(account)) {
      return "Open the approval method for this address to send.";
    }
    if (account.signing_status === "managed_key_missing") {
      return "This built-in address is missing its local signing key. Import this address's Wallet recovery key or create a new address.";
    }
    if (account.signing_status === "managed_key_unavailable") {
      return "This address cannot be unlocked on this device. Import its Wallet recovery key or create a new address.";
    }
    if (!managedAccountCanSign(account)) {
      return "This built-in address cannot sign on this device yet.";
    }
    return "";
  }

  function canSendFromAccount(account) {
    return (
      Boolean(account) &&
      ["eip155:20", "eip155:8453"].includes(account.chain_namespace) &&
      isPasskeyManagedAccount(account) &&
      managedAccountCanSign(account)
    );
  }

  function managedAccountCanSign(account) {
    return (
      account.signing_available === true ||
      account.signing_status === "managed_key_available"
    );
  }

  function sendAccountStatusMessage(account) {
    return sendUnavailableReason(account) || "Ready to sign on this device.";
  }

  const pendingSendIntents = new Map();

  function sendIntentKey(account, amount, to) {
    return canonicalSendIntentKey(account, amount, to);
  }

  function getOrCreateSendIntentId(account, amount, to) {
    const key = sendIntentKey(account, amount, to);
    for (const store of [window.localStorage, window.sessionStorage]) {
      try {
        const saved = store?.getItem(key);
        if (saved && /^[A-Za-z0-9_-]{16,64}$/.test(saved)) return saved;
      } catch {}
    }
    if (pendingSendIntents.has(key)) return pendingSendIntents.get(key);
    const created = (window.crypto?.randomUUID?.() || `send-${Date.now()}-${Math.random().toString(16).slice(2)}`).replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64);
    const id = created.length >= 16 ? created : `${created}${"0".repeat(16 - created.length)}`;
    pendingSendIntents.set(key, id);
    for (const store of [window.localStorage, window.sessionStorage]) {
      try {
        store?.setItem(key, id);
      } catch {}
    }
    return id;
  }

  function clearSendIntentId(account, amount, to) {
    const key = sendIntentKey(account, amount, to);
    pendingSendIntents.delete(key);
    for (const store of [window.localStorage, window.sessionStorage]) {
      try {
        store?.removeItem(key);
      } catch {}
    }
  }

  async function sendTransactionFromReview(account, amount, to, button) {
    setBusy(button, true);
    showStatus("Confirm with your passkey to sign.", "muted");
    try {
      const clientIntentId = getOrCreateSendIntentId(account, amount, to);
      const intent = {
        account_id: account.account_id,
        chain_namespace: account.chain_namespace,
        to,
        amount,
        client_intent_id: clientIntentId,
      };
      const stepUpToken = await requestPasskeyStepUp("wallet.send", intent);
      const payload = await fetchJson("/api/apps/wallet/wallet/send", {
        method: "POST",
        headers: shellHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({
          ...intent,
          step_up_token: stepUpToken,
        }),
      });
      const hash = readText(payload.transaction_hash);
      const outcome = resolveSendOutcome(payload, hash);
      if (outcome === "confirmed" || outcome === "reverted") {
        clearSendIntentId(account, amount, to);
      }
      closeModal();
      const [message, tone] = sendOutcomeStatus(outcome, hash, shortAddress);
      showStatus(message, tone);
      notifyHomeSummaryChanged();
      recordSendActivity(payload, account, outcome);
      await refreshWalletState();
      schedulePostSendBalanceRefresh();
    } catch (error) {
      showStatus(String(error.message || error), "error");
    } finally {
      setBusy(button, false);
    }
  }

  function recordSendActivity(payload, account, outcome) {
    const request = payload && payload.approval_request;
    if (!request || !request.request_id) {
      return;
    }
    const status = outcome === "confirmed"
      ? "completed"
      : outcome === "reverted"
      ? "failed"
      : "approved";
    const entry = {
      ...request,
      status,
      effect_outcome: outcome,
      capsule_id: "wallet",
      address: request.address || account.address,
      completed_at: outcome === "confirmed" || outcome === "reverted"
        ? Math.floor(Date.now() / 1000)
        : request.completed_at,
      transaction_hash: readText(payload.transaction_hash),
    };
    const currentRequests = getCurrentRequests();
    const nextRequests = [
      entry,
      ...currentRequests.filter((item) => item.request_id !== entry.request_id),
    ];
    setCurrentRequests(nextRequests);
    renderActivity(nextRequests);
  }

  function schedulePostSendBalanceRefresh() {
    [2500, 7000, 15000].forEach((delay) => {
      window.setTimeout(() => {
        refreshWalletState().catch((error) =>
          showStatus(String(error.message || error), "error"),
        );
      }, delay);
    });
  }

  return {
    canSendFromAccount,
    openSendFlow,
    sendUnavailableReason,
  };
}
