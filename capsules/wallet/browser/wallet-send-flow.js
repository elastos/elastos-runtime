const KNOWN_SEND_OUTCOMES = new Set(["confirmed", "reverted", "submitted", "approved", "unknown"]);

export function resolveSendOutcome(payload, hash = "") {
  const rawOutcome = String(payload?.send_outcome ?? "").trim().toLowerCase();
  if (rawOutcome) {
    return KNOWN_SEND_OUTCOMES.has(rawOutcome) ? rawOutcome : "unknown";
  }
  const receiptStatus = String(
    payload?.receipt?.receipt?.status ?? payload?.receipt?.status ?? payload?.receipt_status ?? "",
  ).trim().toLowerCase();
  if (receiptStatus === "0x0" || receiptStatus === "reverted" || receiptStatus === "failed") {
    return "reverted";
  }
  if (receiptStatus === "0x1" || receiptStatus === "confirmed") {
    return "confirmed";
  }
  if (payload?.receipt) return "submitted";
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

export function createSendIntentId() {
  const raw = (
    globalThis.crypto?.randomUUID?.()
    || `send-${Date.now()}-${Math.random().toString(16).slice(2)}-${Math.random().toString(16).slice(2)}`
  )
    .replace(/[^A-Za-z0-9_-]/g, "")
    .slice(0, 64);
  return raw.length >= 16 ? raw : `${raw}${"0".repeat(16 - raw.length)}`;
}

export function safeWebStorage(kind) {
  try {
    return globalThis.window?.[kind] || null;
  } catch {
    return null;
  }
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
    const sendableAssets = account.assets.filter((asset) => !asset.token_address);
    if (sendableAssets.length === 0) {
      const hasTokens = account.assets.some((asset) => Boolean(asset.token_address));
      openFlowModal(
        "Send",
        account.name,
        [
          textNode(
            "p",
            hasTokens
              ? "Wallet can send ETH and ELA. USDC sending is not available yet."
              : "This address is unfunded for native sends. Receive native assets before sending.",
            "wallet-flow-hint",
          ),
        ],
        [modalButton("Back", openSendFlow, true), modalButton("Done", closeModal)],
      );
      return;
    }
    const availableSendable = sendableAssets.filter(
      (asset) => asset.unavailable !== true && asset.amount !== null && asset.amount !== undefined,
    );
    if (sendableAssets.length === 1 && availableSendable.length === 1) {
      renderSendForm(account, availableSendable[0]);
      return;
    }
    openFlowModal(
      "Send",
      "Choose an asset",
      sendableAssets.map((asset) => {
        const unavailable = asset.unavailable === true || asset.amount === null || asset.amount === undefined;
        const row = flowRow(
          unavailable ? `Unavailable ${asset.symbol}` : `${formatAmount(asset.amount)} ${asset.symbol}`,
          asset.network || account.name,
          unavailable ? () => {} : () => renderSendForm(account, asset),
        );
        if (unavailable) {
          row.disabled = true;
          row.setAttribute?.("aria-disabled", "true");
        }
        return row;
      }),
    );
  }

  const uncertainSends = new Map();

  function applyUncertainSends(requests) {
    if (!uncertainSends.size) {
      return requests;
    }
    const seen = new Set();
    const overlaid = requests.map((request) => {
      const intentId = readText(request?.client_intent_id);
      if (!intentId || !uncertainSends.has(intentId)) {
        return request;
      }
      seen.add(intentId);
      return {
        ...request,
        effect_outcome: "unknown",
        resume_send_available: false,
      };
    });
    for (const [intentId, entry] of uncertainSends) {
      if (!seen.has(intentId)) {
        overlaid.unshift({
          ...entry,
          effect_outcome: "unknown",
          resume_send_available: false,
        });
      }
    }
    return overlaid;
  }

  function renderSendForm(account, asset) {
    const sendAccount = accountForAsset(account, asset);
    const form = document.createElement("form");
    form.className = "wallet-flow-form";
    form.innerHTML = `
      <label>Amount <input name="amount" inputmode="decimal" autocomplete="off" maxlength="64" placeholder="0.00"></label>
      <label>To address <input name="to" autocomplete="off" placeholder="${sendAccount.chain_namespace.startsWith("eip155:") ? "0x..." : "bc1q..."}"></label>
    `;
    const next = modalButton("Review", () => form.requestSubmit());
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
      void renderSendReview(sendAccount, asset, amount, to, next);
    });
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

  function matchesSendTarget(request, account, targetWei, targetTo) {
    if (readText(request?.capsule_id) !== "wallet") return false;
    if (!readText(request?.client_intent_id)) return false;
    const reqAccount = readText(request.account_id);
    if (reqAccount && reqAccount !== account.account_id) return false;
    const reqNamespace = readText(request.chain_namespace);
    if (reqNamespace && reqNamespace !== account.chain_namespace) return false;
    if (readText(request.send_to).toLowerCase() !== targetTo) return false;
    const reqValue = readText(request.send_value_hex);
    if (!reqValue) return false;
    try {
      return BigInt(reqValue).toString() === targetWei;
    } catch {
      return false;
    }
  }

  function uncertainSendFor(account, amount, to) {
    const targetWei = canonicalSendAmountWei(amount);
    const targetTo = String(to || "").trim().toLowerCase();
    if (!targetWei || !targetTo) {
      return null;
    }
    for (const entry of uncertainSends.values()) {
      if (matchesSendTarget(entry, account, targetWei, targetTo)) {
        return entry;
      }
    }
    return null;
  }

  function matchingPendingSend(account, amount, to) {
    const targetWei = canonicalSendAmountWei(amount);
    const targetTo = String(to || "").trim().toLowerCase();
    if (!targetWei || !targetTo) {
      return null;
    }
    return getCurrentRequests().find((request) => {
      if (!matchesSendTarget(request, account, targetWei, targetTo)) return false;
      const outcome = readText(request.effect_outcome || request.outcome).toLowerCase();
      return ["submitted", "approved", "unknown"].includes(outcome);
    }) || uncertainSendFor(account, amount, to);
  }

  async function reconcileUncertainIntent(intentId) {
    const original = uncertainSends.get(intentId) || null;
    try {
      const payload = await fetchJson("/api/apps/wallet/wallet/send/reconcile", {
        method: "POST",
        headers: shellHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({ client_intent_id: intentId }),
      });
      uncertainSends.delete(intentId);
      const hash = readText(payload.transaction_hash);
      const outcome = resolveSendOutcome(payload, hash);
      recordSendActivity(payload, payload.approval_request || original || {}, outcome, {
        client_intent_id: outcome === "confirmed" || outcome === "reverted" ? "" : intentId,
        send_to: readText(payload.send_to) || original?.send_to,
        send_value_hex: readText(payload.send_value_hex) || original?.send_value_hex,
        send_network: readText(payload.network) || original?.send_network,
        chain_namespace: readText(payload.chain_namespace) || original?.chain_namespace,
        resume_send_available: payload.resume_send_available === true,
      });
      return { reconciled: true, outcome, payload, hash };
    } catch (error) {
      if (error?.status === 404) {
        uncertainSends.delete(intentId);
        return { reconciled: false, notFound: true };
      }
      return { reconciled: false, error };
    }
  }

  async function renderSendReview(account, asset, amount, to, reviewButton = null) {
    let priorTerminal = null;
    const uncertain = uncertainSendFor(account, amount, to);
    if (uncertain) {
      setBusy(reviewButton, true);
      try {
        const result = await reconcileUncertainIntent(uncertain.client_intent_id);
        if (result.reconciled) {
          await refreshWalletState().catch(() => {});
          if (result.outcome === "confirmed" || result.outcome === "reverted") {
            priorTerminal = result;
            const [message, tone] = sendOutcomeStatus(result.outcome, result.hash, shortAddress);
            showStatus(message, tone);
          }
        }
      } finally {
        setBusy(reviewButton, false);
      }
    }
    let activeIntentId = createSendIntentId();
    const pendingMatch = priorTerminal ? null : matchingPendingSend(account, amount, to);
    const pendingUnreconciled = Boolean(
      pendingMatch && uncertainSends.has(readText(pendingMatch.client_intent_id)),
    );
    const rows = [
      flowStaticRow("From", account.name),
      flowStaticRow("To", to, "wallet-recipient"),
      flowStaticRow("Amount", `${amount} ${asset.symbol}`),
      flowStaticRow("Network", account.network),
      flowStaticRow("Signer", METHOD_LABELS[account.method] || "Unknown"),
    ];
    const actions = [modalButton("Back", () => renderSendForm(account, asset), true)];
    if (priorTerminal) {
      const priorLabel = priorTerminal.hash
        ? `An earlier identical send (${shortAddress(priorTerminal.hash)}) ${priorTerminal.outcome}.`
        : `An earlier identical send ${priorTerminal.outcome}.`;
      rows.push(flowStaticRow("Previous send", priorLabel));
    } else if (pendingMatch) {
      const pendingHash = readText(pendingMatch.transaction_hash);
      const pendingNote = pendingUnreconciled
        ? "Reconcile the earlier uncertain send before sending again."
        : pendingHash
        ? `An earlier identical send (${shortAddress(pendingHash)}) is still pending or uncertain.`
        : "An earlier identical send is still pending or uncertain.";
      rows.push(flowStaticRow("Pending send", pendingNote));
      if (!pendingUnreconciled && pendingMatch.resume_send_available === true) {
        actions.push(
          modalButton(
            "Resume send",
            () => openResumeSendModal(pendingMatch),
            true,
          ),
        );
      }
      actions.push(
        modalButton(
          "Check earlier send status",
          (button) => reconcileSendByIntentId(readText(pendingMatch.client_intent_id), button),
          true,
        ),
      );
    }
    const unavailableReason = sendUnavailableReason(account);
    if (unavailableReason) {
      rows.push(flowStaticRow("Status", unavailableReason));
    }
    const requireExplicitRepeat = Boolean(priorTerminal || pendingMatch);
    const sign = modalButton(requireExplicitRepeat ? "Send new payment" : "Sign", (button) =>
      sendTransactionFromReview(account, amount, to, activeIntentId, button, () => {
        activeIntentId = "";
      }),
    );
    sign.disabled = Boolean(unavailableReason) || pendingUnreconciled;
    actions.push(sign);
    openFlowModal("Review send", "Confirm details", rows, actions);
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

  async function sendTransactionFromReview(account, amount, to, clientIntentId, button, onTerminal) {
    setBusy(button, true);
    const intentId = clientIntentId || createSendIntentId();
    try {
      if (uncertainSends.has(intentId)) {
        const check = await reconcileUncertainIntent(intentId);
        if (check.reconciled) {
          if (check.outcome === "confirmed" || check.outcome === "reverted") {
            onTerminal?.();
          }
          closeModal();
          const [message, tone] = sendOutcomeStatus(check.outcome, check.hash, shortAddress);
          showStatus(message, tone);
          notifyHomeSummaryChanged();
          await refreshWalletState();
          if (check.outcome !== "confirmed" && check.outcome !== "reverted") {
            schedulePostSendBalanceRefresh();
          }
          return;
        }
        if (!check.notFound) {
          showStatus(
            check.error?.status
              ? String(check.error.message || check.error)
              : "Transaction outcome unknown — check network status before retrying.",
            check.error?.status ? "error" : "muted",
          );
          return;
        }
      }
      showStatus("Confirm with your passkey to sign.", "muted");
      const intent = {
        account_id: account.account_id,
        chain_namespace: account.chain_namespace,
        to,
        amount,
        client_intent_id: intentId,
      };
      const stepUpToken = await requestPasskeyStepUp("wallet.send", intent);
      const wei = canonicalSendAmountWei(amount);
      uncertainSends.set(intentId, {
        request_id: `uncertain:${intentId}`,
        capsule_id: "wallet",
        intent: "transaction_intent",
        status: "approved",
        effect_outcome: "unknown",
        account_id: account.account_id,
        chain_namespace: account.chain_namespace,
        address: account.address,
        client_intent_id: intentId,
        send_to: to,
        send_value_hex: wei ? `0x${BigInt(wei).toString(16)}` : "",
        created_at: Math.floor(Date.now() / 1000),
      });
      const payload = await fetchJson("/api/apps/wallet/wallet/send", {
        method: "POST",
        headers: shellHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({
          ...intent,
          step_up_token: stepUpToken,
        }),
      });
      uncertainSends.delete(intentId);
      const hash = readText(payload.transaction_hash);
      const outcome = resolveSendOutcome(payload, hash);
      if (outcome === "confirmed" || outcome === "reverted") {
        onTerminal?.();
      }
      closeModal();
      const [message, tone] = sendOutcomeStatus(outcome, hash, shortAddress);
      showStatus(message, tone);
      notifyHomeSummaryChanged();
      recordSendActivity(payload, account, outcome, {
        client_intent_id: outcome === "confirmed" || outcome === "reverted" ? "" : intentId,
        send_to: readText(payload.send_to) || to,
        send_value_hex: readText(payload.send_value_hex) || (wei ? `0x${BigInt(wei).toString(16)}` : ""),
        send_network: readText(payload.network) || account.network,
        chain_namespace: readText(payload.chain_namespace) || account.chain_namespace,
        resume_send_available: payload.resume_send_available === true,
      });
      await refreshWalletState();
      schedulePostSendBalanceRefresh();
    } catch (error) {
      if (error?.status >= 400 && error.status < 500) {
        uncertainSends.delete(intentId);
        showStatus(String(error.message || error), "error");
      } else if (uncertainSends.has(intentId)) {
        showStatus(
          error?.status
            ? String(error.message || error)
            : "Transaction outcome unknown — check network status before retrying.",
          error?.status ? "error" : "muted",
        );
        void refreshWalletState().catch(() => {});
      } else {
        showStatus(String(error.message || error), "error");
      }
    } finally {
      setBusy(button, false);
    }
  }

  async function reconcileSendByIntentId(clientIntentId, button) {
    const intentId = readText(clientIntentId);
    if (!intentId) {
      return;
    }
    setBusy(button, true);
    try {
      const payload = await fetchJson("/api/apps/wallet/wallet/send/reconcile", {
        method: "POST",
        headers: shellHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({ client_intent_id: intentId }),
      });
      uncertainSends.delete(intentId);
      const hash = readText(payload.transaction_hash);
      const outcome = resolveSendOutcome(payload, hash);
      closeModal();
      const [message, tone] = sendOutcomeStatus(outcome, hash, shortAddress);
      showStatus(message, tone);
      notifyHomeSummaryChanged();
      recordSendActivity(payload, payload.approval_request || {}, outcome, {
        client_intent_id: outcome === "confirmed" || outcome === "reverted" ? "" : intentId,
        send_to: readText(payload.send_to),
        send_value_hex: readText(payload.send_value_hex),
        send_network: readText(payload.network),
        chain_namespace: readText(payload.chain_namespace),
        resume_send_available: payload.resume_send_available === true,
      });
      await refreshWalletState();
      if (outcome !== "confirmed" && outcome !== "reverted") {
        schedulePostSendBalanceRefresh();
      }
    } catch (error) {
      if (error?.status === 404) {
        uncertainSends.delete(intentId);
        showStatus("No earlier payment was recorded. You can send again.", "muted");
        await refreshWalletState().catch(() => {});
        return;
      }
      showStatus(String(error.message || error), "error");
    } finally {
      setBusy(button, false);
    }
  }

  function formatHexWeiDisplay(valueHex, chainNamespace) {
    const raw = readText(valueHex);
    if (!/^0x[0-9a-fA-F]+$/.test(raw)) {
      return raw || "Original signed amount";
    }
    const wei = BigInt(raw);
    const whole = wei / 10n ** 18n;
    const frac = (wei % 10n ** 18n).toString().padStart(18, "0").replace(/0+$/, "");
    const amount = frac ? `${whole}.${frac}` : whole.toString();
    const symbol = chainNamespace === "eip155:20" ? "ELA" : chainNamespace === "eip155:8453" ? "ETH" : "native units";
    return `${amount} ${symbol}`;
  }

  function openUncertainResumeModal(request, intentId, error) {
    const chainNamespace = readText(request?.chain_namespace);
    const network = readText(request?.send_network || request?.network)
      || (chainNamespace === "eip155:20" ? "esc-mainnet" : chainNamespace === "eip155:8453" ? "base-mainnet" : chainNamespace || "Configured network");
    const toDisplay = readText(request?.send_to) || "Original recipient";
    const detail = error?.status
      ? "The network provider reported an error while sending. Delivery is uncertain until reconciled with the network. Check status before trying again."
      : "Connection was lost while sending. Delivery is uncertain — this transaction may or may not have reached the network. Check status before trying again.";
    const rows = [
      flowStaticRow("To", toDisplay, "wallet-recipient"),
      flowStaticRow("Amount", formatHexWeiDisplay(request?.send_value_hex, chainNamespace)),
      flowStaticRow("Network", network),
      textNode("p", detail, "wallet-flow-hint"),
    ];
    if (error?.status && readText(error?.message)) {
      rows.push(flowStaticRow("Error", readText(error.message)));
    }
    openFlowModal("Delivery uncertain", "Check status before trying again", rows, [
      modalButton("Close", closeModal, true),
      modalButton("Check status", (button) => reconcileSendByIntentId(intentId, button)),
    ]);
  }

  async function resumeSendByIntentId(clientIntentId, button, originalRequest = null) {
    const intentId = readText(clientIntentId);
    if (!intentId) {
      return;
    }
    setBusy(button, true);
    const uncertainEntry = {
      ...(originalRequest || {}),
      request_id: readText(originalRequest?.request_id) || `uncertain:${intentId}`,
      capsule_id: "wallet",
      intent: "transaction_intent",
      status: "approved",
      effect_outcome: "unknown",
      client_intent_id: intentId,
      resume_send_available: false,
      created_at: Number(originalRequest?.created_at) || Math.floor(Date.now() / 1000),
    };
    uncertainSends.set(intentId, uncertainEntry);
    const overlaidBefore = applyUncertainSends(getCurrentRequests());
    setCurrentRequests(overlaidBefore);
    renderActivity(overlaidBefore);
    try {
      const payload = await fetchJson("/api/apps/wallet/wallet/send/resume", {
        method: "POST",
        headers: shellHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({ client_intent_id: intentId }),
      });
      uncertainSends.delete(intentId);
      const hash = readText(payload.transaction_hash);
      const outcome = resolveSendOutcome(payload, hash);
      closeModal();
      const [message, tone] = sendOutcomeStatus(outcome, hash, shortAddress);
      showStatus(message, tone);
      notifyHomeSummaryChanged();
      recordSendActivity(payload, payload.approval_request || {}, outcome, {
        client_intent_id: outcome === "confirmed" || outcome === "reverted" ? "" : intentId,
        send_to: readText(payload.send_to),
        send_value_hex: readText(payload.send_value_hex),
        send_network: readText(payload.network),
        chain_namespace: readText(payload.chain_namespace),
        resume_send_available: payload.resume_send_available === true,
      });
      await refreshWalletState();
      if (outcome !== "confirmed" && outcome !== "reverted") {
        schedulePostSendBalanceRefresh();
      }
    } catch (error) {
      const overlaidAfter = applyUncertainSends(getCurrentRequests());
      setCurrentRequests(overlaidAfter);
      renderActivity(overlaidAfter);
      openUncertainResumeModal(uncertainEntry, intentId, error);
      showStatus("Transaction outcome unknown — check network status before retrying.", "muted");
      void refreshWalletState().catch(() => {});
    } finally {
      setBusy(button, false);
    }
  }

  function openResumeSendModal(request) {
    const intentId = readText(request?.client_intent_id);
    if (!intentId) {
      return;
    }
    const chainNamespace = readText(request?.chain_namespace);
    const network = readText(request?.send_network || request?.network)
      || (chainNamespace === "eip155:20" ? "esc-mainnet" : chainNamespace === "eip155:8453" ? "base-mainnet" : chainNamespace || "Configured network");
    const toDisplay = readText(request?.send_to) || "Original recipient";
    const rows = [
      flowStaticRow("To", toDisplay, "wallet-recipient"),
      flowStaticRow("Amount", formatHexWeiDisplay(request?.send_value_hex, chainNamespace)),
      flowStaticRow("Network", network),
      textNode(
        "p",
        "This transaction is already signed and has not been broadcast yet. Confirm to send these exact original terms.",
        "wallet-flow-hint",
      ),
    ];
    openFlowModal("Resume send", "Confirm original signed transaction", rows, [
      modalButton("Cancel", closeModal, true),
      modalButton("Resume send", (button) => resumeSendByIntentId(intentId, button, request)),
    ]);
  }

  function recordSendActivity(payload, account, outcome, extra = {}) {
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
      ...(extra.client_intent_id ? { client_intent_id: extra.client_intent_id } : {}),
      ...(extra.send_to ? { send_to: extra.send_to } : {}),
      ...(extra.send_value_hex ? { send_value_hex: extra.send_value_hex } : {}),
      ...(extra.send_network ? { send_network: extra.send_network } : {}),
      ...(extra.chain_namespace ? { chain_namespace: extra.chain_namespace } : {}),
      ...(typeof extra.resume_send_available === "boolean"
        ? { resume_send_available: extra.resume_send_available }
        : {}),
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
    applyUncertainSends,
    canSendFromAccount,
    openResumeSendModal,
    openSendFlow,
    reconcileSendByIntentId,
    sendUnavailableReason,
  };
}
