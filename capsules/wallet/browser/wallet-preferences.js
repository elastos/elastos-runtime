import {
  DISPLAY_CURRENCY_STORAGE_KEY,
  METHOD_MONOGRAMS,
  shortAddress,
  namesForMethod,
  readStoredBoolean,
  readStoredValue,
  storeValue,
  isPasskeyManagedAccount,
  walletDisplay,
  accountDisplayName,
  chainLabel,
  methodForAccount,
  readText,
} from "./wallet-format.js?v=wallet-20261230b";
import {
  actionButton,
  methodMark,
  walletDisplayMark,
  textNode,
} from "./wallet-render.js?v=wallet-20261230b";
import { inventoryEntryUses } from "/apps/home/wallet-signin-methods.mjs?v=wallet-signin-2";
import { walletConnectorKind } from "/apps/home/wallet-signin-options.mjs?v=wallet-signin-2";

export function createWalletPreferences({
  closeModal,
  fetchJson,
  getHomeToken,
  modalButton,
  notifyHomeSummaryChanged,
  openFlowModal,
  renderAll,
  requestPasskeyStepUp,
  refreshWalletState,
  shellHeaders,
  showStatus,
}) {
  const homeParentOrigin = new URLSearchParams(window.location.search).get("home_origin") || "";
  const privacyButton = document.querySelector("#wallet-privacy");
  const settingsDrawerNode = document.querySelector("#wallet-settings-drawer");
  const activityDrawerNode = document.querySelector("#wallet-activity-drawer");
  const drawerBackdropNode = document.querySelector("#wallet-drawer-backdrop");
  const settingsOpenButton = document.querySelector("#wallet-settings-open");
  const methodsNode = document.querySelector("#wallet-methods");

  let methodsKey;
  let privacyMode = readStoredBoolean("wallet.privacy");
  let displayCurrency = readStoredValue(DISPLAY_CURRENCY_STORAGE_KEY, "usd", ["usd", "btc", "ela"]);
  let activeDrawer = "";
  let drawerCloseTimer = 0;
  const DRAWER_MS = 320;

  function bindPreferenceEvents() {
    privacyButton?.addEventListener("click", onTogglePrivacy);
    settingsOpenButton?.addEventListener("click", () => openDrawer("settings"));
    drawerBackdropNode?.addEventListener("click", closeDrawers);
    document.querySelectorAll("[data-wallet-currency]").forEach((button) => {
      button.addEventListener("click", () => setDisplayCurrency(button.dataset.walletCurrency));
    });
    document.querySelectorAll("[data-wallet-close-drawer]").forEach((button) => {
      button.addEventListener("click", closeDrawers);
    });
    methodsNode?.addEventListener("click", onMethodClick);
    document.querySelector("#wallet-signin-system")?.addEventListener("click", event => {
      event.preventDefault();
      const homeToken = getHomeToken();
      if (homeToken && homeParentOrigin && window.top !== window) {
        window.top.postMessage({type:"home:open-target", target:"system", homeToken,
          query:{settings:"account"}}, homeParentOrigin);
      }
    });
  }

  function prefersReducedMotion() {
    return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  }

  function drawerFor(name) {
    if (name === "settings") {
      return settingsDrawerNode;
    }
    if (name === "activity") {
      return activityDrawerNode;
    }
    return null;
  }

  function renderMethods(accounts, approvalMethods = {}, inventory = { entries: [], unavailable: true }) {
    if (!methodsNode) {
      return;
    }
    const { useInventory, entries } = inventoryRows(accounts, inventory);
    const key = JSON.stringify([accounts.map(account => ({
      account_id: account.account_id, method: account.method, name: account.name,
      network: account.network, address: account.address,
      wallet_display_name: account.wallet_display_name, wallet_mark: account.wallet_mark,
    })), entries.map(entry => ({
      inventory_id: entry.inventory_id,
      address: entry.address,
      sign_in: Boolean(entry.sign_in),
      account_ids: (entry.accounts || []).map(account => account.account_id),
      wallet_display_name: entry.wallet_display_name,
    })), approvalMethods, useInventory]);
    // Balance refreshes keep the same connector buttons through click dispatch.
    if (methodsKey === key) return;
    methodsKey = key;
    const connectedNames = (methodId) => useInventory
      ? entries.filter(entry => methodIdForInventoryEntry(entry) === methodId)
        .map(entry => inventoryRowName(entry))
      : namesForMethod(accounts, methodId);
    const walletConnectConnected = connectedNames("wc");
    const walletConnectAvailable = approvalMethods.walletconnect?.available === true;
    const methods = [
      { id: "passkey", label: "Built-in addresses", hint: "Passkey-controlled · Wallet Send", connected: connectedNames("passkey") },
      { id: "metamask", label: "MetaMask", hint: "MetaMask or another wallet in this browser", connected: connectedNames("metamask"), target: "wallet-metamask", addLabel: "Connect", openLabel: "Add address" },
      { id: "btc", label: "UniSat", hint: "Connect with UniSat", connected: connectedNames("btc"), target: "wallet-unisat", addLabel: "Connect", openLabel: "Add address" },
      {
        id: "wc",
        label: "WalletConnect",
        hint: walletConnectAvailable ? "Connect with your wallet" : "WalletConnect connection is unavailable",
        connected: walletConnectConnected,
        target: walletConnectAvailable ? "wallet-walletconnect" : "",
        addLabel: "Connect",
        openLabel: "Add address",
      },
    ].filter((method) => method.id !== "wc" || walletConnectAvailable || method.connected.length > 0);

    const wanted = [];
    const passkey = methods.find((method) => method.id === "passkey");
    const connectors = methods.filter((method) => method.id !== "passkey");
    if (passkey) wanted.push(passkey);
    wanted.push(...connectors);

    const existing = new Map();
    for (const group of methodsNode.querySelectorAll(":scope > .wallet-method-group")) {
      existing.set(group.dataset.walletMethodId, group);
    }
    const nextGroups = wanted.map((method) => {
      const items = useInventory
        ? entries.filter(entry => methodIdForInventoryEntry(entry) === method.id)
        : accounts.filter(account => account.method === method.id);
      const group = existing.get(method.id);
      if (group) {
        existing.delete(method.id);
        updateMethodGroup(group, method, items, accounts, useInventory);
        return group;
      }
      return methodGroup(method, items, accounts, useInventory);
    });
    for (const leftover of existing.values()) leftover.remove();
    replaceChildrenIfChanged(methodsNode, nextGroups);
  }

  function replaceChildrenIfChanged(parent, next) {
    const current = [...parent.children];
    if (current.length === next.length && current.every((node, index) => node === next[index])) return;
    parent.replaceChildren(...next);
  }

  function inventoryAddressEquals(namespace, left, right) {
    const a = readText(left), b = readText(right);
    if (!a || !b) return false;
    if (String(namespace).startsWith("eip155:")) return a.toLowerCase() === b.toLowerCase();
    return a === b;
  }

  function entryCoversRecord(entry, record) {
    return entry.chain_namespace === record.chain_namespace
      && inventoryAddressEquals(entry.chain_namespace, entry.address, record.address);
  }

  function inventoryRows(accounts, inventory) {
    if (!inventory || inventory.unavailable || !Array.isArray(inventory.entries)) {
      return { useInventory: false, entries: [] };
    }
    const entries = inventory.entries.map(entry => ({
      ...entry,
      accounts: Array.isArray(entry.accounts) ? entry.accounts : [],
    }));
    for (const account of accounts) {
      const records = Array.isArray(account.account_records) && account.account_records.length
        ? account.account_records
        : [account];
      for (const record of records) {
        if (entries.some(entry => entryCoversRecord(entry, record))) continue;
        entries.push({
          inventory_id: `${record.chain_namespace}:${readText(record.address)}`,
          address: record.address,
          chain_namespace: record.chain_namespace,
          accounts: [record],
          wallet_display_name: record.wallet_display_name || account.wallet_display_name,
          sign_in: null,
        });
      }
    }
    const result = [];
    const builtInByAddr = new Map();
    for (const entry of entries) {
      const uses = inventoryEntryUses(entry);
      if (uses.builtIn && String(entry.chain_namespace || "").startsWith("eip155:")) {
        const key = readText(entry.address).toLowerCase();
        if (key && builtInByAddr.has(key)) {
          const primary = builtInByAddr.get(key);
          primary.merged_entries.push(entry);
          if (!primary.merged_namespaces.includes(entry.chain_namespace)) {
            primary.merged_namespaces.push(entry.chain_namespace);
          }
          continue;
        }
        const merged = {
          ...entry,
          merged_entries: [entry],
          merged_namespaces: [entry.chain_namespace],
        };
        if (key) builtInByAddr.set(key, merged);
        result.push(merged);
        continue;
      }
      result.push(entry);
    }
    return { useInventory: true, entries: result };
  }

  function paymentRecordForEntry(entry, accounts = []) {
    const records = Array.isArray(entry?.accounts) ? entry.accounts : [];
    const withId = records.find(record => record && record.account_id);
    if (withId) return withId;
    if (records.length === 0) return null;
    for (const account of accounts) {
      const groupRecords = Array.isArray(account.account_records) && account.account_records.length
        ? account.account_records
        : [account];
      const match = groupRecords.find(record =>
        record.account_id
        && record.chain_namespace === entry.chain_namespace
        && inventoryAddressEquals(entry.chain_namespace, record.address, entry.address)
      );
      if (match) return match;
    }
    return null;
  }

  function methodIdForInventoryEntry(entry) {
    const uses = inventoryEntryUses(entry);
    if (uses.builtIn) return "passkey";
    const connector = walletConnectorKind(entry.sign_in?.connector || entry.accounts[0]?.connector_id || "");
    if (connector === "metamask") return "metamask";
    if (connector === "unisat") return "btc";
    if (connector === "walletconnect") return "wc";
    if (entry.accounts[0]) return methodForAccount(entry.accounts[0]);
    return "unknown";
  }

  function inventoryRowName(entry) {
    const reported = entry.wallet_display_name || entry.accounts[0]?.wallet_display_name;
    if (typeof reported === "string" && reported.trim()) return reported;
    const uses = inventoryEntryUses(entry);
    if (uses.builtIn) {
      return Array.isArray(entry.merged_namespaces) && entry.merged_namespaces.length > 1
        ? "Built-in wallet"
        : "Built-in address";
    }
    const connector = walletConnectorKind(entry.sign_in?.connector || entry.accounts[0]?.connector_id || "");
    return ({ metamask: "MetaMask", unisat: "UniSat", walletconnect: "WalletConnect" })[connector] || "Your wallet";
  }

  function walletUseLine(entry, payment) {
    const uses = inventoryEntryUses(entry);
    const payments = uses.payments || Boolean(payment?.account_id);
    if (uses.builtIn) return "";
    if (payments && uses.signIn) return "Payments in Wallet · Sign-in managed in System > Accounts";
    if (uses.signIn) return "Sign-in managed in System > Accounts";
    if (payments) return "Payments in Wallet · Sign-in available in System > Accounts";
    return "";
  }

  function methodGroup(method, methodItems, accounts, useInventory) {
    const group = document.createElement("section");
    group.className = "wallet-method-group";
    group.dataset.walletMethodId = method.id;
    group.setAttribute("aria-label", method.label);
    group.append(methodRow(method));
    syncMethodAccountRows(group, methodItems, accounts, useInventory);
    return group;
  }

  function updateMethodGroup(group, method, methodItems, accounts, useInventory) {
    group.dataset.walletMethodId = method.id;
    group.setAttribute("aria-label", method.label);
    let head = group.querySelector(":scope > .wallet-method-head");
    if (head) updateMethodHead(head, method);
    else group.prepend(methodRow(method));
    syncMethodAccountRows(group, methodItems, accounts, useInventory);
  }

  function methodHeadSubtitle(method) {
    return method.connected.length > 0
      ? method.id === "passkey"
        ? `Passkey (${method.connected.length})`
        : `(${method.connected.length})`
      : method.hint;
  }

  function updateMethodHead(head, method) {
    const body = head.querySelector(":scope > div");
    const title = body?.querySelector(":scope > strong");
    const subtitle = body?.querySelector(":scope > span");
    if (title) title.textContent = method.label;
    if (subtitle) subtitle.textContent = methodHeadSubtitle(method);
    const existing = head.querySelector("[data-wallet-open-method]");
    const chip = head.querySelector(".wallet-method-chip");
    if (method.target) {
      const label = method.connected.length > 0
        ? method.openLabel || "Open"
        : method.addLabel || "Add";
      chip?.remove();
      if (existing && existing.dataset.walletOpenMethod === method.target) {
        if (existing.textContent !== label) existing.textContent = label;
      } else {
        existing?.remove();
        head.append(actionButton(label, "walletOpenMethod", method.target, true));
      }
    } else if (method.connected.length > 0) {
      existing?.remove();
      if (!chip) head.append(textNode("span", "Connected", "wallet-method-chip"));
    } else {
      existing?.remove();
      chip?.remove();
    }
  }

  function syncMethodAccountRows(group, methodItems, accounts, useInventory) {
    const head = group.querySelector(":scope > .wallet-method-head");
    const existingRows = [...group.querySelectorAll(":scope > .wallet-method-account")];
    const unused = new Set(existingRows);
    const nextRows = [];
    if (useInventory) {
      for (const entry of methodItems) {
        const payment = paymentRecordForEntry(entry, accounts);
        const signature = inventoryRowSignature(entry, payment);
        const row = existingRows.find(node => node.dataset.walletInventoryId === entry.inventory_id);
        if (row && row.dataset.walletInventoryKey === signature) {
          unused.delete(row);
          nextRows.push(row);
        } else {
          nextRows.push(methodInventoryRow(entry, payment, accounts));
        }
      }
    } else {
      for (const account of methodItems) {
        const row = existingRows.find(node =>
          node.querySelector(`[data-wallet-remove-account="${CSS.escape(account.account_id)}"]`));
        if (row) {
          unused.delete(row);
          nextRows.push(row);
        } else {
          nextRows.push(methodAccountRow(account));
        }
      }
    }
    for (const row of unused) row.remove();
    replaceChildrenIfChanged(group, head ? [head, ...nextRows] : nextRows);
  }

  function inventoryRowSignature(entry, payment) {
    return JSON.stringify({
      inventory_id: entry.inventory_id,
      address: entry.address,
      namespace: entry.chain_namespace,
      namespaces: entry.merged_namespaces || [entry.chain_namespace],
      sign_in: Boolean(entry.sign_in),
      account_id: payment?.account_id || "",
      name: inventoryRowName(entry),
      use: walletUseLine(entry, payment),
    });
  }

  function methodRow(method) {
    const row = document.createElement("article");
    row.className = "wallet-method wallet-method-head";
    row.append(methodMark(method.id, METHOD_MONOGRAMS[method.id], true, ""));
    const body = document.createElement("div");
    body.append(
      textNode("strong", method.label),
      textNode("span", methodHeadSubtitle(method)),
    );
    row.append(body);
    if (method.target) {
      const label = method.connected.length > 0
        ? method.openLabel || "Open"
        : method.addLabel || "Add";
      row.append(actionButton(label, "walletOpenMethod", method.target, true));
    } else if (method.connected.length > 0) {
      row.append(textNode("span", "Connected", "wallet-method-chip"));
    }
    return row;
  }

  function isolatedName(tag, value, className) {
    const node = textNode(tag, value, className);
    node.dir = "auto";
    node.style.unicodeBidi = "isolate";
    return node;
  }

  function methodInventoryRow(entry, payment, accounts = []) {
    const row = document.createElement("article");
    row.className = "wallet-method wallet-method-account";
    if (entry.inventory_id) row.dataset.walletInventoryId = entry.inventory_id;
    const uses = inventoryEntryUses(entry);
    const name = inventoryRowName(entry);
    const mergedEntries = Array.isArray(entry.merged_entries) && entry.merged_entries.length > 1
      ? entry.merged_entries
      : null;
    const mergedNamespaces = Array.isArray(entry.merged_namespaces) && entry.merged_namespaces.length > 1
      ? entry.merged_namespaces
      : null;
    const network = mergedNamespaces
      ? `${mergedNamespaces.map(chainLabel).join(", ")} · ${shortAddress(entry.address)}`
      : `${chainLabel(entry.chain_namespace)} · ${shortAddress(entry.address)}`;
    const displayAccount = {
      address: entry.address,
      chain_namespace: entry.chain_namespace,
      method: methodIdForInventoryEntry(entry),
      name,
      network: chainLabel(entry.chain_namespace),
      wallet_display_name: entry.wallet_display_name || payment?.wallet_display_name
        || entry.accounts[0]?.wallet_display_name,
      wallet_mark: payment?.wallet_mark || entry.accounts[0]?.wallet_mark,
      proof_type: uses.builtIn ? "managed_evm" : payment?.proof_type || entry.accounts[0]?.proof_type,
      account_id: payment?.account_id,
    };
    row.dataset.walletInventoryKey = inventoryRowSignature(entry, payment);
    const monogram = accountMonogram(displayAccount);
    const body = document.createElement("div");
    const title = isolatedName("strong", name, "wallet-card-name");
    body.append(title, textNode("span", network));
    const display = walletDisplay(displayAccount);
    if (!uses.builtIn && display.name !== "Your wallet" && display.name !== title.textContent) {
      body.append(isolatedName("span", display.name, "wallet-display-name"));
    }
    const useLine = walletUseLine(entry, payment);
    if (useLine) body.append(textNode("span", useLine));
    row.append(
      uses.builtIn
        ? methodMark(displayAccount.method || "passkey", monogram, true, displayAccount.chain_namespace)
        : walletDisplayMark(display.mark),
      body,
    );
    if (mergedEntries) {
      const actions = document.createElement("div");
      actions.className = "wallet-method-actions";
      for (const subEntry of mergedEntries) {
        const subPayment = paymentRecordForEntry(subEntry, accounts);
        if (!subPayment?.account_id) continue;
        const remove = actionButton(`Remove ${chainLabel(subEntry.chain_namespace)}`, "walletRemoveAccount", subPayment.account_id, true);
        remove.dataset.walletAccountName = name;
        remove.dataset.walletDisplayName = name;
        remove.dataset.walletAccountManaged = "true";
        remove.dataset.walletAccountDescription = `${chainLabel(subEntry.chain_namespace)} · ${shortAddress(subEntry.address)}`;
        actions.append(remove);
      }
      if (actions.children.length > 0) {
        row.append(actions);
      }
    } else if (payment && payment.account_id) {
      const remove = actionButton("Remove", "walletRemoveAccount", payment.account_id, true);
      remove.dataset.walletAccountName = name;
      remove.dataset.walletDisplayName = name;
      remove.dataset.walletAccountManaged = String(uses.builtIn);
      remove.dataset.walletAccountDescription = network;
      row.append(remove);
    }
    return row;
  }

  function methodAccountRow(account) {
    const row = document.createElement("article");
    row.className = "wallet-method wallet-method-account";
    const monogram = accountMonogram(account);
    const body = document.createElement("div");
    const name = isolatedName("strong", accountDisplayName(account), "wallet-card-name");
    body.append(name, textNode("span", `${account.network} · ${shortAddress(account.address)}`));
    const display = walletDisplay(account);
    if (!isPasskeyManagedAccount(account) && display.name !== accountDisplayName(account)) {
      body.append(isolatedName("span", display.name, "wallet-display-name"));
    }
    row.append(
      isPasskeyManagedAccount(account)
        ? methodMark(account.method || "unknown", monogram, true, account.chain_namespace)
        : walletDisplayMark(display.mark),
      body,
    );
    const remove = actionButton("Remove", "walletRemoveAccount", account.account_id, true);
    remove.dataset.walletAccountName = account.name;
    remove.dataset.walletDisplayName = accountDisplayName(account);
    remove.dataset.walletAccountManaged = String(isPasskeyManagedAccount(account));
    remove.dataset.walletAccountDescription = `${account.network} · ${shortAddress(account.address)}`;
    row.append(remove);
    return row;
  }

  function accountMonogram(account) {
    const fromName = String(account?.name || "")
      .trim()
      .charAt(0)
      .toUpperCase();
    if (fromName) {
      return fromName;
    }
    return METHOD_MONOGRAMS[account?.method] || "?";
  }

  function onMethodClick(event) {
    const remove = event.target && event.target.closest("[data-wallet-remove-account]");
    if (!remove) {
      return;
    }
    const accountId = readStoredValueFromDataset(remove.dataset.walletRemoveAccount);
    if (!accountId) {
      return;
    }
    const name = readStoredValueFromDataset(remove.dataset.walletAccountName) || "address";
    const displayName = readStoredValueFromDataset(remove.dataset.walletDisplayName) || name;
    // Keep peer identity separate from the trusted confirmation sentence.
    const heading = textNode("h2", "");
    const identity = textNode("bdi", displayName);
    identity.dir = "auto";
    identity.style.unicodeBidi = "isolate";
    heading.append("Remove ", identity, "?");
    // In-window confirm sheet (same modal the flows use); the passkey prompt
    // that follows remains the real authority gate.
    openFlowModal(
      `Remove ${displayName}?`,
      remove.dataset.walletAccountManaged === "true"
        ? "Built-in addresses require their Wallet recovery key to restore later. Passkey confirmation is required."
        : "Remove this address from Wallet. Your funds stay unchanged. This does not cancel a transaction in your wallet. Removing the last address connected through your wallet also clears Home's saved connection. Confirm with your passkey to remove the address.",
      [textNode("p", remove.dataset.walletAccountDescription || "", "wallet-state")],
      [
        modalButton("Cancel", closeModal, true),
        modalButton("Remove", () => removeAccount(remove, accountId, name), false, true),
      ],
      { surface: "modal", headingNode: heading },
    );
  }

  async function removeAccount(remove, accountId, name) {
    closeModal();
    remove.disabled = true;
    try {
      const stepUpToken = await requestPasskeyStepUp(
        "wallet.account.delete",
        { account_id: accountId },
      );
      await fetchJson(`/api/apps/wallet/wallet/accounts/${encodeURIComponent(accountId)}`, {
        method: "DELETE",
        headers: shellHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({ step_up_token: stepUpToken }),
      });
      showStatus(`${name} removed.`, "success", { safe: true });
      notifyHomeSummaryChanged();
      await refreshWalletState();
    } catch (error) {
      showStatus(String(error.message || error), "error");
    } finally {
      remove.disabled = false;
    }
  }

  function readStoredValueFromDataset(value) {
    return typeof value === "string" ? value.trim() : "";
  }

  function openDrawer(name) {
    window.clearTimeout(drawerCloseTimer);
    const next = drawerFor(name);
    if (!next) {
      return;
    }
    // Swap drawers without animating the previous closed mid-flight.
    for (const node of [settingsDrawerNode, activityDrawerNode]) {
      if (node && node !== next) {
        node.classList.remove("is-open");
        node.hidden = true;
      }
    }
    activeDrawer = name;
    next.hidden = false;
    if (drawerBackdropNode) {
      drawerBackdropNode.hidden = false;
    }
    void next.offsetWidth;
    void drawerBackdropNode?.offsetWidth;
    next.classList.add("is-open");
    drawerBackdropNode?.classList.add("is-open");
  }

  function closeDrawers() {
    window.clearTimeout(drawerCloseTimer);
    activeDrawer = "";
    settingsDrawerNode?.classList.remove("is-open");
    activityDrawerNode?.classList.remove("is-open");
    drawerBackdropNode?.classList.remove("is-open");
    const finish = () => {
      if (settingsDrawerNode) {
        settingsDrawerNode.hidden = true;
      }
      if (activityDrawerNode) {
        activityDrawerNode.hidden = true;
      }
      if (drawerBackdropNode) {
        drawerBackdropNode.hidden = true;
      }
    };
    if (prefersReducedMotion()) {
      finish();
      return;
    }
    drawerCloseTimer = window.setTimeout(finish, DRAWER_MS);
  }

  function onTogglePrivacy() {
    privacyMode = !privacyMode;
    storeValue("wallet.privacy", privacyMode ? "1" : "0");
    applyPrivacyState();
    renderAll();
  }

  function setDisplayCurrency(currency) {
    if (!["usd", "ela", "btc"].includes(currency)) {
      return;
    }
    displayCurrency = currency;
    storeValue(DISPLAY_CURRENCY_STORAGE_KEY, currency);
    applyCurrencySelection();
    renderAll();
  }

  function applyCurrencySelection() {
    document.querySelectorAll("[data-wallet-currency]").forEach((button) => {
      button.classList.toggle("is-active", button.dataset.walletCurrency === displayCurrency);
    });
  }

  function applyPrivacyState() {
    const label = privacyMode ? "Show balances" : "Hide balances";
    const short = privacyMode ? "Show" : "Hide";
    const eyeSvg = privacyMode
      ? '<svg class="wallet-nav-icon-svg" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><path d="M2.25 2.25l11.5 11.5" /><path d="M6.6 6.7A1.75 1.75 0 0 0 9.3 9.4" /><path d="M4.2 4.55C2.85 5.55 1.75 8 1.75 8s2.5 3.75 6.25 3.75c1.05 0 2-.3 2.8-.75" /><path d="M7.1 4.35c.3-.05.6-.1.9-.1 3.75 0 6.25 3.75 6.25 3.75a12.4 12.4 0 0 1-1.55 1.7" /></svg>'
      : '<svg class="wallet-nav-icon-svg" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><path d="M1.75 8s2.5-3.75 6.25-3.75S14.25 8 14.25 8s-2.5 3.75-6.25 3.75S1.75 8 1.75 8Z" /><circle cx="8" cy="8" r="1.75" /></svg>';
    if (privacyButton) {
      privacyButton.innerHTML = `${eyeSvg}<span>${short}</span>`;
      privacyButton.setAttribute("aria-label", label);
      privacyButton.setAttribute("aria-pressed", privacyMode ? "true" : "false");
      privacyButton.title = label;
      privacyButton.classList.toggle("is-active", privacyMode);
    }
    if (window.parent !== window) {
      // Parent is the opaque-sandboxed GUI frame ("null" origin): post with
      // "*" — a boolean chrome hint, no secrets cross the boundary.
      window.parent.postMessage(
        {
          type: "wallet:privacy-state",
          privacyMode,
        },
        "*",
      );
    }
  }

  function togglePrivacy() {
    onTogglePrivacy();
  }

  function openApprovalMethod(target) {
    const activeHomeToken = getHomeToken();
    if (!target || !activeHomeToken || !homeParentOrigin || window.top === window) {
      return;
    }
    // Host-owned connector launch: exact keys only. Home launches the
    // connector and attaches it — Wallet does not pick the surface.
    window.top.postMessage({
      type: "home:open-target",
      target,
      homeToken: activeHomeToken,
    }, homeParentOrigin);
  }

  return {
    applyCurrencySelection,
    applyPrivacyState,
    bindPreferenceEvents,
    closeDrawers,
    getDisplayCurrency: () => displayCurrency,
    getPrivacyMode: () => privacyMode,
    openApprovalMethod,
    openDrawer,
    renderMethods,
    togglePrivacy,
  };
}
