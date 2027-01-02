import {
  accountDisplayBalance,
  assetColor,
  formatAmount,
  formatMoney,
  shortAddress,
  walletDisplay,
  accountDisplayName,
  isPasskeyManagedAccount,
} from "./wallet-format.js?v=wallet-20261230b";

const METHOD_ICON_SRC = Object.freeze({
  metamask: "./icons/metamask.png",
  btc: "./icons/unisat.png",
  wc: "./icons/walletconnect.png",
  ethereum: "./icons/ethereum.png",
  bitcoin: "./icons/bitcoin.png",
  passkey: "./icons/passkey.png",
});

export function createWalletRender({ statusNode }) {
  let statusClearTimer = 0;

  function showStatus(message, tone = "muted", { safe = false } = {}) {
    if (!statusNode) {
      return;
    }
    if (statusClearTimer) {
      window.clearTimeout(statusClearTimer);
      statusClearTimer = 0;
    }
    const raw = typeof message === "string" ? message.trim() : String(message ?? "").trim();
    if (!raw) {
      statusNode.hidden = true;
      statusNode.textContent = "";
      delete statusNode.dataset.tone;
      return;
    }
    const text = safe ? raw : publicWalletText(raw);
    statusNode.hidden = text.length === 0;
    statusNode.textContent = text;
    statusNode.dataset.tone = tone || "muted";
    if (!text) {
      return;
    }
    const dismissMs = tone === "error" ? 8000 : tone === "success" ? 3200 : 4000;
    statusClearTimer = window.setTimeout(() => {
      if (statusNode.textContent === text) {
        statusNode.hidden = true;
        statusNode.textContent = "";
        delete statusNode.dataset.tone;
      }
      statusClearTimer = 0;
    }, dismissMs);
  }

  return {
    showStatus,
    setBusy,
  };
}

const SAFE_WALLET_UI_COPY = /^(?:Transaction (?:sent|confirmed|reverted)(?:\.|:\s*0x[0-9a-fA-F]{4}…[0-9a-fA-F]{4})|Transaction submitted(?:\s*—\s*awaiting confirmation\.|:\s*0x[0-9a-fA-F]{4}…[0-9a-fA-F]{4})|Approved — awaiting broadcast\.|Transaction outcome unknown — check network status before retrying\.|No earlier payment was recorded\. You can send again\.|Confirm with your passkey to sign\.|Confirm with your passkey to allow account access\.|Use a dot \(\.\) for decimals\.|Enter a valid amount(?: and address| greater than zero)?\.|Enter an address name\.|Amount supports at most 18 decimal places\.|Amount is too large\.|Address copied\.|Nothing to copy\.|Account access allowed\.|Request signed\.|Request rejected\.|Request dismissed\. This does not cancel the transaction in your wallet\. Check your wallet before making a new request\.|Rejecting request\.|Dismissing request\.|Wallet could not load your requests\.|Wallet could not refresh other requests\.|Could not open this request\. Refresh Wallet and try again\.|Review this request\.|This request is unavailable\. Check Activity and any wallet you used, then go back to the app and start a new request\.|This address type is not available yet\.|This is not a valid Wallet recovery key\.|Open Wallet from Home(?:\s+to verify your passkey)?\.|Paste a Wallet recovery key\.|Recovery key must be valid JSON\.|Wallet recovery key imported\. Save a new Recovery Kit in System to include this address\.|Home returned an invalid wallet result\.|Approval method added\.|Passkey verification (?:timed out|failed|returned an invalid result|is unavailable in this browser|returned an invalid challenge|did not return step-up proof)\.|Create an account before receiving funds\.|This EVM address can receive assets on supported EVM networks\. Always choose the correct chain in the sending wallet\.|Send only (?:Bitcoin|EVM|[A-Za-z0-9 -]{1,24}) assets to this address\. Other assets may be lost\.)$/;

const SAFE_RUNTIME_WALLET_HTTP_ERRORS = new Set([
  "Not enough funds to cover this amount plus network gas.",
  "Network fee estimate failed. Try a smaller amount or try again.",
  "A pending transaction is already in progress. Wait a moment and try again.",
  "Wallet send currently supports EVM accounts on ESC and Base.",
  "Enter a valid destination address.",
  "Amount is too large.",
  "Amount supports at most 18 decimal places.",
  "Enter a valid amount greater than zero.",
  "This send request does not match an earlier send with the same intent.",
  "Invalid send intent identifier.",
  "Selected wallet address is not linked on this Home.",
  "This address requires passkey signing on this device.",
  "Wallet network service is temporarily unavailable.",
  "Transaction delivery is uncertain. Check status before trying again.",
  "Wallet action could not be completed.",
]);

export function publicWalletText(value, fallback = "Wallet action could not be completed.") {
  const input = String(value || "").trim();
  const httpMatch = input.match(/^request failed:\s*\d{3}(?:\s+([\s\S]*))?$/i);
  const raw = httpMatch ? String(httpMatch[1] || "").trim() : input;
  if (!raw) {
    return fallback;
  }
  if (SAFE_RUNTIME_WALLET_HTTP_ERRORS.has(raw)) {
    return raw;
  }
  if (/\b(?:out ?of ?funds|insufficient funds|insufficient balance|exceeds balance)\b/i.test(raw)) {
    return "Not enough funds to cover this amount plus network gas.";
  }
  if (/\bamount is too large\b/i.test(raw)) {
    return "Amount is too large.";
  }
  if (/\b(?:amount must be greater than zero|amount must be a positive decimal|invalid decimal|invalid native amount|too many decimal|amount supports at most)\b/i.test(raw)) {
    return "Enter a valid amount greater than zero.";
  }
  if (/\b(?:address must start with 0x|20-byte EVM address)\b/i.test(raw)) {
    return "Enter a valid destination address.";
  }
  if (/\b(?:gas required exceeds allowance|transaction underpriced|replacement transaction underpriced|max fee per gas less than block base fee)\b/i.test(raw)) {
    return "Network fee estimate failed. Try a smaller amount or try again.";
  }
  if (/\b(?:nonce too low|replacement underpriced|already known)\b/i.test(raw)) {
    return "A pending transaction is already in progress. Wait a moment and try again.";
  }
  if (/\bpasskey verification timed out\b/i.test(raw)) {
    return "Passkey verification timed out.";
  }
  if (/\b(?:user rejected|user denied|notallowederror)\b/i.test(raw) || /\bpasskey\b.*\b(?:cancelled|canceled)\b/i.test(raw)) {
    return "Passkey confirmation was cancelled.";
  }
  if (!httpMatch && SAFE_WALLET_UI_COPY.test(raw)) {
    return raw;
  }
  return fallback;
}

export function textNode(tag, text, className = "") {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  node.textContent = text;
  return node;
}

export function accountCard(account, displayedAccountId = "", { privacyMode, prices, displayCurrency }) {
  const card = document.createElement("article");
  card.className = "wallet-account";
  card.classList.toggle("is-selected", account.account_id === displayedAccountId);
  card.tabIndex = 0;
  card.dataset.walletAccountDetail = account.account_id;

  const top = document.createElement("div");
  top.className = "wallet-account-top";
  const identity = document.createElement("div");
  identity.className = "wallet-account-identity";
  const title = document.createElement("div");
  title.className = "wallet-card-title";
  const sub = document.createElement("div");
  sub.className = "wallet-card-sub";
  sub.append(textNode("span", shortAddress(account.address), "wallet-card-address"));
  if (account.network) {
    sub.append(textNode("span", account.network, "wallet-card-network"));
  }
  const accountLabel = textNode("strong", accountDisplayName(account), "wallet-card-name");
  accountLabel.dir = "auto";
  title.append(accountLabel, sub);
  const display = walletDisplay(account);
  if (!isPasskeyManagedAccount(account) && display.name !== accountDisplayName(account)) {
    const name = textNode("span", display.name, "wallet-display-name");
    name.dir = "auto";
    title.append(name);
  }
  const mark = isPasskeyManagedAccount(account)
    ? methodMark(account.method, account.monogram, false, account.chain_namespace)
    : walletDisplayMark(display.mark);
  identity.append(
    mark,
    title,
  );

  const balance = document.createElement("div");
  balance.className = "wallet-card-balance";
  balance.textContent = privacyMode ? "••••••" : accountDisplayBalance(account, prices, displayCurrency);

  const more = document.createElement("button");
  more.className = "wallet-more-button";
  more.type = "button";
  more.textContent = "⋯";
  more.dataset.walletAccountMenu = account.account_id;
  more.setAttribute("aria-label", `Address actions for ${accountDisplayName(account)}`);

  top.append(identity, balance, more);

  const assets = account.assets.slice(0, 3);
  if (privacyMode || assets.length === 0) {
    card.append(top);
    return card;
  }
  const meta = document.createElement("div");
  meta.className = "wallet-account-meta";
  for (const asset of assets) {
    meta.append(assetChip(asset));
  }
  card.append(top, meta);
  return card;
}

export function walletDisplayMark(key) {
  const mark = document.createElement("span");
  mark.className = "wallet-method-mark wallet-method-mark-icon";
  mark.setAttribute("aria-hidden", "true");
  const image = document.createElement("img");
  image.src = ({ wallet: "./icons/icon-64.png", metamask: "./icons/metamask.png", unisat: "./icons/unisat.png" })[key] || "./icons/icon-64.png";
  image.alt = "";
  image.width = 32;
  image.height = 32;
  mark.append(image);
  return mark;
}

export function emptyHero() {
  const empty = document.createElement("div");
  empty.className = "wallet-empty";
  empty.innerHTML = `
    <p class="wallet-state">This Home account has no wallet yet. Select Create address, or connect MetaMask / UniSat below.</p>
  `;
  return empty;
}

export function assetChip(asset) {
  const chip = document.createElement("span");
  chip.className = "wallet-chip";
  if (asset.available === false) {
    chip.classList.add("is-unavailable");
    chip.append(assetGlyph(asset.symbol), document.createTextNode(`${asset.symbol} unavailable`));
    return chip;
  }
  chip.append(assetGlyph(asset.symbol), document.createTextNode(`${formatAmount(asset.amount)} ${asset.symbol}`));
  return chip;
}

export function assetRow(asset, { privacyMode, prices, displayCurrency }) {
  const row = document.createElement("article");
  row.className = "wallet-asset-row";
  if (asset.unavailable) {
    row.classList.add("is-unavailable");
  }
  const icon = document.createElement("i");
  icon.setAttribute("aria-hidden", "true");
  icon.className = `wallet-asset-icon is-${String(asset.symbol || "asset").toLowerCase()}`;
  icon.textContent = asset.symbol === "ETH"
    ? "♦"
    : asset.symbol === "BTC"
      ? "₿"
      : asset.symbol === "USDC"
        ? "$"
        : String(asset.symbol || "?").slice(0, 1);

  const left = document.createElement("div");
  left.className = "wallet-asset-info";
  const sym = document.createElement("b");
  sym.textContent = asset.symbol || "Asset";
  const net = document.createElement("small");
  net.textContent = asset.network || "\u00a0";
  left.append(sym, net);

  const right = document.createElement("div");
  right.className = "wallet-asset-values";
  const amountEl = document.createElement("b");
  const fiatEl = document.createElement("small");
  if (privacyMode) {
    amountEl.textContent = "••••••";
    fiatEl.textContent = "\u00a0";
  } else if (asset.unavailable) {
    amountEl.textContent = "Unavailable";
    fiatEl.textContent = "Check again later";
  } else if (!asset.loaded) {
    amountEl.textContent = "—";
    fiatEl.textContent = "\u00a0";
  } else {
    amountEl.textContent = `${formatAmount(asset.amount)} ${asset.symbol}`;
    const price = prices?.[asset.symbol]?.usd;
    fiatEl.textContent = asset.symbol !== displayCurrency.toUpperCase() && Number.isFinite(price) && price > 0
      ? formatMoney(asset.amount * price, displayCurrency, prices)
      : "\u00a0";
  }
  right.append(amountEl, fiatEl);
  row.append(icon, left, right);
  return row;
}

export function assetGlyph(symbol) {
  const glyph = document.createElement("span");
  glyph.className = "wallet-asset-glyph";
  glyph.textContent = symbol === "BTC" ? "₿" : symbol.slice(0, 1);
  glyph.style.color = assetColor(symbol);
  return glyph;
}

export function methodMarkIconSrc(method, chainNamespace = "") {
  if (method === "metamask") {
    return METHOD_ICON_SRC.metamask;
  }
  if (method === "btc") {
    return METHOD_ICON_SRC.btc;
  }
  if (method === "wc") {
    return METHOD_ICON_SRC.wc;
  }
  if (method === "passkey") {
    const namespace = String(chainNamespace || "");
    if (namespace.startsWith("eip155:")) {
      return METHOD_ICON_SRC.ethereum;
    }
    if (namespace.startsWith("bip122:")) {
      return METHOD_ICON_SRC.bitcoin;
    }
    return METHOD_ICON_SRC.passkey;
  }
  return "";
}

export function methodMark(method, monogram, large = false, chainNamespace = "") {
  const mark = document.createElement("span");
  const iconSrc = methodMarkIconSrc(method, chainNamespace);
  const markKind = iconSrc
    ? method === "passkey" && String(chainNamespace).startsWith("bip122:")
      ? "bitcoin"
      : method === "passkey" && String(chainNamespace).startsWith("eip155:")
        ? "ethereum"
        : method
    : method;
  mark.className = [
    "wallet-method-mark",
    `wallet-method-${markKind}`,
    large ? "wallet-method-mark-large" : "",
    iconSrc ? "wallet-method-mark-icon" : "",
  ].filter(Boolean).join(" ");
  mark.setAttribute("aria-hidden", "true");
  if (iconSrc) {
    const img = document.createElement("img");
    img.src = iconSrc;
    img.alt = "";
    img.draggable = false;
    mark.append(img);
  } else {
    mark.textContent = monogram || "?";
  }
  return mark;
}

export const COPY_ICON_SVG =
  '<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M3.5 10.5V3.5A1 1 0 0 1 4.5 2.5h7" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>';

export const CHECK_ICON_SVG =
  '<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M3.25 8.25l3 3 6.5-6.5" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>';

export function copyButton(value) {
  const button = document.createElement("button");
  button.className = "wallet-copy-button";
  button.type = "button";
  button.textContent = shortAddress(value);
  // The visible text is a shortened address: the name says what the button
  // does and keeps the visible text in it.
  button.setAttribute("aria-label", `Copy address ${shortAddress(value)}`);
  button.title = "Copy address";
  button.dataset.walletCopyAddress = value;
  return button;
}

export function copyIconButton(address, ariaLabel = "Copy address") {
  const copy = document.createElement("button");
  copy.className = "wallet-copy-icon";
  copy.type = "button";
  copy.setAttribute("aria-label", ariaLabel);
  copy.title = "Copy address";
  copy.dataset.walletCopyAddress = address;
  copy.innerHTML = COPY_ICON_SVG;
  return copy;
}

export function pulseCopied(button) {
  button.classList.add("is-copied");
  if (button.classList.contains("wallet-copy-icon")) {
    const previousLabel = button.getAttribute("aria-label") || "Copy address";
    const previousTitle = button.title || "Copy address";
    const previousHtml = button.innerHTML;
    button.innerHTML = CHECK_ICON_SVG;
    button.setAttribute("aria-label", "Copied");
    button.title = "Copied";
    window.setTimeout(() => {
      button.classList.remove("is-copied");
      button.innerHTML = previousHtml || COPY_ICON_SVG;
      button.setAttribute("aria-label", previousLabel);
      button.title = previousTitle;
    }, 1200);
    return;
  }
  const previous = button.textContent;
  button.textContent = "Copied";
  window.setTimeout(() => {
    button.textContent = previous;
    button.classList.remove("is-copied");
  }, 1200);
}

export function actionButton(label, dataKey, dataValue, secondary = false) {
  const button = document.createElement("button");
  button.className = secondary ? "wallet-button wallet-button-secondary" : "wallet-button";
  button.type = "button";
  button.textContent = label;
  button.dataset[dataKey] = dataValue;
  return button;
}

export function setBusy(button, busy) {
  if (button) {
    button.disabled = Boolean(busy);
  }
}
