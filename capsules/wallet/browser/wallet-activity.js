import { hasKnownOperationTitle, readText, relativeTime, requestTitle, requestOutcomeName, requestingAppName, shortAddress } from "./wallet-format.js?v=wallet-20261229c";

export function isReconcilableNativeSend(request) {
  if (readText(request?.capsule_id) !== "wallet") return false;
  if (!readText(request?.client_intent_id)) return false;
  const outcome = activityOutcome(request);
  return outcome === "submitted" || outcome === "approved" || outcome === "unknown";
}

export function isResumableSignedNativeSend(request) {
  return readText(request?.capsule_id) === "wallet"
    && Boolean(readText(request?.client_intent_id))
    && request?.resume_send_available === true
    && activityOutcome(request) === "approved";
}

export function createWalletActivity({ activityNode, textNode, onReconcileSend = null, onResumeSend = null }) {
  function renderActivity(requests) {
    activityNode.replaceChildren();
    if (requests.length === 0) {
      activityNode.append(textNode("p", "No wallet activity yet.", "wallet-state"));
      return;
    }
    const recent = [...requests].sort((a, b) => activityTime(b) - activityTime(a)).slice(0, 12);
    for (const request of recent) {
      const row = document.createElement("article");
      row.className = "wallet-activity-row";
      row.dataset.outcome = activityOutcome(request) || readText(request.status) || "pending";
      row.innerHTML = `<span class="wallet-activity-icon">${activityIcon(request)}</span>`;
      const body = document.createElement("div");
      body.append(
        textNode("strong", activityTitle(request)),
        textNode("small", activitySubtitle(request)),
      );
      row.append(body);
      if (typeof onResumeSend === "function" && isResumableSignedNativeSend(request)) {
        const resumeButton = document.createElement("button");
        resumeButton.className = "wallet-button";
        resumeButton.type = "button";
        resumeButton.textContent = "Resume send";
        resumeButton.dataset.walletResumeIntent = readText(request.client_intent_id);
        resumeButton.addEventListener("click", () => {
          Promise.resolve(onResumeSend(request, resumeButton)).catch(() => {});
        });
        row.append(resumeButton);
      }
      if (typeof onReconcileSend === "function" && isReconcilableNativeSend(request)) {
        const checkButton = document.createElement("button");
        checkButton.className = "wallet-button wallet-button-secondary";
        checkButton.type = "button";
        checkButton.textContent = "Check status";
        checkButton.dataset.walletReconcileIntent = readText(request.client_intent_id);
        checkButton.addEventListener("click", () => {
          Promise.resolve(onReconcileSend(readText(request.client_intent_id), checkButton)).catch(() => {});
        });
        row.append(checkButton);
      }
      activityNode.append(row);
    }
  }

  return { renderActivity };
}

export function pendingRequests(requests) {
  // WalletConnect keeps an approved send through its receipt grace period.
  return requests.filter((request) => readText(request.status) === "pending"
    || (readText(request.status) === "approved"
      && readText(request.intent) === "transaction_intent"
      && readText(request.connector_id) === "wallet-walletconnect"));
}

export function activityTime(request) {
  return Number(request.completed_at || request.created_at || 0);
}

function decisionWasDismissed(request) {
  return request.wallet_outcome !== "declined" && (Boolean(request.approved_at) || request.localDecisionKind === "dismissed");
}

export function activityOutcome(request) {
  const explicit = readText(request.effect_outcome || request.outcome).toLowerCase();
  if (explicit) {
    return ["approved", "submitted", "confirmed", "reverted", "expired", "unknown"].includes(explicit)
      ? explicit
      : "unknown";
  }
  const receiptStatus = readText(
    request.receipt?.receipt?.status ?? request.receipt?.status ?? request.receipt_status,
  ).toLowerCase();
  if (receiptStatus === "0x0" || receiptStatus === "reverted" || receiptStatus === "failed") {
    return "reverted";
  }
  if (receiptStatus === "0x1" || receiptStatus === "confirmed") {
    return "confirmed";
  }
  const status = readText(request.status);
  if (request.transaction_hash) return "submitted";
  if ((status === "approved" || status === "completed") && readText(request.intent) === "transaction_intent") return "approved";
  return "";
}

export function activityIcon(request) {
  const status = readText(request.status);
  const outcome = activityOutcome(request);
  if (outcome === "reverted") return "×";
  if (outcome === "expired") return "×";
  if (outcome === "unknown") return "?";
  if (outcome === "submitted" || outcome === "approved") return "…";
  if (outcome === "confirmed") return "✓";
  if (status === "completed" && readText(request.intent) !== "transaction_intent") return "✓";
  if (status === "rejected" && decisionWasDismissed(request)) return "·";
  if (status === "rejected" || status === "expired") return "×";
  return "!";
}

export function activityTitle(request) {
  const status = readText(request.status);
  const capsule = requestingAppName(request);
  const outcome = activityOutcome(request);
  const dismissed = status === "rejected" && decisionWasDismissed(request);
  const expiredAfterHandoff = status === "expired"
    && readText(request.intent) === "transaction_intent"
    && Boolean(request.approved_at);
  if (outcome === "reverted") {
    if (dismissed) return `${capsule} · Transaction reverted (request was dismissed)`;
    if (expiredAfterHandoff) return `${capsule} · Transaction reverted (request expired after handoff)`;
    return `${capsule} · Transaction reverted`;
  }
  if (outcome === "confirmed") {
    if (dismissed) return `${capsule} · Transaction confirmed (request was dismissed)`;
    if (expiredAfterHandoff) return `${capsule} · Transaction confirmed (request expired after handoff)`;
    if (hasKnownOperationTitle(request)) return `${capsule} · ${requestTitle(request)} confirmed`;
    return `${capsule} · Confirmed transaction`;
  }
  if (dismissed) {
    if (outcome === "unknown") return `${capsule} · Dismissed, outcome unknown — check network status`;
    if (request.transaction_hash || outcome === "submitted") {
      return `${capsule} · Dismissed, but your wallet reported it as sent`;
    }
    return `${capsule} · Dismissed transaction request`;
  }
  if (expiredAfterHandoff) {
    if (request.transaction_hash || outcome === "submitted") {
      return `${capsule} · Expired after handoff, but your wallet reported it as sent`;
    }
    return `${capsule} · Expired after handoff — check your wallet`;
  }
  if (outcome === "expired") {
    return `${capsule} · Superseded — no transaction executed`;
  }
  if (outcome === "unknown") {
    return `${capsule} · Outcome unknown — check network status`;
  }
  if (outcome === "submitted") {
    return `${capsule} · Submitted — awaiting confirmation`;
  }
  if (outcome === "approved") {
    return `${capsule} · Approved — awaiting broadcast`;
  }
  if (request.transaction_hash) {
    return `${capsule} · Submitted — awaiting confirmation`;
  }
  if (status === "completed") {
    return `${capsule} · Approved ${requestOutcomeName(request)}`;
  }
  if (status === "rejected") {
    if (request.wallet_outcome === "declined") return `${capsule} · Wallet declined ${requestOutcomeName(request)}`;
    return `${capsule} · Rejected ${requestOutcomeName(request)}`;
  }
  if (status === "expired") {
    return `${capsule} · Expired ${requestOutcomeName(request)}`;
  }
  return `${capsule} · ${requestTitle(request)}`;
}

export function activitySubtitle(request) {
  const parts = [];
  if (request.address) {
    parts.push(shortAddress(request.address));
  }
  if (request.transaction_hash) {
    const dismissed = request.status === "rejected" && decisionWasDismissed(request);
    parts.push(`Transaction hash: ${dismissed ? readText(request.transaction_hash) : shortAddress(request.transaction_hash)}`);
  } else if (request.reason) {
    parts.push(readText(request.reason));
  }
  const when = relativeTime(activityTime(request));
  if (when) {
    parts.push(when);
  }
  return parts.join(" · ");
}
