    const WALLET_REQUEST_UNAVAILABLE = "This request is unavailable. Go back to the app and start a new request.";
    const INBOX_SAFETY_REFRESH_MS = 5 * 60 * 1000;
    const launchParams = new URLSearchParams(window.location.search);
    const homeParentOrigin = launchParams.get("home_origin") || "";
    const requestedNotificationId = launchParams.get("notification_id") || "";
    const presentation = ["rail", "question"].includes(launchParams.get("presentation"))
      ? launchParams.get("presentation")
      : "window";
    document.documentElement.dataset.inboxPresentation = presentation;
    let questionShownOnce = false;

    const state = {
      homeToken: new URLSearchParams(window.location.hash.replace(/^#/, "")).get("home_token") || "",
      entries: [],
      historyEntries: [],
      refreshInFlight: null,
      filter: "all",
      requestedSelectionId: requestedNotificationId.trim(),
      selectedId: requestedNotificationId.trim(),
      walletconnectInternet: null,
      walletSession: false,
      readGeneration: 0,
      awaitingSummary: false,
      busyOperations: 0,
      refreshAgain: false,
      railVisit: 0,
      decision: null,
      walletAcknowledgement: null,
      focusWalletAcknowledgement: false,
      walletDecisions: new Set(),
    };

    const elements = {
      lockedShell: document.getElementById("locked-shell"),
      inboxShell: document.getElementById("inbox-shell"),
      statusText: document.getElementById("status-text"),
      pendingCount: document.getElementById("pending-count"),
      reviewCount: document.getElementById("review-count"),
      permissionsCount: document.getElementById("permissions-count"),
      historyCount: document.getElementById("history-count"),
      refresh: document.getElementById("refresh"),
      refreshRequired: document.getElementById("refresh-required"),
      entryRows: document.getElementById("entry-rows"),
      entryDetail: document.getElementById("entry-detail"),
      entrySplit: document.getElementById("entry-split"),
      emptyState: document.getElementById("empty-state"),
      emptyTitle: document.getElementById("empty-title"),
      listTitle: document.getElementById("list-title"),
      question: document.getElementById("question"),
      filterButtons: [...document.querySelectorAll(".summary-card[data-filter]")],
    };

    configureInboxWindowSelection();
    announceHomeChrome();

    function configureInboxWindowSelection() {
      if (presentation !== "window" || !state.homeToken || window.parent === window.top) return;
      const homeToken = state.homeToken;
      const documentNonce = window.crypto.randomUUID();
      let active = true;
      let busy = false;
      let lastSequence = 0;
      window.addEventListener("pagehide", () => {
        active = false;
        window.parent.postMessage({ type: "home:app-unloading", homeToken, documentNonce }, "*");
      }, { once: true });
      window.addEventListener("message", async (event) => {
        const data = event.data;
        if (!active || event.source !== window.parent || event.origin !== "null"
          || homeToken !== state.homeToken || !data || data.homeToken !== homeToken
          || typeof data.requestId !== "string" || !/^[a-zA-Z0-9-]{1,64}$/.test(data.requestId)) return;
        if (data.type === "elastos.inbox.window-ready.request/v1"
          && hasExactKeys(data, ["type", "homeToken", "requestId"])) {
          window.parent.postMessage({ type: "elastos.inbox.window-ready.result/v1",
            homeToken, documentNonce, requestId: data.requestId }, "*");
          return;
        }
        if (data.type !== "elastos:inbox-chrome-command" || data.cmd !== "select-notification"
          || !hasExactKeys(data, ["type", "cmd", "homeToken", "requestId", "documentNonce", "sequence", "expiresAt", "query"])
          || data.documentNonce !== documentNonce || !Number.isSafeInteger(data.sequence)
          || data.sequence <= lastSequence || !Number.isSafeInteger(data.expiresAt)
          || data.expiresAt <= Date.now() || data.expiresAt > Date.now() + 15000) return;
        lastSequence = data.sequence;
        const current = () => active && homeToken === state.homeToken && Date.now() < data.expiresAt;
        let ok = false;
        let failureCopy = "Finish the current review, then open this request again.";
        if (!busy && !elements.refresh.disabled && data.query && typeof data.query === "object"
          && !Array.isArray(data.query) && hasExactKeys(data.query, ["notification_id"])
          && typeof data.query.notification_id === "string" && /^[a-zA-Z0-9:._-]{1,256}$/.test(data.query.notification_id)) {
          busy = true;
          try {
            const generation = state.readGeneration;
            const payload = await api("/api/apps/inbox/summary");
            if (current() && !elements.refresh.disabled && generation === state.readGeneration && !state.awaitingSummary) {
              state.entries = inboxEntries(payload);
              state.historyEntries = approvalHistoryEntries(payload);
              state.walletSession = payload.wallet_session === true;
              state.requestedSelectionId = data.query.notification_id;
              state.selectedId = "";
              setFilter("all");
              ok = true;
            }
          } catch (_error) {
            failureCopy = "Could not open this request. Refresh Inbox and try again.";
          } finally { busy = false; }
        }
        if (current() && !ok) setStatus(failureCopy);
        if (active) window.parent.postMessage({ type: "elastos.inbox.window.result/v1",
          homeToken, documentNonce, requestId: data.requestId, ok }, "*");
      });
      window.parent.postMessage({ type: "home:app-ready", homeToken, documentNonce }, "*");
    }

    function showLocked() {
      elements.lockedShell.classList.remove("hidden");
      elements.inboxShell.classList.add("hidden");
    }

    function showInbox() {
      elements.lockedShell.classList.add("hidden");
      elements.inboxShell.classList.remove("hidden");
    }

    function setStatus(text) {
      const message = state.awaitingSummary ? "" : String(text || "").trim();
      elements.statusText.textContent = message
        ? publicInboxText(message, "Inbox action could not be completed.")
        : "";
    }

    function publicInboxText(value, fallback) {
      const text = String(value || "").trim();
      if (!text || /\b(runtime mirror|projection|schema|derived facts?|capsules?|providers?|capabilit(?:y|ies)|affordances?|authority boundary|provider boundary|gate preview|runtime-owned|launch token|hostcall|request failed|failed to fetch|unauthorized|forbidden|[45]\d\d)\b|engine_[a-z_]+/i.test(text)) {
        return fallback;
      }
      return text;
    }

    function inboxEntryText(entry, field, fallback) {
      if (isCustodyRequest(entry)) {
        const request = custodyStepUpRequest(entry);
        if (!request) return field === "title" ? "Custody request" : fallback;
        if (field === "title") {
          return entry.kind === "custody_node_approving" || entry.kind === "custody_node_resumable"
            ? `Finish approving ${request.owner_name}'s custody request`
            : entry.kind === "custody_node_incomplete"
            ? `Approving ${request.owner_name}'s custody request could not finish`
            : entry.kind === "custody_node_taken"
            ? `${request.owner_name}'s custody request can no longer be approved`
            : request.owner_name + " asks this Home to hold custody";
        }
        return `${request.term_days} days, run by ${request.run_by} in ${request.location}`;
      }
      const text = String(entry[field] || "").trim();
      if (entry.kind === "browser_internet_decision" && field === "body") {
        const date = new Date(entry.created_at * 1000).toLocaleString(undefined, {dateStyle: "medium", timeStyle: "short"});
        return `${text.replace(/\.$/, "")} on ${date}.`;
      }
      // Contact, service, and wallet approval copy carry names, titles, and
      // prices (e.g. "500 USDC", "Track 404", "Forbidden Planet") that must
      // never be dropped by the technical-error filter.
      const namedRequest = entry.kind === "contact_request"
        || entry.kind === "service_access_request"
        || entry.kind === "service_access_grant"
        || entry.kind === "hosted_route_decision"
        || entry.kind === "hosted_route_history"
        || entry.kind === "wallet_approval_request";
      return namedRequest ? text || fallback : publicInboxText(text, fallback);
    }

    function notifyHome() {
      if (homeParentOrigin && window.top && window.top !== window) {
        window.top.postMessage({
          type: "home:refresh-summary",
          homeToken: state.homeToken,
        }, homeParentOrigin);
      }
    }

    // Only a user decision can finish a review. A background refresh, a
    // dismissed notice or a visit to manage permissions stays in Inbox.
    const actionEntries = new WeakMap();

    function beginDecision(button) {
      const entry = actionEntries.get(button.parentElement);
      if (!state.homeToken || window.parent === window.top || !entry
          || entry.kind === "public_metadata_stopping"
          || (state.requestedSelectionId && state.requestedSelectionId !== entry.id)) return null;
      const requestedGrant = state.requestedSelectionId === entry.id
        && entrySection(entry) === "permission" && entry.decision_status === "off";
      if (!requestedGrant && !pendingRequestEntries().includes(entry)) return null;
      const requestId = entry.action_ref?.action_id?.match(/^wallet-approve-request:(wallet-request:[a-f0-9]{32})$/)?.[1];
      const review = { type: "inbox:decision", at: performance.timeOrigin + performance.now(),
        requestId, sourceApp: entry.source_app };
      window.parent.postMessage({ ...review, phase: "start" }, "*");
      return { review, entryId: entry.id, requestedGrant };
    }

    function remainingDecisionWork(choice) {
      const sourceApp = typeof choice?.review?.sourceApp === "string" ? choice.review.sourceApp.trim() : "";
      return pendingRequestEntries().filter((entry) => {
        if (entry.kind === "public_metadata_stopping") return false;
        if (entry.kind === "public_metadata_consent" && entry.id !== choice.entryId) return false;
        // When an app opened Inbox for its own request, unrelated background
        // prompts (such as Wallet's market-price request) stay on the bell
        // instead of holding Inbox open over that app.
        if (
          sourceApp
          && entry.id !== choice.entryId
          && entry.kind === "external_http_request"
          && entry.source_app !== sourceApp
        ) return false;
        return true;
      });
    }

    function postQuestionState(message) {
      if (presentation !== "question" || window.parent === window) return;
      window.parent.postMessage({ type: "inbox:question", homeToken: state.homeToken, ...message }, "*");
    }

    function renderQuestionView() {
      if (!elements.question) return;
      elements.inboxShell.classList.add("hidden");
      const entry = pendingRequestEntries().find((item) => entryId(item) === state.requestedSelectionId)
        || (state.walletAcknowledgement && entryId(state.walletAcknowledgement) === state.requestedSelectionId
          ? state.walletAcknowledgement
          : null);
      if (!entry) {
        elements.question.replaceChildren();
        elements.question.classList.add("hidden");
        if (!state.awaitingSummary && state.readGeneration > 0) {
          postQuestionState({ state: questionShownOnce ? "over" : "failed" });
        }
        return;
      }
      const card = createRailCard(entry);
      elements.question.replaceChildren(card);
      elements.question.classList.remove("hidden");
      questionShownOnce = true;
      const measured = Math.ceil(card.getBoundingClientRect?.().height || 0);
      postQuestionState({ state: "shown", height: measured > 0 ? measured + 8 : 156 });
    }

    function notifyRailChrome() {
      if (presentation !== "rail" || window.parent === window) {
        return;
      }
      window.parent.postMessage({
        type: "inbox:pending-count",
        count: pendingRequestEntries().length,
      }, "*");
    }

    function runtimeEventIsRelevant(event) {
      const kind = String(event && event.kind || "");
      const scope = String(event && event.scope || "");
      return scope === "inbox" || scope === "wallet" || kind.startsWith("inbox.") || kind.startsWith("wallet.");
    }

    function onRuntimeEvents(event) {
      if (event.origin !== homeParentOrigin || event.source !== window.top) {
        return;
      }
      const message = event.data || {};
      if (message.type !== "elastos:runtime-events" || !Array.isArray(message.events)) {
        return;
      }
      if (message.events.some(runtimeEventIsRelevant)) {
        requestInboxRefresh().catch(() => {});
      }
    }

    function announceHomeChrome() {
      if (!state.homeToken || !homeParentOrigin || window.top === window) {
        return;
      }
      window.top.postMessage({
        type: "home:app-ready",
        homeToken: state.homeToken,
      }, homeParentOrigin);
      window.top.postMessage({
        type: "home:menu-manifest",
        homeToken: state.homeToken,
        menus: [
          {
            title: "File",
            items: [
              { label: "Refresh", cmd: "refresh" },
              { label: "Close Window", cmd: "__close-window" },
            ],
          },
          {
            title: "View",
            items: [
              { label: "All", cmd: "filter-all" },
              { label: "Pending", cmd: "filter-review" },
              { label: "Permissions", cmd: "filter-permissions" },
              { label: "History", cmd: "filter-history" },
            ],
          },
        ],
      }, homeParentOrigin);
    }

    function isTrustedHomeParentEvent(event) {
      return event.origin === "null" && event.source === window.parent;
    }

    function handleMenuCommand(cmd) {
      switch (cmd) {
        case "refresh":
          triggerRefresh().catch(() => {});
          return;
        case "filter-all":
          setFilter("all");
          return;
        case "filter-review":
          setFilter("review");
          return;
        case "filter-permissions":
          setFilter("permissions");
          return;
        case "filter-history":
          setFilter("history");
          return;
        default:
      }
    }

    window.addEventListener("message", (event) => {
      if (!isTrustedHomeParentEvent(event)) {
        return;
      }
      const message = event.data || {};
      if (message.type === "elastos:inbox-chrome-command" && message.cmd === "refresh") {
        if (presentation === "rail" && message.newVisit === true) {
          state.railVisit++;
          setFilter("all");
        }
        triggerRefresh().catch(() => {});
        return;
      }
      if (message.type === "elastos:menu-command" && typeof message.cmd === "string") {
        handleMenuCommand(message.cmd);
      }
    });

    async function api(path, options) {
      const request = Object.assign({ method: "GET" }, options || {});
      request.headers = Object.assign({}, request.headers || {}, {
        "x-elastos-home-token": state.homeToken,
      });
      if (request.body && !request.headers["content-type"]) {
        request.headers["content-type"] = "application/json";
      }
      const response = await fetch(path, request);
      if (!response.ok) {
        const text = await response.text();
        let conflict = false;
        try {
          const body = JSON.parse(text);
          conflict = response.status === 409 && body.schema === "elastos.home.wallet-connector.effect.error/v1"
            && body.code === "conflict" && Object.keys(body).length === 2;
        } catch (_) {}
        if (conflict) {
          const error = new Error("Refresh Inbox and review the current request before trying again.");
          error.status = 409;
          try { await loadInbox(); } catch (_) {}
          throw error;
        }
        const { code, detail } = refusal(text);
        const error = new Error(code
          ? refusalText(code, detail)
          : publicInboxText(text, "Inbox could not complete the request."));
        error.status = response.status;
        error.code = code;
        throw error;
      }
      return response.json();
    }

    // A custody refusal answers {code, detail}; Inbox shows its own words for
    // the code and never the Runtime's detail, which may only pick the words.
    function refusal(text) {
      try {
        const body = JSON.parse(text);
        if (body && typeof body === "object" && typeof body.code === "string"
          && /^[a-z_]{1,32}$/.test(body.code)) {
          return { code: body.code, detail: typeof body.detail === "string" ? body.detail : "" };
        }
      } catch (_error) {
      }
      return { code: "", detail: "" };
    }

    function refusalText(code, detail) {
      switch (code) {
        case "changed":
          return "This request changed after it was shown. Review it again, then approve.";
        case "expired":
          return "This request has expired. Its owner can send it again.";
        case "not_pending":
          return detail === "approving"
            ? "This request is being approved. Finish approving it."
            : "This request was already decided.";
        case "messages_not_enabled":
          return "Enable custody messages in Custody before approving.";
        case "not_contact":
          return "This owner is no longer one of your contacts.";
        case "unknown_request":
          return "This request is no longer available.";
        case "already_serving":
          return "This Home already serves another owner. Decline this request.";
        case "not_offering":
          return "This Home is not offering custody. Turn on Offer custody in Custody first.";
        case "not_admin":
          return "Only this Home's admin can decide custody requests.";
        case "too_many_requests":
          return "Too many custody requests are waiting. Decide some, then try again.";
        case "provision_failed":
          return detail === "custody_state_incomplete"
            ? "This Home's custody setup did not finish and needs repair. Decline this request."
            : "This Home could not be set up as a custody node. Try again.";
        case "card_refused":
          return "This Home could not be set up as a custody node. Try again.";
        case "no_address":
          return "This Home is not reachable on its network yet. Try again in a moment.";
        case "messages_unavailable":
          return "Custody messages are not available on this Home.";
        case "no_profile":
          return "Save your Profile before deciding custody requests.";
        case "unavailable":
          return "This Home could not read its custody setup. Try again later.";
        case "protected_content_off":
          return "Turn on protected content for this Home before approving.";
        case "withdrawal_in_progress":
          return "Metadata sharing is still stopping. Try again when it has stopped.";
        case "public_metadata_off":
          return "Metadata sharing is not offered on this Home.";
        default:
          return "Inbox action could not be completed.";
      }
    }

    // A request whose approval began and did not finish stays, past its
    // expiry too: until it is approved again, or, when this Home's custody
    // state was left incomplete, until it is declined.
    // An approval that began and set nothing up yet can still be declined.
    const CUSTODY_REQUEST_KINDS = [
      "custody_node_request", "custody_node_approving", "custody_node_resumable",
      "custody_node_incomplete", "custody_node_taken",
    ];
    // Approving began and can no longer finish: setup stopped part way, or
    // this Home serves another owner now. Only Decline settles these.
    const CUSTODY_DECLINE_ONLY_KINDS = ["custody_node_incomplete", "custody_node_taken"];

    function isCustodyRequest(entry) {
      return Boolean(entry) && CUSTODY_REQUEST_KINDS.includes(entry.kind);
    }

    function custodyDeclineOnly(entry) {
      return CUSTODY_DECLINE_ONLY_KINDS.includes(entry.kind);
    }

    function custodyApprovalBegan(entry) {
      return entry.kind === "custody_node_approving" || entry.kind === "custody_node_resumable"
        || custodyDeclineOnly(entry);
    }

    const CUSTODY_REQUEST_FIELDS = [
      "request_id", "request_sha256", "owner_name", "owner_home",
      "term_days", "run_by", "location", "expires_at",
    ];

    // The exact request the admin's passkey approves, as the Runtime rebuilt
    // it from its own record. The card shows these fields and nothing else,
    // so an entry without a well-formed one offers no approval.
    function custodyStepUpRequest(entry) {
      const request = entry && entry.step_up_request;
      if (!request || typeof request !== "object" || Array.isArray(request)
        || !hasExactKeys(request, CUSTODY_REQUEST_FIELDS)
        || typeof request.request_id !== "string" || !/^[0-9a-f]{32}$/.test(request.request_id)
        || !Number.isSafeInteger(request.term_days) || request.term_days <= 0
        || !Number.isSafeInteger(request.expires_at) || request.expires_at <= 0
        || ["request_sha256", "owner_name", "owner_home", "run_by", "location"]
          .some((field) => typeof request[field] !== "string" || !request[field].trim())
        || entry.action_ref?.action_id !== (custodyDeclineOnly(entry)
          ? "custody-decline-request:" : "custody-approve-request:") + request.request_id) {
        return null;
      }
      return request;
    }

    function custodyExpiry(request) {
      return new Intl.DateTimeFormat([], { dateStyle: "medium", timeStyle: "short" })
        .format(new Date(request.expires_at * 1000));
    }

    // OPEN-LOOP F1 (ADV-14), MEMBER-COPIES: approving is one consent to the
    // three duties of a pool node, so every card that offers Approve names them.
    const CUSTODY_NODE_DUTIES = "This Home will hold a key share, keep a copy of this pool's files and serve them to other Homes.";

    // An approval that began is past its request's expiry by design, so its
    // card does not show that date.
    function createCustodyFacts(request, showExpiry, approvable) {
      const list = document.createElement("div");
      list.className = "entry-facts";
      if (approvable) {
        const duties = document.createElement("p");
        duties.className = "entry-fact-note";
        duties.textContent = CUSTODY_NODE_DUTIES;
        list.append(duties);
      }
      const fact = (label, value) => {
        const row = document.createElement("div");
        row.className = "entry-fact";
        const name = document.createElement("span");
        name.className = "entry-fact-label";
        name.textContent = label;
        const text = document.createElement("span");
        text.className = "entry-fact-value";
        text.textContent = value;
        row.append(name, text);
        return row;
      };
      const details = document.createElement("details");
      details.className = "entry-fact-details";
      const summary = document.createElement("summary");
      summary.textContent = "Details";
      details.append(summary, fact("Owner's Home: ", request.owner_home));
      list.append(
        fact("Owner: ", request.owner_name),
        fact("Term: ", request.term_days + " days"),
        fact("Run by: ", request.run_by),
        fact("Location: ", request.location),
        ...(showExpiry ? [fact("Expires: ", custodyExpiry(request))] : []),
        details,
      );
      return list;
    }

    async function requestPasskeyStepUp(operation, request) {
      if (!state.homeToken || window.top === window || !homeParentOrigin) {
        throw new Error("Open Inbox from Home to verify your passkey.");
      }
      const requestId = window.crypto?.randomUUID?.()
        || `passkey-${Date.now()}-${Math.random().toString(16).slice(2)}`;
      return new Promise((resolve, reject) => {
        const timeout = window.setTimeout(() => {
          window.removeEventListener("message", onResult);
          reject(new Error("Passkey verification timed out."));
        }, 120_000);
        const onResult = (event) => {
          if (event.source !== window.top || event.origin !== homeParentOrigin) {
            return;
          }
          const result = event.data && typeof event.data === "object" ? event.data : null;
          if (
            result?.type !== "elastos.home.passkey-step-up.result/v1"
            || result.requestId !== requestId
          ) {
            return;
          }
          window.clearTimeout(timeout);
          window.removeEventListener("message", onResult);
          const stepUpToken = typeof result.stepUpToken === "string"
            ? result.stepUpToken.trim()
            : "";
          const expectedKeys = stepUpToken
            ? ["type", "requestId", "stepUpToken"]
            : ["type", "requestId", "error"];
          if (!hasExactKeys(result, expectedKeys)) {
            reject(new Error("Passkey verification returned an invalid result."));
            return;
          }
          if (stepUpToken) {
            resolve(stepUpToken);
            return;
          }
          const message = typeof result.error === "string" && result.error.trim()
            ? result.error.trim() : "Passkey verification failed.";
          let conflict = false;
          if (["walletconnect.internet.grant", "walletconnect.internet.revoke"].includes(operation)
            && /^request failed: 409\b/.test(message)) {
            try {
              const body = JSON.parse(message.slice(message.indexOf("{")));
              conflict = Object.keys(body).length === 2
                && body.schema === "elastos.home.wallet-connector.effect.error/v1" && body.code === "conflict";
            } catch (_) {}
          }
          if (conflict) {
            const error = new Error("Refresh Inbox and review the current request before trying again.");
            error.status = 409;
            loadInbox().catch(() => {}).finally(() => reject(error));
            return;
          }
          reject(new Error(message));
        };
        window.addEventListener("message", onResult);
        window.top.postMessage({
          type: "elastos.home.passkey-step-up.request/v1",
          requestId,
          homeToken: state.homeToken,
          operation,
          request,
        }, homeParentOrigin);
      });
    }

    function hasExactKeys(value, expectedKeys) {
      const actual = Object.keys(value).sort();
      const expected = expectedKeys.slice().sort();
      return actual.length === expected.length
        && actual.every((key, index) => key === expected[index]);
    }

    async function inboxAction(actionId, fields = {}) {
      const positive = [
        "community-presence-always:", "community-presence-open:",
        "contact-accept-request:", "room-approve-request:",
        "capability-approve-request:", "service-approve-request:",
        "model-egress-approve:", "hosted-http-approve:",
      ].some(prefix => actionId.startsWith(prefix)) || actionId === "wallet-price-http-approve:coingecko";
      if (state.walletSession && positive) {
        const stepUpToken = await requestPasskeyStepUp("inbox.approve", { action_id: actionId });
        fields = { ...fields, step_up_token: stepUpToken };
      }
      const choice = actionId.startsWith("notification-") ? null : state.decision;
      const result = await api("/api/apps/inbox/actions", {
        method: "POST",
        body: JSON.stringify(Object.assign({ action_id: actionId }, fields)),
      });
      // Only a summary started after a saved action can offer the next choice.
      // Automatic read receipts do not change the available actions.
      if (!actionId.startsWith("notification-read:")) {
        state.readGeneration++;
        state.awaitingSummary = true;
      }
      if (choice) choice.saved = true;
      return result;
    }

    async function loadInbox() {
      return requestInboxRefresh();
    }

    async function readInbox() {
      const generation = ++state.readGeneration;
      const saved = state.decision?.saved ? state.decision : null;
      const payload = await api("/api/apps/inbox/summary");
      const entries = inboxEntries(payload);
      let permission = null;
      if (entries.some(e => e.kind === "walletconnect_internet_request" || e.kind === "walletconnect_internet_decision")) {
        try { permission = await api("/api/apps/wallet-walletconnect/internet"); } catch (_) {}
      }
      if (generation !== state.readGeneration) return;
      if (state.awaitingSummary && !Array.isArray(payload.notifications?.entries)) {
        throw new Error(elements.refreshRequired.textContent);
      }
      state.awaitingSummary = false;
      state.entries = entries;
      state.historyEntries = approvalHistoryEntries(payload);
      state.walletSession = payload.wallet_session === true;
      state.walletconnectInternet = permission;
      if (saved && Array.isArray(payload.notifications?.entries)) saved.refreshed = generation;
      renderInbox();
      if (presentation !== "question") markVisibleRead();
      notifyHome();
    }

    function inboxEntries(payload) {
      const entries = Array.isArray(payload.notifications?.entries) ? payload.notifications.entries.slice() : [];
      const routes = Array.isArray(payload.hosted_routes) ? payload.hosted_routes : [];
      for (const route of routes) {
        if (!route || !/^[a-zA-Z0-9:-]{1,128}$/.test(route.id || "")
          || !["pending", "approved", "denied", "ended", "expired"].includes(route.status)) continue;
        const status = route.status[0].toUpperCase() + route.status.slice(1);
        const expires = route.connection && route.expires_at === 0
          ? "Until End or configuration change" : Number.isSafeInteger(route.expires_at)
          ? new Date(route.expires_at * 1000).toLocaleString() : "Unavailable";
        const actionId = route.status === "pending" ? `model-egress-approve:${route.id}`
          : route.status === "approved" ? `model-egress-end:${route.id}` : "";
        const approvalSection = route.status === "pending" ? "pending"
          : route.status === "approved" ? "permission" : "history";
        const decisionStatus = route.status === "pending" ? "pending"
          : route.status === "approved" ? "active"
          : route.status === "denied" ? "declined"
          : route.status === "ended" ? "revoked"
          : route.status === "expired" ? "expired" : undefined;
        entries.push({
          id: `external-http-request:${route.id}`,
          kind: route.status === "pending" ? "hosted_route_decision" : "hosted_route_history",
          source_app: String(route.offer_id || "").startsWith("validation:") ? "system" : "assistant",
          title: `${route.provider || "Hosted model"} ${route.connection ? "connection" : "route"} · ${status}`,
          body: route.connection
            ? `Provider: ${route.provider || "Hosted model"}\nOrigin: ${route.origin || ""}\nSends Assistant prompts to pinned routes here; your key stays on this Home.${route.recipient ? `\nRecipient: ${route.recipient}` : ""}${route.payer ? `\nPayer: ${route.payer}` : ""}\nExpires: ${expires}`
            : `Provider: ${route.provider || "Hosted model"}\nRoute: ${route.method || ""} ${route.origin || ""}${route.path || ""}\nExact URL SHA-256: ${route.url_sha256 || ""}\nOrigin: ${route.origin || ""}\nRecipient: ${route.recipient || ""}\nPayer: ${route.payer || ""}\nPurpose: ${route.purpose || ""}\nExpires: ${expires}`,
          severity: route.status === "pending" ? "attention" : "info",
          read: true,
          created_at: route.requested_at,
          action_ref: actionId ? { app: "inbox", action_id: actionId } : null,
          approval_section: approvalSection,
          decision_status: decisionStatus,
        });
      }
      return entries.filter(entry => !state.walletDecisions.has(entry.id))
        .sort((a, b) => (b.created_at || 0) - (a.created_at || 0));
    }

    function requestInboxRefresh() {
      state.refreshAgain = true;
      if (state.refreshInFlight) {
        return state.refreshInFlight;
      }
      state.refreshInFlight = (async () => {
        try {
          while (state.refreshAgain) {
            state.refreshAgain = false;
            try {
              await readInbox();
            } catch (error) {
              // A decision can queue a newer read behind a failed background read.
              if (!state.refreshAgain) throw error;
            }
          }
        } catch (error) {
          setStatus(error.message || "Could not refresh inbox.");
          throw error;
        } finally {
          state.refreshInFlight = null;
        }
      })();
      return state.refreshInFlight;
    }

    function approvalHistoryEntries(payload) {
      return (Array.isArray(payload?.approval_history) ? payload.approval_history : [])
        .filter((entry) => entry && typeof entry.id === "string")
        .sort((a, b) => (b.created_at || 0) - (a.created_at || 0));
    }

    function entrySection(entry) {
      if (!entry) return "";
      if (typeof entry.approval_section === "string" && entry.approval_section.length > 0) {
        return entry.approval_section;
      }
      const actionId = String(entry?.action_ref?.action_id || "");
      if (entry.kind === "home_update_available") return "";
      if (["service_access_grant", "public_metadata_off", "public_metadata_sharing", "public_metadata_paused",
        "public_metadata_unreadable"].includes(entry.kind)) return "permission";
      if (entry.kind === "browser_internet_decision") {
        return actionId.startsWith("browser-internet-turn-off:") ? "permission" : "history";
      }
      if (entry.kind === "walletconnect_internet_decision") {
        return actionId.startsWith("walletconnect-internet-turn-off:") ? "permission" : "history";
      }
      if (entry.kind === "hosted_route_history") {
        return actionId.startsWith("model-egress-end:") ? "permission" : "history";
      }
      if (["wallet_approval_history", "service_access_history", "service_access_decision"].includes(entry.kind)) {
        return "history";
      }
      return "pending";
    }

    function permissionEntries() {
      return state.entries.filter((entry) => entrySection(entry) === "permission");
    }

    function mergedHistoryEntries() {
      const seen = new Set();
      const rows = [];
      for (const entry of [...(state.historyEntries || []), ...state.entries.filter((item) => entrySection(item) === "history")]) {
        const id = entryId(entry);
        if (!id || seen.has(id)) continue;
        seen.add(id);
        rows.push(entry);
      }
      return rows.sort((a, b) => (b.created_at || 0) - (a.created_at || 0));
    }

    function decisionStatusLabel(entry) {
      const status = String(entry?.decision_status || "").toLowerCase();
      // The metadata title already states whether sharing is on, off or paused.
      if (["public_metadata_sharing", "public_metadata_off", "public_metadata_paused"].includes(entry.kind)) return "";
      if (status === "active") return "Active";
      if (status === "approved") return "Approved";
      if (status === "completed") return "Completed";
      if (status === "declined") return "Declined";
      if (status === "dismissed") return "Dismissed";
      if (status === "revoked") return "Revoked";
      if (status === "expired") return "Expired";
      if (status === "failed") return "Failed";
      if (status === "unknown") return "Unknown";
      return entry?.severity === "attention" ? "Pending" : "";
    }

    function decisionOutcomeTone(entry) {
      const status = String(entry?.decision_status || "").toLowerCase();
      if (status === "failed") return "failed";
      if (status === "approved" || status === "completed" || status === "active") {
        if (
          status === "approved"
          && entry?.kind === "wallet_approval_history"
          && /awaiting|completing|tracked in wallet|pending/i.test(String(entry?.outcome || ""))
        ) {
          return "";
        }
        return "approved";
      }
      if (status === "declined" || status === "revoked" || status === "expired") return "declined";
      return "";
    }

    function filteredEntries() {
      if (state.filter === "review") {
        return pendingRequestEntries();
      }
      if (state.filter === "permissions") {
        return permissionEntries();
      }
      if (state.filter === "history") {
        return mergedHistoryEntries();
      }
      return state.entries;
    }

    function setFilter(filter) {
      state.decision = null;
      state.walletAcknowledgement = null;
      state.focusWalletAcknowledgement = false;
      state.filter = filter === "review" || filter === "pending" ? "review"
        : filter === "permissions" ? "permissions"
        : filter === "history" ? "history"
        : "all";
      for (const button of elements.filterButtons) {
        const active = button.dataset.filter === state.filter;
        button.classList.toggle("active", active);
        button.setAttribute("aria-pressed", active ? "true" : "false");
      }
      elements.listTitle.textContent = state.filter === "review" ? "Pending"
        : state.filter === "permissions" ? "Permissions"
        : state.filter === "history" ? "History"
        : "All";
      renderInbox();
    }

    function pendingRequestEntries() {
      const nonPendingKinds = new Set([
        "home_update_available",
        "service_access_grant",
        "service_access_decision",
        "service_access_history",
        "wallet_approval_history",
        "walletconnect_internet_decision",
        "browser_internet_decision",
        "hosted_route_history",
        "public_metadata_off",
        "public_metadata_sharing",
        "public_metadata_paused",
        "public_metadata_unreadable",
      ]);
      const knownPendingKinds = new Set([
        "wallet_approval_request",
        "service_access_request",
        "capability_request",
        "inspect_action_request",
        "external_http_request",
        "hosted_route_decision",
        "contact_request",
        "browser_internet_request",
        "walletconnect_internet_request",
        "community_presence_request",
        "public_metadata_consent",
        "public_metadata_stopping",
        "custody_node_request",
        "custody_node_approving",
        "custody_node_resumable",
        "custody_node_taken",
        "custody_node_incomplete",
      ]);
      return state.entries.filter((entry) => {
        if (!entry) return false;
        if (typeof entry.approval_section === "string" && entry.approval_section.length > 0) {
          return entry.approval_section === "pending";
        }
        if (nonPendingKinds.has(entry.kind)) return false;
        const status = String(entry.status || "").toLowerCase();
        if (status && status !== "pending" && status !== "open" && status !== "unread") {
          return false;
        }
        const decisionStatus = String(entry.decision_status || "").toLowerCase();
        if (decisionStatus && decisionStatus !== "pending") {
          return false;
        }
        if (knownPendingKinds.has(entry.kind)) return true;
        return entry.severity === "attention" && Boolean(entry?.action_ref?.action_id);
      });
    }

    function renderInbox() {
      if (presentation === "question") {
        renderQuestionView();
        notifyRailChrome();
        return;
      }
      if (!state.awaitingSummary) elements.refreshRequired.hidden = true;
      const entries = state.awaitingSummary ? [] : filteredEntries();
      const pendingCount = pendingRequestEntries().length;
      const permissionsCount = permissionEntries().length;
      const historyCount = mergedHistoryEntries().length;
      elements.pendingCount.textContent = String(pendingCount);
      // The list shows grants and route history too; the count is only pending requests.
      elements.filterButtons.find((button) => button.dataset.filter === "all")
        ?.setAttribute("aria-label", `All, ${pendingCount} pending ${pendingCount === 1 ? "request" : "requests"}`);
      elements.reviewCount.textContent = String(pendingCount);
      if (elements.permissionsCount) elements.permissionsCount.textContent = String(permissionsCount);
      if (elements.historyCount) elements.historyCount.textContent = String(historyCount);
      const requestedSelectionPresent = state.requestedSelectionId
        && entries.some((entry) => entryId(entry) === state.requestedSelectionId);
      const requestedSelectionMissing = state.requestedSelectionId
        && !requestedSelectionPresent;
      if (!entries.some((entry) => entry.id === state.selectedId)) {
        state.selectedId = requestedSelectionPresent
          ? state.requestedSelectionId
          : requestedSelectionMissing
          ? ""
          : state.walletAcknowledgement ? "" : entries.length ? entryId(entries[0]) : "";
      }
      elements.entryRows.replaceChildren();
      if (presentation === "rail") {
        for (const entry of entries) {
          elements.entryRows.appendChild(createRailCard(entry));
        }
        if (state.walletAcknowledgement) {
          elements.entryRows.appendChild(createRailCard(state.walletAcknowledgement));
          focusWalletAcknowledgement(elements.entryRows);
        }
        elements.entryDetail.replaceChildren();
      } else {
        for (const entry of entries) {
          elements.entryRows.appendChild(createRow(entry));
        }
        renderDetail(
          entries.find((entry) => entryId(entry) === state.selectedId) || state.walletAcknowledgement,
          requestedSelectionMissing,
        );
      }
      const empty = entries.length === 0 && !state.walletAcknowledgement;
      elements.emptyState.classList.toggle("hidden", !empty || state.awaitingSummary);
      elements.entrySplit.classList.toggle("hidden", empty);
      elements.emptyTitle.textContent =
        state.filter === "review" && state.entries.length !== 0
          ? "No pending requests"
          : state.filter === "permissions"
          ? "No saved permissions"
          : state.filter === "history"
          ? "No decision history yet"
          : "No requests";
      setStatus(
        requestedSelectionMissing && state.requestedSelectionId.startsWith("wallet-approval-request:")
          ? WALLET_REQUEST_UNAVAILABLE
          : state.filter === "permissions"
          ? permissionsCount === 0
            ? "No saved permissions."
            : `${permissionsCount} saved ${permissionsCount === 1 ? "permission" : "permissions"}.`
          : state.filter === "history"
          ? historyCount === 0
            ? "No decision history yet."
            : `${historyCount} ${historyCount === 1 ? "decision" : "decisions"} in history.`
          : pendingCount === 0
          ? ""
          : `${pendingCount} pending.`,
      );
      notifyRailChrome();
    }

    function entryId(entry) {
      return entry && typeof entry.id === "string" ? entry.id : "";
    }

    function rowSummaryText(entry) {
      if (entry.kind === "public_metadata_consent") return "Review what others can see before you share.";
      if (entry.kind === "public_metadata_off") return "Review what others can see before you turn sharing back on.";
      const full = inboxEntryText(entry, "body", "This request needs your review.");
      const lines = full
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean);
      if (lines.length <= 1) {
        return lines[0] || "This request needs your review.";
      }
      // Show a short summary in the list instead of repeating every fact shown in Detail.
      const nonFact = lines.find((line) => !/^[A-Z][A-Za-z0-9 -]{0,32}: /.test(line));
      if (nonFact) {
        return nonFact;
      }
      const keyFacts = lines.filter((line) => /^(Recipient|Origin|Action|Provider|App|Amount|Asset): /.test(line));
      return (keyFacts.length ? keyFacts.slice(0, 2) : lines.slice(0, 2)).join(" · ");
    }

    function createRow(entry) {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "entry-row";
      row.setAttribute("role", "option");
      row.setAttribute("aria-selected", entryId(entry) === state.selectedId ? "true" : "false");
      row.classList.toggle("active", entryId(entry) === state.selectedId);
      row.classList.toggle("entry-row-unread", !entry.read);
      const tone = decisionOutcomeTone(entry);
      row.classList.toggle("is-failed", tone === "failed");
      row.classList.toggle("is-approved", tone === "approved");
      row.classList.toggle("is-declined", tone === "declined");

      const top = document.createElement("div");
      top.className = "entry-row-top";
      const title = document.createElement("span");
      title.className = "entry-row-title";
      title.textContent = inboxEntryText(entry, "title", "Request");
      const time = document.createElement("span");
      time.className = "entry-row-time";
      time.textContent = entry.created_at ? formatInboxTime(entry.created_at, entry.kind) : "";
      top.append(title, time);

      const snippet = document.createElement("span");
      snippet.className = "entry-row-snippet";
      snippet.textContent = rowSummaryText(entry);

      row.append(top, snippet);
      row.addEventListener("click", () => {
        state.decision = null;
        state.requestedSelectionId = "";
        state.walletAcknowledgement = null;
        state.focusWalletAcknowledgement = false;
        state.selectedId = entryId(entry);
        renderInbox();
      });
      return row;
    }

    function createRailCard(entry) {
      const card = document.createElement("article");
      card.className = "entry-rail-card";
      if (!entry.read) {
        card.classList.add("entry-row-unread");
      }

      const top = document.createElement("div");
      top.className = "entry-row-top";
      const title = document.createElement("span");
      title.className = "entry-row-title";
      title.textContent = inboxEntryText(entry, "title", "Request");
      const time = document.createElement("span");
      time.className = "entry-row-time";
      time.textContent = entry.created_at ? formatInboxTime(entry.created_at, entry.kind) : "";
      top.append(title, time);

      const snippet = document.createElement("span");
      snippet.className = "entry-row-snippet";
      snippet.textContent = inboxEntryText(entry, "body", "This request needs your review.");

      const actions = document.createElement("div");
      actions.className = "entry-actions";
      fillEntryActions(actions, entry);

      card.append(top, snippet, actions);
      const site = walletRequestSite(entry);
      if (site) card.insertBefore(site, actions);
      return card;
    }

    // Initial consent and turning sharing back on both require the exact
    // request supplied with the wording. Only initial consent is pending.
    const PUBLIC_METADATA_KINDS = [
      "public_metadata_consent", "public_metadata_off", "public_metadata_sharing", "public_metadata_paused",
      "public_metadata_stopping", "public_metadata_unreadable",
    ];
    const PUBLIC_METADATA_ENABLE = "public-metadata-enable";
    const PUBLIC_METADATA_STOP = "public-metadata-stop";

    function publicMetadataStepUpRequest(entry) {
      const request = entry && entry.step_up_request;
      if (entry?.passkey_approval !== true
        || entry.action_ref?.action_id !== PUBLIC_METADATA_ENABLE
        || !request || typeof request !== "object" || Array.isArray(request)
        || !hasExactKeys(request, ["wording_version", "wording_sha256"])
        || !Number.isInteger(request.wording_version)
        || typeof request.wording_sha256 !== "string"
        || !/^[0-9a-f]{64}$/.test(request.wording_sha256)) {
        return null;
      }
      return request;
    }

    async function agreePublicMetadata(button, request) {
      setButtonsDisabled(true);
      button.disabled = true;
      setStatus("Use your passkey to share listing details.");
      try {
        // The passkey signs exactly the object the card shows, and the
        // Runtime compares it with its own request before spending it.
        const stepUpToken = await requestPasskeyStepUp("creator.public_ipfs.enable", request);
        const outcome = await inboxAction(PUBLIC_METADATA_ENABLE, {
          step_up_token: stepUpToken,
          step_up_request: request,
        });
        await loadInbox();
        notifyHome();
        elements.statusText.textContent = typeof outcome?.message === "string" && outcome.message.trim()
          ? outcome.message.trim() : "Listing sharing is on.";
      } catch (error) {
        if (error && error.code) {
          await loadInbox().catch(() => {});
        }
        throw error;
      } finally {
        setButtonsDisabled(false);
      }
    }

    function confirmPublicMetadataStop() {
      const dialog = document.querySelector("#public-metadata-confirm");
      return new Promise(resolve => {
        dialog.addEventListener("close", () => resolve(dialog.returnValue === "stop"), {once:true});
        dialog.showModal();dialog.querySelector('[value="cancel"]').focus();
      });
    }

    function fillPublicMetadataActions(actions, entry) {
      const actionId = entry.action_ref && entry.action_ref.action_id;
      if (entry.kind === "public_metadata_consent" || entry.kind === "public_metadata_off") {
        const request = publicMetadataStepUpRequest(entry);
        if (request) {
          actions.appendChild(createButton("Turn on sharing", (button) => agreePublicMetadata(button, request), "primary"));
        }
        return;
      }
      if (actionId !== PUBLIC_METADATA_STOP) {
        return;
      }
      if (entry.kind === "public_metadata_stopping") {
        actions.appendChild(createActionButton("Try again", PUBLIC_METADATA_STOP, "primary"));
        return;
      }
      actions.appendChild(createButton("Stop sharing", async () => {
        if (!await confirmPublicMetadataStop()) return;
        await runAction(PUBLIC_METADATA_STOP);
        notifyHome();
      }, "danger"));
    }

    function confirmInternetOff(service = "browser") {
      const dialog = document.querySelector(`#${service}-internet-confirm`);
      return new Promise(resolve => {
        dialog.returnValue = "cancel";
        dialog.addEventListener("close", () => resolve(dialog.returnValue === "off"), {once:true});
        dialog.showModal();dialog.querySelector('[value="cancel"]').focus();
      });
    }

    async function allowInternet(actionId, service = "browser") {
      const walletconnect = service === "walletconnect";
      const path = walletconnect ? "/api/apps/wallet-walletconnect/internet" : "/api/apps/browser/internet";
      setButtonsDisabled(true);
      try {
        const current = actionId ? await api(path)
          : await api(path, {method:"POST",body:JSON.stringify({action:"request"})});
        const expected = `${service}-internet-allow:` + (walletconnect ? current.request?.id : current.request?.request_id);
        if (current.status !== "requested" || (actionId && actionId !== expected)) {
          await loadInbox();
          throw new Error("Refresh Inbox and review the current request before trying again.");
        }
        const stepUpToken = await requestPasskeyStepUp(`${service}.internet.grant`, current.request);
        await inboxAction(expected, {step_up_token:stepUpToken});
        if (!walletconnect) setStatus("Browser can open websites.");
        await loadInbox();notifyHome();
        window.top.postMessage(walletconnect
          ? {type:"home:open-target",homeToken:state.homeToken,target:"wallet-walletconnect",query:{}}
          : {type:"home:focus-browser",homeToken:state.homeToken,requestId:current.request.request_id},homeParentOrigin);
      } finally {setButtonsDisabled(false);}
    }

    function fillEntryActions(actions, entry) {
      actionEntries.set(actions, entry);
      if (entry.localAcknowledgement) {
        const result = document.createElement("p");
        result.textContent = entry.localAcknowledgement;
        result.setAttribute("role", "status");
        result.setAttribute("tabindex", "-1");
        actions.appendChild(result);
        return;
      }
      const actionId = entry.action_ref && entry.action_ref.action_id;
      if (PUBLIC_METADATA_KINDS.includes(entry.kind)) {
        fillPublicMetadataActions(actions, entry);
        return;
      }
      if (entry.kind === "home_update_available") {
        actions.appendChild(createButton("Open System", () => openSource("system", { settings: "about", focus: "update" })));
        actions.appendChild(createActionButton("Dismiss", "notification-dismiss:" + entry.id));
        return;
      }
      if (entry.kind === "walletconnect_internet_request" || entry.kind === "walletconnect_internet_decision") {
        const path = "/api/apps/wallet-walletconnect/internet";
        const turnOff = async () => {
          if (!await confirmInternetOff("walletconnect")) return;
          setButtonsDisabled(true);
          try {
            const current = await api(path);
            const stepUpToken = current.status === "revoked" ? undefined : await requestPasskeyStepUp("walletconnect.internet.revoke", current.request);
            await inboxAction(actionId, { step_up_token: stepUpToken });
            await loadInbox(); notifyHome();
          } catch (error) {
            if (error.status !== 409) {
              try { await loadInbox(); } catch (_) {}
            }
            throw error;
          } finally { setButtonsDisabled(false); }
        };
        if (entry.kind === "walletconnect_internet_request" && actionId?.startsWith("walletconnect-internet-allow:")) {
          actions.appendChild(createActionButton("Don't allow", actionId.replace("-allow:", "-deny:")));
          actions.appendChild(createButton("Allow", () => allowInternet(actionId, "walletconnect"), "primary"));
        } else if (actionId?.startsWith("walletconnect-internet-turn-off:")) {
          const cleaning = state.walletconnectInternet?.status === "revoked";
          actions.appendChild(createButton(cleaning ? "Finish disconnecting" : "Turn off internet access", turnOff, "danger"));
        } else if (entry.kind === "walletconnect_internet_decision") {
          actions.appendChild(createButton("Allow", () => allowInternet(null, "walletconnect"), "primary"));
        }
        return;
      }
      if (entry.kind === "browser_internet_decision") {
        if (actionId?.startsWith("browser-internet-turn-off:")) {
          actions.appendChild(createButton("Turn off internet access", async () => {
            if (!await confirmInternetOff()) return;
            setButtonsDisabled(true);
            try {
              const current = await api("/api/apps/browser/internet");
              const stepUpToken = current.stop_pending ? undefined : await requestPasskeyStepUp("browser.internet.revoke", current.request);
              await inboxAction(actionId, {step_up_token:stepUpToken});
              await loadInbox();notifyHome();
            } finally { setButtonsDisabled(false); }
          }, "danger"));
        } else if (actionId === "browser-internet-request") {
          actions.appendChild(createButton("Allow", () => allowInternet(), "primary"));
        }
        return;
      }
      // A request Inbox decides itself has no other app to open.
      if (entry.kind !== "browser_internet_request"
        && entry.kind !== "wallet_approval_request"
        && typeof entry.source_app === "string" && entry.source_app.trim() && entry.source_app.trim() !== "inbox") {
        // A direct-message notice opens its own conversation in Chat.
        const query = typeof actionId === "string" && actionId.startsWith("chat-open-direct:")
          ? { conversation_id: actionId.slice("chat-open-direct:".length) } : {};
        actions.appendChild(createButton("Open", () => openSource(entry.source_app, query)));
      }

      if (typeof actionId === "string" && actionId.startsWith("browser-internet-allow:")) {
        actions.appendChild(createActionButton("Don't allow", actionId.replace("browser-internet-allow:", "browser-internet-deny:")));
        actions.appendChild(createButton("Allow", () => allowInternet(actionId), "primary"));
      } else if (typeof actionId === "string" && actionId.startsWith("room-approve-request:")) {
        actions.appendChild(createActionButton("Approve", actionId, "primary"));
        actions.appendChild(createActionButton("Deny", "room-deny-request:" + actionId.slice("room-approve-request:".length), "danger"));
      } else if (typeof actionId === "string" && actionId.startsWith("contact-accept-request:")) {
        actions.appendChild(createActionButton("Accept", actionId, "primary"));
        actions.appendChild(createActionButton("Decline", "contact-decline-request:" + actionId.slice("contact-accept-request:".length), "danger"));
      } else if (typeof actionId === "string" && actionId.startsWith("service-approve-request:")) {
        actions.appendChild(createActionButton("Approve", actionId, "primary"));
        actions.appendChild(createActionButton("Deny", "service-deny-request:" + actionId.slice("service-approve-request:".length), "danger"));
      } else if (typeof actionId === "string" && actionId.startsWith("service-deny-request:")) {
        actions.appendChild(createActionButton("Revoke access", actionId, "danger"));
      } else if (typeof actionId === "string" && actionId.startsWith("wallet-approve-request:")) {
        const requestId = actionId.slice("wallet-approve-request:".length);
        // Inbox signs only with a built-in wallet, after a passkey. Any other
        // account, such as an external wallet, is approved in Wallet.
        // A filtered or missing explanation cannot support informed consent.
        // Wallet still shows the original request for review.
        const passkeyApproval = entry.passkey_approval === true && Boolean(inboxEntryText(entry, "body", ""));
        if (passkeyApproval) {
          actions.appendChild(createButton("Approve", (button) => approveWalletRequest(button, requestId), "primary"));
        }
        actions.appendChild(createButton("Review in Wallet", () => openSource("wallet", { wallet_request: requestId }), passkeyApproval ? undefined : "primary"));
        actions.appendChild(createActionButton("Reject", "wallet-reject-request:" + actionId.slice("wallet-approve-request:".length), "danger"));
      } else if (typeof actionId === "string" && actionId.startsWith("wallet-review-request:")) {
        const requestId = actionId.slice("wallet-review-request:".length);
        actions.appendChild(createButton("Review in Wallet", () => openSource("wallet", { wallet_request: requestId }), "primary"));
      } else if (typeof actionId === "string" && actionId.startsWith("custody-approve-request:")) {
        const requestId = actionId.slice("custody-approve-request:".length);
        if (entry.passkey_approval === true && custodyStepUpRequest(entry)) {
          actions.appendChild(createButton("Approve", (button) => approveCustodyRequest(button, entry), "primary"));
        }
        // Approving may already have set this Home up; it can only be finished.
        if (entry.kind !== "custody_node_approving") {
          actions.appendChild(createActionButton("Decline", "custody-decline-request:" + requestId, "danger"));
        }
      } else if (typeof actionId === "string" && actionId.startsWith("custody-decline-request:")
        && custodyDeclineOnly(entry)) {
        // Approving can no longer finish: only declining settles it.
        actions.appendChild(createActionButton("Decline", actionId, "danger"));
      } else if (typeof actionId === "string" && actionId.startsWith("capability-approve-request:")) {
        actions.appendChild(createActionButton("Approve", actionId, "primary"));
        actions.appendChild(createActionButton("Deny", "capability-deny-request:" + actionId.slice("capability-approve-request:".length), "danger"));
      } else if (typeof actionId === "string" && actionId.startsWith("inspect-approve-request:")) {
        const requestId = actionId.slice("inspect-approve-request:".length);
        const approveButton = createButton("Approve", (button) => approveInspectRequest(button, requestId), "primary");
        approveButton.dataset.actionId = actionId;
        actions.appendChild(approveButton);
        actions.appendChild(createButton("Deny", () => denyInspectRequest(requestId), "danger"));
      } else if (typeof actionId === "string" && actionId.startsWith("model-egress-approve:")) {
        actions.appendChild(createActionButton("Approve", actionId, "primary"));
        actions.appendChild(createActionButton("Deny", "model-egress-deny:" + actionId.slice("model-egress-approve:".length), "danger"));
      } else if (typeof actionId === "string" && actionId.startsWith("model-egress-end:")) {
        actions.appendChild(createActionButton("End", actionId, "danger"));
      } else if (typeof actionId === "string" && actionId.startsWith("hosted-http-approve:")) {
        actions.appendChild(createActionButton("Approve", actionId, "primary"));
        actions.appendChild(createActionButton("Deny", "hosted-http-deny:" + actionId.slice("hosted-http-approve:".length), "danger"));
      } else if (typeof actionId === "string" && actionId.startsWith("community-presence-always:")) {
        const request = actionId.slice("community-presence-always:".length);
        actions.appendChild(createActionButton("Always while Home is online", actionId, "primary"));
        actions.appendChild(createActionButton("Only while Community is open", "community-presence-open:" + request));
        actions.appendChild(createActionButton("Later", "community-presence-later:" + request));
        actions.appendChild(createActionButton("Never", "community-presence-never:" + request, "danger"));
      } else if (typeof actionId === "string" && actionId.includes("-http-approve:")) {
        // Every request to let this Home talk to an outside service is the
        // same decision, so it is matched by shape rather than by naming each
        // one: "<what>-http-approve:<source>" always pairs with
        // "<what>-http-deny:<source>". Naming them individually is why the
        // creator's channel-list request arrived with nothing to press.
        const denyId = actionId.replace("-http-approve:", "-http-deny:");
        actions.appendChild(createActionButton("Approve", actionId, "primary"));
        actions.appendChild(createActionButton("Reject", denyId, "danger"));
      }

      if (entry.kind !== "browser_internet_request" && entry.kind !== "wallet_approval_request" && entry.kind !== "wallet_approval_history" && entry.kind !== "capability_request" && entry.kind !== "inspect_action_request" && entry.kind !== "external_http_request" && entry.kind !== "hosted_route_decision" && entry.kind !== "hosted_route_history" && entry.kind !== "contact_request" && entry.kind !== "service_access_request" && entry.kind !== "service_access_grant" && entry.kind !== "service_access_history" && entry.kind !== "community_presence_request" && !isCustodyRequest(entry)) {
        actions.appendChild(createActionButton("Dismiss", "notification-dismiss:" + entry.id));
      }
    }

    function renderDetail(entry, requestedSelectionMissing = false) {
      elements.entryDetail.replaceChildren();
      if (!entry) {
        const placeholder = document.createElement("div");
        placeholder.className = "entry-detail-placeholder";
        placeholder.textContent = requestedSelectionMissing
          ? state.requestedSelectionId.startsWith("wallet-approval-request:")
            ? WALLET_REQUEST_UNAVAILABLE : "That request is no longer available. Select another request."
          : "Select a request";
        elements.entryDetail.appendChild(placeholder);
        return;
      }

      const titleRow = document.createElement("div");
      titleRow.className = "entry-title-row";
      const title = document.createElement("div");
      title.className = "entry-title";
      title.textContent = inboxEntryText(entry, "title", "Request");
      titleRow.appendChild(title);
      const statusLabel = decisionStatusLabel(entry);
      if (statusLabel) {
        const badge = document.createElement("span");
        badge.className = "entry-badge";
        badge.textContent = statusLabel;
        titleRow.appendChild(badge);
      }
      if (!entry.read) {
        const badge = document.createElement("span");
        badge.className = "entry-badge";
        badge.textContent = "New";
        titleRow.appendChild(badge);
      }

      const time = document.createElement("time");
      time.className = "entry-time";
      if (entry.created_at) {
        time.dateTime = new Date(entry.created_at * 1000).toISOString();
        time.textContent = formatInboxTime(entry.created_at, entry.kind);
      }

      const bodyText = inboxEntryText(entry, "body", "This request needs your review.");
      const custodyRequest = isCustodyRequest(entry) ? custodyStepUpRequest(entry) : null;
      const body = custodyRequest
        ? createCustodyFacts(custodyRequest, !custodyApprovalBegan(entry), !custodyDeclineOnly(entry))
        : entry.kind === "hosted_route_decision" || entry.kind === "hosted_route_history"
        ? createFactList(bodyText) : document.createElement("p");
      body.classList.add("entry-body");
      if (body.tagName === "P") body.textContent = bodyText;

      const actions = document.createElement("div");
      actions.className = "entry-actions";
      fillEntryActions(actions, entry);
      const outcomeText = typeof entry.outcome === "string" ? entry.outcome.trim() : "";
      if (outcomeText && body.tagName === "P") {
        const suffixDot = `. ${outcomeText}.`;
        const suffixPlain = `. ${outcomeText}`;
        if (body.textContent.endsWith(suffixDot)) {
          body.textContent = body.textContent.slice(0, -suffixDot.length);
        } else if (body.textContent.endsWith(suffixPlain)) {
          body.textContent = body.textContent.slice(0, -suffixPlain.length);
        }
      }
      const tone = decisionOutcomeTone(entry);
      elements.entryDetail.classList?.toggle?.("is-failed", tone === "failed");
      elements.entryDetail.classList?.toggle?.("is-approved", tone === "approved");
      elements.entryDetail.classList?.toggle?.("is-declined", tone === "declined");
      elements.entryDetail.append(titleRow, time);
      const site = walletRequestSite(entry);
      if (site) elements.entryDetail.appendChild(site);
      if (outcomeText) {
        const outcome = document.createElement("p");
        outcome.className = "entry-outcome";
        outcome.textContent = `Outcome: ${outcomeText}`;
        elements.entryDetail.appendChild(outcome);
      }
      elements.entryDetail.append(body, actions);
      if (entry.localAcknowledgement) {
        focusWalletAcknowledgement(actions);
      }
    }

    function focusWalletAcknowledgement(container) {
      if (!state.focusWalletAcknowledgement) return;
      state.focusWalletAcknowledgement = false;
      const result = container.querySelector('[role="status"]');
      result?.focus({ preventScroll: true });
      result?.scrollIntoView({ block: "nearest" });
    }

    function walletRequestSite(entry) {
      const origin = entry.requesting_origin;
      if (entry.kind !== "wallet_approval_request" || entry.source_app !== "browser" || typeof origin !== "string" || origin.length > 512
        || !/^https?:\/\/[!-~]+$/.test(origin) || /[\/?#@\\]/.test(origin.slice(origin.indexOf("//") + 2))) return null;
      try { if (new URL(origin).origin !== origin) return null; } catch (_) { return null; }
      const row = document.createElement("p");
      const label = document.createElement("small");
      label.textContent = "Site in Browser";
      const value = document.createElement("span");
      value.textContent = origin;
      value.dir = "auto";
      value.style.cssText = "display:block;unicode-bidi:isolate;overflow-wrap:anywhere";
      row.append(label, value);
      return row;
    }

    function createFactList(text) {
      const list = document.createElement("div");
      list.className = "entry-facts";
      for (const line of text.split("\n")) {
        const fact = /^([A-Z][A-Za-z0-9 -]{0,32}): (.*)$/.exec(line);
        if (!fact) {
          const note = document.createElement("p");
          note.className = "entry-fact-note";
          note.textContent = line;
          list.append(note);
          continue;
        }
        const row = document.createElement("div");
        row.className = "entry-fact";
        const label = document.createElement("span");
        label.className = "entry-fact-label";
        label.textContent = `${fact[1]}: `;
        const value = document.createElement("span");
        value.className = "entry-fact-value";
        value.textContent = fact[2];
        row.append(label, value);
        list.append(row);
      }
      return list;
    }

    function createButton(label, onClick, className) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "entry-action" + (className ? " " + className : "");
      button.textContent = label;
      button.disabled = entryControlsBusy();
      button.addEventListener("click", async () => {
        const choice = state.decision = beginDecision(button);
        if (presentation === "question") postQuestionState({ state: "busy", busy: true });
        try {
          await onClick(button);
          if (choice?.saved && state.refreshInFlight) await state.refreshInFlight;
          if (choice?.saved && choice === state.decision && choice.refreshed === state.readGeneration
              && (!choice.requestedGrant || state.entries.some(entry => entry.id === choice.entryId
                && entrySection(entry) === "permission" && entry.decision_status === "active"))
              && !state.walletAcknowledgement?.dismissed
              && remainingDecisionWork(choice).length === 0) {
            window.parent.postMessage({ ...choice.review, phase: "done" }, "*");
          }
        } catch (error) {
          setStatus(error.message || "Action failed.");
        } finally {
          if (state.decision === choice) state.decision = null;
          if (presentation === "question") postQuestionState({ state: "busy", busy: false });
        }
      });
      return button;
    }

    function createActionButton(label, actionId, className) {
      const button = createButton(label, () => runAction(actionId), className);
      button.dataset.actionId = actionId;
      return button;
    }

    async function runAction(actionId) {
      const visit = state.railVisit;
      setButtonsDisabled(true);
      try {
        const rejectId = actionId.startsWith("wallet-reject-request:") && actionId.slice("wallet-reject-request:".length);
        const outcome = await inboxAction(actionId);
        if (rejectId && visit === state.railVisit) {
          const id = "wallet-approval-request:" + rejectId;
          const entry = state.entries.find(e => e.id === id);
          if (entry) {
            const dismissed = outcome.message?.startsWith("Request dismissed.") === true;
            const message = dismissed
              ? "Request dismissed. This does not cancel the transaction in your wallet. Check your wallet before making a new request." : "Request rejected.";
            state.walletAcknowledgement = { ...entry, read: true, severity: "info", action_ref: null, dismissed, localAcknowledgement: message };
            state.walletDecisions.add(id);
            state.focusWalletAcknowledgement = true;
            state.entries = state.entries.filter(e => e.id !== id);
            state.selectedId = "";
            state.requestedSelectionId = "";
            renderInbox();
          }
        }
        await loadInbox();
        if (state.walletAcknowledgement) {
          state.focusWalletAcknowledgement = true;
          renderInbox();
        }
        if (rejectId && visit === state.railVisit && !state.walletAcknowledgement) {
          setStatus(outcome.message || "Request rejected.");
        }
      } catch (error) {
        if (error && error.status === 503) {
          try {
            await loadInbox();
          } catch (_) {
          }
        }
        throw error;
      } finally {
        setButtonsDisabled(false);
      }
    }

    async function approveWalletRequest(button, requestId) {
      if (!requestId) {
        return;
      }
      setButtonsDisabled(true);
      button.disabled = true;
      setStatus("Confirm with your passkey to sign.");
      try {
        const stepUpToken = await requestPasskeyStepUp("wallet.approve", {
          request_id: requestId,
          reason: "Approved in Inbox",
        });
        await inboxAction("wallet-approve-request:" + requestId, {
          step_up_token: stepUpToken,
        });
        setStatus("Request signed.");
        await loadInbox();
        notifyHome();
      } finally {
        setButtonsDisabled(false);
      }
    }

    async function approveCustodyRequest(button, entry) {
      const request = custodyStepUpRequest(entry);
      if (!request) {
        return;
      }
      setButtonsDisabled(true);
      button.disabled = true;
      setStatus("Confirm with your passkey to approve this custody request.");
      try {
        // The passkey signs exactly the object the card shows, and the
        // Runtime compares it with its own record before spending it.
        const stepUpToken = await requestPasskeyStepUp("custody.node_request.approve", request);
        const outcome = await inboxAction("custody-approve-request:" + request.request_id, {
          step_up_token: stepUpToken,
          step_up_request: request,
        });
        await loadInbox();
        notifyHome();
        // Runtime's own copy; it names the owner, so it is shown as text.
        elements.statusText.textContent = typeof outcome?.message === "string" && outcome.message.trim()
          ? outcome.message.trim() : "Custody request approved.";
      } catch (error) {
        // A refused request shows as it now stands before the reason.
        if (error && error.code) {
          await loadInbox().catch(() => {});
        }
        throw error;
      } finally {
        setButtonsDisabled(false);
      }
    }

    async function approveInspectRequest(button, requestId) {
      if (!requestId) {
        return;
      }
      setButtonsDisabled(true);
      button.disabled = true;
      setStatus("Confirm with your passkey to approve this System action.");
      try {
        const stepUpToken = await requestPasskeyStepUp("inspect.approve", {
          request_id: requestId,
        });
        const outcome = await inboxAction("inspect-approve-request:" + requestId, {
          step_up_token: stepUpToken,
        });
        requireInspectActionResult(outcome, requestId, "completed");
        setStatus("System action approved.");
        await loadInbox();
        notifyHome();
      } finally {
        setButtonsDisabled(false);
      }
    }

    async function denyInspectRequest(requestId) {
      if (!requestId) {
        return;
      }
      setButtonsDisabled(true);
      try {
        const outcome = await inboxAction("inspect-deny-request:" + requestId);
        requireInspectActionResult(outcome, requestId, "denied");
        setStatus("System action denied.");
        await loadInbox();
        notifyHome();
      } finally {
        setButtonsDisabled(false);
      }
    }

    function requireInspectActionResult(outcome, requestId, expectedStatus) {
      const result = outcome && outcome.result;
      const binding = result && result.request_binding;
      if (
        !result ||
        result.schema !== "elastos.inspect.action-result/v1" ||
        result.status !== expectedStatus ||
        result.request_id !== requestId ||
        !binding ||
        binding.schema !== "elastos.esp.request-binding/v1" ||
        binding.request_id !== requestId ||
        typeof binding.principal !== "string" || !binding.principal ||
        typeof binding.capsule !== "string" || !binding.capsule ||
        binding.interface !== null ||
        typeof binding.method !== "string" || !binding.method ||
        !Array.isArray(binding.resources) ||
        typeof binding.sha256 !== "string" || !binding.sha256 ||
        typeof binding.bytes !== "number"
      ) {
        throw new Error("Runtime did not return the exact System action result.");
      }
      if (expectedStatus === "denied") {
        if (result.dispatch_result != null) {
          throw new Error("Denied System action returned an unexpected dispatch result.");
        }
        return result;
      }
      const dispatch = result.dispatch_result;
      const provider = dispatch && dispatch.provider_response;
      const transfer = provider && provider._runtime_transfer;
      if (
        !dispatch ||
        dispatch.schema !== "elastos.inspect.dispatch-result/v1" ||
        !sameInspectRequestBinding(dispatch.request_binding, binding) ||
        dispatch.id !== binding.capsule ||
        dispatch.operation !== binding.method ||
        !provider || provider.status !== "ok" ||
        !transfer ||
        transfer.schema !== "elastos.provider.transfer/v1" ||
        transfer.source !== "inspect" ||
        transfer.target !== dispatch.target ||
        transfer.op !== binding.method ||
        transfer.status !== "completed"
      ) {
        throw new Error("Runtime returned an unrelated System action result.");
      }
      return result;
    }

    function sameInspectRequestBinding(left, right) {
      return Boolean(
        left && right &&
        left.schema === right.schema &&
        left.request_id === right.request_id &&
        left.principal === right.principal &&
        left.capsule === right.capsule &&
        left.interface === right.interface &&
        left.method === right.method &&
        JSON.stringify(left.resources) === JSON.stringify(right.resources) &&
        left.sha256 === right.sha256 &&
        left.bytes === right.bytes &&
        left.truncated === right.truncated &&
        canonicalInboxJson(left.preview) === canonicalInboxJson(right.preview)
      );
    }

    function canonicalInboxJson(value) {
      if (Array.isArray(value)) {
        return "[" + value.map(canonicalInboxJson).join(",") + "]";
      }
      if (value && typeof value === "object") {
        return "{" + Object.keys(value).sort().map((key) =>
          JSON.stringify(key) + ":" + canonicalInboxJson(value[key])
        ).join(",") + "}";
      }
      return JSON.stringify(value);
    }

    function entryControlsBusy() {
      return state.busyOperations > 0 || state.awaitingSummary;
    }

    function setButtonsDisabled(busy) {
      // A manual refresh can finish while the user’s action is still saving.
      state.busyOperations += busy ? 1 : -1;
      for (const container of [elements.entryRows, elements.entryDetail]) {
        for (const button of container.querySelectorAll("button")) {
          button.disabled = entryControlsBusy();
        }
      }
      // Reloading is safe even when the last list of actions is out of date.
      elements.refresh.disabled = state.busyOperations > 0;
      if (!elements.refresh.disabled && state.awaitingSummary) {
        // Preserve the focused dismissal warning if it is already visible.
        if (!state.walletAcknowledgement) renderInbox();
        elements.refreshRequired.hidden = false;
      }
    }

    function openSource(sourceApp, query = {}) {
      const target = typeof sourceApp === "string" ? sourceApp.trim() : "";
      if (!target || !homeParentOrigin || !window.top || window.top === window) {
        return;
      }
      window.top.postMessage({
        type: "home:open-target",
        target,
        query,
        homeToken: state.homeToken,
      }, homeParentOrigin);
    }

    function markVisibleRead() {
      const generation = state.readGeneration;
      const unreadIds = state.entries
        .filter((entry) => entry && entry.id && !entry.read
          && entry.kind !== "wallet_approval_request"
          && entry.kind !== "browser_internet_request"
          && entry.kind !== "walletconnect_internet_request"
          && entry.kind !== "contact_request" && entry.kind !== "service_access_request"
          && !isCustodyRequest(entry))        .map((entry) => entry.id);
      if (unreadIds.length === 0) {
        return;
      }
      Promise.all(
        unreadIds.map((id) => inboxAction("notification-read:" + id).catch(() => null)),
      ).then(() => {
        if (generation !== state.readGeneration) return;
        const unreadIdSet = new Set(unreadIds);
        for (const entry of state.entries) {
          if (unreadIdSet.has(entry.id)) {
            entry.read = true;
          }
        }
        renderInbox();
        notifyHome();
      });
    }

    function formatInboxTime(createdAt, kind) {
      if (kind === "home_update_available") {
        return new Intl.DateTimeFormat([], { year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" })
          .format(new Date(Number(createdAt) * 1000));
      }
      const ageSeconds = Math.max(0, Math.floor(Date.now() / 1000) - Number(createdAt || 0));
      if (ageSeconds < 60) {
        return "just now";
      }
      if (ageSeconds < 3600) {
        return Math.floor(ageSeconds / 60) + "m ago";
      }
      if (ageSeconds < 86400) {
        return Math.floor(ageSeconds / 3600) + "h ago";
      }
      return new Intl.DateTimeFormat([], {
        month: "short",
        day: "numeric",
        hour: "numeric",
        minute: "2-digit",
      }).format(new Date(Number(createdAt) * 1000));
    }

    elements.refresh.addEventListener("click", () => {
      triggerRefresh().catch(() => {});
    });

    for (const button of elements.filterButtons) {
      button.addEventListener("click", () => {
        setFilter(button.dataset.filter);
      });
    }

    elements.entryRows.addEventListener("keydown", (event) => {
      if (presentation === "rail" || !["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) {
        return;
      }
      const entries = filteredEntries();
      if (!entries.length) {
        return;
      }
      const currentIndex = entries.findIndex((entry) => entryId(entry) === state.selectedId);
      const index = currentIndex >= 0 ? currentIndex : 0;
      let next = index;
      if (event.key === "ArrowDown") {
        next = Math.min(entries.length - 1, index + 1);
      } else if (event.key === "ArrowUp") {
        next = Math.max(0, index - 1);
      } else if (event.key === "Home") {
        next = 0;
      } else {
        next = entries.length - 1;
      }
      if (next === index) {
        return;
      }
      event.preventDefault();
      state.requestedSelectionId = "";
      state.decision = null;
      state.selectedId = entryId(entries[next]);
      renderInbox();
      const rows = elements.entryRows.querySelectorAll(".entry-row");
      rows[next]?.focus();
    });

    function triggerRefresh() {
      setButtonsDisabled(true);
      return requestInboxRefresh()
        .catch((error) => setStatus(error.message || "Could not refresh."))
        .finally(() => setButtonsDisabled(false));
    }

    if (!state.homeToken) {
      showLocked();
    } else {
      showInbox();
      requestInboxRefresh().catch(() => {
        if (presentation === "question" && !questionShownOnce) {
          postQuestionState({ state: "failed" });
        }
      });
      window.addEventListener("message", onRuntimeEvents);
      window.setInterval(() => {
        if (document.hidden) {
          return;
        }
        requestInboxRefresh().catch(() => {});
      }, INBOX_SAFETY_REFRESH_MS);
      document.addEventListener("visibilitychange", () => {
        if (document.hidden) {
          return;
        }
        requestInboxRefresh().catch(() => {});
      });
    }
