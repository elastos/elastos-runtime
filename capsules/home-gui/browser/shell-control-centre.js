import {
  closeOtherShellPopovers,
  registerEscapeHandler,
  registerShellPopover,
  registerStageLayer,
  yieldSetupOverlay,
} from "./shell-popovers.js?v=home-20261101d";
import {
  dismissWithMotion,
  prepareSurfaceOpen,
} from "./shell-motion.js?v=home-20261101d";
import {
  focusModeEnabled,
  formatBadgeCount,
  setDesktopIconsVisible,
  shellState,
  targetById,
} from "./shell-core.js?v=home-20261101d";
import { uiSoundsEnabled, playUiSound } from "./shell-sounds.js?v=home-20261101d";
import {
  dockAutoHideEnabled,
} from "./shell-surface.js?v=home-20261226a";
import { showWalletRail, walletRailAvailable } from "./shell-wallet-rail.js?v=home-20261226a";
import { showInboxRail } from "./shell-inbox-rail.js?v=home-20261226a";
import { showSpotlight } from "./shell-spotlight.js?v=home-20261101d";
import { openTarget } from "./shell-windows.js?v=home-20261101d";
import { openExpose } from "./shell-expose.js?v=home-20261101d";
import { summaryDisplayName } from "./shell-chrome.js?v=home-20261101d";
import { bindSheetHandle, SHEET_DRAG_UP } from "./shell-sheet-handle.js?v=home-20261101d";

/* Control Centre: the quick layer for controls that already have canonical
   stores — theme, sounds, focus, accent, dock, desktop icons — plus
   Mission Control and session deep links. Owns no
   authority of its own. */

let panel = null;
let button = null;
let themeSegment = null;
let accentRow = null;
let accentCustomPanel = null;
let accentCustomPickerRoot = null;
let accentCustomPicker = null;
let accentCustomHex = null;
let accentCustomWriteTimer = 0;
let focusSwitch = null;
let approvalsRow = null;
let approvalsDetail = null;
let carrierDetail = null;
let soundsSwitch = null;
let dockSwitch = null;
let desktopIconsSwitch = null;
let showWindowsRow = null;
let whoamiDetail = null;
let walletRow = null;
let thisDeviceRow = null;
let systemRow = null;
let quickSpotlightRow = null;
let quickInboxRow = null;
let quickInboxDetail = null;
let quickWalletRow = null;
let quickWalletDetail = null;
let outsideDismissBound = false;
let registered = false;

export function bindControlCentre() {
  if (panel) {
    return;
  }
  panel = document.querySelector("#control-centre");
  button = document.querySelector("#toolbar-control-centre");
  themeSegment = document.querySelector("#control-centre-theme");
  accentRow = document.querySelector("#control-centre-accent");
  accentCustomPanel = document.querySelector("#control-centre-accent-custom");
  accentCustomPickerRoot = document.querySelector("#control-centre-accent-picker");
  accentCustomHex = document.querySelector("#control-centre-accent-hex");
  focusSwitch = document.querySelector("#control-centre-focus");
  approvalsRow = document.querySelector("#control-centre-approvals");
  approvalsDetail = document.querySelector("#control-centre-approvals-detail");
  carrierDetail = document.querySelector("#control-centre-carrier-detail");
  soundsSwitch = document.querySelector("#control-centre-sounds");
  dockSwitch = document.querySelector("#control-centre-dock");
  desktopIconsSwitch = document.querySelector("#control-centre-desktop-icons");
  showWindowsRow = document.querySelector("#control-centre-show-windows");
  whoamiDetail = document.querySelector("#control-centre-whoami-detail");
  walletRow = document.querySelector("#control-centre-wallet");
  thisDeviceRow = document.querySelector("#control-centre-this-device");
  systemRow = document.querySelector("#control-centre-system");
  quickSpotlightRow = document.querySelector("#control-centre-spotlight");
  quickInboxRow = document.querySelector("#control-centre-inbox");
  quickInboxDetail = document.querySelector("#control-centre-inbox-detail");
  quickWalletRow = document.querySelector("#control-centre-quick-wallet");
  quickWalletDetail = document.querySelector("#control-centre-quick-wallet-detail");
  if (!panel || !button) {
    return;
  }
  if (!registered) {
    registerShellPopover("control-centre", () => hideControlCentre({ restoreFocus: false }));
    registerStageLayer("control-centre", { selector: "#control-centre", close: () => hideControlCentre({ restoreFocus: false }) });
    registerEscapeHandler("control-centre", {
      priority: 80,
      isActive: () => controlCentreOpen(),
      dismiss: () => hideControlCentre(),
    });
    registered = true;
  }

  buildAccentRow();
  bindSheetHandle(document.querySelector("#control-centre-handle"), {
    sheet: panel,
    direction: SHEET_DRAG_UP,
    close: () => hideControlCentre(),
    tapCloses: true,
  });

  button.addEventListener("click", () => {
    toggleControlCentre();
  });

  themeSegment?.addEventListener("click", (event) => {
    const option = event.target.closest("[data-theme-option]");
    if (!option) {
      return;
    }
    window.dispatchEvent(new CustomEvent("elastos:ui-preference-changed", {
      detail: { key: "theme", value: option.dataset.themeOption },
    }));
  });

  accentRow?.addEventListener("click", (event) => {
    const option = event.target.closest("[data-accent-option]");
    if (!option) {
      return;
    }
    const next = option.dataset.accentOption;
    if (next === "custom") {
      publishAccent("custom");
      syncAccentRow({ showCustomEditor: true });
      accentCustomPicker?.open?.();
      return;
    }
    publishAccent(next);
    syncAccentRow({ showCustomEditor: false });
  });

  if (accentCustomPickerRoot && window.elastosAccentPicker?.mount) {
    accentCustomPicker = window.elastosAccentPicker.mount(accentCustomPickerRoot, {
      getHex: () => window.elastosTheme?.accentCustom?.() || "#4f7fff",
      onChange: (hex) => {
        commitAccentCustom(hex, { fromWheel: true });
      },
    });
  }
  accentCustomHex?.addEventListener("change", () => {
    commitAccentCustom(accentCustomHex.value, { fromWheel: false });
  });
  accentCustomHex?.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      commitAccentCustom(accentCustomHex.value, { fromWheel: false });
    }
  });

  focusSwitch?.addEventListener("click", () => {
    const next = !focusModeEnabled();
    window.dispatchEvent(new CustomEvent("elastos:ui-preference-changed", {
      detail: { key: "focusMode", value: next ? "on" : "off" },
    }));
  });

  approvalsRow?.addEventListener("click", () => {
    hideControlCentre({ restoreFocus: false });
    const pending = pendingApprovalEntries(shellState.currentSummary);
    if (pending.some((entry) => entry.kind === "wallet_approval_request")) {
      showWalletRail();
      return;
    }
    showInboxRail();
  });

  soundsSwitch?.addEventListener("click", () => {
    const next = !uiSoundsEnabled();
    window.dispatchEvent(new CustomEvent("elastos:ui-preference-changed", {
      detail: { key: "sounds", value: next ? "on" : "off" },
    }));
  });

  dockSwitch?.addEventListener("click", () => {
    const next = !dockAutoHideEnabled();
    window.dispatchEvent(new CustomEvent("elastos:ui-preference-changed", {
      detail: { key: "dockAutoHide", value: next ? "on" : "off" },
    }));
  });

  desktopIconsSwitch?.addEventListener("click", () => {
    const visible = shellState.shellLayoutState.desktopIconsVisible !== false;
    if (setDesktopIconsVisible(!visible)) {
      syncDesktopIconsSwitch();
    }
  });

  showWindowsRow?.addEventListener("click", () => {
    hideControlCentre({ restoreFocus: false });
    openExpose();
  });

  quickSpotlightRow?.addEventListener("click", () => {
    hideControlCentre({ restoreFocus: false });
    showSpotlight();
  });

  quickInboxRow?.addEventListener("click", () => {
    hideControlCentre({ restoreFocus: false });
    showInboxRail();
  });

  quickWalletRow?.addEventListener("click", () => {
    if (!walletRailAvailable()) {
      return;
    }
    hideControlCentre({ restoreFocus: false });
    showWalletRail();
  });

  walletRow?.addEventListener("click", () => {
    if (!walletRailAvailable()) {
      return;
    }
    hideControlCentre({ restoreFocus: false });
    showWalletRail();
  });

  thisDeviceRow?.addEventListener("click", () => {
    hideControlCentre({ restoreFocus: false });
    openTarget("system", { query: { settings: "about" } });
  });

  systemRow?.addEventListener("click", () => {
    hideControlCentre({ restoreFocus: false });
    openTarget("system");
  });

  panel.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      hideControlCentre();
    }
  });
}

export function controlCentreOpen() {
  return Boolean(panel) && !panel.hidden;
}

export function showControlCentre() {
  if (!panel) {
    return;
  }
  yieldSetupOverlay();
  closeOtherShellPopovers("control-centre");
  syncControlCentre(shellState.currentSummary);
  prepareSurfaceOpen(panel);
  panel.hidden = false;
  panel.inert = false;
  panel.setAttribute("aria-hidden", "false");
  button?.setAttribute("aria-expanded", "true");
  bindOutsideDismiss();
  panel.focus({ preventScroll: true });
}

export function hideControlCentre({ restoreFocus = true } = {}) {
  if (!controlCentreOpen()) {
    return;
  }
  button?.setAttribute("aria-expanded", "false");
  dismissWithMotion(panel, {
    className: "menubar-card-leaving",
    ms: 120,
    hide: false,
    onDone: () => {
      panel.hidden = true;
      panel.inert = true;
      panel.setAttribute("aria-hidden", "true");
      if (restoreFocus) {
        button?.focus();
      }
    },
  });
}

export function toggleControlCentre() {
  if (controlCentreOpen()) {
    hideControlCentre();
  } else {
    showControlCentre();
  }
}

export function syncControlCentre(summary) {
  syncThemeSegment();
  syncAccentRow();
  syncFocusSwitch();
  syncApprovals(summary);
  syncCarrier(summary);
  syncSoundsSwitch();
  syncDockSwitch();
  syncDesktopIconsSwitch();
  syncWhoami(summary);
  syncWalletRow();
  syncQuickOpen(summary);
}

function publishAccent(value) {
  window.dispatchEvent(new CustomEvent("elastos:ui-preference-changed", {
    detail: { key: "accent", value },
  }));
}

function publishAccentCustom(value) {
  window.dispatchEvent(new CustomEvent("elastos:ui-preference-changed", {
    detail: { key: "accentCustom", value },
  }));
}

function commitAccentCustom(raw, { fromWheel }) {
  if (!window.elastosTheme?.normalizeHex) {
    return;
  }
  const hex = window.elastosTheme.normalizeHex?.(raw) || "";
  if (!hex) {
    if (accentCustomHex && !fromWheel) {
      accentCustomHex.value = window.elastosTheme.accentCustom?.() || "#4f7fff";
    }
    return;
  }
  if (accentCustomHex && !fromWheel) {
    accentCustomHex.value = hex;
  } else if (accentCustomHex && document.activeElement !== accentCustomHex) {
    accentCustomHex.value = hex;
  }
  if (!fromWheel) {
    accentCustomPicker?.setHex?.(hex);
  }
  window.clearTimeout(accentCustomWriteTimer);
  accentCustomWriteTimer = window.setTimeout(() => {
    publishAccentCustom(hex);
  }, fromWheel ? 120 : 0);
}

function paintCustomSwatch(hex) {
  const swatch = accentRow?.querySelector('[data-accent-option="custom"]');
  if (!swatch) {
    return;
  }
  swatch.style.background = hex;
  swatch.style.color = hex;
}

function buildAccentRow() {
  if (!accentRow || accentRow.childElementCount > 0) {
    return;
  }
  const accents = window.elastosTheme?.accents || [
    "blue",
    "purple",
    "pink",
    "red",
    "orange",
    "yellow",
    "green",
    "graphite",
  ];
  for (const accent of accents) {
    const swatch = document.createElement("button");
    swatch.type = "button";
    swatch.className = "control-centre-accent-swatch";
    swatch.role = "radio";
    swatch.dataset.accentOption = accent;
    swatch.setAttribute("aria-label", accent.charAt(0).toUpperCase() + accent.slice(1));
    swatch.title = swatch.getAttribute("aria-label");
    accentRow.appendChild(swatch);
  }
  const custom = document.createElement("button");
  custom.type = "button";
  custom.className = "control-centre-accent-swatch control-centre-accent-swatch-custom";
  custom.role = "radio";
  custom.dataset.accentOption = "custom";
  custom.setAttribute("aria-label", "Custom");
  custom.title = "Custom color";
  accentRow.appendChild(custom);
}

function syncThemeSegment() {
  if (!themeSegment) {
    return;
  }
  const preference = window.elastosTheme?.preference() || "dark";
  const options = Array.from(themeSegment.querySelectorAll("[data-theme-option]"));
  for (const [index, option] of options.entries()) {
    const active = option.dataset.themeOption === preference;
    option.setAttribute("aria-checked", active ? "true" : "false");
    option.classList.toggle("active", active);
    if (active) {
      themeSegment.style.setProperty("--segment-index", String(index));
    }
  }
}

function syncAccentRow(options = {}) {
  if (!accentRow) {
    return;
  }
  const accent = window.elastosTheme?.accent?.() || "blue";
  const hex = window.elastosTheme?.accentCustom?.() || "#4f7fff";
  for (const option of accentRow.querySelectorAll("[data-accent-option]")) {
    const active = option.dataset.accentOption === accent;
    option.setAttribute("aria-checked", active ? "true" : "false");
  }
  paintCustomSwatch(hex);
  accentCustomPicker?.setHex?.(hex);
  if (accentCustomHex && document.activeElement !== accentCustomHex) {
    accentCustomHex.value = hex;
  }
  const showEditor = options.showCustomEditor === true
    || (options.showCustomEditor !== false && accent === "custom");
  if (accentCustomPanel) {
    accentCustomPanel.hidden = !showEditor;
  }
  if (!showEditor) {
    accentCustomPicker?.close?.();
  }
}

function syncFocusSwitch() {
  if (!focusSwitch) {
    return;
  }
  focusSwitch.setAttribute("aria-checked", focusModeEnabled() ? "true" : "false");
}

function pendingApprovalEntries(summary) {
  const entries = Array.isArray(summary?.notifications?.entries)
    ? summary.notifications.entries
    : [];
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
  return entries.filter((entry) => {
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

function syncApprovals(summary) {
  if (!approvalsDetail) {
    return;
  }
  const count = pendingApprovalEntries(summary).length;
  approvalsDetail.textContent = count > 0 ? `${formatBadgeCount(count)} pending` : "None";
}

function syncCarrier(summary) {
  if (carrierDetail) {
    const status = summary?.people?.discovery?.status;
    carrierDetail.textContent =
      status === "visible" ? "Online" :
      status === "runtime_unavailable" ? "Unavailable" : "Idle";
  }
}

function syncSoundsSwitch() {
  if (!soundsSwitch) {
    return;
  }
  soundsSwitch.setAttribute("aria-checked", uiSoundsEnabled() ? "true" : "false");
}

function syncDockSwitch() {
  if (!dockSwitch) {
    return;
  }
  dockSwitch.setAttribute("aria-checked", dockAutoHideEnabled() ? "true" : "false");
}

function syncDesktopIconsSwitch() {
  if (!desktopIconsSwitch) {
    return;
  }
  const visible = shellState.shellLayoutState.desktopIconsVisible !== false;
  desktopIconsSwitch.setAttribute("aria-checked", visible ? "true" : "false");
}

function syncWhoami(summary) {
  if (!whoamiDetail) {
    return;
  }
  whoamiDetail.textContent = summaryDisplayName(summary);
}

function syncWalletRow() {
  if (!walletRow) {
    return;
  }
  // Toolbar Wallet is the primary door — keep CC Wallet hidden when the rail
  // is available (Jobs: quiet money).
  walletRow.hidden = true;
}

function syncQuickOpen(summary) {
  const inboxTarget = targetById(summary, "inbox");
  if (quickInboxRow) {
    quickInboxRow.hidden = !inboxTarget;
    quickInboxRow.disabled = !inboxTarget;
  }
  if (quickInboxDetail) {
    if (!inboxTarget) {
      quickInboxDetail.textContent = "Unavailable";
    } else {
      const badgeCount = pendingApprovalEntries(summary).length;
      quickInboxDetail.textContent =
        badgeCount > 0 ? `${formatBadgeCount(badgeCount)} pending` : "Open";
    }
  }

  const walletTarget = targetById(summary, "wallet");
  if (quickWalletRow) {
    quickWalletRow.hidden = !walletTarget;
  }
  if (quickWalletDetail) {
    const count = pendingApprovalEntries(summary).filter(
      (entry) => entry?.kind === "wallet_approval_request",
    ).length;
    quickWalletDetail.textContent =
      count > 0 ? `${formatBadgeCount(count)} pending` : "Open";
  }
}

function bindOutsideDismiss() {
  if (outsideDismissBound) {
    return;
  }
  outsideDismissBound = true;
  document.addEventListener("pointerdown", (event) => {
    if (
      controlCentreOpen() &&
      !panel.contains(event.target) &&
      !button.contains(event.target)
    ) {
      hideControlCentre({ restoreFocus: false });
    }
  });
}
