/* GENERATED from capsules/_shared/elastos-theme.js — do not edit. Run `just vendor-ui`. */
/* ElastOS UI — shared theme runtime (single source of truth).
 *
 * Vendored into each participating capsule's browser/ dir by `just vendor-ui`,
 * next to elastos-ui.css. This module never reaches for browser-profile
 * storage. Capsule frames are opaque-sandboxed and must not own that storage,
 * and the Home host is the canonical store, so this module keeps an in-memory
 * view and accepts an optional persistence adapter that only a host installs:
 *
 *   elastos.ui.theme         = "dark" | "light" | "auto"
 *   elastos.ui.accent        = preset | "custom"
 *   elastos.ui.accentCustom  = "#rrggbb" (when custom)
 *
 * Dark is the default theme when unset; blue is the default accent. "auto"
 * follows prefers-color-scheme. The resolved theme is applied as
 * data-el-theme="light" on <html> (absence means dark); the accent as
 * data-el-accent (absence means blue) — both activate token blocks in
 * elastos-ui.css. Custom accent sets data-el-accent="custom" and writes
 * --el-accent / --el-accent-ink inline. Cross-document sync is the shell's
 * `elastos:ui-preference` message (opaque parent only); a host-installed
 * adapter plus `storage` events remain a best-effort path for standalone docs.
 */
(function () {
  const KEY = "elastos.ui.theme";
  const ACCENT_KEY = "elastos.ui.accent";
  const ACCENT_CUSTOM_KEY = "elastos.ui.accentCustom";
  const ACCENT_PRESETS = [
    "blue",
    "purple",
    "pink",
    "red",
    "orange",
    "yellow",
    "green",
    "graphite",
  ];
  const DEFAULT_CUSTOM_HEX = "#4f7fff";
  const media = window.matchMedia
    ? window.matchMedia("(prefers-color-scheme: light)")
    : null;
  // The in-memory override keeps the current document honest. Persistence is
  // the host's, supplied through setPersistence; without an adapter this module
  // simply holds the preference for the life of the document.
  let memoryPreference = "";
  let memoryAccent = "";
  let memoryAccentCustom = "";
  let persistence = null;

  function readStored(key) {
    if (!persistence || typeof persistence.get !== "function") {
      return "";
    }
    try {
      return persistence.get(key) || "";
    } catch (_error) {
      // A host adapter may refuse; the in-memory view still applies.
      return "";
    }
  }

  function writeStored(key, value) {
    if (!persistence || typeof persistence.set !== "function") {
      return;
    }
    try {
      persistence.set(key, value);
    } catch (_error) {
      // A host adapter may refuse; the in-memory view still applies.
    }
  }

  function preference() {
    if (memoryPreference) {
      return memoryPreference;
    }
    try {
      const value = readStored(KEY);
      if (value === "light" || value === "dark" || value === "auto") {
        return value;
      }
    } catch (_error) {
      // Storage may be unavailable; fall through to the default.
    }
    return "dark";
  }

  function resolve(pref) {
    if (pref === "auto") {
      return media && media.matches ? "light" : "dark";
    }
    return pref;
  }

  function normalizeHex(value) {
    if (typeof value !== "string") {
      return "";
    }
    let hex = value.trim();
    if (/^#[0-9A-Fa-f]{3}$/.test(hex)) {
      hex = `#${hex[1]}${hex[1]}${hex[2]}${hex[2]}${hex[3]}${hex[3]}`;
    }
    if (!/^#[0-9A-Fa-f]{6}$/.test(hex)) {
      return "";
    }
    return hex.toLowerCase();
  }

  function accentInkForHex(hex) {
    const normalized = normalizeHex(hex);
    if (!normalized) {
      return "#ffffff";
    }
    const channel = (offset) => Number.parseInt(normalized.slice(offset, offset + 2), 16) / 255;
    const linearize = (channelValue) => (
      channelValue <= 0.03928
        ? channelValue / 12.92
        : ((channelValue + 0.055) / 1.055) ** 2.4
    );
    const luminance = (
      0.2126 * linearize(channel(1))
      + 0.7152 * linearize(channel(3))
      + 0.0722 * linearize(channel(5))
    );
    return luminance > 0.55 ? "#161616" : "#ffffff";
  }

  function accentPreference() {
    if (memoryAccent) {
      return memoryAccent;
    }
    try {
      const value = readStored(ACCENT_KEY);
      if (ACCENT_PRESETS.includes(value) || value === "custom") {
        return value;
      }
    } catch (_error) {
      // Storage may be unavailable; fall through to the default.
    }
    return "blue";
  }

  function accentCustomPreference() {
    if (memoryAccentCustom) {
      return memoryAccentCustom;
    }
    try {
      const value = normalizeHex(readStored(ACCENT_CUSTOM_KEY));
      if (value) {
        return value;
      }
    } catch (_error) {
      // Storage may be unavailable; fall through to the default.
    }
    return DEFAULT_CUSTOM_HEX;
  }

  function clearInlineAccent() {
    document.documentElement.style.removeProperty("--el-accent");
    document.documentElement.style.removeProperty("--el-accent-ink");
  }

  function applyCustomAccentVars(hex) {
    const normalized = normalizeHex(hex) || DEFAULT_CUSTOM_HEX;
    document.documentElement.setAttribute("data-el-accent", "custom");
    document.documentElement.style.setProperty("--el-accent", normalized);
    document.documentElement.style.setProperty("--el-accent-ink", accentInkForHex(normalized));
  }

  function apply() {
    if (resolve(preference()) === "light") {
      document.documentElement.setAttribute("data-el-theme", "light");
    } else {
      document.documentElement.removeAttribute("data-el-theme");
    }
    const accent = accentPreference();
    if (accent === "custom") {
      applyCustomAccentVars(accentCustomPreference());
      return;
    }
    clearInlineAccent();
    if (accent === "blue") {
      document.documentElement.removeAttribute("data-el-accent");
    } else {
      document.documentElement.setAttribute("data-el-accent", accent);
    }
  }

  apply();

  window.addEventListener("storage", (event) => {
    if (
      event.key === KEY
      || event.key === ACCENT_KEY
      || event.key === ACCENT_CUSTOM_KEY
      || event.key === null
    ) {
      apply();
    }
  });

  if (media && typeof media.addEventListener === "function") {
    media.addEventListener("change", () => {
      if (preference() === "auto") {
        apply();
      }
    });
  }

  // The shell's size class (`elastos:shell-layout`): phone means the shell's
  // own title bar sits above the frame and no window controls overlay it, so
  // elastos-ui.css drops the desktop chrome safe areas and capsules take
  // their phone layout. Unknown values clear the attribute (desktop).
  const FORM_FACTORS = ["phone", "tablet", "desktop"];
  const POINTERS = ["coarse", "fine"];

  function setOrClear(name, value, allowed) {
    if (allowed.includes(value)) {
      document.documentElement.setAttribute(name, value);
    } else {
      document.documentElement.removeAttribute(name);
    }
  }

  function applyShellLayout(layout) {
    const value = layout && typeof layout === "object" ? layout : {};
    setOrClear("data-el-form-factor", value.formFactor, FORM_FACTORS);
    setOrClear("data-el-pointer", value.pointer, POINTERS);
  }

  // Opaque-sandboxed frames (no allow-same-origin) own no browser-profile
  // storage, so persistence stays with the host and the shell relays
  // preferences by message instead. Cross-frame updates arrive as
  // `elastos:ui-preference` from the embedding shell (an opaque parent whose
  // security origin serializes to "null").
  window.addEventListener("message", (event) => {
    if (event.source !== window.parent || event.origin !== "null") {
      return;
    }
    const message = event.data || {};
    if (message.type === "elastos:shell-layout") {
      applyShellLayout(message.layout);
      return;
    }
    if (message.type !== "elastos:ui-preference") {
      return;
    }
    const preferences = message.preferences && typeof message.preferences === "object"
      ? message.preferences
      : {};
    if (typeof preferences.theme === "string") {
      window.elastosTheme.set(preferences.theme);
    }
    if (typeof preferences.accentCustom === "string") {
      window.elastosTheme.setAccentCustom(preferences.accentCustom);
    }
    if (typeof preferences.accent === "string") {
      window.elastosTheme.setAccent(preferences.accent);
    }
  });

  // Full-width top-bar drag relay for framed desktop windows. Unified-sidebar
  // apps render their right-hand top bar inside the opaque capsule frame, so
  // the shell cannot receive pointerdown directly there. Screen-coordinate
  // deltas prevent feedback oscillation while the frame moves with the window.
  const WINDOW_DRAG_MESSAGE = "elastos:window-drag";
  const WINDOW_DRAG_INTERACTIVE = [
    "button",
    "a",
    "input",
    "select",
    "textarea",
    "label",
    "summary",
    '[role="button"]',
    '[role="tab"]',
    '[role="menuitem"]',
    '[role="textbox"]',
    '[role="combobox"]',
    '[role="searchbox"]',
    "[contenteditable]",
    ".search",
    ".chip",
    ".tab",
    ".breadcrumb",
    ".path-crumb",
    ".sidebar-resizer",
    "[data-no-window-drag]",
  ].join(",");
  const WINDOW_DRAG_HEADER = "header, .toolbar, .store-header, .topbar, .window-toolbar";
  const WINDOW_DRAG_THRESHOLD_PX = 3;

  function isWindowDragTarget(event) {
    if (!window.parent || window.parent === window) {
      return false;
    }
    if (document.documentElement.getAttribute("data-el-form-factor") === "phone") {
      return false;
    }
    if (event.button !== 0) {
      return false;
    }
    const target = event.target;
    const isElement = typeof window.Element === "function"
      ? target instanceof window.Element
      : Boolean(target && typeof target.closest === "function");
    if (!isElement || target.closest(WINDOW_DRAG_INTERACTIVE)) {
      return false;
    }
    const y = Number(event.clientY);
    if (!Number.isFinite(y) || y < 0) {
      return false;
    }
    if (y <= 52) {
      return true;
    }
    return y <= 68 && Boolean(target.closest(WINDOW_DRAG_HEADER));
  }

  function postWindowDrag(payload) {
    try {
      window.parent?.postMessage({ type: WINDOW_DRAG_MESSAGE, ...payload }, "*");
    } catch (_error) {
      // Frame mid-teardown.
    }
  }

  if (window.parent && window.parent !== window) {
    let activeDrag = null;

    const finishDrag = (phase, event) => {
      if (!activeDrag) {
        return;
      }
      if (event && event.pointerId !== undefined && event.pointerId !== activeDrag.pointerId) {
        return;
      }
      const drag = activeDrag;
      activeDrag = null;
      if (!drag.started) {
        return;
      }
      try {
        document.documentElement.releasePointerCapture?.(drag.pointerId);
      } catch (_error) {
        // Capture may already be released.
      }
      const screenX = Number.isFinite(event?.screenX) ? event.screenX : drag.startScreenX;
      const screenY = Number.isFinite(event?.screenY) ? event.screenY : drag.startScreenY;
      postWindowDrag({
        phase,
        dx: screenX - drag.startScreenX,
        dy: screenY - drag.startScreenY,
      });
    };

    window.addEventListener("pointerdown", (event) => {
      if (event.defaultPrevented || !isWindowDragTarget(event)) {
        return;
      }
      postWindowDrag({ phase: "focus" });
      activeDrag = {
        pointerId: event.pointerId,
        startScreenX: Number(event.screenX) || 0,
        startScreenY: Number(event.screenY) || 0,
        startClientX: Number(event.clientX) || 0,
        startClientY: Number(event.clientY) || 0,
        started: false,
      };
    });

    window.addEventListener("pointermove", (event) => {
      if (!activeDrag || event.pointerId !== activeDrag.pointerId) {
        return;
      }
      const dx = (Number(event.screenX) || 0) - activeDrag.startScreenX;
      const dy = (Number(event.screenY) || 0) - activeDrag.startScreenY;
      if (!activeDrag.started) {
        if (Math.hypot(dx, dy) < WINDOW_DRAG_THRESHOLD_PX) {
          return;
        }
        activeDrag.started = true;
        try {
          document.documentElement.setPointerCapture?.(event.pointerId);
        } catch (_error) {
          // Synthetic events may lack pointer capture support.
        }
        event.preventDefault?.();
        postWindowDrag({
          phase: "start",
          clientX: activeDrag.startClientX,
          clientY: activeDrag.startClientY,
        });
      }
      postWindowDrag({ phase: "move", dx, dy });
    });

    window.addEventListener("pointerup", (event) => finishDrag("end", event));
    window.addEventListener("pointercancel", (event) => finishDrag("cancel", event));
    window.addEventListener("blur", () => finishDrag("cancel", null));

    window.addEventListener("dblclick", (event) => {
      if (event.defaultPrevented || !isWindowDragTarget(event)) {
        return;
      }
      postWindowDrag({ phase: "dblclick" });
    });
  }

  window.elastosTheme = {
    // Installed by a host that is permitted to own browser-profile storage.
    // Capsule frames never call this, so they never touch that storage.
    setPersistence(adapter) {
      persistence = adapter && typeof adapter === "object" ? adapter : null;
      apply();
    },
    preference,
    resolved: () => resolve(preference()),
    set(value) {
      const pref = value === "light" || value === "auto" ? value : "dark";
      memoryPreference = pref;
      writeStored(KEY, pref);
      apply();
    },
    accents: ACCENT_PRESETS.slice(),
    accent: accentPreference,
    accentCustom: accentCustomPreference,
    normalizeHex,
    accentInkForHex,
    setAccent(value) {
      const accent = ACCENT_PRESETS.includes(value) || value === "custom" ? value : "blue";
      memoryAccent = accent;
      writeStored(ACCENT_KEY, accent);
      apply();
    },
    setAccentCustom(value) {
      const hex = normalizeHex(value);
      if (!hex) {
        return false;
      }
      memoryAccentCustom = hex;
      writeStored(ACCENT_CUSTOM_KEY, hex);
      if (accentPreference() === "custom") {
        apply();
      }
      return true;
    },
  };
})();
