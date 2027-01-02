export function createLibraryMenu({ allVisible, contextMenu, perf, showError }) {
  const SUBMENU_FLYOUT_WIDTH = 226;
  const MENU_VIEWPORT_MARGIN = 8;
  // Item URIs the rendered menu acts on; its actions never run once any is hidden (#441).
  let targetUris = [];

  function isInlineSubmenuMode() {
    return contextMenu.dataset.submenuSide === "inline";
  }

  function menuAction(label, action, options = {}) {
    const children = Array.isArray(options.children)
      ? normalizedMenuActions(options.children)
      : [];
    return {
      label,
      action,
      children,
      disabled: !!options.disabled || (!children.length && typeof action !== "function"),
      checked: !!options.checked,
    };
  }

  function normalizedMenuActions(actions) {
    const normalized = [];
    for (const entry of actions) {
      if (entry === "-") {
        if (normalized.length && normalized[normalized.length - 1] !== "-") normalized.push(entry);
        continue;
      }
      const item = Array.isArray(entry)
        ? { label: entry[0], action: entry[1], disabled: !!entry[2] }
        : { ...entry };
      if (Array.isArray(item.children)) {
        item.children = normalizedMenuActions(item.children);
      }
      normalized.push(item);
    }
    while (normalized[0] === "-") normalized.shift();
    while (normalized[normalized.length - 1] === "-") normalized.pop();
    return normalized;
  }

  function positionFlyoutSubmenu(wrapper, submenu) {
    if (!submenu || isInlineSubmenuMode()) {
      if (submenu) submenu.style.top = "";
      return;
    }
    submenu.style.top = "";
    const subRect = submenu.getBoundingClientRect();
    const maxBottom = window.innerHeight - MENU_VIEWPORT_MARGIN;
    if (subRect.bottom > maxBottom) {
      const shiftUp = subRect.bottom - maxBottom;
      const wrapperTop = wrapper.getBoundingClientRect().top;
      const clampedOffset = Math.max(MENU_VIEWPORT_MARGIN - wrapperTop, -5 - shiftUp);
      submenu.style.top = `${Math.round(clampedOffset)}px`;
    }
  }

  function clampMenuVertically(submenuToReveal = null) {
    if (contextMenu.classList.contains("hidden")) return;
    const rect = contextMenu.getBoundingClientRect();
    const currentTop = Number.parseFloat(contextMenu.style.top) || rect.top || MENU_VIEWPORT_MARGIN;
    const maxTop = Math.max(MENU_VIEWPORT_MARGIN, window.innerHeight - rect.height - MENU_VIEWPORT_MARGIN);
    const nextTop = Math.max(MENU_VIEWPORT_MARGIN, Math.min(currentTop, maxTop));
    contextMenu.style.top = `${nextTop}px`;
    if (submenuToReveal && typeof submenuToReveal.scrollIntoView === "function") {
      submenuToReveal.scrollIntoView({ block: "nearest" });
    }
  }

  function positionMenu(x, y) {
    const rect = contextMenu.getBoundingClientRect();
    const margin = MENU_VIEWPORT_MARGIN;
    const left = Math.max(margin, Math.min(x, window.innerWidth - rect.width - margin));
    const top = Math.max(margin, Math.min(y, window.innerHeight - rect.height - margin));
    contextMenu.style.left = left + "px";
    contextMenu.style.top = top + "px";
    const isPhone = document.documentElement?.dataset?.elFormFactor === "phone";
    const fitsRight = left + rect.width + SUBMENU_FLYOUT_WIDTH <= window.innerWidth - margin;
    const fitsLeft = left - SUBMENU_FLYOUT_WIDTH >= margin;
    contextMenu.dataset.submenuSide = isPhone || (!fitsRight && !fitsLeft)
      ? "inline"
      : fitsRight
        ? "right"
        : "left";
  }

  // A rotated phone or resized Home window can leave a fixed menu off-screen.
  // Keep the same controls, selection and keyboard focus as the window changes.
  function refitMenu() {
    const { left, top } = contextMenu.getBoundingClientRect();
    positionMenu(left, top);
    const entry = contextMenu.querySelector(".menu-entry[data-open='true']");
    if (!entry) return;
    const submenu = entry.querySelector(":scope > .menu-submenu");
    if (isInlineSubmenuMode()) clampMenuVertically(submenu);
    else positionFlyoutSubmenu(entry, submenu);
  }

  function renderMenu(actions, x, y, targets = []) {
    const startedAt = performance.now();
    contextMenu.innerHTML = "";
    contextMenu.scrollTop = 0;
    targetUris = targets;
    const menuActions = normalizedMenuActions(actions);
    if (!menuActions.length) {
      hideMenu();
      return;
    }
    renderMenuEntries(contextMenu, menuActions);
    contextMenu.style.visibility = "hidden";
    contextMenu.classList.remove("hidden");
    positionMenu(x, y);
    window.addEventListener("resize", refitMenu);
    contextMenu.style.visibility = "";
    perf.menuRenderCount += 1;
    perf.lastMenuRender = {
      durationMs: performance.now() - startedAt,
      actionCount: countMenuActions(menuActions),
    };
  }

  function setSubmenuOpen(wrapper, button, submenu, open) {
    if (open) {
      closeSiblingSubmenus(wrapper);
    }
    wrapper.dataset.open = open ? "true" : "false";
    button.setAttribute("aria-expanded", open ? "true" : "false");
    if (open) {
      if (isInlineSubmenuMode()) {
        clampMenuVertically(submenu);
      } else {
        positionFlyoutSubmenu(wrapper, submenu);
      }
    } else if (isInlineSubmenuMode()) {
      clampMenuVertically();
    } else if (submenu) {
      submenu.style.top = "";
    }
  }

  function renderMenuEntries(container, actions) {
    for (const entry of actions) {
      if (entry === "-") {
        const divider = document.createElement("div");
        divider.className = "menu-divider";
        divider.setAttribute("role", "separator");
        container.appendChild(divider);
        continue;
      }
      const { label, action, disabled, checked } = entry;
      const children = Array.isArray(entry.children) ? entry.children : [];
      const wrapper = document.createElement("div");
      wrapper.className = children.length ? "menu-entry menu-entry-has-children" : "menu-entry";
      const button = document.createElement("button");
      button.className = "menu-item";
      button.type = "button";
      button.title = String(label || "");
      const labelNode = document.createElement("span");
      labelNode.className = "menu-item-label";
      labelNode.textContent = label;
      button.appendChild(labelNode);
      if (checked) {
        const markNode = document.createElement("span");
        markNode.className = "menu-item-mark";
        markNode.textContent = "\u2713";
        button.appendChild(markNode);
      }
      let submenu = null;
      if (children.length) {
        button.setAttribute("aria-haspopup", "menu");
        button.setAttribute("aria-expanded", "false");
        const arrowNode = document.createElement("span");
        arrowNode.className = "menu-item-mark menu-item-arrow";
        arrowNode.textContent = "\u203a";
        button.appendChild(arrowNode);
        const openFlyout = () => {
          if (isInlineSubmenuMode()) return;
          setSubmenuOpen(wrapper, button, submenu, true);
        };
        button.addEventListener("pointerenter", openFlyout);
        button.addEventListener("mouseenter", openFlyout);
        button.addEventListener("focus", openFlyout);
      }
      const runnable = typeof action === "function";
      button.disabled = !!disabled || (!children.length && !runnable);
      button.addEventListener("click", (event) => {
        event.stopPropagation();
        if (children.length) {
          if (isInlineSubmenuMode()) {
            const nextOpen = wrapper.dataset.open !== "true";
            setSubmenuOpen(wrapper, button, submenu, nextOpen);
          } else {
            setSubmenuOpen(wrapper, button, submenu, true);
          }
          return;
        }
        if (button.disabled || !runnable) return;
        const targetsVisible = allVisible(targetUris);
        hideMenu();
        if (!targetsVisible) return;
        Promise.resolve(action()).catch(showError);
      });
      wrapper.appendChild(button);
      if (children.length) {
        submenu = document.createElement("div");
        submenu.className = "menu-submenu";
        renderMenuEntries(submenu, children);
        wrapper.appendChild(submenu);
        wrapper.addEventListener("mouseenter", () => {
          if (isInlineSubmenuMode()) return;
          setSubmenuOpen(wrapper, button, submenu, true);
        });
        wrapper.addEventListener("focusin", () => {
          if (isInlineSubmenuMode()) return;
          setSubmenuOpen(wrapper, button, submenu, true);
        });
      }
      container.appendChild(wrapper);
    }
  }

  function closeSiblingSubmenus(wrapper) {
    for (const entry of wrapper.parentElement?.querySelectorAll(":scope > .menu-entry[data-open='true']") || []) {
      if (entry === wrapper) continue;
      entry.dataset.open = "false";
      const trigger = entry.querySelector(":scope > .menu-item[aria-expanded]");
      if (trigger) trigger.setAttribute("aria-expanded", "false");
      const sub = entry.querySelector(":scope > .menu-submenu");
      if (sub) sub.style.top = "";
    }
  }

  function countMenuActions(actions) {
    return actions.reduce((count, entry) => {
      if (entry === "-") return count;
      return count + 1 + countMenuActions(Array.isArray(entry.children) ? entry.children : []);
    }, 0);
  }

  function hideMenu() {
    window.removeEventListener("resize", refitMenu);
    for (const entry of contextMenu.querySelectorAll(".menu-entry[data-open='true']")) {
      entry.dataset.open = "false";
      const trigger = entry.querySelector(":scope > .menu-item[aria-expanded]");
      if (trigger) trigger.setAttribute("aria-expanded", "false");
      const sub = entry.querySelector(":scope > .menu-submenu");
      if (sub) sub.style.top = "";
    }
    contextMenu.classList.add("hidden");
  }

  function hideMenuIfTargetsHidden() {
    if (!contextMenu.classList.contains("hidden") && !allVisible(targetUris)) hideMenu();
  }

  return {
    hideMenu,
    hideMenuIfTargetsHidden,
    menuAction,
    renderMenu,
  };
}
