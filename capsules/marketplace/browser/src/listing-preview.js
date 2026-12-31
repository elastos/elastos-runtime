// Runtime puts the public clip in the same folder as metadata.json.
// An arbitrary media URI cannot select a preview or receive a Home token.
export function publicPreview(document) {
  const media = document?.media;
  const seconds = media?.previewDuration;
  if (media?.previewURL !== "self://preview.mp4" || !Number.isInteger(seconds)
      || seconds < 5 || seconds > 60 || seconds % 5 !== 0) return null;
  const type = typeof media.mimeType === "string" ? media.mimeType.split("/")[0] : "";
  if (type !== "audio" && type !== "video") return null;
  return { seconds, type };
}

function disposePreviewSession(session) {
  if (!session) return;
  clearTimeout(session.timer);
  session.controller.abort();
  if (session.player) {
    session.player.pause();
    session.player.removeAttribute("src");
    session.player.load();
    session.player.remove();
    session.player = null;
  }
  if (session.url) {
    URL.revokeObjectURL(session.url);
    session.url = "";
  }
}

async function mountPreviewMedia({
  session,
  isCurrent,
  frame,
  contentReader,
  previewCid,
  previewTitle,
  previewType,
  previewDuration,
  statusEl,
  onReady,
  onFail,
}) {
  const audio = previewType === "audio";
  const blob = await contentReader.preview(previewCid, audio ? "audio/mp4" : "video/mp4",
    session.controller.signal);
  if (!isCurrent()) return;
  if (!blob) return onFail();
  const player = document.createElement(audio ? "audio" : "video");
  session.player = player;
  player.dataset.previewPlayer = "";
  player.controls = true;
  player.playsInline = true;
  player.preload = "metadata";
  player.hidden = true;
  player.setAttribute("aria-label", "Preview of " + (previewTitle || "Protected item"));
  player.addEventListener("error", () => onFail(), { once: true });
  player.addEventListener("loadedmetadata", async () => {
    if (!isCurrent()) return;
    if (!Number.isFinite(player.duration) || player.duration <= 0
        || Math.abs(player.duration - Number(previewDuration)) > 0.15) return onFail();
    clearTimeout(session.timer);
    if (statusEl) statusEl.textContent = previewDuration + "-second preview";
    player.hidden = false;
    onReady?.();
    try {
      await player.play();
    } catch (error) {
      if (!isCurrent()) return;
      if (error.name === "NotAllowedError") {
        if (statusEl) statusEl.textContent = "Press Play to start the preview.";
      } else if (error.name !== "AbortError") {
        onFail();
      }
    }
  }, { once: true });
  session.url = URL.createObjectURL(blob);
  player.src = session.url;
  frame.append(player);
}

// The shelf can repaint during a preview. Keep the shelf player in its own
// dialog so a repaint cannot detach a playing element.
export function createPreviewDialog(dialog, contentReader) {
  const title = dialog.querySelector("[data-preview-title]");
  const status = dialog.querySelector("[data-preview-status]");
  const frame = dialog.querySelector("[data-preview-frame]");
  const retry = dialog.querySelector("[data-retry-preview]");
  const closeButton = dialog.querySelector('[data-action="close-preview"]');
  let current = null;
  let trigger = null;

  function dispose() {
    const session = current;
    current = null;
    disposePreviewSession(session);
  }

  function close() {
    dispose();
    if (dialog.open) dialog.close();
  }

  function failed(session) {
    if (current !== session) return;
    dispose();
    status.textContent = "This preview couldn’t play. Try again or close the preview to return to the listing.";
    retry.hidden = false;
  }

  async function play(button) {
    dispose();
    trigger = button;
    const { previewCid, previewTitle, previewType, previewDuration } = button.dataset;
    const session = { controller: new AbortController() };
    current = session;
    title.textContent = previewTitle;
    status.textContent = "Loading preview…";
    retry.hidden = true;
    if (!dialog.open) dialog.showModal();
    closeButton.focus();
    session.timer = setTimeout(() => failed(session), 30000);
    try {
      await mountPreviewMedia({
        session,
        isCurrent: () => Boolean(dialog.open && current === session),
        frame,
        contentReader,
        previewCid,
        previewTitle,
        previewType,
        previewDuration,
        statusEl: status,
        onFail: () => failed(session),
      });
    } catch {
      failed(session);
    }
  }

  closeButton.addEventListener("click", close);
  retry.addEventListener("click", () => play(trigger));
  dialog.addEventListener("close", () => {
    if (dialog.open) return;
    dispose();
    // A background update may have replaced the original card.
    if (trigger && !trigger.isConnected) {
      const buttons = Array.from(document.querySelectorAll('[data-action="play-preview"]'));
      const replacement = buttons.find((button) => button.dataset.previewCid === trigger.dataset.previewCid
        && button.getClientRects().length);
      replacement?.focus({ preventScroll: true });
    }
    trigger = null;
  });
  return { play, close };
}

// Inline Offer Sheet preview plays in place above Buy controls while leaving
// purchase and terms visible on the same screen.
export function createInlineOfferPreview(contentReader, { onRestore } = {}) {
  let current = null;

  function clearSessionDom(session) {
    disposePreviewSession(session);
    if (!session?.stageEl) return;
    session.stageEl.classList.remove("is-playing");
    session.stageEl.innerHTML = session.originalHtml;
    delete session.stageEl.dataset.inlinePreviewActive;
    onRestore?.(session.stageEl);
  }

  function close({ restoreFocus = false } = {}) {
    const session = current;
    current = null;
    if (!session) return;
    clearSessionDom(session);
    if (restoreFocus && session.stageEl?.isConnected) {
      session.stageEl.querySelector('[data-action="play-preview"]')?.focus({ preventScroll: true });
    }
  }

  function failed(session) {
    if (current !== session) return;
    clearTimeout(session.timer);
    session.controller.abort();
    if (session.player) {
      session.player.pause();
      session.player.removeAttribute("src");
      session.player.load();
      session.player.remove();
      session.player = null;
    }
    if (session.url) {
      URL.revokeObjectURL(session.url);
      session.url = "";
    }
    session.statusEl.textContent = "This preview couldn’t play. Try again or close the preview.";
    session.retryEl.hidden = false;
    session.retryEl.focus?.({ preventScroll: true });
  }

  async function play(button, stageEl, itemKey = "") {
    if (!button || !stageEl) return;
    const dataset = { ...button.dataset };
    const originalHtml = (current && current.stageEl === stageEl)
      ? current.originalHtml
      : stageEl.innerHTML;
    if (current) {
      const prev = current;
      current = null;
      disposePreviewSession(prev);
      if (prev.stageEl !== stageEl) {
        clearSessionDom(prev);
      }
    }
    const controller = new AbortController();
    const frameEl = document.createElement("div");
    frameEl.className = "offer-preview-frame";
    const barEl = document.createElement("div");
    barEl.className = "offer-preview-inline-bar";
    const statusEl = document.createElement("span");
    statusEl.className = "offer-preview-status";
    statusEl.dataset.previewStatus = "";
    statusEl.textContent = "Loading preview…";
    const actionsEl = document.createElement("div");
    actionsEl.className = "offer-preview-inline-actions";
    const retryEl = document.createElement("button");
    retryEl.type = "button";
    retryEl.className = "btn btn-secondary btn-sm";
    retryEl.dataset.retryPreview = "";
    retryEl.textContent = "Try again";
    retryEl.hidden = true;
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn btn-secondary btn-sm";
    closeBtn.dataset.action = "close-inline-preview";
    closeBtn.textContent = "Close preview";
    actionsEl.append(retryEl, closeBtn);
    barEl.append(statusEl, actionsEl);

    stageEl.innerHTML = "";
    stageEl.classList.add("is-playing");
    stageEl.dataset.inlinePreviewActive = "true";
    stageEl.append(frameEl, barEl);

    const session = {
      key: String(itemKey || dataset.previewCid || ""),
      stageEl,
      heroEl: stageEl.closest(".offer-preview-hero") || stageEl,
      originalHtml,
      controller,
      timer: null,
      player: null,
      url: "",
      statusEl,
      retryEl,
      closeBtn,
      frameEl,
      dataset,
    };
    current = session;
    closeBtn.focus?.({ preventScroll: true });
    closeBtn.addEventListener("click", (event) => {
      event.stopPropagation();
      close({ restoreFocus: true });
    });
    retryEl.addEventListener("click", (event) => {
      event.stopPropagation();
      void play({ dataset: session.dataset }, session.stageEl, session.key);
    });
    session.timer = setTimeout(() => failed(session), 30000);
    try {
      await mountPreviewMedia({
        session,
        isCurrent: () => Boolean(current === session && session.stageEl?.isConnected),
        frame: frameEl,
        contentReader,
        previewCid: dataset.previewCid,
        previewTitle: dataset.previewTitle,
        previewType: dataset.previewType,
        previewDuration: dataset.previewDuration,
        statusEl,
        onFail: () => failed(session),
      });
    } catch {
      failed(session);
    }
  }

  function isActive(itemKey) {
    if (!current || !current.stageEl?.isConnected) return false;
    return itemKey === undefined || current.key === String(itemKey || "");
  }

  function reattachStage(slot, itemKey) {
    if (!current || !current.heroEl || !slot) return false;
    if (itemKey !== undefined && current.key !== String(itemKey || "")) return false;
    slot.innerHTML = "";
    slot.append(current.heroEl);
    slot.hidden = false;
    return true;
  }

  return { play, close, isActive, reattachStage };
}
