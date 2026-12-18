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

// The shelf and the offer sheet can repaint during a preview. Keep the
// player in its own dialog so a repaint cannot detach a playing element.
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
    if (!session) return;
    clearTimeout(session.timer);
    session.controller.abort();
    if (session.player) {
      session.player.pause();
      session.player.removeAttribute("src");
      session.player.load();
      session.player.remove();
    }
    if (session.url) URL.revokeObjectURL(session.url);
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
      const audio = previewType === "audio";
      const blob = await contentReader.preview(previewCid, audio ? "audio/mp4" : "video/mp4",
        session.controller.signal);
      if (!dialog.open || current !== session) return;
      if (!blob) return failed(session);
      const player = document.createElement(audio ? "audio" : "video");
      session.player = player;
      player.dataset.previewPlayer = "";
      player.controls = true;
      player.playsInline = true;
      player.preload = "metadata";
      player.hidden = true;
      player.setAttribute("aria-label", "Preview of " + previewTitle);
      player.addEventListener("error", () => failed(session), { once: true });
      player.addEventListener("loadedmetadata", async () => {
        if (session !== current) return;
        if (!Number.isFinite(player.duration) || player.duration <= 0
            || Math.abs(player.duration - Number(previewDuration)) > 0.15) return failed(session);
        clearTimeout(session.timer);
        status.textContent = previewDuration + "-second preview";
        player.hidden = false;
        try {
          await player.play();
        } catch (error) {
          if (current !== session) return;
          if (error.name === "NotAllowedError") status.textContent = "Press Play to start the preview.";
          else if (error.name !== "AbortError") failed(session);
        }
      }, { once: true });
      session.url = URL.createObjectURL(blob);
      player.src = session.url;
      frame.append(player);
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
