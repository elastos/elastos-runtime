import {
  base64ToBlob,
  escapeHtml,
  formatBytes,
  iconFor,
  previewKind,
} from "./model.js?v=download-progress-20261112";

export const MEDIA_PREVIEW_MAX_BYTES = 100 * 1024 * 1024;
export const TEXT_PREVIEW_MAX_BYTES = 2 * 1024 * 1024;

export function createLibraryPreview({
  createPreviewStreamUrl,
  dialog,
  downloadObject,
  downloadObjectRaw,
  providerApi,
  setStatus,
  showProperties,
  state,
  visibleObjects,
}) {
  let previewSeq = 0;
  let currentObject = null;
  let currentText = "";
  let zoomed = false;

  function revokePreviewUrl() {
    previewSeq += 1;
    if (state.previewUrl) {
      URL.revokeObjectURL(state.previewUrl);
      state.previewUrl = "";
    }
  }

  function previewableSiblings(object) {
    const list = typeof visibleObjects === "function"
      ? visibleObjects()
      : Array.isArray(state.objects)
        ? state.objects
        : [];
    const items = list.filter((entry) => Boolean(previewKind(entry)));
    if (object && !items.some((entry) => entry.uri === object.uri)) {
      items.unshift(object);
    }
    return items;
  }

  function siblingNavState(object) {
    const items = previewableSiblings(object);
    const index = object ? items.findIndex((entry) => entry.uri === object.uri) : -1;
    return { items, index };
  }

  function headerHtml(object, kind, nav, { showZoom = false, showCopy = false } = {}) {
    const navButtons = nav.items.length > 1 && nav.index >= 0
      ? `
        <span class="preview-counter" aria-label="Item ${nav.index + 1} of ${nav.items.length}">${nav.index + 1} / ${nav.items.length}</span>
        <button class="preview-icon-btn" type="button" data-preview-nav="prev" aria-label="Previous item" title="Previous (←)">‹</button>
        <button class="preview-icon-btn" type="button" data-preview-nav="next" aria-label="Next item" title="Next (→)">›</button>
      `
      : "";
    const zoomButton = showZoom
      ? `<button class="btn preview-btn" type="button" data-preview-zoom aria-pressed="${zoomed ? "true" : "false"}">${zoomed ? "Fit" : "100%"}</button>`
      : "";
    const copyButton = showCopy
      ? `<button class="btn preview-btn" type="button" data-preview-copy>Copy text</button>`
      : "";
    const downloadButton = typeof downloadObject === "function"
      ? `<button class="btn preview-btn" type="button" data-preview-download>Download</button>`
      : "";
    const meta = [formatBytes(object.size), object.mime || "application/octet-stream"]
      .filter(Boolean)
      .join(" · ");
    return `
      <header class="preview-header">
        <div class="preview-title-group">
          <h2 title="${escapeHtml(object.name)}">${escapeHtml(object.name)}</h2>
          <p class="preview-meta" data-preview-meta>${escapeHtml(meta)}</p>
        </div>
        <div class="preview-actions">
          ${navButtons}
          ${zoomButton}
          ${copyButton}
          ${downloadButton}
          <button class="btn preview-btn" type="button" data-dialog-action="properties">Properties</button>
          <button class="preview-close-btn" type="button" data-dialog-close aria-label="Close preview" title="Close (Esc)">&times;</button>
        </div>
      </header>
    `;
  }

  async function fetchPreviewBlob(object) {
    if (typeof downloadObjectRaw === "function") {
      const data = await downloadObjectRaw({ uri: object.uri });
      return {
        blob: data.blob,
        mime: data.blob?.type || object.mime || "application/octet-stream",
      };
    }
    const data = await providerApi("read", { uri: object.uri });
    const mime = data.object?.mime || object.mime || "application/octet-stream";
    return {
      blob: base64ToBlob(data.data, mime),
      mime,
    };
  }

  async function previewObject(object) {
    const kind = previewKind(object);
    if (!kind) {
      showProperties(object);
      return;
    }
    const seq = ++previewSeq;
    currentObject = object;
    currentText = "";
    zoomed = false;
    revokePreviewUrl();
    previewSeq = seq;
    const nav = siblingNavState(object);

    const canStreamMedia =
      (kind === "video" || kind === "audio") && typeof createPreviewStreamUrl === "function";
    const maxBytes = kind === "text" ? TEXT_PREVIEW_MAX_BYTES : MEDIA_PREVIEW_MAX_BYTES;
    if (!canStreamMedia && Number(object.size || 0) > maxBytes) {
      dialog.innerHTML = `
        <div class="dialog-card preview-lightbox" data-preview-kind="oversized">
          ${headerHtml(object, kind, nav)}
          <div class="preview-stage">
            <div class="preview-fallback-card">
              <img class="preview-fallback-icon" src="${escapeHtml(iconFor(object))}" alt="" aria-hidden="true">
              <h3>This file is too large to preview (${escapeHtml(formatBytes(object.size))})</h3>
              <p class="muted">Download it to open locally on your device.</p>
              <div class="button-row preview-fallback-actions">
                ${typeof downloadObject === "function" ? '<button class="btn btn-primary" type="button" data-preview-download>Download</button>' : ""}
                <button class="btn" type="button" data-dialog-action="properties">Properties</button>
              </div>
            </div>
          </div>
        </div>
      `;
      dialog.dataset.previewUri = object.uri;
      dialog.classList.remove("hidden");
      setStatus("");
      return;
    }

    dialog.innerHTML = `
      <div class="dialog-card preview-lightbox" data-preview-kind="${escapeHtml(kind)}">
        ${headerHtml(object, kind, nav)}
        <div class="preview-stage">
          <div class="preview-loading">
            <div class="preview-spinner" aria-hidden="true"></div>
            <span>Loading ${escapeHtml(object.name)}…</span>
          </div>
        </div>
      </div>
    `;
    dialog.dataset.previewUri = object.uri;
    dialog.classList.remove("hidden");
    setStatus("");

    let loaded = null;
    let streamUrl = "";
    try {
      if (canStreamMedia) {
        streamUrl = await createPreviewStreamUrl({ uri: object.uri });
      } else {
        loaded = await fetchPreviewBlob(object);
      }
    } catch (error) {
      if (seq !== previewSeq) return;
      dialog.innerHTML = `
        <div class="dialog-card preview-lightbox" data-preview-kind="error">
          ${headerHtml(object, kind, nav)}
          <div class="preview-stage">
            <div class="preview-fallback-card">
              <h3>Could not load preview</h3>
              <p class="muted">${escapeHtml(error?.message || "This item could not be opened.")}</p>
              <div class="button-row preview-fallback-actions">
                ${typeof downloadObject === "function" ? '<button class="btn btn-primary" type="button" data-preview-download>Download</button>' : ""}
                <button class="btn" type="button" data-dialog-action="properties">Properties</button>
              </div>
            </div>
          </div>
        </div>
      `;
      setStatus(error?.message || `Could not preview ${object.name}.`, { tone: "error" });
      return;
    }

    if (seq !== previewSeq || dialog.dataset.previewUri !== object.uri) {
      return;
    }

    let previewMarkup = "";
    if (kind === "text") {
      currentText = await loaded.blob.text();
      if (seq !== previewSeq || dialog.dataset.previewUri !== object.uri) {
        return;
      }
      previewMarkup = `<pre class="preview-text">${escapeHtml(currentText)}</pre>`;
    } else {
      let mediaUrl = streamUrl;
      if (!mediaUrl) {
        const typedBlob = loaded.blob?.type
          ? loaded.blob
          : new Blob([loaded.blob], { type: loaded.mime });
        state.previewUrl = URL.createObjectURL(typedBlob);
        mediaUrl = state.previewUrl;
      }
      const url = escapeHtml(mediaUrl);
      if (kind === "image") {
        previewMarkup = `<img class="preview-image" src="${url}" alt="${escapeHtml(object.name)}">`;
      } else if (kind === "video") {
        previewMarkup = `<video class="preview-video" src="${url}" controls playsinline autoplay></video>`;
      } else if (kind === "audio") {
        previewMarkup = `
          <div class="preview-audio-card">
            <img class="preview-fallback-icon" src="${escapeHtml(iconFor(object))}" alt="" aria-hidden="true">
            <h3>${escapeHtml(object.name)}</h3>
            <p class="muted">${escapeHtml(formatBytes(object.size))}</p>
            <audio class="preview-audio" src="${url}" controls autoplay></audio>
          </div>
        `;
      }
    }

    dialog.innerHTML = `
      <div class="dialog-card preview-lightbox" data-preview-kind="${escapeHtml(kind)}">
        ${headerHtml(object, kind, nav, { showZoom: kind === "image", showCopy: kind === "text" })}
        <div class="preview-stage">
          ${previewMarkup}
        </div>
      </div>
    `;
    dialog.dataset.previewUri = object.uri;
    dialog.classList.remove("hidden");
    attachStageBehaviors(object, kind);
  }

  function attachStageBehaviors(object, kind) {
    if (kind === "image") {
      const img = dialog.querySelector?.(".preview-image");
      const meta = dialog.querySelector?.("[data-preview-meta]");
      if (img) {
        img.addEventListener?.("load", () => {
          if (meta && img.naturalWidth && img.naturalHeight) {
            meta.textContent = [
              `${img.naturalWidth} × ${img.naturalHeight}`,
              formatBytes(object.size),
              object.mime || "",
            ].filter(Boolean).join(" · ");
          }
        });
        img.addEventListener?.("click", () => toggleZoom());
      }
    } else if (kind === "video") {
      const video = dialog.querySelector?.(".preview-video");
      const stage = dialog.querySelector?.(".preview-stage");
      video?.addEventListener?.("error", () => {
        if (!stage) return;
        stage.innerHTML = `
          <div class="preview-fallback-card">
            <img class="preview-fallback-icon" src="${escapeHtml(iconFor(object))}" alt="" aria-hidden="true">
            <h3>Video playback isn't supported for this format in your browser</h3>
            <p class="muted">${escapeHtml(object.name)} (${escapeHtml(formatBytes(object.size))})</p>
            <div class="button-row preview-fallback-actions">
              ${typeof downloadObject === "function" ? '<button class="btn btn-primary" type="button" data-preview-download>Download</button>' : ""}
              <button class="btn" type="button" data-dialog-action="properties">Properties</button>
            </div>
          </div>
        `;
      });
    }
  }

  function toggleZoom() {
    const img = dialog.querySelector?.(".preview-image");
    const zoomBtn = dialog.querySelector?.("[data-preview-zoom]");
    if (!img) return;
    zoomed = !zoomed;
    img.classList?.toggle("is-zoomed", zoomed);
    if (zoomBtn) {
      zoomBtn.textContent = zoomed ? "Fit" : "100%";
      zoomBtn.setAttribute?.("aria-pressed", zoomed ? "true" : "false");
    }
  }

  async function navigatePreview(delta) {
    if (!dialog.dataset?.previewUri || dialog.classList?.contains("hidden")) return false;
    const { items, index } = siblingNavState(currentObject);
    if (items.length <= 1 || index < 0) return false;
    const nextIndex = (index + delta + items.length) % items.length;
    await previewObject(items[nextIndex]);
    return true;
  }

  dialog.addEventListener?.("click", (event) => {
    const navButton = event.target?.closest?.("[data-preview-nav]");
    if (navButton) {
      const dir = navButton.getAttribute("data-preview-nav") === "prev" ? -1 : 1;
      void navigatePreview(dir);
      return;
    }
    if (event.target?.closest?.("[data-preview-zoom]")) {
      toggleZoom();
      return;
    }
    if (event.target?.closest?.("[data-preview-download]") && currentObject && typeof downloadObject === "function") {
      setStatus(`Downloading ${currentObject.name}...`);
      void Promise.resolve(downloadObject(currentObject))
        .then(() => setStatus(`Downloaded ${currentObject.name}.`))
        .catch((err) => setStatus(err?.message || "Download failed.", { tone: "error" }));
      return;
    }
    const copyBtn = event.target?.closest?.("[data-preview-copy]");
    if (copyBtn && currentText !== "" && globalThis.navigator?.clipboard?.writeText) {
      void globalThis.navigator.clipboard.writeText(currentText)
        .then(() => setStatus("Copied text to clipboard."))
        .catch(() => {});
    }
  });

  return {
    navigatePreview,
    previewObject,
    revokePreviewUrl,
  };
}
