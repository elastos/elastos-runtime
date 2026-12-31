// Only the selection crosses the publish boundary. A local playback URL
// stays in this window. Runtime creates the public file from the saved source.
export function clipSeconds(value) {
  const n = Number(value);
  return Number.isInteger(n) && n >= 5 && n <= 60 && n % 5 === 0 ? n : 0;
}

export function clipWarning(seconds, duration) {
  if (!seconds || !Number.isFinite(duration) || duration <= 0 || duration > seconds) return "";
  return duration <= 5
    ? "The file is too short for a preview. Turn off the preview to continue."
    : "The preview must be shorter than the file. Choose a shorter clip or turn off the preview.";
}

export function createClipControls(doc, changed) {
  const panel = doc.querySelector("#preview-panel");
  const enabled = doc.querySelector("#preview-enabled");
  const options = doc.querySelector("#preview-options");
  const duration = doc.querySelector("#preview-duration");
  const length = doc.querySelector("#preview-length");
  const container = doc.querySelector("#preview-player");
  const note = doc.querySelector("#preview-note");
  let localFile;
  let player;
  let url;

  function seconds() {
    return panel.hidden || !enabled.checked ? 0 : clipSeconds(duration.value);
  }

  function clear() {
    if (player) {
      player.pause();
      player.removeAttribute("src");
      player.load();
      player.remove();
      player = null;
    }
    if (url) URL.revokeObjectURL(url);
    url = null;
  }

  function stopAtEnd() {
    if (player && player.currentTime >= seconds()) {
      player.pause();
      player.currentTime = 0;
    }
  }

  function warning() {
    return clipWarning(seconds(), player?.duration);
  }

  function update() {
    options.hidden = !seconds();
    length.textContent = seconds() + " seconds";
    duration.setAttribute("aria-valuetext", length.textContent);
    if (!seconds()) clear();
    else if (localFile && !player) {
      const media = doc.createElement(localFile.audio ? "audio" : "video");
      player = media;
      media.controls = true;
      media.playsInline = true;
      media.preload = "metadata";
      media.setAttribute("aria-label", "Review the opening clip");
      for (const event of ["loadedmetadata", "error"]) {
        media.addEventListener(event, () => { if (player === media) update(); });
      }
      for (const event of ["timeupdate", "seeking", "play"]) media.addEventListener(event, stopAtEnd);
      url = URL.createObjectURL(localFile.file);
      media.src = url;
      container.replaceChildren(media);
    }
    stopAtEnd();
    if (player) player.hidden = Boolean(player.error);
    note.textContent = warning() || (player && !player.error
      ? "Review the opening here. Runtime makes the clip when you publish."
      : "Runtime will make the clip from your file when you publish. Choose a length shorter than the file.");
    note.classList.toggle("err", Boolean(warning()));
    changed();
  }

  enabled.addEventListener("change", update);
  duration.addEventListener("input", update);
  doc.defaultView.addEventListener("pagehide", clear);
  return {
    seconds, warning,
    restore(mime, file, savedSeconds) {
      clear();
      panel.hidden = !/^(audio|video)\//.test(mime);
      localFile = file && !panel.hidden ? { file, audio: mime.startsWith("audio/") } : null;
      duration.value = String(clipSeconds(savedSeconds) || 15);
      enabled.checked = !panel.hidden && Boolean(clipSeconds(savedSeconds));
      update();
    },
  };
}
