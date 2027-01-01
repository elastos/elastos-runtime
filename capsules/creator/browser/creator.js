import { createClipControls } from "./preview.js";
import { createDrafts, DraftSourceError, draftFileName, draftToken } from "./drafts.js";

// Creator — uploads a file through the Library transport, protects it, and
// lists copies at a price, in one flow.
//
// The upload transport in `providerApi`/`uploadObject*` below is copied
// verbatim from capsules/library/browser/src/api.js:26-103 (minus the
// DELETE-based cancel-on-error step: that route stays Library-only),
// and `decimalIntegerToHexQuantity` from capsules/library/browser/src/model.js:
// 177-190. Capsules are independently sandboxed with no shared module graph,
// so this is a deliberate copy, not an import.
//
// This is a faithful structural port of the dkms Creator UI (title,
// description, cover thumbnail, access-method grid, category, resale
// royalty, royalty split, AI-licensing/adult/legal checkboxes, and the
// encode/publish tech-progress panel). dkms's separate
// enable-trading step is deliberately NOT ported into the MINT flow: the
// contract fulfils the mint without an ERC-1155 operator approval, so a mint
// raises exactly one wallet effect and there is no second step to offer while
// listing. An operator approval is still how secondary trading works -- an
// owner selling some of the Access Tokens or Royalty Shares they hold must
// authorize the operator that moves them -- so a resale surface will need its
// own equivalent of this step. It just does not belong here.
//
// The publish request carries `protection.listing` with the title,
// description, cover, category and the adult/licensing/legal flags, which
// become the Elacity metadata folder the mint's token URI resolves to. It
// also carries the terms the chain call is built from: the access method, the
// resale cut when that method offers resale, the royalty split, and the
// decimal scale the price was expressed in.
//
// The royalty split is sent only as the creator's own rows and only when they
// name real addresses: see collectRoyaltyUnits.
//
// The channel and the currency are both chosen, and both come from the host:
// the channels this creator may publish into, and the tokens a sale may be
// priced in. Neither is invented here, because a form offering a channel the
// mint cannot use, or a six-decimal token to an eighteen-decimal mint, makes a
// promise the chain then breaks -- the second of those listed an asset a
// million times under its intended price. The price is sent as the amount
// typed, and the host scales it by the chosen token's own decimals, so there
// is no scale for this page to declare and none to get wrong.
//
// The one dkms surface omitted outright is the wallet picker: that route does
// not exist here, and the host resolves the publishing account itself.

// How a pending publish is resumed. The person budget is the generous one:
// approving in a connector means leaving this page, finding the wallet and
// coming back. The chain budget is short because nothing is being asked of
// anyone — if Base has not produced evidence in two minutes, something is
// wrong and saying so beats spinning. Finality is different: the transaction
// is already confirmed and Base finalizes it in about 15 minutes, so that wait
// gets a budget well past it.
const PENDING_POLL_INTERVAL_MS = 3000;
const PENDING_PERSON_BUDGET_MS = 5 * 60 * 1000;
const PENDING_CHAIN_BUDGET_MS = 2 * 60 * 1000;
const PENDING_FINALITY_BUDGET_MS = 30 * 60 * 1000;

const CHUNKED_UPLOAD_THRESHOLD_BYTES = 512 * 1024;
const CHUNKED_UPLOAD_BYTES = 512 * 1024;
const CHUNKED_UPLOAD_TRANSPORT = "http-chunk-session";
// This Home's public metadata sharing status (read-only; consent and Stop
// live in Inbox).
const PUBLIC_IPFS_API = "/api/apps/creator/public-ipfs";
const CREATOR_RECOVERY_API = "/api/apps/creator/recovery";
const DEFAULT_POOL_CONNECT_API = "/api/protected-content/default-pool/connect";
const DEFAULT_POOL_CONNECT_OPERATION = "protected_content.default_pool.connect";
const DEFAULT_POOL_CONNECT_SCHEMA = "elastos.protected-content.default-pool.connect/v1";

const MAX_UINT256 = (1n << 256n) - 1n;
const POSITIVE_DECIMAL_INTEGER_RE = /^[0-9]+$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

// Runtime selects the protection path by extension (library.rs: mime_for_name).
// Library handoffs have no File.type, and a browser may supply a different one.
// The tests compare these extensions and media types with Runtime's table.
const PROTECTABLE_MIME = {
  md: "text/markdown",
  txt: "text/plain",
  html: "text/html",
  json: "application/json",
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  gif: "image/gif",
  pdf: "application/pdf",
  epub: "application/epub+zip",
  tar: "application/x-tar",
  zip: "application/zip",
  mp4: "video/mp4",
  m4v: "video/mp4",
  mov: "video/quicktime",
  "3gp": "video/3gpp",
  "3g2": "video/3gpp",
  mkv: "video/x-matroska",
  mk3d: "video/x-matroska",
  webm: "video/webm",
  ogv: "video/ogg",
  asf: "video/x-ms-asf",
  avi: "video/x-msvideo",
  flv: "video/x-flv",
  f4v: "video/x-flv",
  mpg: "video/mpeg",
  mpeg: "video/mpeg",
  vob: "video/mpeg",
  ts: "video/mp2t",
  m2t: "video/mp2t",
  m2ts: "video/mp2t",
  mts: "video/mp2t",
  wmv: "video/x-ms-wmv",
  mp3: "audio/mpeg",
  mp2: "audio/mpeg",
  m2a: "audio/mpeg",
  mpa: "audio/mpeg",
  m4a: "audio/mp4",
  m4b: "audio/mp4",
  aac: "audio/aac",
  wav: "audio/wav",
  flac: "audio/flac",
  ogg: "audio/ogg",
  oga: "audio/ogg",
  opus: "audio/opus",
  mka: "audio/x-matroska",
  wma: "audio/x-ms-wma",
};
export const RUNTIME_PROTECTABLE_EXTENSIONS = new Set(Object.keys(PROTECTABLE_MIME));

// Display types for other files stay separate from what Runtime can protect.
const EXT_MIME = {
  ...PROTECTABLE_MIME,
  cbz: "application/vnd.comicbook+zip",
  svg: "image/svg+xml",
  markdown: "text/markdown",
  glb: "model/gltf-binary",
  gltf: "model/gltf+json",
  stl: "model/stl",
  obj: "model/obj",
  ply: "model/mesh",
};

const UNSUPPORTED_TYPE_MESSAGE =
  "This file type cannot be protected yet. Use an image (PNG, JPG, GIF), a PDF or EPUB book, audio, or a video.";

// The real default primary-sale split applied when an asset is listed: the
// creator receives 950 of 1000 royalty units and the protocol owner 50. The
// rows show both so the running total means something; only the creator's own
// rows are ever sent, and only when they name real addresses.
const DEFAULT_CREATOR_ROYALTY_PERCENT = 95;
const DEFAULT_PROTOCOL_ROYALTY_PERCENT = 5;
const ROYALTY_TOTAL_TARGET_PERCENT = 100;

// The creator's whole share in ERC-1155 ROYALTY_SHARE units: 950 of the 1000
// that exist per asset, the protocol's 50 being minted by the contracts. One
// unit is 0.1% of the sale.
const CREATOR_ROYALTY_UNITS = 950;
const EVM_ADDRESS_RE = /^0x[0-9a-f]{40}$/;

// Decimal places for the currencies this page can name on its own, used by the
// symbol-taking scaler and its tests. The form does not choose from this: the
// host offers the tokens a mint may settle in, each stating its own decimals,
// and those are what a price is scaled by.
const CURRENCY_DECIMALS = {
  ELA: 18,
  ETH: 18,
  USDC: 6,
};

// The channel option that reveals a typed address. A directory can only offer
// what it knows, and the chain is what decides: a creator who knows a channel
// the list has not surfaced should not be stopped by the list.
const MANUAL_CHANNEL_VALUE = "__manual__";

export const RECOVERY_BUNDLE_NUDGE_STORAGE_KEY = "elastos.creator.recovery-bundle-nudge.dismissed/v1";
export const RECOVERY_COVERAGE_NUDGE_STORAGE_KEY = "elastos.creator.recovery-coverage-nudge.dismissed/v1";
export const SELECTED_POOL_STORAGE_KEY = "elastos.creator.selected-pool/v1";

export function readStoredPoolDid(storage = safeLocalStorage()) {
  if (!storage || typeof storage.getItem !== "function") return "";
  try {
    return storage.getItem(SELECTED_POOL_STORAGE_KEY) || "";
  } catch {
    return "";
  }
}

export function writeStoredPoolDid(poolDid, storage = safeLocalStorage()) {
  if (!storage || typeof storage.setItem !== "function") return false;
  try {
    storage.setItem(SELECTED_POOL_STORAGE_KEY, poolDid || "");
    return true;
  } catch {
    return false;
  }
}

/**
 * Extract a JPEG poster image from a video File/Blob inside the browser.
 * Best-effort: returns null on any error and always revokes temporary URLs.
 */
export async function extractVideoPosterFile(file, env = globalThis) {
  const doc = env?.document;
  const urlApi = env?.URL;
  if (!file || !doc?.createElement || typeof urlApi?.createObjectURL !== "function") {
    return null;
  }
  const setTimer = typeof env?.setTimeout === "function" ? env.setTimeout.bind(env) : setTimeout;
  const clearTimer = typeof env?.clearTimeout === "function" ? env.clearTimeout.bind(env) : clearTimeout;
  let videoUrl = "";
  let video = null;
  try {
    videoUrl = urlApi.createObjectURL(file);
    video = doc.createElement("video");
    video.muted = true;
    video.playsInline = true;
    video.preload = "metadata";
    await new Promise((resolve, reject) => {
      const timer = setTimer(() => reject(new Error("timeout")), 8000);
      const fail = () => {
        clearTimer(timer);
        reject(new Error("video_error"));
      };
      video.onloadedmetadata = () => {
        const duration = Number.isFinite(video.duration) && video.duration > 0 ? video.duration : 1;
        const seekTo = Math.min(1.5, Math.max(0.1, duration * 0.15));
        try {
          video.currentTime = Math.min(seekTo, duration);
        } catch {
          clearTimer(timer);
          resolve();
        }
      };
      video.onseeked = () => {
        clearTimer(timer);
        resolve();
      };
      video.onerror = fail;
      video.src = videoUrl;
    });
    const vw = video.videoWidth || 0;
    const vh = video.videoHeight || 0;
    if (!vw || !vh) return null;
    const scale = Math.min(1, 1280 / vw);
    const canvas = doc.createElement("canvas");
    canvas.width = Math.max(1, Math.round(vw * scale));
    canvas.height = Math.max(1, Math.round(vh * scale));
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
    const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", 0.85));
    if (!blob) return null;
    const FileCtor = env?.File || (typeof File === "function" ? File : null);
    return FileCtor
      ? new FileCtor([blob], "cover.jpg", { type: "image/jpeg" })
      : Object.assign(blob, { name: "cover.jpg" });
  } catch {
    return null;
  } finally {
    if (video) {
      try { video.removeAttribute?.("src"); } catch {}
      try { video.load?.(); } catch {}
    }
    if (videoUrl) {
      try { urlApi?.revokeObjectURL?.(videoUrl); } catch {}
    }
  }
}

export function shouldApplyAutoVideoThumbnail({ seq, currentSeq, hasCustomThumbnail, coverAutoGenerated }) {
  return seq === currentSeq && (!hasCustomThumbnail || Boolean(coverAutoGenerated));
}

export const COVER_MAX_DIMENSION = 1280;
export const COVER_JPEG_QUALITY = 0.85;
export const COVER_MAX_PREPARED_BYTES = 1_200_000;
export const COVER_MAX_INPUT_BYTES = 25 * 1024 * 1024;
export const AUTO_IMAGE_THUMB_MAX_DIMENSION = 200;
export const AUTO_IMAGE_THUMB_JPEG_QUALITY = 0.6;

/**
 * Compute resized cover dimensions matching PC2 (`elacity-creator/app.js:4321-4335`):
 * never upscale small images, and scale larger images proportionally so the
 * longer edge equals `maxDim`.
 */
export function computeCoverDimensions(width, height, maxDim = COVER_MAX_DIMENSION) {
  const w = Number(width);
  const h = Number(height);
  const limit = Number(maxDim);
  if (!Number.isFinite(w) || !Number.isFinite(h) || w <= 0 || h <= 0) {
    throw new Error("Cover image couldn't be prepared. Try a JPG or PNG image.");
  }
  if (!Number.isFinite(limit) || limit <= 0 || (w <= limit && h <= limit)) {
    return { width: Math.max(1, Math.round(w)), height: Math.max(1, Math.round(h)) };
  }
  const scale = limit / Math.max(w, h);
  return {
    width: Math.max(1, Math.round(w * scale)),
    height: Math.max(1, Math.round(h * scale)),
  };
}

function coverFileNameFor(name) {
  const base = String(name || "cover").replace(/\.[^.]+$/, "").trim() || "cover";
  return `${base}.jpg`;
}

async function decodeImageForCover(file, env) {
  if (typeof env?.createImageBitmap === "function") {
    try {
      const bitmap = await env.createImageBitmap(file);
      return {
        source: bitmap,
        width: bitmap.width,
        height: bitmap.height,
        dispose: () => { try { bitmap.close?.(); } catch {} },
      };
    } catch {
      // Fall through to <img> decoding for formats createImageBitmap rejects.
    }
  }
  const ImageCtor = env?.Image;
  const urlApi = env?.URL;
  if (typeof ImageCtor !== "function" || typeof urlApi?.createObjectURL !== "function") {
    return null;
  }
  const objectUrl = urlApi.createObjectURL(file);
  try {
    const img = new ImageCtor();
    await new Promise((resolve, reject) => {
      img.onload = resolve;
      img.onerror = () => reject(new Error("decode_failed"));
      img.src = objectUrl;
    });
    return {
      source: img,
      width: img.naturalWidth || img.width,
      height: img.naturalHeight || img.height,
      dispose: () => { try { urlApi.revokeObjectURL?.(objectUrl); } catch {} },
    };
  } catch {
    try { urlApi.revokeObjectURL?.(objectUrl); } catch {}
    throw new Error("Cover image couldn't be prepared. Try a JPG or PNG image.");
  }
}

/**
 * Prepare cover artwork the PC2 way (`maxDim = 1280`, JPEG `0.85`), stepping
 * down quality/dimension only when needed so base64 JSON stays comfortably
 * inside the gateway's 2 MiB limit without widening server body limits.
 */
export async function prepareCoverImageFile(
  file,
  {
    maxDim = COVER_MAX_DIMENSION,
    quality = COVER_JPEG_QUALITY,
    maxBytes = COVER_MAX_PREPARED_BYTES,
    windowObject = globalThis,
  } = {},
) {
  if (!file || !String(file.type || "").startsWith("image/")) {
    throw new Error("Choose a JPG, PNG, or WebP cover image.");
  }
  if (Number(file.size) > COVER_MAX_INPUT_BYTES) {
    throw new Error("Cover image is too large to process. Choose an image under 25 MB.");
  }
  const doc = windowObject?.document;
  if (!doc?.createElement) {
    if (Number(file.size) <= maxBytes) return file;
    throw new Error("Cover image couldn't be prepared. Try a JPG or PNG image.");
  }
  const decoded = await decodeImageForCover(file, windowObject);
  if (!decoded) {
    if (Number(file.size) <= maxBytes) return file;
    throw new Error("Cover image couldn't be prepared. Try a JPG or PNG image.");
  }
  try {
    const attempts = [
      [maxDim, quality],
      [maxDim, Math.min(quality, 0.75)],
      [maxDim, Math.min(quality, 0.65)],
      [Math.min(maxDim, 960), Math.min(quality, 0.75)],
      [Math.min(maxDim, 960), Math.min(quality, 0.6)],
      [Math.min(maxDim, 768), Math.min(quality, 0.6)],
    ];
    let lastBlob = null;
    for (const [dim, q] of attempts) {
      const target = computeCoverDimensions(decoded.width, decoded.height, dim);
      const canvas = doc.createElement("canvas");
      if (!canvas?.getContext || typeof canvas.toBlob !== "function") {
        if (Number(file.size) <= maxBytes) return file;
        throw new Error("Cover image couldn't be prepared. Try a JPG or PNG image.");
      }
      canvas.width = target.width;
      canvas.height = target.height;
      const ctx = canvas.getContext("2d");
      if (!ctx) {
        if (Number(file.size) <= maxBytes) return file;
        throw new Error("Cover image couldn't be prepared. Try a JPG or PNG image.");
      }
      ctx.fillStyle = "#121212";
      ctx.fillRect(0, 0, target.width, target.height);
      ctx.drawImage(decoded.source, 0, 0, target.width, target.height);
      const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", q));
      if (!blob) continue;
      lastBlob = blob;
      if (blob.size <= maxBytes) {
        const FileCtor = windowObject?.File || (typeof File === "function" ? File : null);
        const name = coverFileNameFor(file.name);
        return FileCtor
          ? new FileCtor([blob], name, { type: "image/jpeg" })
          : Object.assign(blob, { name });
      }
    }
    if (lastBlob) {
      throw new Error("Cover image is still too large after optimization. Choose a simpler or smaller image.");
    }
    throw new Error("Cover image couldn't be prepared. Try a JPG or PNG image.");
  } finally {
    decoded.dispose();
  }
}

export function creatorHttpErrorMessage(status, envelope = {}) {
  const raw = String(envelope?.message || envelope?.error || "").trim();
  if (status === 413 || /request entity too large|payload too large/i.test(raw)) {
    return "Your cover image or listing details are too large to send. Try a smaller cover image.";
  }
  return raw || `Creator request failed: ${status}`;
}

export function shouldStartNewAttemptAfterEdit({ hasSelectedFile = false, editedAfterFailure = false } = {}) {
  return Boolean(hasSelectedFile || editedAfterFailure);
}

/**
 * Choose which pool Creator selects by default: keep the creator's current
 * choice if still offered, otherwise restore their last saved pool choice,
 * otherwise prefer the first configured multi-node hosting pool over
 * "This Home's pool".
 */
export function chooseDefaultPoolDid(pools, previousPoolDid = "", storedPoolDid = "") {
  const list = Array.isArray(pools) ? pools : [];
  if (!list.length) return "";
  const retained = previousPoolDid && list.find((pool) => pool?.poolDid === previousPoolDid);
  if (retained) return retained.poolDid;
  const restored = storedPoolDid && list.find((pool) => pool?.poolDid === storedPoolDid);
  if (restored) return restored.poolDid;
  const external = list.find((pool) => pool?.label && pool.label !== "This Home's pool");
  return (external || list[0]).poolDid || "";
}

export function creatorRecoveryCoverageNotice(coverage) {
  if (!coverage || typeof coverage !== "object") {
    return null;
  }
  const status = String(coverage.status || "").trim();
  const missingCount = Number(coverage.missing_count) || 0;
  const finalizedCount = Number(coverage.finalized_count) || 0;
  const unavailableCount = Number(coverage.unavailable_count) || 0;
  if (status === "outdated") {
    const items = missingCount === 1 ? "1 minted item" : `${missingCount} minted items`;
    return {
      fingerprint: `outdated:${missingCount}:${finalizedCount}:${unavailableCount}`,
      eyebrow: "Update Recovery Kit",
      text: `Recovery records for ${items} are missing from your last Recovery Kit. Save a new Recovery Kit to include them. Keep copies of your files backed up separately.`,
    };
  }
  if (status === "unknown" && finalizedCount > 0) {
    return {
      fingerprint: `unknown:${missingCount}:${finalizedCount}:${unavailableCount}`,
      eyebrow: "Check your Recovery Kit",
      text: "Home cannot verify which items your last backup covers. Save a new Recovery Kit to include the available recovery keys. Back up your files separately.",
    };
  }
  if (status === "unavailable") {
    const text = unavailableCount > 0
      ? `Recovery records for ${unavailableCount === 1 ? "1 minted item" : `${unavailableCount} minted items`} are unavailable on this Home. A new Recovery Kit can include the other available records. Keep copies of your files backed up separately.`
      : "Home could not check creator Recovery Kit coverage. Refresh System and try again.";
    return {
      fingerprint: `unavailable:${missingCount}:${finalizedCount}:${unavailableCount}`,
      eyebrow: "Recovery Kit check",
      text,
    };
  }
  return null;
}

const MINT_ID_HEX_RE = /^[0-9a-f]{64}$/;
const LOCALHOST_LIBRARY_URI_PREFIX = "localhost://";
const LOCALHOST_LIBRARY_URI_MAX_LEN = 512;
const LOCALHOST_HANDOFF_CONTROL_CHARS = /[\x00-\x1F\x7F-\u009F]/;
const LISTING_URI_RE = /^(?:elastos|ipfs):\/\/(?:Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{45,95})$/;

/** Total Library handoff URI length including the `localhost://` prefix (max 512). */
export function creatorHandoffUriWithinBounds(uri) {
  if (typeof uri !== "string" || uri.length > LOCALHOST_LIBRARY_URI_MAX_LEN) {
    return false;
  }
  if (uri.length <= LOCALHOST_LIBRARY_URI_PREFIX.length) {
    return false;
  }
  if (!uri.startsWith(LOCALHOST_LIBRARY_URI_PREFIX)) {
    return false;
  }
  if (LOCALHOST_HANDOFF_CONTROL_CHARS.test(uri)) {
    return false;
  }
  const path = uri.slice(LOCALHOST_LIBRARY_URI_PREFIX.length);
  if (!path || path.startsWith("/") || /(?:^|\/)\.\.(?:\/|$)/.test(path)) {
    return false;
  }
  return true;
}

/** Parse a Library handoff query object from Home shell navigation. */
export function libraryHandoffFromQueryObject(query) {
  if (!query || typeof query !== "object" || Array.isArray(query)) {
    return null;
  }
  return libraryHandoffFromSearchParams({
    get(key) {
      const value = query[key];
      return value == null ? null : String(value);
    },
  });
}

/** Merge unfinished-protection answers from multiple Library folders. */
export function mergeUnfinishedProtectionAnswers(answers) {
  const seen = new Set();
  const unfinished = [];
  for (const answer of answers || []) {
    const entries = answer && Array.isArray(answer.unfinished) ? answer.unfinished : [];
    for (const entry of entries) {
      const uri = typeof entry?.uri === "string" ? entry.uri : "";
      if (!uri || seen.has(uri)) continue;
      seen.add(uri);
      unfinished.push(entry);
    }
  }
  return { unfinished };
}

const UNFINISHED_FOLDER_MAX_DEPTH = 3;
const UNFINISHED_FOLDER_MAX_DIRS = 32;

function libraryListObjectIsDirectory(object) {
  return object && object.kind === "directory";
}

/** Discover Library folder URIs for unfinished-protection scans (bounded BFS). */
export async function collectUnfinishedProtectionFolderUris(roots, listFolder) {
  const folders = new Set();
  const queue = [];
  let listedDirs = 0;

  for (const root of roots || []) {
    const uri = typeof root === "string" ? root : root?.uri;
    if (!uri) continue;
    const trimmed = String(uri).replace(/\/+$/, "");
    folders.add(trimmed);
    folders.add(`${trimmed}/Creator`);
    queue.push({ uri: trimmed, depth: 0 });
  }

  while (queue.length > 0 && listedDirs < UNFINISHED_FOLDER_MAX_DIRS) {
    const { uri, depth } = queue.shift();
    if (depth >= UNFINISHED_FOLDER_MAX_DEPTH) continue;
    listedDirs += 1;
    let data;
    try {
      data = await listFolder(uri);
    } catch {
      continue;
    }
    const objects = Array.isArray(data?.objects) ? data.objects : [];
    for (const object of objects) {
      if (!libraryListObjectIsDirectory(object) || !object.uri) continue;
      const child = String(object.uri).replace(/\/+$/, "");
      if (folders.has(child)) continue;
      folders.add(child);
      queue.push({ uri: child, depth: depth + 1 });
    }
  }
  return [...folders];
}

export const LIBRARY_HANDOFF_BUSY_MESSAGE =
  "Finish the current publish before opening another file.";

export function libraryHandoffApplyPlan({ submitting, listed }) {
  if (submitting) {
    return { action: "refuse", message: LIBRARY_HANDOFF_BUSY_MESSAGE };
  }
  if (listed) {
    return { action: "reset" };
  }
  return { action: "apply" };
}

/** Copy text inside the sandboxed frame via hidden-field selection. */
export async function copyTextToClipboard(text, doc = document) {
  const value = String(text ?? "");
  if (!value) return false;
  try {
    const area = doc.createElement("textarea");
    area.value = value;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.left = "-9999px";
    doc.body.append(area);
    area.select();
    const ok = doc.execCommand("copy");
    area.remove();
    return ok;
  } catch {
    return false;
  }
}

/** Use the server's typed failure to name the step that needs attention. */
export function creatorPublicErrorMessage(message, error) {
  if (error?.handoffRecovery) {
    return "Your mint settled. Ask the custody pool operator to recover delivery " +
      error.handoffRecovery + " before finishing the listing.";
  }
  switch (error?.poolNodeRefused?.code) {
    case "provisioning_refused":
      return "A custody Home in this hosting pool declined the key share for this file.";
    case "storage_full":
      return "A custody Home in this hosting pool has run out of storage.";
    case "storage_max_unset":
      return "A custody Home in this hosting pool needs a storage limit before it can accept this file.";
  }
  if (error?.walletDefault) {
    return "Open Wallet and check the default account for this network, then try again.";
  }
  if (error?.walletDrift) {
    return "This file was started with a different account. Open Wallet and select its original account as the default.";
  }
  const text = String(message || "").trim();
  if (!text || /\beip155:\d+/i.test(text) || /\bruntime custody\b/i.test(text)) {
    return "This Home could not protect the file.";
  }
  return text;
}

// ---------------------------------------------------------------------------
// Pure helpers — exported and covered by creator.test.mjs with `node --test`.
// ---------------------------------------------------------------------------

/**
 * Build the Library object URI a chosen file uploads to. Rejects file names
 * that could escape the Creator folder: this is a security boundary, not a
 * display nicety.
 */
export function targetUriFor(rootUri, fileName) {
  const name = String(fileName ?? "");
  if (!name || name === "." || name === "..") {
    throw new Error("Choose a file with a name.");
  }
  if (name.includes("/") || name.includes("..")) {
    throw new Error("File name must not contain a path separator.");
  }
  if (CONTROL_CHAR_RE.test(name)) {
    throw new Error("File name must not contain control characters.");
  }
  const root = String(rootUri || "").replace(/\/+$/, "");
  return `${root}/Creator/${name}`;
}

/** Runtime protects video and audio as media and everything else as objects. */
export function classifyProtection(mime) {
  const value = String(mime || "");
  if (value.startsWith("video/") || value.startsWith("audio/")) {
    return "media";
  }
  return "object";
}

const MEDIA_TYPES = new Set(Object.values(PROTECTABLE_MIME).filter((type) => classifyProtection(type) === "media"));
// Reader supports a subset of the objects Runtime can protect. Keep this
// list in sync with the Reader renderer through creator.test.mjs.
const READER_TYPES = new Set([
  "application/epub+zip", "application/json", "application/pdf", "image/gif",
  "image/jpeg", "image/png", "text/markdown", "text/plain",
]);

export function creatorViewerForMime(mime) {
  if (typeof mime !== "string") return "";
  const type = mime.split(";")[0].trim().toLowerCase();
  if (MEDIA_TYPES.has(type)) return "elacity-player";
  return READER_TYPES.has(type) ? "elacity-reader" : "";
}

function viewerHint(mime) {
  switch (creatorViewerForMime(mime)) {
    case "elacity-player": return "plays in Elacity Player";
    case "elacity-reader": return "opens in Elacity Reader";
    default: return "Viewer unavailable for this format";
  }
}

/** Read localStorage safely in sandboxed Home iframes where the getter throws SecurityError. */
export function safeLocalStorage(win = globalThis) {
  try {
    return win?.localStorage ?? null;
  } catch {
    return null;
  }
}

/** Whether the Recovery Kit nudge (or outdated coverage warning) should show. */
export function recoveryBundleNudgeVisible(
  storage,
  { listed = false, recoveryConfigured = false, creatorKitCoverage = null } = {},
) {
  const coverageNotice = creatorRecoveryCoverageNotice(creatorKitCoverage);
  if (coverageNotice) {
    try {
      return storage?.getItem(RECOVERY_COVERAGE_NUDGE_STORAGE_KEY) !== coverageNotice.fingerprint;
    } catch {
      return true;
    }
  }
  if (listed || recoveryConfigured) {
    return false;
  }
  try {
    return storage?.getItem(RECOVERY_BUNDLE_NUDGE_STORAGE_KEY) !== "1";
  } catch {
    return true;
  }
}

export function dismissRecoveryBundleNudge(storage, creatorKitCoverage = null) {
  try {
    const coverageNotice = creatorRecoveryCoverageNotice(creatorKitCoverage);
    if (coverageNotice) {
      storage?.setItem(RECOVERY_COVERAGE_NUDGE_STORAGE_KEY, coverageNotice.fingerprint);
      return;
    }
    storage?.setItem(RECOVERY_BUNDLE_NUDGE_STORAGE_KEY, "1");
  } catch {
    // localStorage may be unavailable in some frames.
  }
}

/** Parse a Library → Creator launch handoff from URL search params. */
export function libraryHandoffFromSearchParams(params) {
  const source = params && typeof params.get === "function" ? params : null;
  if (!source) {
    return null;
  }
  const uri = String(source.get("library_uri") || source.get("objectUri") || "").trim();
  if (!creatorHandoffUriWithinBounds(uri)) {
    return null;
  }
  const nameRaw = String(source.get("library_name") || "").trim() || uri.split("/").pop() || "File";
  if (nameRaw.length > 256) {
    return null;
  }
  const revision = String(source.get("library_revision") || "").trim();
  if (!revision || revision.length > 128) {
    return null;
  }
  return { uri, name: nameRaw, revision };
}

/** Plain message when a Library handoff revision no longer matches the object. */
export function libraryHandoffRevisionRefusal(handoffRevision, currentRevision) {
  const expected = String(handoffRevision || "").trim();
  const actual = String(currentRevision || "").trim();
  if (!expected) {
    return "This Library handoff has no revision. Open the file from Library again.";
  }
  if (expected === actual) {
    return "";
  }
  return "This Library file changed after you opened it from Library. Open it from Library again, then protect and list.";
}

/** Stat revision to publish, or throws when the handoff revision drifted. */
export function statRevisionForLibraryHandoff(handoffRevision, statRevision) {
  const refusal = libraryHandoffRevisionRefusal(handoffRevision, statRevision);
  if (refusal) {
    throw new Error(refusal);
  }
  return statRevision;
}

/** Revision passed to publish: enforce Library handoff binding only when that flow is active. */
export function revisionForPublish(libraryHandoffActive, handoffRevision, statRevision) {
  if (libraryHandoffActive) {
    return statRevisionForLibraryHandoff(handoffRevision, statRevision);
  }
  return statRevision;
}

export function creatorSystemSecurityOpenMessage(homeParentOrigin, topIsSelf) {
  if (!homeParentOrigin || topIsSelf) {
    return "Open Creator from Home to change Recovery settings.";
  }
  return "";
}

export function creatorSystemSecurityOpenPayload(homeToken, requestId) {
  return {
    type: "home:open-target",
    target: "system",
    query: { settings: "security" },
    homeToken,
    ...(typeof requestId === "string" && requestId ? { requestId } : {}),
  };
}

export function creatorWalletOpenPayload(homeToken, requestId) {
  return {
    type: "home:open-target",
    target: "wallet",
    homeToken,
    ...(typeof requestId === "string" && requestId ? { requestId } : {}),
  };
}

const HOME_OPEN_TARGET_RESULT_TYPE = "home:open-target-result";
const HOME_OPEN_TARGET_ACK_MS = 35_000;

/** Post an open-target intent and resolve when Home acknowledges it. */
export function awaitHomeOpenTargetAck({
  homeParentOrigin = "",
  homeToken = "",
  target = "",
  query = {},
  topWindow = null,
  selfWindow = null,
  randomUUID = () => crypto.randomUUID(),
  timeoutMs = HOME_OPEN_TARGET_ACK_MS,
} = {}) {
  if (!homeParentOrigin || !homeToken || !target || !topWindow || topWindow === selfWindow) {
    return Promise.resolve(false);
  }
  const requestId = randomUUID();
  return new Promise((resolve) => {
    const hostWindow = topWindow;
    const finish = (ok) => {
      selfWindow?.clearTimeout?.(timer);
      selfWindow?.removeEventListener?.("message", receive);
      selfWindow?.removeEventListener?.("pagehide", cancel);
      resolve(!!ok);
    };
    const receive = (event) => {
      if (event.source !== hostWindow || event.origin !== homeParentOrigin) {
        return;
      }
      if (event.data?.type !== HOME_OPEN_TARGET_RESULT_TYPE || event.data.requestId !== requestId) {
        return;
      }
      finish(event.data.ok === true);
    };
    const cancel = () => finish(false);
    const timer = selfWindow?.setTimeout?.(cancel, timeoutMs);
    selfWindow?.addEventListener?.("message", receive);
    selfWindow?.addEventListener?.("pagehide", cancel);
    const message = {
      type: "home:open-target",
      target,
      homeToken,
      requestId,
    };
    if (query !== null) {
      message.query = query && typeof query === "object" && !Array.isArray(query) ? query : {};
    }
    try {
      hostWindow.postMessage(message, homeParentOrigin);
    } catch {
      cancel();
    }
  });
}

// Marketplace imports a listing by CID. A mint ID only identifies an item
// on a Home that already knows the listing.
export function listingShareLink(published) {
  const uri = String(published?.listing_uri || published?.published?.listing_uri || "").trim();
  return LISTING_URI_RE.test(uri) ? uri : "";
}

// Route on Runtime's settled asset, even when Library returns a .ddrm file.
// Home launches the viewer, which asks Runtime for a fresh access decision.
export function publishedViewer(published) {
  const security = published?.content_security;
  const identity = published?.object?.metadata?.protected_content;
  const mintId = security?.mint_id;
  if (security?.status !== "runtime_custody_available" ||
      typeof mintId !== "string" || !MINT_ID_HEX_RE.test(mintId) ||
      (identity && identity.mint_id !== mintId) ||
      (identity?.asset_mime && identity.asset_mime !== security.asset_mime)) return null;
  const target = creatorViewerForMime(security.asset_mime);
  return target ? { target, query: { mint_id: mintId } } : null;
}

/** Submit control while finality is still pending (wallet or chain wait included). */
export function protectSubmitDisabled({
  submitting = false,
  finalityPending = false,
  listed = false,
  sourceReady = false,
  termsValid = true,
  resellerValid = true,
  royaltiesValid = true,
  poolReady = true,
  publicSharingReady = true,
  fileRefusal = false,
  legalAttested = true,
} = {}) {
  return Boolean(
    submitting ||
    finalityPending ||
    listed ||
    fileRefusal ||
    !sourceReady ||
    !termsValid ||
    !resellerValid ||
    !royaltiesValid ||
    !poolReady ||
    !publicSharingReady ||
    !legalAttested,
  );
}

export function defaultPoolConnectIntent() {
  return { schema: DEFAULT_POOL_CONNECT_SCHEMA };
}

/**
 * Completion state for the four Creator steps.
 *
 * Once a listing succeeds (`listed === true`), every step in the completed
 * journey stays marked complete even if the source reference was cleared or
 * channel/pool/form state changes afterward. Before listing, each step
 * reflects live form validation.
 */
export function studioStepStates({
  listed = false,
  chooseReady = false,
  describeReady = false,
  legalAttested = false,
} = {}) {
  const complete = Boolean(listed);
  return [
    ["step-choose", complete || Boolean(chooseReady)],
    ["step-describe", complete || Boolean(describeReady)],
    ["step-publish", complete || (Boolean(chooseReady) && Boolean(legalAttested))],
    ["step-done", complete],
  ];
}

/** Verbatim copy of Library's model.js decimalIntegerToHexQuantity. */
export function decimalIntegerToHexQuantity(value) {
  const text = String(value ?? "").trim();
  if (!POSITIVE_DECIMAL_INTEGER_RE.test(text)) {
    throw new Error("Enter a positive whole number.");
  }
  const parsed = BigInt(text);
  if (parsed <= 0n || parsed > MAX_UINT256) {
    throw new Error("Enter a whole number from 1 to 2^256-1.");
  }
  return `0x${parsed.toString(16)}`;
}

/**
 * Reads the server's "this request settled nothing" marker off a publish
 * answer's `content_security`.
 *
 * The server sets `settled_before_this_request` only when the mint was already
 * terminal on arrival: no effect raised, no transaction sent, just the listing
 * re-published from the existing record. Returns null for a fresh mint — and
 * for every server that predates the marker, which is why absence has to mean
 * "fresh" rather than "unknown".
 */
export function settledFrom(contentSecurity) {
  if (!contentSecurity || contentSecurity.settled_before_this_request !== true) {
    return null;
  }
  return {
    before: true,
    at: contentSecurity.settled_at,
    transactionHash: contentSecurity.transaction_hash || "",
    sellerAddress: contentSecurity.settled_seller_address || "",
  };
}

/** Describes how a file of this size will upload, for the status copy. */
export function uploadPlan(size) {
  const bytes = Number(size) || 0;
  if (bytes <= CHUNKED_UPLOAD_THRESHOLD_BYTES) {
    return { mode: "single" };
  }
  return { mode: "chunked" };
}

/** Renders a byte count as a short human-readable size, e.g. "512.0 KB". */
export function humanSize(bytes) {
  const value = Number(bytes) || 0;
  if (value < 1024) {
    return `${value} B`;
  }
  if (value < 1024 * 1024) {
    return `${(value / 1024).toFixed(1)} KB`;
  }
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

/**
 * Resolve the canonical MIME type for a chosen file. Trusts the extension
 * map for types browsers report unreliably (often "" or octet-stream);
 * otherwise falls back to the browser-reported type, then octet-stream.
 */
export function resolveMime(file) {
  const name = String(file?.name || "").toLowerCase();
  if (name.endsWith(".tar.gz") || name.endsWith(".tgz")) return "application/gzip";
  const dot = name.lastIndexOf(".");
  const ext = dot >= 0 ? name.slice(dot + 1) : "";
  if (Object.hasOwn(EXT_MIME, ext)) {
    return EXT_MIME[ext];
  }
  return file?.type || "application/octet-stream";
}

/**
 * The refusal to show when Runtime cannot protect a file with this name, or ""
 * when it can. Decided at pick time so an unsupported file never reaches the
 * upload or the mint. Mirrors `mime_for_name`, two-part suffix included.
 */
export function fileTypeRefusal(fileName) {
  const lower = String(fileName || "").toLowerCase();
  if (lower.endsWith(".tar.gz") || lower.endsWith(".tgz")) {
    return "";
  }
  const dot = lower.lastIndexOf(".");
  const ext = dot >= 0 ? lower.slice(dot + 1) : "";
  return RUNTIME_PROTECTABLE_EXTENSIONS.has(ext) ? "" : UNSUPPORTED_TYPE_MESSAGE;
}

/**
 * Sums royalty-row percentages and checks whether they total exactly 100%
 * (the default rows already do: 95% creator + 5% protocol). `overLimit`
 * distinguishes "still under 100%" from "already over" so the UI can block
 * an edit that would push the total past 100 with a clear reason, rather
 * than silently clamping it. Cosmetic today: no field in this runtime's
 * publish request carries a royalty split, so this never leaves the browser.
 */
export function summarizeRoyaltyRows(rows) {
  const sum = (rows || []).reduce((total, row) => total + (Number(row?.royalty) || 0), 0);
  const ok = Math.abs(sum - ROYALTY_TOTAL_TARGET_PERCENT) < 0.01;
  const overLimit = sum > ROYALTY_TOTAL_TARGET_PERCENT + 0.01;
  return { sum, target: ROYALTY_TOTAL_TARGET_PERCENT, ok, overLimit };
}

export function royaltySplitValidation(rows) {
  const entries = Array.isArray(rows) ? rows : [];
  const creatorRows = entries.filter((row) => row?.protocol !== true);
  const protocolRows = entries.filter((row) => row?.protocol === true);
  const untouched =
    creatorRows.length === 1 &&
    creatorRows[0]?.address === "You" &&
    Number(creatorRows[0]?.royalty) === DEFAULT_CREATOR_ROYALTY_PERCENT &&
    protocolRows.length === 1 &&
    protocolRows[0]?.address === "Elacity" &&
    Number(protocolRows[0]?.royalty) === DEFAULT_PROTOCOL_ROYALTY_PERCENT;
  if (untouched) {
    return { ok: true, royalties: null, message: "" };
  }
  if (!creatorRows.length) {
    return { ok: false, royalties: null, message: "Add at least one royalty payee." };
  }
  const royalties = [];
  for (let index = 0; index < creatorRows.length; index += 1) {
    const row = creatorRows[index] || {};
    const address = String(row.address || "").trim().toLowerCase();
    const percentText = String(row.royalty ?? "").trim();
    const percent = Number(percentText);
    if (!EVM_ADDRESS_RE.test(address)) {
      return {
        ok: false,
        royalties: null,
        message: `Payee ${index + 1} needs a valid 0x address.`,
      };
    }
    const units = percent * 10;
    if (!percentText || !Number.isInteger(units) || units < 0) {
      return {
        ok: false,
        royalties: null,
        message: `Payee ${index + 1} needs a percentage in 0.1% steps.`,
      };
    }
    royalties.push({ address, units });
  }
  const total = royalties.reduce((sum, row) => sum + row.units, 0);
  if (total !== CREATOR_ROYALTY_UNITS) {
    return {
      ok: false,
      royalties: null,
      message: `Creator and collaborator split is ${total} of ${CREATOR_ROYALTY_UNITS} units.`,
    };
  }
  return { ok: true, royalties, message: "" };
}

/**
 * Scales a human-entered decimal amount (e.g. "0.001") into the integer
 * base-units string for the given currency, using exact string/BigInt
 * arithmetic — never Number/parseFloat, which loses precision well before
 * 18 decimal places. Splits on ".", pads (or rejects) the fractional part
 * against the currency's decimal count, and returns a plain digit string
 * ready for decimalIntegerToHexQuantity. Throws with a clear message on
 * invalid input, zero, too many fractional digits, or an unknown currency.
 */
export function scalePriceToBaseUnits(amount, currency) {
  const decimals = CURRENCY_DECIMALS[currency];
  if (decimals === undefined) {
    throw new Error(`Unknown currency: ${currency}`);
  }
  return scaleAmountToBaseUnits(amount, decimals, currency);
}

/**
 * The same scaling, told the decimals rather than asked to look them up.
 *
 * The host states each offered token's decimals, because that is what gives a
 * price its meaning and what the mint is checked against. Taking the number
 * directly means a token this page has never heard of still prices correctly,
 * where a symbol lookup would refuse it or -- worse -- fall back to a
 * different scale.
 */
export function scaleAmountToBaseUnits(amount, decimals, label = "This token") {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) {
    throw new Error("Unknown price scale.");
  }
  const currency = label;
  const text = String(amount ?? "").trim();
  if (!/^[0-9]+(\.[0-9]+)?$/.test(text)) {
    throw new Error("Enter a positive amount, e.g. 0.001.");
  }
  const [wholePart, fractionalPart = ""] = text.split(".");
  if (fractionalPart.length > decimals) {
    throw new Error(`${currency} supports at most ${decimals} decimal place${decimals === 1 ? "" : "s"}.`);
  }
  const combinedDigits = `${wholePart}${fractionalPart.padEnd(decimals, "0")}`;
  const scaled = combinedDigits.replace(/^0+/, "") || "0";
  if (scaled === "0") {
    throw new Error("Enter an amount greater than zero.");
  }
  return scaled;
}

export function computeNetCreatorAmount(priceText, token) {
  if (!token || !Number.isInteger(token.decimals)) return "";
  try {
    const base = BigInt(scaleAmountToBaseUnits(priceText, token.decimals, token.symbol));
    const net = (base * 95n) / 100n;
    return `${formatBaseUnits(net.toString(), token.decimals)} ${token.symbol}`;
  } catch {
    return "";
  }
}

export function resaleSplitCopy(resellerCutUnits) {
  const units = Number.isFinite(resellerCutUnits) ? resellerCutUnits : 900;
  if (units < 0 || units > 950) {
    return "Maximum reseller share is 95% (contract limit).";
  }
  const resellerPct = Number((units / 10).toFixed(1));
  const royaltyPct = Number(((1000 - units) / 10).toFixed(1));
  return `Reseller keeps ${resellerPct}% · royalty holders share ${royaltyPct}% on resales`;
}

export function computePayoutBreakdown(priceText, token, rows) {
  const empty = { netText: "Enter a price", detailText: "", summaryText: "Enter a price", perPayee: [], isMultiPayee: false };
  if (!token || !Number.isInteger(token.decimals)) return empty;
  let base;
  try {
    base = BigInt(scaleAmountToBaseUnits(priceText, token.decimals, token.symbol));
  } catch {
    return empty;
  }
  const list = Array.isArray(rows) ? rows : [];
  const creatorRows = list.filter((row) => row && !row.protocol);
  const perPayee = list
    .filter((row) => row && row.royalty !== "" && Number.isFinite(Number(row.royalty)))
    .map((row) => {
      const pct = Number(row.royalty);
      const units = BigInt(Math.round(pct * 10));
      const amount = (base * units) / 1000n;
      const rawAddr = String(row.address || "").trim();
      const label = row.protocol
        ? "Protocol"
        : /^0x[0-9a-fA-F]{40}$/.test(rawAddr)
        ? `${rawAddr.slice(0, 6)}…${rawAddr.slice(-4)}`
        : rawAddr || "Payee";
      return {
        label,
        pct,
        units: Number(units),
        protocol: Boolean(row.protocol),
        amount: `${formatBaseUnits(amount.toString(), token.decimals)} ${token.symbol}`,
      };
    });
  const isMultiPayee = creatorRows.length > 1;
  const totalNet = `${formatBaseUnits(((base * 95n) / 100n).toString(), token.decimals)} ${token.symbol}`;
  if (isMultiPayee && perPayee.length) {
    const parts = perPayee.map((p) => `${p.label}: ${p.amount} (${p.pct}%)`).join(" · ");
    return {
      netText: `${totalNet} creator pool`,
      detailText: parts,
      summaryText: parts,
      perPayee,
      isMultiPayee: true,
    };
  }
  return {
    netText: `${totalNet} per copy`,
    detailText: "95% creator payout · 5% protocol share on primary sales",
    summaryText: `${totalNet} per copy`,
    perPayee,
    isMultiPayee: false,
  };
}

export function formatReceiptTerms(published, terms, payTokens, fallback = {}) {
  const recorded = published?.terms || published?.content_security?.terms || null;
  const recordedText = formatRecordedTerms(recorded, payTokens);
  if (recordedText) return recordedText;
  if (terms && typeof terms === "object") {
    const copiesRaw = String(terms.copies ?? "").trim();
    if (copiesRaw === "0x0" || copiesRaw === "0" || terms.access_method === "free") {
      return "Free";
    }
    // Client-side `terms` uses human units and camelCase `payToken`; never feed
    // it into `formatRecordedTerms`, which expects base units and `pay_token`.
    const tokens = Array.isArray(payTokens) ? payTokens : [];
    const wanted = String(terms.payToken || "").trim().toLowerCase();
    const matched = wanted
      ? tokens.find((candidate) => String(candidate.address || "").toLowerCase() === wanted)
      : null;
    const price = String(terms.price ?? fallback.price ?? "").trim();
    const symbol = String(matched?.symbol || fallback.symbol || "").trim();
    if (copiesRaw && price && symbol) {
      return `${copiesRaw} ${copiesRaw === "1" ? "copy" : "copies"} at ${price} ${symbol}`;
    }
  }
  if (fallback.isPaid === false) return "Free";
  const copies = String(fallback.copies || "").trim();
  const price = String(fallback.price || "").trim();
  const symbol = String(fallback.symbol || "").trim();
  if (copies && price && symbol) {
    return `${copies} ${copies === "1" ? "copy" : "copies"} · ${price} ${symbol}`;
  }
  if (published?.content_security?.copies === "0x0") return "Free";
  return "Published";
}

function shortPayoutAddress(address) {
  const text = String(address || "").trim();
  return /^0x[0-9a-fA-F]{40}$/.test(text) ? `${text.slice(0, 6)}…${text.slice(-4)}` : text;
}

export function formatReceiptProceeds(published, terms, payTokens, fallback = {}) {
  const recorded = published?.terms || published?.content_security?.terms || null;
  const recordedCopiesRaw = String(recorded?.copies ?? "").trim();
  const recordedFree = recorded?.access_method === "free"
    || recordedCopiesRaw === "0x0"
    || recordedCopiesRaw === "0"
    || published?.content_security?.copies === "0x0";
  const recordedHasPaidCopies = Boolean(recordedCopiesRaw && recordedCopiesRaw !== "0x0" && recordedCopiesRaw !== "0");
  const clientCopiesRaw = String(terms?.copies ?? "").trim();
  const clientFree = clientCopiesRaw === "0x0"
    || clientCopiesRaw === "0"
    || terms?.access_method === "free";
  if (recordedFree || (!recordedHasPaidCopies && (clientFree || fallback.isPaid === false))) {
    return "No payment (free release)";
  }

  const payoutAddress = String(
    published?.content_security?.seller_address
      || published?.content_security?.settled_seller_address
      || published?.seller_address
      || published?.creator_account
      || published?.creator
      || published?.payout_address
      || "",
  ).trim();
  const tokens = Array.isArray(payTokens) ? payTokens : [];
  let priceText = "";
  let token = null;
  if (recorded && recorded.price !== undefined && recorded.price !== null) {
    const wanted = String(recorded.pay_token || "").trim().toLowerCase();
    token = wanted
      ? tokens.find((candidate) => String(candidate.address || "").toLowerCase() === wanted)
      : tokens[0];
    if (token && Number.isInteger(token.decimals)) {
      priceText = formatBaseUnits(recorded.price, token.decimals);
    }
  } else if (terms && typeof terms === "object" && terms.price !== undefined && terms.price !== null) {
    const wanted = String(terms.payToken || "").trim().toLowerCase();
    token = wanted
      ? tokens.find((candidate) => String(candidate.address || "").toLowerCase() === wanted)
      : null;
    priceText = String(terms.price).trim();
  } else {
    priceText = String(fallback.price || "").trim();
    const wantedSymbol = String(fallback.symbol || "").trim();
    token = wantedSymbol ? resolveOfferedPayToken(tokens, wantedSymbol) : null;
  }

  const rawRoyalties = recorded?.royalties || terms?.royalties || null;
  const royaltyRows = Array.isArray(rawRoyalties) && rawRoyalties.length
    ? rawRoyalties
      .filter((entry) => entry && Number.isFinite(Number(entry.units)))
      .map((entry) => ({
        address: entry.address || "",
        royalty: Number((Number(entry.units) / 10).toFixed(2)),
        protocol: Boolean(entry.protocol),
      }))
    : null;
  const splits = published?.content_security?.payout_splits
    || published?.payout_splits
    || terms?.payoutSplits
    || royaltyRows
    || null;
  const breakdown = token && priceText ? computePayoutBreakdown(priceText, token, splits) : null;
  const hasNet = Boolean(breakdown && breakdown.summaryText && breakdown.summaryText !== "Enter a price");
  const addrLabel = payoutAddress ? shortPayoutAddress(payoutAddress) : "";
  if (addrLabel && hasNet) {
    return breakdown.isMultiPayee
      ? `${addrLabel} · ${breakdown.summaryText}`
      : `${addrLabel} · ${breakdown.summaryText} (95% creator payout)`;
  }
  if (addrLabel) return `${addrLabel} (view in Wallet)`;
  if (hasNet) {
    return breakdown.isMultiPayee
      ? breakdown.summaryText
      : `${breakdown.summaryText} (95% creator payout)`;
  }
  return "Your payout wallet (view in Wallet)";
}

export function resolveOfferedPayToken(payTokens, displayedSymbol) {
  const list = Array.isArray(payTokens) ? payTokens : [];
  const selected = String(displayedSymbol || "");
  if (!selected) return null;
  return list.find((token) => token && token.symbol === selected) || null;
}

export function nextCurrencyAfterReset(payTokens, currentSymbol) {
  const list = Array.isArray(payTokens) ? payTokens : [];
  const existing = resolveOfferedPayToken(list, currentSymbol);
  if (existing) return existing.symbol;
  return list[0]?.symbol || "";
}

export function displayedCurrencyMatchesTerms(payTokens, displayedSymbol, terms) {
  const token = resolveOfferedPayToken(payTokens, displayedSymbol);
  if (!token || !terms) return false;
  return String(terms.payToken || "").toLowerCase() === String(token.address || "").toLowerCase();
}

/**
 * Keep the chain terms and optional listing separate in the request sent
 * to /api/provider/object/publish. Runtime rejects unknown fields.
 */
export function buildPublishBody({
  uri,
  ifRevision,
  copies,
  price,
  channel,
  payToken,
  listing,
  newAttempt,
  poolDid,
}) {
  const protection = {
    mode: "runtime_custody",
    copies,
    // The amount a buyer pays for one copy, as the creator typed it. The host
    // scales it into the pay token's base units, because that is where the
    // token's decimals are known -- a page that scaled it first could only
    // declare which decimals it had used, and a wrong declaration priced a
    // sale a million-fold under.
    price,
    // The chain terms of the mint, beside copies and price rather than inside
    // the optional listing: a mint with no marketplace listing still has to
    // settle somewhere, in something.
    channel,
  };
  // Omitted when the creator did not choose one, which means the mint source's
  // own first offered token.
  if (payToken) {
    protection.pay_token = payToken;
  }
  // Omitted rather than sent empty: absent means "no Elacity listing folder",
  // which is a different thing from a listing whose every field is blank.
  if (listing) {
    protection.listing = listing;
  }
  // A new mint of this file, as opposed to a retry or a poll of the one in
  // flight: the host sets any unfinished attempt at it aside first, so an
  // earlier attempt never stands in the way. Sent only on a fresh protect.
  if (newAttempt) {
    protection.new_attempt = true;
  }
  // Plan B POOL-MINT: the chosen custody pool. Omitted takes this Home's
  // own pool, else the only pool it uses.
  if (poolDid) {
    protection.pool_did = poolDid;
  }
  return {
    uri,
    if_revision: ifRevision,
    protection,
  };
}

/**
 * The publish request that resumes the mint already recorded for `uri`.
 *
 * It carries no terms on purpose: a resume continues what was agreed, at the
 * terms the server recorded, and the person types nothing. The server refuses
 * a resume that names any.
 */
export function buildResumeBody({ uri, ifRevision }) {
  return {
    uri,
    if_revision: ifRevision,
    protection: { mode: "runtime_custody_resume" },
  };
}

/**
 * Maps the server's journal-derived publish progress onto this page's stage
 * list.
 *
 * The server names the phases it owns; this page's list also carries
 * "analyze", which is the client's own upload and which no server record
 * describes. Keeping the two vocabularies separate and mapping between them
 * is deliberate: the alternative is the page inventing server-side stage names
 * and drifting from the journal the moment either side changes.
 *
 * Unknown ids are ignored rather than guessed at, so a server that grows a
 * phase this page does not render degrades to showing one stage fewer instead
 * of throwing.
 */
export function stagesFromProgress(progress) {
  const stages = progress && Array.isArray(progress.stages) ? progress.stages : [];
  const byServerId = {
    escrow: "encrypt",
    publish: "publish",
    public_metadata: "public_metadata",
    listing: "assemble",
  };
  // The server's vocabulary is pending/active/done/failed; this page's is the
  // CSS class on the row. They are mapped rather than shared so that a state
  // this page cannot draw is dropped instead of being written into `className`,
  // where it would silently render as nothing at all.
  const byServerState = {
    pending: "pending",
    active: "active",
    done: "done",
    failed: "err",
  };
  const mapped = [];
  for (const stage of stages) {
    const name = byServerId[stage && stage.id];
    const state = byServerState[String((stage && stage.state) || "")];
    if (!name || !state) continue;
    mapped.push({ name, state });
  }
  return mapped;
}

// Reset and journal updates both replace the row's CSS class. Keep the media
// row hidden for other files throughout the operation.
export function progressStageClass(name, state, source) {
  if (name === "transcode" && (fileTypeRefusal(source?.name) || !MEDIA_TYPES.has(resolveMime(source)))) {
    return "hidden";
  }
  return state || "";
}

/**
 * Reads the server's typed refusal of a mint already on record.
 *
 * Terms on a mint whose transaction was sent or mined, or that is listed,
 * cannot move, and such an attempt is never started over. This page reads
 * what to offer out of `can_resume` (and `can_start_over`, which the server
 * answers false for every such refusal) instead of out of the sentence.
 *
 * Returns null when the envelope carries no such refusal, including from a
 * server that predates the typed answer.
 */
export function creatorMintFrom(envelope) {
  const blocked = envelope && envelope.creator_mint;
  if (!blocked || typeof blocked !== "object") {
    return null;
  }
  return {
    state: String(blocked.state || ""),
    mintId: String(blocked.mint_id || ""),
    recordedCopies: String(blocked.recorded_copies || ""),
    recordedPrice: String(blocked.recorded_price || ""),
    canStartOver: blocked.can_start_over === true,
    canResume: blocked.can_resume === true,
    // How far the recorded attempt got, and which of its terms this attempt
    // would have changed -- so the refusal can say which, not only that.
    stage: String(blocked.stage || ""),
    differingTerms: Array.isArray(blocked.differing_terms)
      ? blocked.differing_terms.filter((term) => typeof term === "string")
      : [],
  };
}

/**
 * Reads the refusal of an earlier attempt that cannot continue as it stands:
 * the file changed, the account or deployment it started under changed, a
 * request it sent has an unknown outcome, or its media preparation failed.
 * Each stays refused, and each is answered by Start over.
 */
export function attemptConflictFrom(envelope) {
  const conflict = envelope && envelope.attempt_conflict;
  if (!conflict || typeof conflict !== "object") {
    return null;
  }
  const read = {
    reason: String(conflict.reason || ""),
    canStartOver: conflict.can_start_over === true,
  };
  // Only where the server says so: an earlier approval that cannot be
  // confirmed closed is finished by Resume.
  if (conflict.can_resume === true) read.canResume = true;
  if (typeof conflict.cause === "string" && conflict.cause) read.cause = conflict.cause;
  if (typeof conflict.connector === "string" && conflict.connector) {
    read.connector = conflict.connector;
  }
  return read;
}

/** Read the share refusal the pool adapter reported to Creator. */
export function poolNodeRefusedFrom(envelope) {
  const refused = envelope?.pool_node_refused;
  if (refused?.code === "provisioning_refused") return { code: refused.code };
  if (refused?.code !== "storage_full" && refused?.code !== "storage_max_unset") return null;
  return { code: refused.code, poolDid: textOf(refused.pool_did), action: textOf(refused.action) };
}

/**
 * What a failed protect may offer. An earlier attempt the server kept --
 * its transaction was sent or mined, or it is listed -- is resumed, never
 * started over. Start over is offered only on a refusal the server says it
 * can set aside. Anything else (the network, the wallet's default account) is
 * not the earlier attempt's doing and offers neither.
 */
export function recoveryActionsFor(error) {
  // The metadata stage raised no approval, so the same publish is asked for
  // again.
  if (error?.publicMetadata?.retry) {
    return ["retry"];
  }
  // STAB-33: nothing was minted; once the pool node's host has room, the same
  // publish goes through.
  if (error?.poolNodeRefused?.action === "host_storage") {
    return ["retry"];
  }
  if (error?.creatorMint) {
    return error.creatorMint.canResume ? ["resume"] : [];
  }
  const conflict = error?.attemptConflict;
  if (conflict) {
    if (["custody_saved", "custody_holder_update_required", "remote_seal_shares_pending"].includes(conflict.reason) && conflict.canResume) return ["retry"];
    const actions = [];
    if (conflict.canResume) actions.push("resume");
    if (conflict.canStartOver) actions.push("start_over");
    return actions;
  }
  return [];
}

export function custodyMintReadinessText(redundancy) {
  if (redundancy?.acknowledged !== 2 || redundancy.total !== 3 ||
      redundancy.state !== "reduced" || redundancy.observed_at !== "mint") return "";
  const atMint = "2 of 3 custody Homes confirmed their shares and copies at mint.";
  switch (redundancy.catch_up) {
    case "delivered": return atMint + " The third Home confirmed delivery of its share and copy.";
    case "pending": return atMint + " Delivery to the third Home is pending.";
    case "recovery_reported": return atMint + " One custody Home reports an expired delivery. Contact the pool operator.";
    case "recovery_required": return atMint + " Contact the pool operator to recover the outstanding delivery.";
    case "unknown": return atMint + " The latest delivery status is unavailable.";
    default: return atMint;
  }
}

/**
 * Reads the server's typed waiting state off an error envelope.
 *
 * A runtime-custody publish that has not settled Wallet/Chain approval is a
 * non-terminal waiting state, not a failure. This used to be detected by
 * testing the message against /pending/i — control flow decided by matching an
 * English word in a sentence written for a person, which no test pinned and
 * which any rewording would have broken silently.
 *
 * `awaitsPerson` is the part that matters: only an external wallet with an
 * outstanding approval needs the creator to do anything. A managed approval and
 * a chain wait both resolve on their own, and telling someone to go and approve
 * something they already approved is how the old shared message misled.
 *
 * Returns null when the envelope carries no waiting state, which includes every
 * server that predates the typed answer — so absence means "not pending"
 * rather than "unknown".
 */
export function effectPendingFrom(envelope) {
  const pending = envelope && envelope.effect_pending;
  if (!pending || typeof pending !== "object") {
    return null;
  }
  const effectId = pending.fee_replacement?.effect_id;
  return {
    reason: String(pending.reason || ""),
    awaitsPerson: pending.awaits_person === true,
    connectorId: pending.connector_id ? String(pending.connector_id) : "",
    ...(typeof effectId === "string" && /^transaction-effect:sha256:[0-9a-f]{64}$/.test(effectId)
      ? { feeReplacementEffectId: effectId }
      : {}),
    // A confirmed transaction waiting for finality, with the server's
    // estimate (unix seconds) of when the listing completes, when it has one.
    finality: pending.wait === "finality",
    readyAt:
      Number.isSafeInteger(pending.ready_at) && pending.ready_at > 0 ? pending.ready_at : null,
  };
}

export const FEE_REPLACEMENT_GENERIC_COPY =
  "Runtime could not verify this replacement. Check the hash and try again.";

/** Safe copy for `/api/apps/protected-content/fee-replacement` without upstream text. */
export function feeReplacementStatusCopy(body) {
  if (body?.status === "verified") return "";
  const typed = body?.status;
  if (
    (typed === "awaiting_confirmation" || typed === "rejected_candidate" || typed === "unavailable")
    && typeof body?.message === "string"
    && body.message
  ) {
    return body.message;
  }
  return FEE_REPLACEMENT_GENERIC_COPY;
}

/**
 * What a finality wait says: the transaction is confirmed, the network is
 * finalizing it, and roughly when the listing completes on its own.
 */
export function finalityWaitText(pending, nowMs) {
  const readyAt = pending && pending.readyAt;
  let when = "usually about 15 min";
  if (readyAt) {
    const leftMs = readyAt * 1000 - nowMs;
    when =
      leftMs <= 0
        ? "any moment now"
        : leftMs < 60_000
          ? "under a minute left"
          : `about ${Math.round(leftMs / 60_000)} min left`;
  }
  return `Confirmed on chain. The network is finalizing it (${when}); the listing completes on its own and you can leave this page.`;
}

/**
 * Which wait a pending answer is in, and how long *that wait* has lasted.
 *
 * The budget for a wait has to be measured from the moment that wait began, not
 * from the moment the whole publish began. Getting this wrong had a precise and
 * awful consequence: a metadata pin that took longer than the approval budget
 * spent the entire budget before the wallet request even existed, so the first
 * pending answer arrived already over budget, polling never started once, and
 * the creator was told to go and approve a transaction that had in fact already
 * settled on chain.
 *
 * The two waits are different in kind — one needs the person, one needs the
 * network — so crossing from one to the other starts a fresh clock rather than
 * inheriting the time spent waiting for something else.
 */
export function pendingPhase(previous, pending, nowMs) {
  const reason = pending?.awaitsPerson ? "person"
    : pending?.reason === "handoff_listing" ? "handoff_listing"
    : pending?.finality ? "finality" : "chain";
  const startedAt = previous && previous.reason === reason ? previous.startedAt : nowMs;
  return { reason, startedAt, waitedMs: Math.max(0, nowMs - startedAt) };
}

/**
 * Query parameters for opening Library directly to a published `.ddrm` capsule's
 * parent folder (e.g. `Pictures`) and highlighting that object.
 */
export function libraryOpenQueryForObjectUri(objectUri) {
  const trimmed = String(objectUri || "").trim();
  if (!trimmed.startsWith("localhost://")) return null;
  const rest = trimmed.slice("localhost://".length);
  const slash = rest.lastIndexOf("/");
  if (slash <= 0 || slash === rest.length - 1) return null;
  const uri = `localhost://${rest.slice(0, slash)}`;
  return { uri, objectUri: trimmed };
}

/**
 * How long this page will keep asking, for the wait it is actually in.
 */
export function pendingBudgetMs(phase) {
  if (phase && phase.reason === "person") {
    return PENDING_PERSON_BUDGET_MS;
  }
  return phase && phase.reason === "finality" ? PENDING_FINALITY_BUDGET_MS : PENDING_CHAIN_BUDGET_MS;
}

/**
 * The breakdown behind a failure, as rows rather than prose.
 *
 * What a creator needs first is one sentence they can act on; what they need
 * when that is not enough — or when they are reporting it to someone else — is
 * everything the server actually said. Those are different audiences for the
 * same failure, so the sentence stays in the status line and this goes behind a
 * disclosure.
 *
 * Every row is drawn from a typed field. Nothing here is parsed out of a
 * message, so a reworded sentence cannot change what is shown, and a field the
 * server did not send is simply absent rather than rendered empty.
 */
// What a creator does when the host had nobody to ask the channel list about.
// The host answers with a stable reason code, and this page says the one step
// that fixes it: approving the list fixes none of them, so the page offers
// Check again instead of the approval.
const CHANNEL_BLOCKER_HINTS = {
  mint_source_unavailable:
    "This Home's Base connection isn't ready. Restart Home, then choose Check again.",
  no_transaction_default_for_chain_namespace:
    "Create an EVM account in Wallet, or set one as the default, then choose Check again.",
  default_account_not_in_wallet_for_chain_namespace:
    "Your default account is no longer in Wallet. Set another EVM account as the default, then choose Check again.",
  ambiguous_transaction_default:
    "Set one EVM account as the default in Wallet, then choose Check again.",
  default_account_signing_unavailable:
    "Your default account's wallet isn't connected. Link it in Wallet, or set a built-in account as the default, then choose Check again.",
  default_account_address_invalid:
    "Your default account can't be used on Base. Set an EVM account as the default in Wallet, then choose Check again.",
};

/**
 * Plan B POOL-MINT: the pools the host offers (this Home's own and the pools
 * it uses), as the picker shows them, each with its DID and label. A row the
 * page cannot read is left out.
 */
export function mintPoolChoices(pools) {
  if (!Array.isArray(pools)) {
    return [];
  }
  return pools
    .filter((pool) => pool && typeof pool.pool_did === "string" && pool.pool_did.startsWith("did:key:"))
    .map((pool) => ({
      poolDid: pool.pool_did,
      label: typeof pool.label === "string" && pool.label ? pool.label : pool.pool_did,
    }));
}

export function poolRowHidden(pools) {
  return !Array.isArray(pools) || pools.length <= 1;
}

export function poolReadinessUiState({
  poolCount = 0,
  poolStartupState = "inactive",
  confirmedPoolPending = false,
  refreshFailed = false,
} = {}) {
  if (poolCount > 0) {
    return {
      showSelector: poolCount > 1,
      showReadiness: false,
      showRefresh: false,
      connecting: false,
    };
  }
  if (confirmedPoolPending) {
    return {
      showSelector: false,
      showReadiness: false,
      showRefresh: true,
      connecting: false,
    };
  }
  if (refreshFailed) {
    return {
      showSelector: false,
      showReadiness: true,
      showRefresh: true,
      connecting: false,
    };
  }
  if (poolStartupState === "connecting") {
    return {
      showSelector: false,
      showReadiness: false,
      showRefresh: true,
      connecting: true,
    };
  }
  return {
    showSelector: false,
    showReadiness: true,
    showRefresh: true,
    connecting: false,
  };
}

export function formatChannelCreatePendingStatus(answer) {
  if (answer?.status === "awaiting_external_wallet_result") {
    return "Check your external wallet; result unknown.";
  }
  return "Transaction signed. Waiting for network confirmation...";
}

export function formatChannelCreateApprovalStatus(answer) {
  const where = typeof answer?.connector_id === "string" && answer.connector_id.trim()
    ? answer.connector_id.trim()
    : "Wallet";
  const feeDisplay = typeof answer?.fee_display === "string" ? answer.fee_display.trim() : "";
  const feePart = feeDisplay
    ? `Channel fee: ${feeDisplay} plus network gas`
    : "Review exact channel fee plus network gas in Wallet";
  return `Approve channel creation in ${where} (${feePart})...`;
}

export function channelBlockerHint(reason) {
  return Object.hasOwn(CHANNEL_BLOCKER_HINTS, reason)
    ? CHANNEL_BLOCKER_HINTS[reason]
    : "Channel list unavailable — type the address instead.";
}

// The server's names for mint terms, as a creator reads them.
const TERM_NAMES = {
  account: "account",
  copies: "copies",
  price: "price",
  royalties: "royalty split",
  access_method: "access method",
  reseller_cut: "resale cut",
  channel: "channel",
  pay_token: "currency",
};

// The server's `public_metadata` refusal codes, as a creator reads them.
const PUBLIC_METADATA_FAILURES = {
  disabled: "public metadata sharing is off",
  not_ready: "your public IPFS node is not ready",
  export_failed: "the metadata could not be read from your Home",
  invalid_car: "the metadata package was not valid",
  import_failed: "your public IPFS node could not store the metadata",
  pin_failed: "your public IPFS node could not keep the metadata",
  announce_failed: "your public IPFS node could not announce the metadata",
};

export function failureDetailRows(error) {
  const rows = [];
  const push = (label, value) => {
    const text = value == null ? "" : String(value).trim();
    if (text) rows.push({ label, value: text });
  };

  push("Reported", error?.message);
  // The stable message is the same across many causes; the detail is the
  // sentence written for this one. Showing both is only noise when they agree.
  if (error?.detail && String(error.detail) !== String(error?.message || "")) {
    push("Cause", error.detail);
  }

  const stages = stagesFromProgress(error?.progress);
  if (stages.length) {
    const naming = {
      encrypt: "Encrypt and protect access",
      publish: "Store on your Home",
      public_metadata: "Publish metadata on IPFS",
      assemble: "Assemble listing",
    };
    const reading = { pending: "not started", active: "in progress", done: "done", err: "failed" };
    push(
      "Progress",
      stages
        .map((stage) => {
          const label = Object.hasOwn(naming, stage.name) ? naming[stage.name] : "Publishing step";
          const status = Object.hasOwn(reading, stage.state) ? reading[stage.state] : "not complete";
          return `${label}: ${status}`;
        })
        .join(", "),
    );
  }

  const publicMetadata = error?.publicMetadata;
  if (publicMetadata) {
    const reading = Object.hasOwn(PUBLIC_METADATA_FAILURES, publicMetadata.code)
      ? PUBLIC_METADATA_FAILURES[publicMetadata.code]
      : "the metadata could not be published";
    push("Public metadata", `${reading}. No approval was raised, so you can try again`);
  }

  const poolNodeRefused = error?.poolNodeRefused;
  if (poolNodeRefused?.action === "host_storage") {
    const why =
      poolNodeRefused.code === "storage_full"
        ? "its host storage is full"
        : poolNodeRefused.code === "storage_max_unset"
          ? "its host has no storage maximum set"
          : "its storage needs attention";
    push(
      "Custody Home",
      `a custody Home in this item's hosting pool refused the key share: ${why}. ` +
        "Ask that custody Home to free storage or raise its storage maximum, then try again",
    );
    push("Hosting pool", poolNodeRefused.poolDid);
  }

  const mint = error?.creatorMint;
  if (mint) {
    const states = {
      recorded_only: "terms recorded, nothing sent to the chain",
      approval_outstanding: "waiting for a wallet approval already raised",
      already_minted: "already minted and listed",
    };
    push("Existing attempt", Object.hasOwn(states, mint.state) ? states[mint.state] : "recorded on this Home");
    push("Its listing id", mint.mintId);
    if (mint.recordedCopies || mint.recordedPrice) {
      push("Its recorded terms", `${mint.recordedCopies} copies at ${mint.recordedPrice}`);
    }
    if (mint.differingTerms && mint.differingTerms.length) {
      push(
        "Differs in",
        mint.differingTerms
          .map((term) => (Object.hasOwn(TERM_NAMES, term) ? TERM_NAMES[term] : "terms"))
          .join(", "),
      );
    }
  }

  const pending = error?.pending;
  if (pending) {
    push(
      "Waiting for",
      pending.reason === "handoff_listing"
        ? "custody Homes to retain the listing for recovery"
        : pending.finality
        ? "the network to finalize the confirmed transaction"
        : pending.reason === "chain_settlement"
        ? "the network to confirm the transaction"
        : `a wallet approval${pending.connectorId ? ` in ${pending.connectorId}` : ""}`,
    );
  }

  if (error?.walletDrift) {
    push("Wallet", "the mint is bound to an account your wallet no longer defaults to");
  }
  if (error?.walletDefault) {
    push("Wallet", "no usable default account for this chain");
  }
  const conflict = error?.attemptConflict;
  if (conflict) {
    const reasons = {
      source_changed: "this file is not the one it started from",
      authority_changed: "it started under another account or setup",
      dispatch_uncertain: "a request it sent has an unknown outcome",
      custody_saved: "this attempt is saved while custody Homes finish. Choose Resume when they are ready",
      transaction_reverted: "the chain finalized the failed transaction",
      transaction_cannot_land: "its wallet nonce was already used",
      approval_open: "its approval is still open. Decline it in Wallet, then try again, or resume it",
      listing_unreadable: "its listing could not be read, so it is kept as it is",
      media_preparation_failed: "its media preparation failed",
    };
    // Why an approval could not be confirmed closed changes what helps.
    const causes = {
      wallet_unreachable: "Wallet could not be reached to confirm its approval. Resume it to continue",
      not_on_record: "its approval is not on record here. Resume it to continue",
    };
    let why = Object.hasOwn(reasons, conflict.reason)
      ? reasons[conflict.reason]
      : "a previous protection attempt exists for this file";
    if (conflict.reason === "approval_open" && Object.hasOwn(causes, conflict.cause)) {
      why = causes[conflict.cause];
    }
    if (conflict.reason === "approval_in_connector") {
      why = `its approval went to ${conflict.connector || "an external wallet"}, which may have signed it. Resume it to finish`;
    }
    const summary = conflict.reason === "custody_saved"
      ? (conflict.canStartOver
        ? `${why}, or Start over to protect it again`
        : why)
      : (conflict.canStartOver
        ? `cannot continue: ${why}. Start over to protect it again`
        : `cannot continue: ${why}`);
    push("Earlier attempt", summary);
  }
  if (error?.approvalClosed) {
    push("Approval", "closed without completing, so this attempt can never settle");
  }

  return rows;
}

// Start over: retry only after Runtime confirms it set this exact source
// object's attempt aside.
export async function discardProtectionAndRetry(uri, request, retry) {
  const receipt = await request("discard_protection", { uri });
  if (receipt?.schema !== "elastos.library.protection-discarded/v1" ||
      receipt.uri !== uri || typeof receipt.discarded !== "boolean") {
    throw new Error("Runtime did not confirm that the earlier attempt was set aside. Try again.");
  }
  await retry();
}

// Where an unfinished mint stopped, in the names this page's own progress
// list uses, so "stopped at" points at a row the creator can see.
const UNFINISHED_STAGE_LABELS = {
  escrow_incomplete: "Encrypt and protect access",
  publish_incomplete: "Store on your Home",
  approval_pending: "Wallet approval",
  approval_in_connector: "Wallet approval",
  approval_handoff_expired: "Wallet request expired",
  transaction_sent: "Chain confirmation",
  transaction_unconfirmed: "Chain confirmation",
  transaction_mined: "Assemble listing",
  transaction_reverted: "Transaction failed",
  transaction_cannot_land: "Transaction cannot land",
  listing_not_assembled: "Assemble listing",
};

/**
 * The recoverable unfinished mints in the server's answer, normalised.
 *
 * Which attempts are recoverable is the server's rule, and the ones that are
 * not were dropped on its side; this page only refuses to show an entry it
 * could not describe.
 */
export function unfinishedMintsFrom(answer) {
  const entries = answer && Array.isArray(answer.unfinished) ? answer.unfinished : [];
  return entries
    .filter((entry) =>
      entry && entry.recoverable === true &&
      typeof entry.uri === "string" && entry.uri &&
      typeof entry.name === "string" && entry.name)
    .map((entry) => ({
      uri: entry.uri,
      name: entry.name,
      mintId: String(entry.mint_id || ""),
      stage: String(entry.stage || ""),
      resume: entry.resume === "recorded_terms" ? "recorded_terms" : "enter_terms",
      canStartOver: entry.can_start_over === true,
      terms: entry.terms && typeof entry.terms === "object" ? entry.terms : null,
    }));
}

// A base-unit integer as a decimal amount of a token with `decimals` places.
function formatBaseUnits(value, decimals) {
  const units = BigInt(value);
  const scale = 10n ** BigInt(decimals);
  const whole = units / scale;
  const fraction = (units % scale).toString().padStart(decimals, "0").replace(/0+$/, "");
  return fraction ? `${whole}.${fraction}` : `${whole}`;
}

/** Exact wallet amount from base units. Trailing zeros drop; digits stay. */
export function formatWalletUnitsDisplay(rawBalance, decimals) {
  try {
    return formatBaseUnits(rawBalance, decimals);
  } catch {
    return "";
  }
}

/**
 * The recorded terms as the creator entered them: copies, and the price in
 * the token it was priced in. The server records base units, so the token's
 * own decimals turn them back; a token this page was not offered is shown in
 * base units rather than guessed at.
 */
export function formatRecordedTerms(terms, payTokens) {
  if (!terms || typeof terms !== "object") return "";
  if (terms.access_method === "free") return "Free";
  try {
    const copies = BigInt(terms.copies);
    const copiesText = `${copies} ${copies === 1n ? "copy" : "copies"}`;
    const tokens = Array.isArray(payTokens) ? payTokens : [];
    const wanted = String(terms.pay_token || "").toLowerCase();
    const token = wanted
      ? tokens.find((candidate) => String(candidate.address || "").toLowerCase() === wanted)
      : tokens[0];
    const price = token && Number.isInteger(token.decimals)
      ? `${formatBaseUnits(terms.price, token.decimals)} ${token.symbol}`
      : `${BigInt(terms.price)} base units`;
    return `${copiesText} at ${price}`;
  } catch {
    return "";
  }
}

/**
 * Recorded terms as the form holds them, so a creator who starts over reviews
 * what they entered last time instead of typing it again. Returns null when
 * nothing was recorded. A price in a token this page was not offered is left
 * blank rather than guessed at.
 */
export function formTermsFrom(terms, payTokens) {
  if (!terms || typeof terms !== "object") return null;
  const tokens = Array.isArray(payTokens) ? payTokens : [];
  const wanted = String(terms.pay_token || "").toLowerCase();
  const token = wanted
    ? tokens.find((candidate) => String(candidate.address || "").toLowerCase() === wanted)
    : tokens[0];
  let copies = "";
  let price = "";
  try {
    copies = BigInt(terms.copies).toString();
    if (token && Number.isInteger(token.decimals)) {
      price = formatBaseUnits(terms.price, token.decimals);
    }
  } catch {
    // Left blank for the creator to fill in.
  }
  const cut = Number(terms.reseller_cut);
  return {
    copies,
    price,
    currency: token ? token.symbol : "",
    channel: String(terms.channel || ""),
    accessMethod: String(terms.access_method || "buy_once"),
    resellerCutPercent: Number.isFinite(cut) && terms.reseller_cut != null ? String(cut / 10) : "",
  };
}

/**
 * What the dialog on open says, or null when there is nothing to offer.
 */
export function unfinishedDialogModel(answer, payTokens) {
  const mints = unfinishedMintsFrom(answer);
  if (!mints.length) return null;
  return {
    heading: mints.length === 1
      ? "A protection did not finish"
      : `${mints.length} protections did not finish`,
    items: mints.map((entry) => ({
      entry,
      line: `For ${entry.name}, protection stopped at ${
        Object.hasOwn(UNFINISHED_STAGE_LABELS, entry.stage)
          ? UNFINISHED_STAGE_LABELS[entry.stage]
          : "an unfinished step"
      }.${entry.stage === "escrow_incomplete" ? " This attempt is saved. Choose Resume to continue." : ""}`,
      termsText: entry.resume === "recorded_terms"
        ? formatRecordedTerms(entry.terms, payTokens)
        : "Its terms were not recorded yet, so you will enter them again.",
      canStartOver: entry.canStartOver,
    })),
  };
}

/**
 * Builds the dialog body. Everything the server named is written as text,
 * never as markup.
 */
export function renderUnfinishedDialog(doc, model, { onResume, onStartOver }) {
  const root = doc.createElement("div");
  root.className = "unfinished";
  const heading = doc.createElement("h2");
  heading.className = "unfinished-heading";
  heading.textContent = model.heading;
  const list = doc.createElement("ul");
  list.className = "unfinished-list";
  for (const item of model.items) {
    const row = doc.createElement("li");
    const line = doc.createElement("p");
    line.className = "unfinished-line";
    line.textContent = item.line;
    row.append(line);
    if (item.termsText) {
      const terms = doc.createElement("p");
      terms.className = "hint";
      terms.textContent = item.termsText;
      row.append(terms);
    }
    const actions = doc.createElement("div");
    actions.className = "success-actions";
    if (
      item.entry.stage !== "transaction_reverted"
      && item.entry.stage !== "transaction_cannot_land"
    ) {
      const resume = doc.createElement("button");
      resume.className = "btn";
      resume.type = "button";
      resume.textContent = "Resume";
      resume.addEventListener("click", () => onResume(item.entry));
      actions.append(resume);
    }
    if (item.canStartOver) {
      const startOver = doc.createElement("button");
      startOver.className = "btn btn-secondary";
      startOver.type = "button";
      startOver.textContent = "Start over";
      startOver.addEventListener("click", () => onStartOver(item.entry));
      actions.append(startOver);
    }
    row.append(actions);
    list.append(row);
  }
  root.append(heading, list);
  return root;
}

// ---------------------------------------------------------------------------
// Public metadata on IPFS: the consent gate (META-PUBLIC Task 6, A4/A5).
//
// On a Home that offers sharing, a new listing's public metadata is published
// on this Home's public IPFS node, so the Creator lists new files only while
// the Home admin has agreed to that in Inbox and the node is ready. The
// server owns the consent, the node and the withdrawal; this page only reads
// `GET /api/apps/creator/public-ipfs` and shows the one screen that status
// calls for. A Home that does not offer sharing (`gate_open: false`) opens the
// Creator as on develop. Unfinished mints are offered on every path: the gate
// decides what the form shows, never whether a stopped mint can be recovered.
// ---------------------------------------------------------------------------

function textOf(value) {
  return typeof value === "string" ? value.trim() : "";
}

// Typed `store.unavailable_reason` codes from GET /api/apps/creator/public-ipfs.
export const PUBLIC_IPFS_STORE_UNAVAILABLE_TEXT = {
  waiting_for_peers: "Finding peers so others can discover your listings…",
  swarm_port_in_use: "A local network port needed for public sharing is already in use.",
  repo_locked: "Public sharing storage is locked by another process on this device.",
  store_stopping: "Finishing an earlier disconnect…",
  store_down: "Starting the listing network…",
  status_pending: "Checking listing network status…",
  store_start_failed: "Public listing sharing could not start.",
};

export function publicIpfsGateUiMode(gate) {
  if (gate === "ready" || gate === "off") return "open";
  if (gate === "starting") return "warming";
  if (gate === "timeout") return "error";
  return "blocking";
}

/** User detail for a `store` block from the Creator status API. */
export function publicIpfsStoreUnavailableDetail(store) {
  const block = store && typeof store === "object" ? store : {};
  const code = textOf(block.unavailable_reason);
  if (textOf(block.detail)) return textOf(block.detail);
  if (!code || !Object.hasOwn(PUBLIC_IPFS_STORE_UNAVAILABLE_TEXT, code)) return "";
  return PUBLIC_IPFS_STORE_UNAVAILABLE_TEXT[code];
}

/**
 * The screen a public-IPFS status calls for. A withdrawal comes first, so a
 * Home that is stopping is never offered Agree; then the admin; then consent.
 * Only a running store that says it is ready opens the Creator: "unknown"
 * liveness is a store that did not answer in time, which is "starting",
 * never "consent".
 */
export function publicIpfsGate(status) {
  const value = status && typeof status === "object" ? status : {};
  // A5: only a Home that offers sharing gates the Creator.
  if (value.gate_open !== true) return "off";
  if (value.withdrawing === true) return "stopping";
  if (value.admin !== true) return "admin_required";
  if (value.consent_enabled !== true) return "consent";
  const store = value.store && typeof value.store === "object" ? value.store : {};
  return store.liveness === "running" && store.ready === true ? "ready" : "starting";
}

export function publicIpfsPortNotice(status) {
  const store = status && typeof status === "object" && status.store && typeof status.store === "object"
    ? status.store
    : {};
  if (store.preferred_port_busy !== true || !store.swarm_port) return "";
  const preferred = store.preferred_swarm_port || 4001;
  return `Public IPFS is listening on fallback port ${store.swarm_port} because preferred port ${preferred} was in use. External fetch requires port ${store.swarm_port} or NAT traversal/relay.`;
}

/**
 * Reads the server's typed refusal of the `public_metadata` publish stage.
 * Every such refusal raised no approval, so the same publish can simply be
 * asked for again. Returns null when the envelope carries no such refusal.
 */
export function publicMetadataFailure(envelope) {
  const failure = envelope && envelope.public_metadata;
  if (!failure || typeof failure !== "object" || Array.isArray(failure)) return null;
  const code = textOf(failure.code);
  if (!code) return null;
  return { stage: "public_metadata", code, retry: true };
}

function abortReason(signal) {
  if (signal.reason instanceof Error) return signal.reason;
  const error = new Error("The wait was cancelled.");
  error.name = "AbortError";
  return error;
}

function throwIfAborted(signal) {
  if (signal && signal.aborted) throw abortReason(signal);
}

function delay(ms, signal) {
  return new Promise((resolve, reject) => {
    throwIfAborted(signal);
    const onAbort = () => {
      clearTimeout(timer);
      reject(abortReason(signal));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/**
 * Polls the status until its gate is `target`: "ready" once consent is given in
 * Inbox or at boot, "consent" after a Stop. Answers `{gate, status}`, or
 * `{gate: "timeout", status}` with the last status read when the budget ends.
 * A failed read is skipped, so a Home that is briefly unreachable is waited
 * out the same way a slow store is. `onStatus(status, gate)` sees every read.
 * An abort rejects with an `AbortError` and stops reading at once.
 */
export async function waitForPublicIpfsGate(
  readStatus,
  target,
  { intervalMs = 2000, timeoutMs = 180000, signal, onStatus } = {},
) {
  const deadline = Date.now() + timeoutMs;
  let status = null;
  for (;;) {
    throwIfAborted(signal);
    let read = null;
    try {
      read = await readStatus();
    } catch {
      read = null;
    }
    throwIfAborted(signal);
    if (read && typeof read === "object") {
      status = read;
      const gate = publicIpfsGate(status);
      if (typeof onStatus === "function") onStatus(status, gate);
      if (gate === target) return { gate, status };
    }
    if (Date.now() >= deadline) return { gate: "timeout", status };
    await delay(intervalMs, signal);
  }
}

const PUBLIC_IPFS_TEXT = {
  consent: "To list an item, review which details will be public. You can still resume unfinished mints.",
  starting: "Connecting to the listing network…",
  stopping: "Turning off public listing sharing…",
  notReady: "Could not connect to the listing network yet.",
  adminRequired: "Ask the Home admin to enable public listing sharing.",
  stillStopping: "public listing sharing is still turning off",
};

/**
 * The gate's journeys over injected ports, so each one is tested without a
 * page. `show(view)` receives `{gate, text, actions, detail?}`, where
 * `actions` names the buttons the screen offers ("open_inbox", "retry").
 * `openCreator(status)` runs on every arrival at "ready" or "off";
 * `openInbox()` asks Home to open Inbox, where consent and Stop live. Every
 * action returns a promise that settles when its wait does.
 */
export function createPublicIpfsGateFlow({
  readStatus,
  show,
  openCreator,
  openInbox,
  offerUnfinished,
  wait = {},
}) {
  let status = null;
  let generation = 0;
  let controller = null;
  let retryWith = null;
  let offered = false;

  function view(gate, text, actions = [], detail = "") {
    show(detail ? { gate, text, actions, detail } : { gate, text, actions });
  }

  function stopWaiting() {
    generation += 1;
    if (controller) controller.abort();
    controller = null;
  }

  // The withdrawal's target: an admin is asked again once it finished; anyone
  // else is told to ask the admin.
  function stopTarget() {
    return status && status.admin === false ? "admin_required" : "consent";
  }

  function showConsent() {
    view("consent", PUBLIC_IPFS_TEXT.consent, ["open_inbox"]);
  }

  // Read-only: Try again lives in Inbox.
  function showStillStopping(current) {
    const reason = textOf(current?.stop_pending).replace(/[.\s]+$/, "") || PUBLIC_IPFS_TEXT.stillStopping;
    view("stopping", `Still stopping: ${reason}. Your Home keeps trying.`);
  }

  function showNotReady() {
    retryWith = () => {
      view("starting", PUBLIC_IPFS_TEXT.starting, [], publicIpfsStoreUnavailableDetail(status?.store));
      return waitFor("ready", "starting");
    };
    view(
      "timeout",
      PUBLIC_IPFS_TEXT.notReady,
      ["retry"],
      publicIpfsStoreUnavailableDetail(status?.store),
    );
  }

  function route(next) {
    status = next;
    retryWith = null;
    switch (publicIpfsGate(next)) {
      case "off":
        view("off", "");
        openCreator(next);
        return Promise.resolve();
      case "ready":
        view("ready", "", [], publicIpfsPortNotice(next));
        openCreator(next);
        return Promise.resolve();
      case "consent":
        // Consent is given in Inbox; this page follows it to "ready".
        showConsent();
        return waitFor("ready", "consent");
      case "admin_required":
        view("admin_required", PUBLIC_IPFS_TEXT.adminRequired);
        return Promise.resolve();
      case "starting":
        view(
          "starting",
          PUBLIC_IPFS_TEXT.starting,
          [],
          publicIpfsStoreUnavailableDetail(next.store),
        );
        return waitFor("ready", "starting");
      default:
        if (textOf(next.stop_pending)) showStillStopping(next);
        else view("stopping", PUBLIC_IPFS_TEXT.stopping);
        return waitFor(stopTarget(), "stopping");
    }
  }

  // Waits from `current` towards `target`. A status that names any other
  // screen (consent withdrawn while starting, another admin's Stop) leaves the
  // wait and shows that screen instead.
  async function waitFor(target, current) {
    stopWaiting();
    const mine = generation;
    const abort = new AbortController();
    controller = abort;
    let reroute = null;
    let result;
    try {
      result = await waitForPublicIpfsGate(readStatus, target, {
        ...wait,
        signal: abort.signal,
        onStatus: (next, gate) => {
          if (mine !== generation) return;
          status = next;
          if (gate !== target && gate !== current) {
            reroute = next;
            abort.abort();
          } else if (current === "stopping" && textOf(next.stop_pending)) {
            showStillStopping(next);
          } else if (current === "starting") {
            const detail = publicIpfsStoreUnavailableDetail(next.store);
            if (detail) view("starting", PUBLIC_IPFS_TEXT.starting, [], detail);
          }
        },
      });
    } catch {
      if (mine !== generation || !reroute) return undefined;
      controller = null;
      return route(reroute);
    }
    if (mine !== generation) return undefined;
    controller = null;
    if (result.gate !== "timeout") return route(result.status);
    if (current === "stopping") {
      showStillStopping(status);
    } else if (current === "consent") {
      showConsent();
    } else {
      showNotReady();
    }
    return undefined;
  }

  return {
    async start() {
      if (!offered) {
        offered = true;
        try {
          Promise.resolve(offerUnfinished()).catch(() => {});
        } catch {
          // Never fatal: a page that cannot list unfinished mints still opens.
        }
      }
      stopWaiting();
      const mine = generation;
      let next;
      try {
        next = await readStatus();
      } catch {
        if (mine === generation) showNotReady();
        return undefined;
      }
      if (mine !== generation) return undefined;
      return route(next);
    },

    retry() {
      if (!retryWith) return Promise.resolve();
      return retryWith();
    },

    openInbox() {
      openInbox();
    },

    cancel() {
      stopWaiting();
    },
  };
}

// ---------------------------------------------------------------------------
// DOM flow — skipped under `node --test` (no `document`/`window` there).
// ---------------------------------------------------------------------------

/**
 * Lets Home renew this frame's launch authority before it expires (#532).
 * Home serves its navigation client at an absolute path, so it is loaded in
 * the browser only, and this module stays importable under `node --test`.
 */
function connectHomeNavigation(options) {
  return import("/apps/home/home-navigation-client.js")
    .then(({ createHomeNavigationClient }) => createHomeNavigationClient(options))
    .catch((error) => {
      console.warn("Home cannot renew this window's access", error);
      return null;
    });
}

function bootCreatorApp() {
  const query = new URLSearchParams(window.location.search);
  let homeToken = new URLSearchParams(window.location.hash.replace(/^#/, "")).get("home_token") || "";
  const homeParentOrigin = query.get("home_origin") || "";
  // Every request below reads the current token, which Home renews.
  connectHomeNavigation({ homeToken, homeOrigin: homeParentOrigin, target: "creator",
    onHomeToken(token) {
      homeToken = token;
    },
  });

  const els = {
    lockedShell: document.querySelector("#locked-shell"),
    shell: document.querySelector("#creator-shell"),
    walletContextPill: document.querySelector("#wallet-context-pill"),
    currencyBalanceHint: document.querySelector("#currency-balance-hint"),
    studioStepper: document.querySelector("#studio-stepper"),
    btnToStep2: document.querySelector("#btn-to-step-2"),
    btnBackTo1: document.querySelector("#btn-back-to-1"),
    btnToStep3: document.querySelector("#btn-to-step-3"),
    btnBackTo2: document.querySelector("#btn-back-to-2"),
    reviewTerms: document.querySelector("#review-terms"),
    proceedsPreview: document.querySelector("#proceeds-preview"),
    proceedsNetText: document.querySelector("#proceeds-net-text"),
    proceedsDetail: document.querySelector("#proceeds-detail"),
    reviewTitle: document.querySelector("#review-title"),
    reviewChannel: document.querySelector("#review-channel"),
    reviewTermsValue: document.querySelector("#review-terms-value"),
    reviewAccessValue: document.querySelector("#review-access-value"),
    reviewProceedsValue: document.querySelector("#review-proceeds-value"),
    reviewPreviewValue: document.querySelector("#review-preview-value"),
    reviewVisibilityValue: document.querySelector("#review-visibility-value"),
    reviewNetworkValue: document.querySelector("#review-network-value"),
    reviewChannelAddress: document.querySelector("#review-channel-address"),
    reviewPoolValue: document.querySelector("#review-pool-value"),
    reviewShareFormat: document.querySelector("#review-share-format"),
    publishProgressPanel: document.querySelector("#publish-progress-panel"),
    receiptChannelAddress: document.querySelector("#receipt-channel-address"),
    receiptSummaryGrid: document.querySelector("#receipt-summary-grid"),
    previewPanel: document.querySelector("#preview-panel"),
    titleCharCount: document.querySelector("#title-char-count"),
    descCharCount: document.querySelector("#desc-char-count"),
    btnCreateChannel: document.querySelector("#btn-create-channel"),
    channelCreateConfig: document.querySelector("#channel-create-config"),
    btnCancelChannel: document.querySelector("#btn-cancel-channel"),
    newChannelName: document.querySelector("#new-channel-name"),
    newChannelUri: document.querySelector("#new-channel-uri"),
    channelCreateStatus: document.querySelector("#channel-create-status"),
    btnDeployChannel: document.querySelector("#btn-deploy-channel"),

    recoveryBundleNudge: document.querySelector("#recovery-bundle-nudge"),
    recoveryBundleNudgeHeading: document.querySelector("#recovery-bundle-nudge-heading"),
    recoveryBundleNudgeText: document.querySelector("#recovery-bundle-nudge-text"),
    recoveryBundleOpenSystem: document.querySelector("#recovery-bundle-open-system"),
    recoveryBundleOpenSystemAfterMint: document.querySelector("#recovery-bundle-open-system-after-mint"),
    recoveryBundleDismiss: document.querySelector("#recovery-bundle-dismiss"),

    drop: document.querySelector("#drop"),
    dropTitle: document.querySelector("#drop-title"),
    dropMetaText: document.querySelector("#drop-meta-text"),
    dropBadge: document.querySelector("#drop-badge"),
    fileActions: document.querySelector("#file-actions"),
    fileReplaceButton: document.querySelector("#file-replace-button"),
    fileRemoveButton: document.querySelector("#file-remove-button"),
    fileInput: document.querySelector("#file-input"),

    title: document.querySelector("#title"),
    desc: document.querySelector("#desc"),

    thumbDrop: document.querySelector("#thumb-drop"),
    thumbInput: document.querySelector("#thumb-input"),
    thumbPreviewWrap: document.querySelector("#thumb-preview-wrap"),
    thumbPreviewImg: document.querySelector("#thumb-preview-img"),
    thumbRemove: document.querySelector("#thumb-remove"),

    methodGrid: document.querySelector("#method-grid"),
    methodHint: document.querySelector("#method-hint"),
    priceRow: document.querySelector("#price-row"),
    priceInput: document.querySelector("#price-input"),
    currency: document.querySelector("#currency"),
    poolRow: document.querySelector("#pool-row"),
    poolSelect: document.querySelector("#pool-select"),
    poolReadiness: document.querySelector("#pool-readiness"),
    poolConnectButton: document.querySelector("#pool-connect-button"),
    poolRefresh: document.querySelector("#pool-refresh"),
    poolRefreshHint: document.querySelector("#pool-refresh-hint"),
    poolRefreshButton: document.querySelector("#pool-refresh-button"),
    saveDraftButton: document.querySelector("#save-draft-button"),
    draftStatus: document.querySelector("#draft-status"),

    copiesInput: document.querySelector("#copies-input"),
    category: document.querySelector("#category"),

    channel: document.querySelector("#channel"),
    channelManual: document.querySelector("#channel-manual"),
    channelManualInput: document.querySelector("#channel-manual-input"),
    channelHint: document.querySelector("#channel-hint"),
    channelApprove: document.querySelector("#channel-approve"),
    resellField: document.querySelector("#resell-field"),
    resellerCut: document.querySelector("#reseller-cut"),
    resellerCutHint: document.querySelector("#reseller-cut-hint"),

    royaltyField: document.querySelector("#royalty-field"),
    royaltyRows: document.querySelector("#royalty-rows"),
    royaltyAdd: document.querySelector("#royalty-add"),
    royaltyTotal: document.querySelector("#royalty-total"),

    aiLicensing: document.querySelector("#ai-licensing"),
    adultFlag: document.querySelector("#adult-flag"),
    legalAttest: document.querySelector("#legal-attest"),

    submitButton: document.querySelector("#submit-button"),
    progressSteps: document.querySelector("#progress-steps"),
    failureDetails: document.querySelector("#failure-details"),
    failureDetailsList: document.querySelector("#failure-details-list"),
    recoveryActions: document.querySelector("#recovery-actions"),
    statusText: document.querySelector("#status-text"),

    successPanel: document.querySelector("#success-panel"),
    successTitle: document.querySelector("#success-title"),
    successDetail: document.querySelector("#success-detail"),
    custodyStatus: document.querySelector("#custody-delivery-status"),
    checkCustody: document.querySelector("#check-custody-delivery"),
    mintIdText: document.querySelector("#mint-id-text"),
    listingUriText: document.querySelector("#listing-uri-text"),
    copyListingLinkButton: document.querySelector("#copy-listing-link-button"),
    openViewerButton: document.querySelector("#open-viewer-button"),
    openLibraryButton: document.querySelector("#open-library-button"),
    openWalletButton: document.querySelector("#open-wallet-button"),
    openMarketplaceButton: document.querySelector("#open-marketplace-button"),
    resetButton: document.querySelector("#reset-button"),

    unfinishedDialog: document.querySelector("#unfinished-dialog"),
    unfinishedBody: document.querySelector("#unfinished-body"),
    unfinishedClose: document.querySelector("#unfinished-close"),

    publicIpfsGate: document.querySelector("#public-ipfs-gate"),
    publicIpfsGateText: document.querySelector("#public-ipfs-gate-text"),
    publicIpfsGateDetail: document.querySelector("#public-ipfs-gate-detail"),
    publicIpfsGateTech: document.querySelector("#public-ipfs-gate-tech"),
    publicIpfsGateTechText: document.querySelector("#public-ipfs-gate-tech-text"),
    publicIpfsGateActions: document.querySelector("#public-ipfs-gate-actions"),
    publicMetadataStage: document.querySelector('[data-stage="public_metadata"]'),
  };

  let selectedFile = null;
  // What the host says this creator may publish into, and price in. Both start
  // empty and the form stays usable while they are: the channel can be typed,
  // and the price scale comes from whichever token is chosen.
  let offeredChannels = [];
  let offeredPayTokens = [];
  let offeredPools = [];
  let walletNetwork = null;
  let walletBalances = [];
  let restoringDraftChannel = false;
  let publicMetadataGateState = "checking";
  let poolsReady = false;
  let poolStartupState = "inactive";
  let poolRefreshFailed = false;
  let poolConnectPolls = 0;
  let poolRetryTimer = null;
  let confirmedPoolMessage = "";
  let customThumbnail = null;
  let coverAutoGenerated = false;
  let autoCoverSeq = 0;
  let coverLoadSeq = 0;
  let coverPreparePromise = null;
  // All three are connected. The method travels with the listing terms and
  // decides the channel's `opType`: free creates no operative at all, buy once
  // creates one, and buy and resell creates one that also carries a resale cut.
  let accessMethod = "buy_once";
  let submitting = false;
  // Covers wallet approval, chain settlement, and in-flight publish work.
  let finalityPending = false;
  let recoveryConfigured = false;
  let recoveryStatusRequest = 0;
  const firstMintRecoveryText = els.recoveryBundleNudgeText?.textContent || "";
  let creatorKitCoverage = null;
  let listed = false;
  let activeStep = "step-choose";
  let channelCreating = false;
  let recoveryBundleNudgeDismissed = false;
  let lastListingShareLink = "";
  let lastViewer = null;
  let homeChromeReady = false;
  let activeStageName = "";
  // The object this run is protecting, so a recovery action targets the same
  // one the failure was about.
  let lastTargetUri = "";
  let lastPublishedObjectUri = "";
  let libraryHandoffRevision = "";
  let libraryHandoffActive = false;
  // A file already in the Library whose unfinished mint the creator chose to
  // continue: protecting it skips the upload, since its bytes are the ones
  // the mint was started from.
  let resumeTarget = null;
  // Asks for the last run again ("Check again"), whichever kind it was.
  let retryLast = null;
  let termsEditedAfterFailure = false;
  let restoringPreview = false;
  let feeReplacement = null;
  // Settles once the host has said which tokens a price may be in, which is
  // what a recorded price is read back in.
  let channelsReady = Promise.resolve();
  let drafts;
  const clip = createClipControls(document, () => {
    if (!restoringPreview) invalidateRetryAfterEdit();
    refreshSubmitEnabled();
  });
  // The public metadata consent gate; set by boot once there is a token.
  let publicIpfs = null;

  boot();

  function boot() {
    if (!homeToken) {
      els.lockedShell.classList.remove("hidden");
      return;
    }
    els.shell.classList.remove("hidden");
    drafts = createDrafts({
      token: () => homeToken,
      capture: captureDraft,
      restore: restoreDraft,
      refresh: refreshSubmitEnabled,
      onSave: () => invalidateRetryAfterEdit(),
    });
    bindEvents();
    syncMethodUI();
    seedDefaultRoyaltyRows();
    announceHomeChrome();
    // The gate decides whether a new file can be listed. It offers the
    // unfinished mints on every path, ready or not, so Resume and Check again
    // stay available while the Home is starting, stopping or waiting for
    // consent.
    publicIpfs = createPublicIpfsGateFlow({
      readStatus: readPublicIpfsStatus,
      show: showPublicIpfsGate,
      openCreator: () => refreshSubmitEnabled(),
      openInbox: openInboxFromHome,
      offerUnfinished: () =>
        offerUnfinished().catch(() => {
          // Never fatal: a page that cannot list unfinished mints still protects.
        }),
    });
    void publicIpfs.start();
    applyLibraryHandoff(libraryHandoffFromSearchParams(query));
    void refreshRecoveryConfigured();
    window.addEventListener("focus", () => void refreshRecoveryConfigured());
    window.addEventListener("message", handleCreatorShellNavigate);
  }

  async function refreshRecoveryConfigured() {
    const request = ++recoveryStatusRequest;
    try {
      const response = await fetch(CREATOR_RECOVERY_API, {
        headers: { accept: "application/json", "x-elastos-home-token": homeToken },
      });
      const body = await response.json().catch(() => ({}));
      if (request !== recoveryStatusRequest) return;
      recoveryConfigured = response.ok && body.recovery_configured === true;
      creatorKitCoverage = response.ok && body.creator_kit_coverage && typeof body.creator_kit_coverage === "object"
        ? body.creator_kit_coverage
        : null;
    } catch {
      if (request !== recoveryStatusRequest) return;
      recoveryConfigured = false;
      creatorKitCoverage = null;
    }
    refreshRecoveryBundleNudge();
  }

  function requestHomePasskeyStepUp(operation, request) {
    return new Promise((resolve, reject) => {
      if (!homeToken || !homeParentOrigin || !window.top || window.top === window) {
        reject(new Error("Open Creator from Home to confirm this action."));
        return;
      }
      const requestId = window.crypto?.randomUUID?.()
        || `passkey-${Date.now()}-${Math.random().toString(16).slice(2)}`;
      const finish = (error, token) => {
        window.removeEventListener("message", receive);
        window.clearTimeout(timer);
        if (error) reject(error);
        else resolve(token);
      };
      const receive = (event) => {
        if (event.origin !== homeParentOrigin || event.source !== window.top) return;
        const result = event.data;
        if (
          result?.type !== "elastos.home.passkey-step-up.result/v1" ||
          result.requestId !== requestId
        ) return;
        const stepUpToken = typeof result.stepUpToken === "string" ? result.stepUpToken.trim() : "";
        const expectedKeys = stepUpToken
          ? ["requestId", "stepUpToken", "type"]
          : ["error", "requestId", "type"];
        const actualKeys = result && typeof result === "object" && !Array.isArray(result)
          ? Object.keys(result).sort()
          : [];
        if (
          actualKeys.length !== expectedKeys.length ||
          !actualKeys.every((key, index) => key === expectedKeys[index])
        ) {
          finish(new Error("Passkey confirmation returned an invalid result."));
          return;
        }
        finish(
          stepUpToken ? null : new Error(result.error || "Passkey confirmation was refused."),
          stepUpToken,
        );
      };
      window.addEventListener("message", receive);
      const timer = window.setTimeout(
        () => finish(new Error("Passkey confirmation timed out.")),
        120000,
      );
      window.top.postMessage({
        type: "elastos.home.passkey-step-up.request/v1",
        homeToken,
        operation,
        request,
        requestId,
      }, homeParentOrigin);
    });
  }

  async function connectDefaultHostingPool() {
    if (submitting || els.poolConnectButton?.disabled) return;
    const request = defaultPoolConnectIntent();
    els.poolConnectButton.disabled = true;
    if (poolRetryTimer !== null) {
      window.clearTimeout(poolRetryTimer);
      poolRetryTimer = null;
    }
    setStatus("Confirming hosting pool with your passkey...");
    try {
      const stepUpToken = await requestHomePasskeyStepUp(DEFAULT_POOL_CONNECT_OPERATION, request);
      const response = await fetch(DEFAULT_POOL_CONNECT_API, {
        method: "POST",
        headers: {
          accept: "application/json",
          "content-type": "application/json",
          "x-elastos-home-token": homeToken,
        },
        body: JSON.stringify({ ...request, step_up_token: stepUpToken }),
      });
      const body = await response.json().catch(() => ({}));
      if (!response.ok || body.configured !== true) {
        throw new Error(body.detail || body.error || "The hosting pool could not be connected.");
      }
      confirmedPoolMessage = "pending";
      els.poolReadiness.classList.add("hidden");
      els.poolRefresh.classList.remove("hidden");
      await refreshConnectedPool();
    } catch (error) {
      setStatus(String(error?.message || "The hosting pool could not be connected."), "err");
    } finally {
      if (els.poolConnectButton) els.poolConnectButton.disabled = false;
      refreshSubmitEnabled();
    }
  }

  async function refreshConnectedPool() {
    if (els.poolRefreshButton.disabled) return;
    if (poolRetryTimer !== null) {
      window.clearTimeout(poolRetryTimer);
      poolRetryTimer = null;
    }
    els.poolRefreshButton.disabled = true;
    setStatus("Refreshing hosting pools...");
    try {
      await loadChannels();
      if (offeredPools.length > 0) {
        setStatus("");
      } else if (poolStartupState === "connecting") {
        setStatus("Still connecting to the hosting network. Try refreshing again in a moment.");
      } else {
        setStatus("No hosting pool is connected yet. Try Refresh hosting pools or Connect hosting pool.");
      }
    } catch {
      poolStartupState = "failed";
      poolRefreshFailed = true;
      poolsReady = true;
      syncPoolRecoveryUi();
      renderChannels("Channel list unavailable. Type the address instead.", "Unavailable");
      setStatus("Could not refresh hosting pools. Try Refresh hosting pools or Connect hosting pool.", "err");
      refreshSubmitEnabled();
    } finally {
      els.poolRefreshButton.disabled = false;
    }
  }

  function handleCreatorShellNavigate(event) {
    if (event.origin !== "null" || event.source !== window.parent) return;
    if (drafts.busy || finalityPending) return;
    const data = event.data;
    if (data?.type !== "elastos.creator.navigate/v1") return;
    const keys = data && typeof data === "object" ? Object.keys(data).sort() : [];
    if (data.homeToken !== homeToken || keys.join(",") !== "homeToken,query,type") return;
    const entry = libraryHandoffFromQueryObject(data.query);
    if (entry) applyLibraryHandoff(entry);
  }

  function refreshRecoveryBundleNudge() {
    if (!els.recoveryBundleNudge) {
      return;
    }
    const coverageNotice = creatorRecoveryCoverageNotice(creatorKitCoverage);
    els.recoveryBundleNudgeHeading.textContent = coverageNotice?.eyebrow || "Before your first mint";
    els.recoveryBundleNudgeText.textContent = coverageNotice?.text || firstMintRecoveryText;
    const show =
      !recoveryBundleNudgeDismissed &&
      recoveryBundleNudgeVisible(safeLocalStorage(window), {
        listed,
        recoveryConfigured,
        creatorKitCoverage,
      });
    els.recoveryBundleNudge.classList.toggle("hidden", !show);
  }

  async function openRecoverySettingsFromHome() {
    const refusal = creatorSystemSecurityOpenMessage(homeParentOrigin, window.top === window);
    if (refusal) {
      setStatus(refusal, "err");
      return;
    }
    setStatus("Opening Recovery settings...", "ok");
    const opened = await awaitHomeOpenTargetAck({
      homeParentOrigin,
      homeToken,
      target: "system",
      query: { settings: "security" },
      topWindow: window.top,
      selfWindow: window,
    });
    if (!opened) {
      setStatus("Could not open Recovery settings. Open System from Home.", "err");
      return;
    }
    setStatus("Recovery settings are open in System.", "ok");
  }

  function applyLibraryHandoff(entry) {
    if (!entry) {
      return;
    }
    const plan = libraryHandoffApplyPlan({ submitting, listed });
    if (plan.action === "refuse") {
      setStatus(plan.message, "err");
      return;
    }
    if (plan.action === "reset") {
      resetForAnotherFile();
    }
    finalityPending = false;
    libraryHandoffRevision = String(entry.revision || "").trim();
    prepareEnterTerms({ uri: entry.uri, name: entry.name, revision: entry.revision });
    libraryHandoffActive = true;
    refreshSubmitEnabled();
    setStatus("Opened from Library. Enter listing terms, then choose Protect and list.");
  }

  // -- Public metadata on IPFS ------------------------------------------

  async function readPublicIpfsStatus() {
    const response = await fetch(PUBLIC_IPFS_API, {
      headers: { accept: "application/json", "x-elastos-home-token": homeToken },
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(publicIpfsRefusal(body, response.status));
    }
    return body;
  }

  function publicIpfsRefusal(body, status) {
    return (
      readText(body?.detail)
      || readText(body?.message)
      || readText(body?.error)
      || `Public metadata sharing did not answer (${status}).`
    );
  }

  // Ready and off show the Creator; every other gate shows its screen in
  // place of the new-file form. Progress, status and recovery stay visible,
  // so a resumed mint is still followed while gated. With the gate off the
  // Creator is develop's: no metadata stage either.
  function showPublicIpfsGate(view) {
    publicMetadataGateState = view.gate || "";
    const mode = publicIpfsGateUiMode(view.gate);
    const open = mode === "open";
    const warming = mode === "warming";
    const isError = mode === "error";
    els.shell.classList.toggle("gated", !open && !warming);
    els.publicIpfsGate.classList.toggle("hidden", open);
    els.publicIpfsGate.classList.toggle("is-warming", warming);
    els.publicIpfsGate.classList.toggle("is-error", isError);
    els.publicMetadataStage.hidden = view.gate === "off";
    refreshSubmitEnabled();
    if (open) {
      if (els.publicIpfsGateTech) {
        els.publicIpfsGateTech.classList.add("hidden");
        els.publicIpfsGateTech.open = false;
      }
      return;
    }

    els.publicIpfsGateText.textContent = warming
      ? `${view.text || PUBLIC_IPFS_TEXT.starting} You can prepare your release now.`
      : (view.text || "");
    const rawDetail = String(view.detail || "").trim();
    const isPlainDetail = Object.values(PUBLIC_IPFS_STORE_UNAVAILABLE_TEXT).includes(rawDetail);
    const visibleDetail = isPlainDetail ? rawDetail : "";
    const techDetail = !isPlainDetail && rawDetail ? rawDetail : "";
    els.publicIpfsGateDetail.textContent = visibleDetail;
    els.publicIpfsGateDetail.classList.toggle("hidden", !visibleDetail);
    els.publicIpfsGateDetail.classList.toggle("err", Boolean(visibleDetail && isError));
    if (els.publicIpfsGateTech && els.publicIpfsGateTechText) {
      els.publicIpfsGateTechText.textContent = techDetail;
      els.publicIpfsGateTech.classList.toggle("hidden", !techDetail);
      if (!techDetail) els.publicIpfsGateTech.open = false;
    }
    els.publicIpfsGateActions.replaceChildren(...(view.actions || []).map(publicIpfsGateButton));
  }

  function publicIpfsGateButton(action) {
    const [label, className, run] = {
      open_inbox: ["Open Inbox", "btn btn-primary", () => publicIpfs.openInbox()],
      retry: ["Retry", "btn", () => publicIpfs.retry()],
    }[action];
    const button = document.createElement("button");
    button.type = "button";
    button.className = className;
    button.textContent = label;
    button.addEventListener("click", () => {
      void Promise.resolve(run()).catch(() => {});
    });
    return button;
  }

  // Consent and Stop live in Inbox: Home opens it for the Creator.
  function openInboxFromHome() {
    if (!homeParentOrigin || window.top === window) return;
    window.top.postMessage({
      type: "home:open-target",
      target: "inbox",
      query: { notification_id: "public-metadata" },
      homeToken,
    }, homeParentOrigin);
  }

  function readText(value) {
    return typeof value === "string" ? value.trim() : "";
  }

  // On open: offer back any mint in the Creator folder that stopped part way
  // and can still be recovered. The server drops the ones that cannot on the
  // way, so a new mint of those files simply proceeds.
  async function offerUnfinished() {
    const roots = await providerApi("roots", {});
    const folders = await collectUnfinishedProtectionFolderUris(
      roots.roots || [],
      (uri) => providerApi("list", { uri }).catch(() => null),
    );
    const answers = await Promise.all(
      folders.map((uri) => providerApi("unfinished_protections", { uri }).catch(() => null)),
    );
    const answer = mergeUnfinishedProtectionAnswers(answers.filter(Boolean));
    await channelsReady;
    const model = unfinishedDialogModel(answer, offeredPayTokens);
    if (!model || !els.unfinishedDialog) return;
    els.unfinishedBody.replaceChildren(
      renderUnfinishedDialog(document, model, {
        onResume: (entry) => {
          closeUnfinished();
          if (entry.resume === "recorded_terms") {
            void resumeRecorded(entry);
          } else {
            prepareEnterTerms(entry);
          }
        },
        onStartOver: (entry) => {
          closeUnfinished();
          void startOverUnfinished(entry);
        },
      }),
    );
    if (typeof els.unfinishedDialog.showModal === "function") {
      els.unfinishedDialog.showModal();
    } else {
      els.unfinishedDialog.setAttribute("open", "");
    }
  }

  function closeUnfinished() {
    if (!els.unfinishedDialog) return;
    if (typeof els.unfinishedDialog.close === "function") {
      els.unfinishedDialog.close();
    } else {
      els.unfinishedDialog.removeAttribute("open");
    }
  }

  // Start over: the host sets the attempt aside (archived, never deleted)
  // and the file is ready for a new mint, with whatever terms were recorded
  // filled in for the creator to review.
  async function startOverUnfinished(entry) {
    if (submitting) return;
    try {
      await discardProtectionAndRetry(entry.uri, providerApi, async () => {});
    } catch (error) {
      setStatus(String(error?.message || "The earlier attempt could not be set aside."), "err");
      return;
    }
    showResumeTarget(entry, "Already in your Library · enter its terms, then choose Protect and list");
    prefillTerms(entry.terms);
    setStatus("The earlier attempt was set aside. Review the terms, then choose Protect and list.");
    refreshSubmitEnabled();
  }

  // Fill the form from recorded terms. Royalty rows are left as they are: the
  // recorded split is the creator's 950 units, which the rows do not show
  // one-to-one.
  function prefillTerms(terms) {
    const form = formTermsFrom(terms, offeredPayTokens);
    if (!form) return;
    accessMethod = form.accessMethod;
    syncMethodUI();
    if (form.copies) els.copiesInput.value = form.copies;
    if (form.price) els.priceInput.value = form.price;
    if (form.currency) els.currency.value = form.currency;
    if (form.resellerCutPercent) els.resellerCut.value = form.resellerCutPercent;
    if (form.channel) {
      const offered = offeredChannels.find(
        (channel) => String(channel.address || "").toLowerCase() === form.channel,
      );
      els.channel.value = offered ? offered.address : MANUAL_CHANNEL_VALUE;
      if (!offered) els.channelManualInput.value = form.channel;
      els.channelManual.classList.toggle("hidden", Boolean(offered));
    }
  }

  // Show which file a continued mint is about, in the same place a picked
  // file shows.

  function invalidateRetryAfterEdit() {
    if (submitting || finalityPending) return;
    if (retryLast) {
      retryLast = null;
      termsEditedAfterFailure = true;
      clearFailureDetails();
      setStatus("");
    }
  }

  function previewSelection() {
    return clip.seconds();
  }
  function restorePreviewSelection(seconds, localFile = selectedFile) {
    const source = selectedFile || resumeTarget;
    restoringPreview = true;
    try {
      clip.restore(source && !fileTypeRefusal(source.name) ? resolveMime(source) : "", localFile, seconds);
    } finally {
      restoringPreview = false;
    }
  }

  function showResumeTarget(entry, meta) {
    drafts.detach();
    if (feeReplacement?.uri !== entry.uri) showFeeReplacement();
    selectedFile = null;
    libraryHandoffActive = false;
    resumeTarget = {
      uri: entry.uri,
      name: entry.name,
      revision: String(entry.revision || "").trim(),
    };
    lastTargetUri = entry.uri;
    listed = false;
    retryLast = null;
    termsEditedAfterFailure = false;
    restorePreviewSelection(0);
    clearFailureDetails();
    const mime = resolveMime(resumeTarget);
    els.dropTitle.textContent = entry.name;
    els.dropMetaText.textContent = `${meta} · ${viewerHint(mime)}`;
    els.dropBadge.textContent = "";
    els.dropBadge.classList.add("hidden");
    resetStages();
    els.successPanel.classList.add("hidden");
  }

  function showPublishProgressPanel({ open = true } = {}) {
    if (!els.publishProgressPanel) return;
    els.publishProgressPanel.classList.remove("hidden");
    els.publishProgressPanel.open = Boolean(open);
  }

  function hidePublishProgressPanel() {
    if (!els.publishProgressPanel) return;
    els.publishProgressPanel.classList.add("hidden");
    els.publishProgressPanel.open = false;
  }

  // Resume: re-run the recorded mint at its recorded terms. Nothing is typed
  // and nothing is uploaded; the server continues from where it stopped.
  async function resumeRecorded(entry) {
    if (submitting) return;
    showResumeTarget(entry, "Already in your Library · resuming at its recorded terms");
    retryLast = () => resumeRecorded(entry);
    showPublishProgressPanel({ open: true });
    setStage("analyze", "done");
    setActiveStep("step-publish");
    try {
      await publishWithProgress(entry.uri, { resume: true });
    } catch (error) {
      if (error?.pending) showPending(error.pending, error);
      else showFailure(error);
    }
  }

  // An attempt that stopped before its terms were recorded continues once the
  // creator enters them: the file is already in the Library and its escrow is
  // kept, so Protect and list picks it up without another upload.
  function prepareEnterTerms(entry) {
    if (submitting) return;
    showResumeTarget(entry, "Already in your Library · enter its terms, then choose Protect and list");
    setStatus("");
    refreshSubmitEnabled();
  }

  function announceHomeChrome() {
    if (homeChromeReady || !homeParentOrigin || window.top === window) {
      return;
    }
    window.top.postMessage({ type: "home:app-ready", homeToken }, homeParentOrigin);
    homeChromeReady = true;
  }

  function bindEvents() {
    els.drop.addEventListener("click", () => els.fileInput.click());
    els.drop.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        els.fileInput.click();
      }
    });
    els.drop.addEventListener("dragenter", (event) => {
      event.preventDefault();
      els.drop.classList.add("over");
    });
    els.drop.addEventListener("dragover", (event) => event.preventDefault());
    els.drop.addEventListener("dragleave", () => els.drop.classList.remove("over"));
    els.drop.addEventListener("drop", (event) => {
      event.preventDefault();
      els.drop.classList.remove("over");
      const file = event.dataTransfer?.files?.[0];
      if (file) onFile(file);
    });
    els.fileInput.addEventListener("change", () => {
      const file = els.fileInput.files?.[0];
      if (file) onFile(file);
    });
    els.fileReplaceButton?.addEventListener("click", () => {
      if (submitting || finalityPending || drafts.busy) return;
      els.fileInput.click();
    });
    els.fileRemoveButton?.addEventListener("click", () => {
      if (submitting || finalityPending || drafts.busy) return;
      clearSelectedFile();
    });

    els.thumbDrop.addEventListener("click", () => els.thumbInput.click());
    els.thumbDrop.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        els.thumbInput.click();
      }
    });
    els.thumbDrop.addEventListener("dragenter", (event) => {
      event.preventDefault();
      els.thumbDrop.classList.add("over");
    });
    els.thumbDrop.addEventListener("dragover", (event) => event.preventDefault());
    els.thumbDrop.addEventListener("dragleave", () => els.thumbDrop.classList.remove("over"));
    els.thumbDrop.addEventListener("drop", (event) => {
      event.preventDefault();
      els.thumbDrop.classList.remove("over");
      const file = event.dataTransfer?.files?.[0];
      if (file) {
        invalidateRetryAfterEdit();
        void setCustomThumbnail(file);
      }
    });
    els.thumbInput.addEventListener("change", () => {
      invalidateRetryAfterEdit();
      void setCustomThumbnail(els.thumbInput.files?.[0]);
    });
    els.thumbRemove.addEventListener("click", () => {
      invalidateRetryAfterEdit();
      clearCustomThumbnail();
    });

    els.methodGrid.querySelectorAll(".method").forEach((card) => {
      const pick = () => {
        invalidateRetryAfterEdit();
        accessMethod = card.dataset.method;
        syncMethodUI();
      };
      card.addEventListener("click", pick);
      card.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          pick();
        }
      });
    });

    els.royaltyAdd.addEventListener("click", () => {
      invalidateRetryAfterEdit();
      addRoyaltyRow("", "");
    });
    els.royaltyRows?.addEventListener("input", invalidateRetryAfterEdit);
    els.royaltyRows?.addEventListener("click", (event) => {
      if (event.target?.closest?.(".ry-del")) invalidateRetryAfterEdit();
    });
    els.poolConnectButton?.addEventListener("click", () => {
      void connectDefaultHostingPool();
    });
    els.poolRefreshButton.addEventListener("click", () => {
      void refreshConnectedPool();
    });

    els.title?.addEventListener("input", () => { invalidateRetryAfterEdit(); refreshSubmitEnabled(); });
    els.desc?.addEventListener("input", () => { invalidateRetryAfterEdit(); refreshSubmitEnabled(); });
    els.category?.addEventListener("change", () => { invalidateRetryAfterEdit(); refreshSubmitEnabled(); });
    els.adultFlag?.addEventListener("change", () => { invalidateRetryAfterEdit(); refreshSubmitEnabled(); });
    els.aiLicensing?.addEventListener("change", () => { invalidateRetryAfterEdit(); refreshSubmitEnabled(); });
    els.legalAttest?.addEventListener("change", () => { invalidateRetryAfterEdit(); refreshSubmitEnabled(); });
    els.studioStepper?.addEventListener("click", (event) => {
      const btn = event.target?.closest?.("[data-step-target]");
      if (!btn || btn.disabled) return;
      const targetId = btn.dataset.stepTarget;
      if (targetId === "step-done" && !listed) return;
      if ((targetId === "step-describe" || targetId === "step-publish") && !selectedFile && !resumeTarget && !listed) {
        requireSourceFile();
        return;
      }
      if ((targetId === "step-describe" || targetId === "step-publish") && !listed && !validateStepChoose()) {
        return;
      }
      navigateToStep(targetId);
    });
    els.btnToStep2?.addEventListener("click", () => {
      if (!selectedFile && !resumeTarget && !listed) {
        requireSourceFile();
        return;
      }
      if (!listed && !validateStepChoose()) {
        return;
      }
      navigateToStep("step-describe");
    });
    els.btnBackTo1?.addEventListener("click", () => navigateToStep("step-choose"));
    els.btnToStep3?.addEventListener("click", () => {
      if (!selectedFile && !resumeTarget && !listed) {
        requireSourceFile();
        return;
      }
      if (!listed && !validateStepChoose()) {
        return;
      }
      navigateToStep("step-publish");
    });
    els.btnBackTo2?.addEventListener("click", () => navigateToStep("step-describe"));
    els.btnCreateChannel?.addEventListener("click", () => {
      if (!els.channelCreateConfig) return;
      const hidden = els.channelCreateConfig.classList.toggle("hidden");
      if (!hidden) {
        setChannelCreateStatus("", "");
        els.newChannelName?.focus();
      }
    });
    els.btnCancelChannel?.addEventListener("click", () => {
      if (channelCreating) return;
      els.channelCreateConfig?.classList.add("hidden");
      setChannelCreateStatus("", "");
    });
    els.btnDeployChannel?.addEventListener("click", () => {
      void createInlineChannel();
    });
    document.querySelectorAll("[data-copies-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        invalidateRetryAfterEdit();
        els.copiesInput.value = btn.dataset.copiesPreset || "";
        refreshSubmitEnabled();
      });
    });
    els.copiesInput.addEventListener("input", () => { invalidateRetryAfterEdit(); refreshSubmitEnabled(); });
    els.priceInput.addEventListener("input", () => { invalidateRetryAfterEdit(); refreshSubmitEnabled(); });
    els.resellerCut.addEventListener("input", () => { invalidateRetryAfterEdit(); refreshSubmitEnabled(); });
    // A currency change alone can invalidate an already-typed amount (e.g.
    // more fractional digits than USDC's 6 decimals allow), so re-check.
    els.currency.addEventListener("change", () => { invalidateRetryAfterEdit(); refreshSubmitEnabled(); });
    els.poolSelect.addEventListener("change", () => {
      invalidateRetryAfterEdit();
      writeStoredPoolDid(els.poolSelect.value || "");
      refreshSubmitEnabled();
    });
    els.channel.addEventListener("change", () => {
      invalidateRetryAfterEdit();
      els.channelManual.classList.toggle(
        "hidden",
        els.channel.value !== MANUAL_CHANNEL_VALUE,
      );
      refreshSubmitEnabled();
    });
    els.channelManualInput.addEventListener("input", () => { invalidateRetryAfterEdit(); refreshSubmitEnabled(); });
    els.channelApprove.addEventListener("click", () => {
      // Approving is the Inbox's job, not this page's: it is an operator
      // decision about letting this Home talk to an outside service, and it
      // is recorded there with who allowed it. Asking for the list already
      // raised the request, so this says where it is waiting and then becomes
      // the way back -- rather than making a creator reload the page to find
      // out whether it worked.
      if (els.channelApprove.dataset.recheck === "true") {
        loadChannels().catch(() => {
          renderChannels(
            "Channel list unavailable — type the address instead.",
            "Unavailable",
          );
        });
        return;
      }
      offerChannelRecheck();
      openInboxFromHome();
      els.channelHint.textContent =
        "Approve “Creator requests your channel list” in your Inbox, then choose Check again.";
    });
    channelsReady = loadChannels().catch(() => {
      // Never fatal: a directory that cannot be read costs the list, not the
      // ability to publish, and pool recovery controls stay reachable.
      poolStartupState = "failed";
      poolRefreshFailed = true;
      poolsReady = true;
      syncPoolRecoveryUi();
      renderChannels("Channel list unavailable — type the address instead.");
      refreshSubmitEnabled();
    });
    els.unfinishedClose?.addEventListener("click", closeUnfinished);
    els.submitButton.addEventListener("click", () => {
      protectAndList().catch((error) => {
        if (error?.pending) {
          showPending(error.pending, error);
        } else {
          showFailure(error);
        }
      });
    });
    els.recoveryBundleOpenSystem?.addEventListener("click", () => {
      openRecoverySettingsFromHome();
    });
    els.recoveryBundleOpenSystemAfterMint?.addEventListener("click", () => {
      openRecoverySettingsFromHome();
    });
    els.recoveryBundleDismiss?.addEventListener("click", () => {
      recoveryBundleNudgeDismissed = true;
      dismissRecoveryBundleNudge(safeLocalStorage(window), creatorKitCoverage);
      refreshRecoveryBundleNudge();
    });
    els.copyListingLinkButton?.addEventListener("click", () => {
      copyListingLink();
    });
    els.openViewerButton.addEventListener("click", openViewer);
    els.openLibraryButton.addEventListener("click", openLibrary);
    els.openWalletButton?.addEventListener("click", openWallet);
    els.openMarketplaceButton?.addEventListener("click", openMarketplace);
    els.resetButton.addEventListener("click", resetForAnotherFile);
  }

  async function copyListingLink() {
    if (!lastListingShareLink) {
      return;
    }
    const copied = await copyTextToClipboard(lastListingShareLink);
    if (copied) {
      setStatus("Listing link copied.", "ok");
      return;
    }
    if (els.listingUriText) {
      try {
        const range = document.createRange();
        range.selectNodeContents(els.listingUriText);
        const selection = window.getSelection?.();
        selection?.removeAllRanges();
        selection?.addRange(range);
        setStatus("Press Ctrl+C or Cmd+C to copy the selected link.", "ok");
        return;
      } catch {
        // Fall through.
      }
    }
    setStatus("Select and copy the listing link from the success panel.", "err");
  }

  const DEFAULT_DROP_META =
    "Video, audio, images, PDFs and books up to 200 MiB";

  function clearSelectedFile() {
    selectedFile = null;
    resumeTarget = null;
    retryLast = null;
    termsEditedAfterFailure = false;
    libraryHandoffRevision = "";
    libraryHandoffActive = false;
    lastTargetUri = "";
    lastPublishedObjectUri = "";
    finalityPending = false;
    listed = false;
    els.fileInput.value = "";
    els.dropTitle.textContent = "Drop a file here or browse";
    els.dropMetaText.textContent = DEFAULT_DROP_META;
    els.dropBadge.textContent = "";
    els.dropBadge.classList.add("hidden");
    els.drop.classList.remove("over");
    restorePreviewSelection(0);
    if (coverAutoGenerated) clearCustomThumbnail();
    autoCoverSeq += 1;
    clearFailureDetails();
    resetStages();
    hidePublishProgressPanel();
    setStatus("");
    refreshSubmitEnabled();
  }

  function validateStepChoose() {
    if (!selectedChannel()) {
      setActiveStep("step-choose");
      setStatus("Choose or create a channel before continuing.", "err");
      els.channel?.focus();
      return false;
    }
    if (isPaidMethod()) {
      const token = selectedPayToken();
      if (!token) {
        setActiveStep("step-choose");
        setStatus("Choose a payment currency before continuing.", "err");
        els.currency?.focus();
        return false;
      }
      try {
        scaleAmountToBaseUnits(els.priceInput.value, token.decimals, token.symbol);
      } catch (err) {
        setActiveStep("step-choose");
        setStatus(err?.message || "Enter a valid price before continuing.", "err");
        els.priceInput?.focus();
        return false;
      }
      try {
        decimalIntegerToHexQuantity(els.copiesInput.value);
      } catch {
        setActiveStep("step-choose");
        setStatus("Enter a whole number of copies (1 or more) before continuing.", "err");
        els.copiesInput?.focus();
        return false;
      }
    }
    setStatus("");
    return true;
  }

  function requireSourceFile() {
    setActiveStep("step-choose");
    setStatus("Choose a file before continuing.", "err");
    els.drop?.focus();
  }

  function onFile(file) {
    if (!file || submitting) return;
    drafts.detach();
    showFeeReplacement();
    selectedFile = file;
    if (els.legalAttest) els.legalAttest.checked = false;
    resumeTarget = null;
    retryLast = null;
    termsEditedAfterFailure = false;
    restorePreviewSelection(0);
    libraryHandoffRevision = "";
    libraryHandoffActive = false;
    lastTargetUri = "";
    lastPublishedObjectUri = "";
    finalityPending = false;
    clearFailureDetails();
    listed = false;
    const mime = resolveMime(file);
    const refusal = fileTypeRefusal(file.name);
    els.dropTitle.textContent = file.name;
    els.dropMetaText.textContent = `${humanSize(file.size)} · ${mime}${refusal ? "" : " · " + viewerHint(mime)}`;
    els.dropBadge.textContent = "";
    els.dropBadge.classList.add("hidden");
    resetStages();
    setStatus(refusal, refusal ? "err" : "");
    els.successPanel.classList.add("hidden");
    if (coverAutoGenerated) {
      clearCustomThumbnail();
    }
    if (!refusal && mime.startsWith("video/") && (!customThumbnail || coverAutoGenerated)) {
      void extractAutoVideoThumbnail(file);
    } else if (!refusal && mime.startsWith("image/") && (!customThumbnail || coverAutoGenerated)) {
      void extractAutoImageThumbnail(file);
    } else {
      autoCoverSeq += 1;
    }
    refreshSubmitEnabled();
  }

  // The listing a marketplace displays, read from the form.
  //
  // The cover is the only field that is bytes rather than a statement, so it is
  // the only one that has to be read asynchronously; everything else is a
  // value already on the page. Royalties are deliberately absent — see the
  // royalty hint: the rows describe all 1000 units (95 to the creator, 5 to
  // the protocol) while the publish contract takes the creator's 950 alone, so
  // sending them as entered would describe a payout the chain will not make.
  async function collectListing() {
    const listing = {
      title: els.title.value.trim() || "Protected content",
      description: els.desc.value.trim(),
      category: els.category.value.trim(),
      tags: [],
      adult: els.adultFlag.checked,
      licensing: { ai_training: els.aiLicensing.checked },
      legal_attestation: { owns_distribution_rights: els.legalAttest.checked },
    };
    const seconds = previewSelection();
    if (seconds) listing.preview_seconds = seconds;
    if (coverPreparePromise) {
      await coverPreparePromise;
    }
    if (customThumbnail) {
      if (customThumbnail.size > COVER_MAX_PREPARED_BYTES) {
        customThumbnail = await prepareCoverImageFile(customThumbnail, { windowObject: window });
      }
      listing.thumbnail = {
        mime: customThumbnail.type,
        bytes_base64: await fileToBase64(customThumbnail),
      };
    }
    listing.access_method = accessMethod;
    // The price scale is NOT here: it is a mint term and travels in
    // `protection`, beside the price it gives meaning to. It sat here while
    // the channel did, and the host rightly refuses a listing that carries it.
    if (accessMethod === "buy_and_resell") {
      listing.reseller_cut = resellerCutDeciPercent();
    }
    // A free mint creates no operative, so there is no royalty share to split.
    const royalties = isPaidMethod() ? collectRoyaltyUnits() : null;
    if (royalties) {
      listing.royalties = royalties;
    }
    return listing;
  }

  /**
   * The creator's own royalty split, as ERC-1155 ROYALTY_SHARE units.
   *
   * The rows show all 1000 units — 950 the creator's, 50 the protocol's, which
   * the contracts mint themselves — so the protocol row is excluded and what
   * remains must come to the creator's 950. One unit is 0.1%, so a row's
   * percent times ten is its units, and no other conversion happens anywhere.
   *
   * The protocol row is excluded and fixed, and the total is capped at 100%,
   * so whenever the rows do add up the rest come to exactly 950.
   *
   * Returns null, meaning "say nothing and let the chain default apply", when
   * the rows are still the seeded default: "You" is a label rather than an
   * address, and the chain default already pays the creator's whole share to
   * the creator. Only a split naming real addresses is worth sending.
   */
  function collectRoyaltyUnits() {
    const validation = royaltySplitValidation(collectRoyaltyRows());
    if (!validation.ok) {
      throw new Error(validation.message);
    }
    return validation.royalties;
  }

  // Base64 without a data: URL round trip, and in chunks: a single
  // String.fromCharCode over a whole image blows the argument limit.
  async function fileToBase64(file) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    let binary = "";
    for (let offset = 0; offset < bytes.length; offset += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
    }
    return btoa(binary);
  }

  async function verifyDraftSource(source) {
    if (!creatorHandoffUriWithinBounds(source.uri) || fileTypeRefusal(source.name)) {
      throw new Error("Open a supported file from your Library.");
    }
    let result;
    try {
      result = await providerApi("stat", { uri: source.uri });
    } catch {
      throw new DraftSourceError("Creator could not check the Library file. Try again or choose another file.");
    }
    if (!source.revision || result.object?.revision !== source.revision) {
      throw new DraftSourceError("The draft file changed. Choose a new file before publishing.");
    }
  }

  // A partial form is useful even before a channel or price is valid. Only
  // Protect and list collects and validates mint terms.
  async function captureDraft(id) {
    await channelsReady;
    const preview_seconds = previewSelection();
    if (clip.warning()) throw new Error(clip.warning());
    if (customThumbnail && customThumbnail.size > 2 * 1024 * 1024) {
      throw new Error("Choose a cover of 2 MB or less to save this draft.");
    }
    if (selectedFile) {
      const file = selectedFile;
      const { roots } = await providerApi("roots", {});
      const home = roots.find((root) => root.id === "home");
      if (!home) throw new Error("Could not find your Library folder.");
      // The regular publish target may already contain an earlier file of
      // this name. Each new draft gets its own Library object instead.
      const uri = targetUriFor(home.uri, draftFileName(file.name, id));
      const { object } = await uploadObject({ uri, file, mime: resolveMime(file) });
      if (!object?.revision) throw new Error("Check the uploaded copy in Library before saving this draft.");
      // Metadata may have arrived while the file was uploading.
      const warning = clip.warning();
      applyLibraryHandoff({ uri, name: file.name, revision: object.revision });
      restorePreviewSelection(preview_seconds, file);
      if (warning) throw new Error(warning);
    }
    if (!libraryHandoffActive || !resumeTarget) throw new Error("Choose a file to save a draft.");
    await verifyDraftSource(resumeTarget);
    if (clip.warning()) throw new Error(clip.warning());
    if (coverPreparePromise) {
      await coverPreparePromise;
    }
    if (customThumbnail && customThumbnail.size > COVER_MAX_PREPARED_BYTES) {
      customThumbnail = await prepareCoverImageFile(customThumbnail, { windowObject: window });
    }
    return {
      source: { uri: resumeTarget.uri, name: resumeTarget.name, revision: libraryHandoffRevision },
      preview_seconds,
      fields: {
        title: els.title.value, description: els.desc.value, category: els.category.value,
        access_method: accessMethod, copies: els.copiesInput.value, price: els.priceInput.value,
        token: draftToken(selectedPayToken()), channel: els.channel.value,
        manual: els.channel.value === MANUAL_CHANNEL_VALUE ? els.channelManualInput.value : "",
        pool: selectedPoolDid(), reseller_cut: els.resellerCut.value,
        adult: String(els.adultFlag.checked), ai_training: String(els.aiLicensing.checked),
      },
      royalties: collectRoyaltyRows().filter((row) => !row.protocol)
        .map(({ address, royalty }) => ({ address, royalty })),
      thumbnail: customThumbnail && { mime: customThumbnail.type, bytes_base64: await fileToBase64(customThumbnail) },
    };
  }

  async function restoreDraft({ source, fields, royalties, thumbnail, preview_seconds }, { detailsOnly = false } = {}) {
    if (!detailsOnly) await verifyDraftSource(source);
    await channelsReady;
    let unavailable = false;
    restoringDraftChannel = true;
    try {
      await loadChannels();
    } catch {
      unavailable = true;
      poolsReady = false;
      offerChannelRecheck();
    } finally {
      restoringDraftChannel = false;
    }
    const cover = thumbnail && new File([Uint8Array.from(atob(thumbnail.bytes_base64), (ch) => ch.charCodeAt(0))],
      "cover", { type: thumbnail.mime });
    resetForAnotherFile();
    if (!detailsOnly) applyLibraryHandoff(source);
    els.title.value = fields.title;
    els.desc.value = fields.description;
    els.category.value = fields.category;
    els.copiesInput.value = fields.copies;
    els.priceInput.value = fields.price;
    els.resellerCut.value = fields.reseller_cut;
    els.adultFlag.checked = fields.adult === "true";
    els.aiLicensing.checked = fields.ai_training === "true";
    // Consent to distribute is a fresh decision at publish time.
    els.legalAttest.checked = false;
    els.royaltyRows.replaceChildren();
    for (const { address, royalty } of royalties) addRoyaltyRow(address, royalty);
    addRoyaltyRow("Elacity", DEFAULT_PROTOCOL_ROYALTY_PERCENT, true);
    if (cover) {
      await setCustomThumbnail(cover, {
        prepared: cover.type === "image/jpeg" && cover.size <= COVER_MAX_PREPARED_BYTES,
      });
    }
    els.channel.value = fields.channel;
    els.channelManualInput.value = fields.manual;
    els.channelManual.classList.toggle("hidden", els.channel.value !== MANUAL_CHANNEL_VALUE);
    if (fields.token) {
      els.currency.value = offeredPayTokens.find((token) => draftToken(token) === fields.token)?.symbol || "";
    }
    // Two tokens can share a symbol. Never bind a saved price to a different
    // address or number of decimals when the select resolves that symbol.
    const tokenChanged = fields.token && draftToken(selectedPayToken()) !== fields.token;
    if (tokenChanged) els.currency.value = "";
    if (fields.pool) els.poolSelect.value = fields.pool;
    accessMethod = fields.access_method;
    syncMethodUI();
    setStatus("");
    if (!detailsOnly) restorePreviewSelection(preview_seconds);
    if (unavailable) return "Channel list unavailable. Choose Check again under Channel before publishing.";
    if ((fields.channel && !els.channel.value) || (tokenChanged && isPaidMethod())
        || (fields.pool && !selectedPoolDid())) {
      return "Some saved options are unavailable. Check the channel, currency and hosting pool.";
    }
    return "";
  }

  // -- Cover thumbnail ------------------------------------------------------

  function renderPreviewSummary() {
    if (els.reviewPreviewValue) {
      const secs = previewSelection();
      els.reviewPreviewValue.textContent = secs ? `Public ${secs}s clip` : (customThumbnail ? "Cover image only" : "Off");
    }
  }

  async function setCustomThumbnail(file, { auto = false, prepared = false } = {}) {
    if (!file || !file.type?.startsWith("image/")) return;
    if (!auto) autoCoverSeq += 1;
    const seq = ++coverLoadSeq;
    const skipResize = auto || (prepared && file.type === "image/jpeg" && file.size <= COVER_MAX_PREPARED_BYTES);
    const run = (async () => {
      let nextCover = file;
      if (!skipResize) {
        try {
          nextCover = await prepareCoverImageFile(file, { windowObject: window });
        } catch (error) {
          if (seq === coverLoadSeq) {
            els.thumbInput.value = "";
            setStatus(String(error?.message || "Cover image couldn't be prepared. Try a JPG or PNG image."), "err");
          }
          return;
        }
      }
      if (seq !== coverLoadSeq) return;
      if (els.thumbPreviewImg.src) URL.revokeObjectURL(els.thumbPreviewImg.src);
      customThumbnail = nextCover;
      coverAutoGenerated = Boolean(auto);
      els.thumbPreviewImg.src = URL.createObjectURL(nextCover);
      els.thumbPreviewWrap.classList.remove("hidden");
      els.thumbDrop.classList.add("hidden");
      renderPreviewSummary();
    })();
    coverPreparePromise = run;
    try {
      await run;
    } finally {
      if (coverPreparePromise === run) coverPreparePromise = null;
    }
  }

  function clearCustomThumbnail() {
    autoCoverSeq += 1;
    coverLoadSeq += 1;
    coverPreparePromise = null;
    if (els.thumbPreviewImg.src) URL.revokeObjectURL(els.thumbPreviewImg.src);
    els.thumbPreviewImg.removeAttribute("src");
    customThumbnail = null;
    coverAutoGenerated = false;
    els.thumbInput.value = "";
    els.thumbPreviewWrap.classList.add("hidden");
    els.thumbDrop.classList.remove("hidden");
    renderPreviewSummary();
  }

  // Best-effort poster extraction for videos when no manual cover is set.
  async function extractAutoVideoThumbnail(file) {
    const seq = ++autoCoverSeq;
    const thumbFile = await extractVideoPosterFile(file, window);
    if (
      !thumbFile ||
      !shouldApplyAutoVideoThumbnail({
        seq,
        currentSeq: autoCoverSeq,
        hasCustomThumbnail: Boolean(customThumbnail),
        coverAutoGenerated,
      })
    ) {
      return;
    }
    void setCustomThumbnail(thumbFile, { auto: true });
  }

  // Best-effort small JPEG preview for image assets matching PC2 (`200px @ 0.6`).
  async function extractAutoImageThumbnail(file) {
    const seq = ++autoCoverSeq;
    let thumbFile = null;
    try {
      thumbFile = await prepareCoverImageFile(file, {
        maxDim: AUTO_IMAGE_THUMB_MAX_DIMENSION,
        quality: AUTO_IMAGE_THUMB_JPEG_QUALITY,
        maxBytes: 200_000,
        windowObject: window,
      });
    } catch {
      return;
    }
    if (
      !thumbFile ||
      !shouldApplyAutoVideoThumbnail({
        seq,
        currentSeq: autoCoverSeq,
        hasCustomThumbnail: Boolean(customThumbnail),
        coverAutoGenerated,
      })
    ) {
      return;
    }
    void setCustomThumbnail(thumbFile, { auto: true });
  }

  // -- Access method ---------------------------------------------------------

  function isPaidMethod() {
    return accessMethod === "buy_once" || accessMethod === "buy_and_resell";
  }

  function syncMethodUI() {
    if (!isPaidMethod() && !selectedPayToken() && offeredPayTokens.length) {
      els.currency.value = offeredPayTokens[0].symbol;
      els.priceInput.value = "";
    }
    els.methodGrid.querySelectorAll(".method").forEach((card) => {
      const selected = card.dataset.method === accessMethod;
      card.classList.toggle("sel", selected);
      card.setAttribute("aria-pressed", String(selected));
    });
    els.priceRow.classList.toggle("hidden", !isPaidMethod());
    const copiesField = els.copiesInput?.closest?.(".field");
    if (copiesField) copiesField.classList.toggle("hidden", !isPaidMethod());
    const proceedsPreview = document.querySelector?.("#proceeds-preview");
    if (proceedsPreview) proceedsPreview.hidden = !isPaidMethod();
    els.resellField.classList.toggle("hidden", accessMethod !== "buy_and_resell");
    els.royaltyField.classList.toggle("hidden", !isPaidMethod());
    // What each method actually does on chain, since the difference is not
    // cosmetic: a free asset has no operative, so nobody buys it and access
    // comes from the channel instead.
    els.methodHint.textContent = {
      free: "Free mints no sale and no access token — the channel decides who can open it.",
      buy_once: "One sale per copy. Resale is not offered.",
      buy_and_resell: "Sold, then resellable, with the resale royalty below.",
    }[accessMethod] || "";
    refreshSubmitEnabled();
  }

  // -- Royalty split (see #royalty-field's hint and collectRoyaltyUnits) --
  //
  // Seeded with the chain's real default distribution (95% creator / 5%
  // protocol — see DEFAULT_CREATOR_ROYALTY_PERCENT above) so "+ Add payee"
  // starts from a running total that already means something, instead of an
  // empty, confusing control. The total may never exceed 100%: an edit that
  // would push it over is reverted (enforceRoyaltyCap), with a visible reason
  // rather than a silent clamp. There is no wallet integration to resolve the
  // creator's own address client-side, so that row is honestly labeled "You"
  // rather than carrying an invented 0x address.

  function addRoyaltyRow(address, percent, isProtocol = false) {
    const row = document.createElement("div");
    row.className = "royalty-row";
    // The protocol's share is minted by the contracts themselves; it is shown
    // so the running total means something, and never sent as a payee.
    if (isProtocol) {
      row.dataset.protocol = "true";
    }
    const addr = document.createElement("input");
    addr.type = "text";
    addr.className = "ry-addr";
    addr.placeholder = "0x… payee address";
    addr.value = address || "";
    const pct = document.createElement("input");
    pct.type = "number";
    pct.className = "ry-pct";
    pct.min = "0";
    pct.max = String(ROYALTY_TOTAL_TARGET_PERCENT);
    pct.step = "0.1";
    pct.placeholder = "%";
    const initialPercent = percent != null && percent !== "" ? String(percent) : "";
    pct.value = initialPercent;
    pct.dataset.lastValue = initialPercent || "0";
    const del = document.createElement("button");
    del.type = "button";
    del.className = "ry-del";
    del.textContent = "×";
    del.title = "Remove payee";
    del.addEventListener("click", () => {
      row.remove();
      refreshRoyaltyTotal();
    });
    if (isProtocol) {
      // The contracts mint this share from CentralStorage.protocolShares()
      // whatever the creator does, so an input that accepted edits would be
      // lying — and an edit would silently change what the other rows have to
      // come to. Shown, counted in the total, and fixed.
      addr.readOnly = true;
      pct.readOnly = true;
      del.disabled = true;
      del.title = "The protocol share is set by the contract";
      row.append(addr, pct, del);
    } else {
      addr.addEventListener("input", refreshRoyaltyTotal);
      pct.addEventListener("input", refreshRoyaltyTotal);
      pct.addEventListener("change", () => enforceRoyaltyCap(pct));
      row.append(addr, pct, del);
    }
    els.royaltyRows.appendChild(row);
    refreshRoyaltyTotal();
  }

  function seedDefaultRoyaltyRows() {
    els.royaltyRows.innerHTML = "";
    addRoyaltyRow("You", DEFAULT_CREATOR_ROYALTY_PERCENT);
    addRoyaltyRow("Elacity", DEFAULT_PROTOCOL_ROYALTY_PERCENT, true);
  }

  function collectRoyaltyRows() {
    return Array.from(els.royaltyRows.querySelectorAll(".royalty-row"))
      .map((row) => ({
        address: row.querySelector(".ry-addr").value.trim(),
        royalty: row.querySelector(".ry-pct").value,
        protocol: row.dataset.protocol === "true",
      }));
  }

  // Reverts a percent field to its last accepted value if the committed edit
  // (on blur/enter, not every keystroke — so typing isn't interrupted) would
  // push the group total over 100%, and says so plainly rather than clamping
  // the number to whatever happened to fit.
  function enforceRoyaltyCap(pctInput) {
    const { overLimit } = summarizeRoyaltyRows(collectRoyaltyRows());
    if (!overLimit) {
      pctInput.dataset.lastValue = pctInput.value || "0";
      // Always re-render on commit, not just on rejection: a `change` event
      // can fire without a preceding `input` (e.g. a scripted value set), and
      // without this an earlier rejection message would linger stale.
      refreshRoyaltyTotal();
      return;
    }
    pctInput.value = pctInput.dataset.lastValue || "0";
    refreshRoyaltyTotal();
    els.royaltyTotal.textContent = "That amount would push the total over 100% — change reverted.";
    els.royaltyTotal.className = "royalty-total bad";
  }

  function refreshRoyaltyTotal() {
    const rows = collectRoyaltyRows();
    if (!rows.length) {
      els.royaltyTotal.textContent = "";
      els.royaltyTotal.className = "royalty-total";
      refreshSubmitEnabled();
      return;
    }
    const validation = royaltySplitValidation(rows);
    const { sum, ok, overLimit } = summarizeRoyaltyRows(rows);
    let text;
    let variant = "";
    if (!validation.ok) {
      text = validation.message;
      variant = "bad";
    } else if (overLimit) {
      text = `Total royalty is ${sum.toFixed(1)}% — must not exceed 100%.`;
      variant = "bad";
    } else if (ok) {
      text = "Total royalty is 100% ✓";
      variant = "ok";
    } else {
      text = `Total royalty is ${sum.toFixed(1)}% of 100%.`;
    }
    els.royaltyTotal.textContent = text;
    els.royaltyTotal.className = `royalty-total ${variant}`.trim();
    refreshSubmitEnabled();
  }

  // -- Submission gate -------------------------------------------------------

  // The resale share in deci-percent, the unit the operative factory decodes
  // (90% is 900). OperativeBuyableSellable caps MAX_RESELLER_CUT at 950 (95%).
  const RESELLER_CUT_DEFAULT = 900;
  const RESELLER_CUT_MAX = 950;

  // Asks the host which channels this creator may publish into, and what a
  // sale may be priced in.
  //
  // The host resolves the account itself, so this page never names one -- it
  // could only name the wrong one, and a list for the wrong account is a list
  // of channels the mint would refuse.
  async function loadChannels() {
    const response = await fetch("/api/creator/channels", {
      // The same launch token every other call from this page carries: the
      // capability comes from the token, never from the route.
      headers: { accept: "application/json", "x-elastos-home-token": homeToken },
    });
    if (!response.ok) throw new Error("Channel list unavailable.");
    const answer = await response.json();
    offeredChannels = Array.isArray(answer.channels) ? answer.channels : [];
    walletNetwork = answer.network && typeof answer.network === "object" ? answer.network : null;
    walletBalances = Array.isArray(answer.balances) ? answer.balances : [];
    const previousToken = selectedPayToken();
    offeredPayTokens = Array.isArray(answer.payTokens) ? answer.payTokens : [];
    poolStartupState = typeof answer.poolStartupState === "string" && answer.poolStartupState
      ? answer.poolStartupState
      : "inactive";
    poolRefreshFailed = false;
    renderWalletContext();
    renderPayTokens(previousToken);
    renderPools(mintPoolChoices(answer.pools));
    if (typeof answer.reason === "string" && answer.reason) {
      offerChannelRecheck();
      renderChannels(channelBlockerHint(answer.reason), "Not available yet");
      return;
    }
    if (answer.needsApproval) {
      els.channelApprove.classList.remove("hidden");
      renderChannels(
        "Allow the channel list to see the channels you can publish into, or type an address.",
        "Not available yet",
      );
      return;
    }
    if (answer.unavailable) {
      renderChannels(
        "Channel list unavailable — type the address instead.",
        "Unavailable",
      );
      return;
    }
    els.channelApprove.classList.add("hidden");
    renderChannels(
      answer.stale
        ? "Showing the last channel list this Home saw."
        : "",
    );
  }

  // The approval button becomes the way back once there is something to do
  // elsewhere, so a creator never reloads the page to see whether it worked.
  function offerChannelRecheck() {
    els.channelApprove.classList.remove("hidden");
    els.channelApprove.textContent = "Check again";
    els.channelApprove.dataset.recheck = "true";
  }

  // `emptyLabel` is what the closed select reads when there is nothing to
  // offer. It matters: "No channels found" is a different statement from "the
  // list is not switched on", and only one of them is the creator's problem.
  function renderChannels(hint, emptyLabel = "No channels found") {
    const chosen = els.channel.value;
    els.channel.replaceChildren();
    const placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.textContent = offeredChannels.length
      ? "Choose a channel…"
      : emptyLabel;
    els.channel.append(placeholder);
    const nameCounts = new Map();
    for (const channel of offeredChannels) {
      const key = String(channel.name || "").trim().toLowerCase();
      if (key) nameCounts.set(key, (nameCounts.get(key) || 0) + 1);
    }
    for (const channel of offeredChannels) {
      const option = document.createElement("option");
      option.value = channel.address;
      const trimmedName = String(channel.name || "").trim();
      const duplicate = trimmedName && (nameCounts.get(trimmedName.toLowerCase()) || 0) > 1;
      option.textContent = trimmedName
        ? (duplicate ? `${trimmedName} — ${shortAddress(channel.address)}` : trimmedName)
        : channel.address;
      els.channel.append(option);
    }
    const manual = document.createElement("option");
    manual.value = MANUAL_CHANNEL_VALUE;
    manual.textContent = "Type an address…";
    els.channel.append(manual);
    // Keep a selection the creator already made across a refresh, or pick the
    // first owned channel automatically when creating a new release.
    if (chosen) {
      els.channel.value = chosen;
    } else if (!restoringDraftChannel && offeredChannels.length > 0) {
      els.channel.value = offeredChannels[0].address;
    } else if (!restoringDraftChannel && offeredChannels.length === 0 && els.channelCreateConfig && emptyLabel === "No channels found") {
      els.channelCreateConfig.classList.remove("hidden");
    }
    els.channelManual.classList.toggle(
      "hidden",
      els.channel.value !== MANUAL_CHANNEL_VALUE,
    );
    els.channelHint.textContent = hint;
    refreshSubmitEnabled();
  }

  // The currencies the host offers, in its order: the first is the default,
  // which is a product decision the host makes rather than this page.
  function renderPayTokens(previousToken) {
    const retainedToken = previousToken && offeredPayTokens.find((token) =>
      token.address === previousToken.address && token.decimals === previousToken.decimals
    );
    if (previousToken && !retainedToken) els.priceInput.value = "";
    if (!offeredPayTokens.length) {
      // Nothing to price in, and nothing this page may invent: say so where
      // the creator is looking rather than refusing at the end.
      els.currency.replaceChildren();
      const none = document.createElement("option");
      none.value = "";
      none.textContent = "Unavailable";
      els.currency.append(none);
      refreshSubmitEnabled();
      return;
    }
    els.currency.replaceChildren();
    for (const token of offeredPayTokens) {
      const option = document.createElement("option");
      option.value = token.symbol;
      option.textContent = token.symbol;
      els.currency.append(option);
    }
    els.currency.value = !previousToken && els.priceInput.value && isPaidMethod()
      ? "" : (retainedToken || offeredPayTokens[0]).symbol;
    refreshSubmitEnabled();
  }

  function syncPoolRecoveryUi() {
    const ui = poolReadinessUiState({
      poolCount: offeredPools.length,
      poolStartupState,
      confirmedPoolPending: Boolean(confirmedPoolMessage),
      refreshFailed: poolRefreshFailed,
    });
    els.poolRow?.classList.toggle("hidden", !ui.showSelector);
    els.poolReadiness?.classList.toggle("hidden", !ui.showReadiness);
    els.poolRefresh?.classList.toggle("hidden", !ui.showRefresh);
    if (els.poolRefreshHint) {
      els.poolRefreshHint.textContent = ui.connecting
        ? "Connecting to the hosting network…"
        : "Refresh the pool list to continue.";
    }
  }

  // Runtime owns default-pool startup discovery; Creator only reflects Runtime's
  // reported startup state and polls briefly while Runtime reports "connecting".
  function renderPools(pools) {
    if (!els.poolSelect || !els.poolRow) {
      return;
    }
    const previousPoolDid = els.poolSelect.value;
    offeredPools = pools;
    poolsReady = true;
    els.poolSelect.replaceChildren();
    for (const pool of pools) {
      const option = document.createElement("option");
      option.value = pool.poolDid;
      option.textContent = pool.label;
      els.poolSelect.append(option);
    }
    if (pools.length > 0) {
      const storedPoolDid = readStoredPoolDid();
      els.poolSelect.value = chooseDefaultPoolDid(pools, previousPoolDid, storedPoolDid);
      poolConnectPolls = 0;
      poolRefreshFailed = false;
      if (poolRetryTimer !== null) {
        window.clearTimeout(poolRetryTimer);
        poolRetryTimer = null;
      }
      if (confirmedPoolMessage) {
        confirmedPoolMessage = "";
        setStatus("");
      }
    } else if (poolStartupState === "connecting" && !confirmedPoolMessage && poolConnectPolls < 5) {
      if (poolRetryTimer === null) {
        poolConnectPolls += 1;
        poolRetryTimer = window.setTimeout(() => {
          poolRetryTimer = null;
          if (offeredPools.length === 0 && !submitting) {
            void loadChannels().catch(() => {
              poolStartupState = "failed";
              poolRefreshFailed = true;
              poolsReady = true;
              syncPoolRecoveryUi();
              setStatus("Could not refresh hosting pools. Try Refresh hosting pools or Connect hosting pool.", "err");
              refreshSubmitEnabled();
            });
          }
        }, 2000);
      }
    } else if (poolRetryTimer !== null) {
      window.clearTimeout(poolRetryTimer);
      poolRetryTimer = null;
    }
    syncPoolRecoveryUi();
    refreshSubmitEnabled();
  }

  function selectedPoolDid() {
    if (!offeredPools.length) {
      return "";
    }
    const chosen = els.poolSelect?.value || "";
    if (chosen && offeredPools.some((pool) => pool.poolDid === chosen)) {
      return chosen;
    }
    return offeredPools[0].poolDid || "";
  }

  function shortAddress(address) {
    return `${address.slice(0, 6)}…${address.slice(-4)}`;
  }

  // The channel this publishes into. The sentinel reveals a typed address,
  // which is the fallback for a channel the directory has not surfaced -- the
  // server verifies whatever is chosen either way.
  function selectedChannel() {
    const value = els.channel ? els.channel.value : "";
    if (value === MANUAL_CHANNEL_VALUE) {
      const typed = (els.channelManualInput.value || "").trim().toLowerCase();
      return EVM_ADDRESS_RE.test(typed) ? typed : "";
    }
    return EVM_ADDRESS_RE.test(value) ? value : "";
  }

  // The token a sale is priced in, and what its price means. Offered by the
  // host from configuration, so the form never invents a token the mint would
  // not settle in -- which is how a six-decimal price once reached an
  // eighteen-decimal mint.
  function selectedPayToken() {
    const selected = els.currency ? els.currency.value : "";
    return resolveOfferedPayToken(offeredPayTokens, selected);
  }

  function resellerCutDeciPercent() {
    const entered = parseFloat(els.resellerCut && els.resellerCut.value);
    if (!Number.isFinite(entered)) {
      return RESELLER_CUT_DEFAULT;
    }
    return Math.round(entered * 10);
  }

  // A cut larger than the whole sale is not a share, and the server refuses
  // it. Caught here so the creator sees the field rather than a failed mint.
  function validResellerCut() {
    if (accessMethod !== "buy_and_resell") {
      return true;
    }
    const cut = resellerCutDeciPercent();
    return cut >= 0 && cut <= RESELLER_CUT_MAX;
  }

  function validCopiesAndPrice() {
    // Nowhere to publish is not a mint. The server refuses one too, so this is
    // the form saying so first rather than the only thing saying so.
    const channel = selectedChannel();
    if (!channel) {
      return null;
    }
    // Until the host says what a sale may be priced in, there is no scale to
    // price in. Guessing one is how a six-decimal amount reached an
    // eighteen-decimal mint, so the form waits instead.
    const token = selectedPayToken();
    if (!token) {
      return null;
    }
    const chainTerms = { channel, payToken: token.address, poolDid: selectedPoolDid() };
    // A free mint sells nothing, so there is no supply to set and no price to
    // read: both are zero, and the chain call encodes neither.
    if (!isPaidMethod()) {
      return { copies: "0x0", price: "0", ...chainTerms };
    }
    try {
      const copies = decimalIntegerToHexQuantity(els.copiesInput.value);
      // Scaled only to CHECK it: an amount more precise than its token is
      // refused here so a creator sees it while typing rather than after
      // pressing Protect. The result is discarded -- what is sent is the
      // amount itself, and the host does the conversion that counts.
      scaleAmountToBaseUnits(els.priceInput.value, token.decimals, token.symbol);
      return { copies, price: els.priceInput.value.trim(), ...chainTerms };
    } catch {
      return null;
    }
  }

  function refreshSubmitEnabled() {
    const source = selectedFile || resumeTarget;
    const blocked = submitting || finalityPending;
    drafts.update({
      blocked,
      ready: Boolean(source && (selectedFile || libraryHandoffActive) && !fileTypeRefusal(source.name)),
      listed,
    });
    if (els.saveDraftButton) {
      els.saveDraftButton.classList.toggle("hidden", listed);
    }
    if (els.draftStatus) {
      els.draftStatus.classList.toggle("hidden", listed);
    }
    // Keep #recovery-actions, #fee-replacement, and #failure-details interactive
    // while waiting on finality so creators can check status or replace a fee hash.
    const lockInputs = drafts.busy || blocked;
    const stepChoose = document.querySelector("#step-choose");
    const stepDescribe = document.querySelector("#step-describe");
    const stepPublishBack = document.querySelector("#btn-back-to-2")?.parentElement;
    if (stepChoose) stepChoose.inert = lockInputs;
    if (stepDescribe) stepDescribe.inert = lockInputs;
    if (els.previewPanel) els.previewPanel.inert = lockInputs;
    if (els.reviewTerms) els.reviewTerms.inert = lockInputs;
    if (stepPublishBack) stepPublishBack.inert = lockInputs;
    if (els.recoveryActions) els.recoveryActions.inert = drafts.busy || submitting;
    const feeReplacementPanel = document.querySelector("#fee-replacement");
    if (feeReplacementPanel) feeReplacementPanel.inert = drafts.busy || submitting;
    els.drop.inert = drafts.busy;
    if (els.fileActions) {
      els.fileActions.classList.toggle("hidden", !source || listed);
      if (els.fileReplaceButton) els.fileReplaceButton.disabled = lockInputs;
      if (els.fileRemoveButton) els.fileRemoveButton.disabled = lockInputs;
    }
    updateStudioChrome();
    els.submitButton.disabled = protectSubmitDisabled({
      submitting: submitting || drafts.busy,
      finalityPending,
      listed,
      sourceReady: Boolean(source),
      fileRefusal: source ? Boolean(fileTypeRefusal(source.name)) : false,
      termsValid: !clip.warning() && Boolean(validCopiesAndPrice()),
      resellerValid: validResellerCut(),
      royaltiesValid: !isPaidMethod() || royaltySplitValidation(collectRoyaltyRows()).ok,
      poolReady: poolsReady && Boolean(selectedPoolDid()),
      publicSharingReady: publicMetadataGateState !== "starting"
        && publicMetadataGateState !== "timeout"
        && publicMetadataGateState !== "consent"
        && publicMetadataGateState !== "admin_required"
        && publicMetadataGateState !== "stopping",
      legalAttested: Boolean(els.legalAttest?.checked),
    });
  }

  // -- Progress tracker -------------------------------------------------------
  //
  // One tracker, sequenced by content kind:
  //   media:     Analyze source -> Transcode & fragment -> Encrypt & escrow
  //              -> Store on your Home -> Assemble listing
  //   non-media: the same minus Transcode & fragment
  //
  // The upload is driven from here ("analyze"). Everything after it happens
  // inside one blocking request, so the rest is driven by what the server
  // says rather than by what this page can see: while the publish is in
  // flight `publish_progress` is polled on the side and reports escrow,
  // publish and listing straight from the mint journal; the response then
  // confirms all three at once.
  //
  // "transcode" still has no stage of its own on the server and does not need
  // one -- any progress at all implies fragmenting finished (see
  // applyServerProgress).

  function setStage(name, state) {
    if (state === "active") activeStageName = name;
    const li = els.progressSteps.querySelector(`li[data-stage="${name}"]`);
    if (li) li.className = progressStageClass(name, state, selectedFile || resumeTarget);
  }

  // Paint what the server's journal says, rather than what this page guessed.
  // "pending" leaves the dot untouched: a stage the server has not started is
  // not a stage this page should mark, and blanking it would undo "analyze",
  // which the server does not describe at all.
  function applyServerProgress(progress) {
    const mapped = stagesFromProgress(progress);
    const readiness = custodyMintReadinessText(progress?.custody_redundancy);
    let note = els.progressSteps.parentElement.querySelector("[data-custody-readiness]");
    if (readiness && !note) {
      note = document.createElement("p");
      note.dataset.custodyReadiness = "";
      els.progressSteps.parentElement.append(note);
    }
    if (note) { note.textContent = readiness; note.hidden = !readiness; }
    if (!mapped.length) return;
    // "Transcode & fragment" has no stage of its own on the server, and it does
    // not need one: a mint record exists only once protection produced an
    // encrypted content identity, so the arrival of any progress at all is
    // itself the proof that fragmenting finished. That is why this row no
    // longer carries a "(not tracked)" note -- it is tracked, by implication
    // rather than by a field. Non-media never shows the row.
    setStage("transcode", "done");
    for (const stage of mapped) {
      if (stage.state === "pending") continue;
      setStage(stage.name, stage.state);
    }
  }

  function resetStages() {
    activeStageName = "";
    els.progressSteps.parentElement.querySelector("[data-custody-readiness]")?.remove();
    ["analyze", "transcode", "encrypt", "publish", "public_metadata", "assemble"].forEach((stage) =>
      setStage(stage, ""),
    );
  }

  function setStatus(text, kind) {
    els.statusText.textContent = text || "";
    els.statusText.className = `status${kind ? ` ${kind}` : ""}`;
  }

  async function protectAndList() {
    const source = selectedFile || resumeTarget;
    if (
      drafts.busy ||
      clip.warning() ||
      finalityPending ||
      submitting ||
      !source ||
      fileTypeRefusal(source.name)
    ) {
      return;
    }
    if (!poolsReady || offeredPools.length === 0) {
      setStatus("Connect a hosting pool before uploading this file.", "err");
      return;
    }
    if (!els.legalAttest?.checked) {
      setActiveStep("step-publish");
      setStatus("Confirm that you own or have the rights to distribute this content.", "err");
      els.legalAttest?.focus();
      return;
    }
    const terms = validCopiesAndPrice();
    if (!terms) return;
    if (!displayedCurrencyMatchesTerms(offeredPayTokens, els.currency ? els.currency.value : "", terms)) {
      setStatus("Displayed currency does not match the selected payment token.", "err");
      return;
    }
    finalityPending = true;
    submitting = true;
    showPublishProgressPanel({ open: true });
    setActiveStep("step-publish");
    refreshSubmitEnabled();
    refreshRecoveryBundleNudge();
    setStatus("");
    clearFailureDetails();

    let targetUri = "";
    let submittedDraft = null;
    try {
      submittedDraft = drafts.snapshot();
      await drafts.checkCurrent();
      terms.listing = await collectListing();
      // "Analyze source" covers everything up to and including the upload:
      // this client did inspect the file (resolveMime/classifyProtection)
      // and transport it to Library storage.
      setStage("analyze", "active");
      if (selectedFile) {
        const roots = await providerApi("roots", {});
        const homeRoot = (roots.roots || []).find((root) => root.id === "home");
        if (!homeRoot) {
          throw new Error("Could not find your Library folder.");
        }
        targetUri = targetUriFor(homeRoot.uri, selectedFile.name);
        // Held so a recovery action can name the same object without
        // recomputing it from a file input the creator may have changed since.
        lastTargetUri = targetUri;
        const mime = resolveMime(selectedFile);
        const plan = uploadPlan(selectedFile.size);
        setStatus(
          plan.mode === "single"
            ? `Uploading ${selectedFile.name}...`
            : `Uploading ${selectedFile.name} in parts...`,
        );
        const upload = await uploadObject({ uri: targetUri, file: selectedFile, mime });
        if (terms.listing.preview_seconds) {
          terms.sourceRevision = upload?.object?.revision;
          if (!terms.sourceRevision) throw new Error("Check the uploaded file in Library before sharing a preview.");
        }
      } else {
        // A continued mint: its file is already in the Library.
        targetUri = resumeTarget.uri;
        lastTargetUri = targetUri;
      }
      // A freshly picked file -- or a draft retry whose terms/preview changed
      // after an earlier failed publish -- asks Runtime to set any un-sent
      // earlier attempt aside so new terms take effect cleanly.
      terms.newAttempt = shouldStartNewAttemptAfterEdit({
        hasSelectedFile: Boolean(selectedFile),
        editedAfterFailure: termsEditedAfterFailure,
      });
      termsEditedAfterFailure = false;
      const continued = { ...terms, newAttempt: false };
      retryLast = () => publishWithProgress(targetUri, continued, submittedDraft);
      setStage("analyze", "done");
    } catch (error) {
      submitting = false;
      finalityPending = false;
      refreshSubmitEnabled();
      throw error;
    }
    submitting = false;
    await publishWithProgress(targetUri, terms, submittedDraft);
  }

  // Everything after the file is in the Library: the publish itself, with the
  // server's own account of how far it has got painted while it runs. Shared by
  // a fresh protect and a resume, which differ only in what the request says
  // about terms.
  async function publishWithProgress(targetUri, terms, submittedDraft = null) {
    if (submitting) return;
    submitting = true;
    showPublishProgressPanel({ open: true });
    refreshSubmitEnabled();
    setStatus("");
    clearFailureDetails();
    let progressPoll = null;
    let polling = false;
    try {
      // "Encrypt & escrow" starts active because at this instant it is: the
      // request has just been sent and escrow is the first thing the server
      // does. What it must not do is STAY active for the whole round trip.
      // Encryption and escrow take milliseconds; storing and verifying
      // the ciphertext take the rest, and a creator watching this page was
      // being told the wrong one was slow.
      //
      // The server has always known better -- it records custody as
      // provisioned before the publish begins -- but the publish is one
      // blocking request, so the page has to ask on the side. `publish_progress`
      // reads the mint journal and reports the same three stages the response
      // would, while the response is still outstanding.
      setStage("encrypt", "active");
      setStatus("Protecting and listing...");
      progressPoll = window.setInterval(async () => {
        // A slow progress reply belongs to this attempt only. Keep it
        // from repainting a finished listing or the next file.
        if (polling || progressPoll === null) return;
        polling = true;
        try {
          const data = await providerApi("publish_progress", { uri: targetUri });
          if (progressPoll !== null) applyServerProgress(data?.progress);
        } catch {
          // The publish response still determines the outcome.
        } finally {
          polling = false;
        }
      }, PENDING_POLL_INTERVAL_MS);
      const published = await publishUntilSettled(targetUri, terms);
      // A fast publish may finish before the first progress poll.
      setStage("transcode", "done");
      // A returned listing is the proof for all three server stages at once:
      // the escrow settled, the ciphertext is verifiably available, and the
      // listing projected. "publish" is no longer exempt from this.
      setStage("encrypt", "done");
      setStage("publish", "done");
      setStage("public_metadata", "done");
      setStage("assemble", "done");

      lastPublishedObjectUri = String(published?.object?.uri || "").trim();
      resumeTarget = null;
      termsEditedAfterFailure = false;
      retryLast = null;
      showSuccess(published, terms);
      await drafts.published(targetUri, submittedDraft);
    } finally {
      if (progressPoll !== null) {
        window.clearInterval(progressPoll);
        progressPoll = null;
      }
      submitting = false;
      refreshSubmitEnabled();
    }
  }

  // Resume a pending publish on its own instead of asking for another click.
  //
  // A publish that comes back pending is not finished and not failed: the
  // wallet approval or the chain evidence is still outstanding. The Creator
  // used to stop here and tell the creator to click "Protect and list" again,
  // which is work the page can do itself — and which read as a dead end,
  // because the same message appeared whether the creator had something to do
  // or not.
  //
  // So: poll the same publish. Say whose turn it is, from the server's typed
  // answer rather than from the prose. Stop at a bound rather than forever,
  // and when the bound is reached say plainly that the listing will finish on
  // its own and can be picked up by protecting the same file again — which is
  // true, because the mint keeps its identity across retries.
  async function publishUntilSettled(targetUri, terms) {
    let phase = null;
    let attempt = terms;
    for (;;) {
      try {
        return await publishWithRevisionRetry(targetUri, attempt);
      } catch (error) {
        // Only the first request starts a new mint; the rest continue it.
        attempt = { ...terms, newAttempt: false };
        const pending = error?.pending;
        if (!pending) {
          throw error;
        }
        // Before any decision about whether to keep asking. The answer carries
        // the journal's own account of how far this got, and that account is
        // true whether or not this page goes on polling -- showing a settled
        // escrow as still running, because the budget happened to be spent, is
        // how a finished stage came to look unfinished.
        applyServerProgress(error.progress);
        showFeeReplacement(pending.feeReplacementEffectId, targetUri);
        phase = pendingPhase(phase, pending, Date.now());
        if (phase.waitedMs >= pendingBudgetMs(phase)) {
          // Say what actually happened: this page stopped asking. The wait may
          // well be over by now, and claiming otherwise from a stale answer is
          // what told a creator to approve a transaction that had settled.
          error.pollingPaused = phase;
          throw error;
        }
        setStatus(pendingStatusText(pending, phase.waitedMs));
        await sleep(PENDING_POLL_INTERVAL_MS);
      }
    }
  }

  function pendingStatusText(pending, waitedMs) {
    const seconds = Math.round(waitedMs / 1000);
    const elapsed = seconds >= 5 ? ` (${seconds}s)` : "";
    if (pending.awaitsPerson) {
      const where = pending.connectorId || "your wallet";
      return `Waiting for you to approve this transaction in ${where}${elapsed}...`;
    }
    if (pending.reason === "handoff_listing") {
      return `Custody Homes are retaining the listing for recovery${elapsed}...`;
    }
    if (pending.finality) {
      return finalityWaitText(pending, Date.now());
    }
    if (pending.reason === "chain_settlement") {
      return `Approved. Waiting for the network to confirm the transaction${elapsed}...`;
    }
    return `Completing the wallet approval${elapsed}...`;
  }

  function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  async function publishWithRevisionRetry(targetUri, terms) {
    const stat = await providerApi("stat", { uri: targetUri });
    const boundRevision = revisionForPublish(
      Boolean(terms.sourceRevision) || libraryHandoffActive,
      terms.sourceRevision || libraryHandoffRevision,
      stat.object?.revision,
    );
    try {
      return await publishOnce(targetUri, boundRevision, terms);
    } catch (error) {
      if (terms.sourceRevision || libraryHandoffActive || !/revision/i.test(String(error?.message || ""))) {
        throw error;
      }
      const freshStat = await providerApi("stat", { uri: targetUri });
      const freshRevision = revisionForPublish(
        libraryHandoffActive,
        libraryHandoffRevision,
        freshStat.object?.revision,
      );
      return await publishOnce(targetUri, freshRevision, terms);
    }
  }

  async function publishOnce(targetUri, revision, terms) {
    const response = await providerApiEnvelope(
      "publish",
      terms.resume
        ? buildResumeBody({ uri: targetUri, ifRevision: revision })
        : buildPublishBody({
          uri: targetUri,
          ifRevision: revision,
          copies: terms.copies,
          price: terms.price,
          channel: terms.channel,
          payToken: terms.payToken,
          listing: terms.listing,
          newAttempt: terms.newAttempt,
          poolDid: terms.poolDid,
        }),
    );
    if (response.status === "error") {
      const message = response.message || "Protecting this file failed.";
      const error = new Error(message);
      // The actionable sentence the server puts beneath the stable one. Set
      // before any branch below returns, so every failure carries it.
      if (response.detail) {
        error.detail = String(response.detail);
      }
      // Typed refusals an app can act on rather than re-read.
      if (response.wallet_default) {
        error.walletDefault = response.wallet_default;
      }
      if (response.wallet_drift) {
        error.walletDrift = response.wallet_drift;
      }
      if (response.code === "custody_handoff_recovery_required" &&
          typeof response.provisioning_id === "string" && /^[0-9a-f]{64}$/.test(response.provisioning_id)) {
        error.handoffRecovery = response.provisioning_id;
        throw error;
      }
      const attemptConflict = attemptConflictFrom(response);
      if (attemptConflict) {
        error.attemptConflict = attemptConflict;
      }
      // A mint already on record, with what this page may offer to do about it.
      const creatorMint = creatorMintFrom(response);
      if (creatorMint) {
        error.creatorMint = creatorMint;
      }
      // The public metadata stage refused before any approval was raised; its
      // progress names that stage as the failed one.
      const poolNodeRefused = poolNodeRefusedFrom(response);
      if (poolNodeRefused) {
        error.poolNodeRefused = poolNodeRefused;
      }
      const publicMetadata = publicMetadataFailure(response);
      if (publicMetadata) {
        error.publicMetadata = publicMetadata;
        error.progress = response.public_metadata.progress;
        if (!error.detail && response.public_metadata.detail) {
          error.detail = String(response.public_metadata.detail);
        }
      }
      // A closed approval is terminal, and deliberately NOT read as pending:
      // polling on it would wait out the whole budget for something that can
      // never complete.
      if (response.approval_closed) {
        error.approvalClosed = response.approval_closed;
        throw error;
      }
      const pending = effectPendingFrom(response);
      if (pending) {
        error.pending = pending;
        // Rides the pending answer, which is the poll response — see
        // RuntimeCustodyEffectPending's own note on why it is not a second
        // channel.
        error.progress = response.effect_pending.progress;
      }
      throw error;
    }
    return response.data || {};
  }

  // `settledBefore` means the server raised no effect and sent no transaction:
  // the mint was already terminal when this request arrived, and all that
  // happened was the listing being re-published from the existing record.
  //
  // Saying "Listed for sale" for that is what made a replay read as fresh
  // work. The listing IS live either way, so this is not an error -- but the
  // creator has to be able to tell the two apart, especially since a mint
  // keeps the account it started with and that account may no longer be the
  // one they would choose today.
  function showSuccess(published, terms) {
    const mintId = published?.content_security?.mint_id || "";
    const settled = settledFrom(published?.content_security);
    const redundancy = published?.content_security?.custody_redundancy;
    showFeeReplacement();
    listed = true;
    clip.restore("", null, 0);
    finalityPending = false;
    refreshRecoveryBundleNudge();
    lastViewer = publishedViewer(published);
    els.openViewerButton.classList.toggle("hidden", !lastViewer);
    els.openViewerButton.disabled = !lastViewer;
    els.openViewerButton.textContent = lastViewer?.target === "elacity-player" ? "Play" : "Open in Reader";
    lastListingShareLink = listingShareLink(published);
    if (els.copyListingLinkButton) {
      els.copyListingLinkButton.classList.toggle("hidden", !lastListingShareLink);
      els.copyListingLinkButton.disabled = !lastListingShareLink;
    }
    if (els.openMarketplaceButton) {
      els.openMarketplaceButton.classList.toggle("hidden", !lastListingShareLink);
      els.openMarketplaceButton.disabled = !lastListingShareLink;
    }
    setStatus("");
    if (settled && settled.before) {
      els.successTitle.textContent = "Already listed.";
      els.successDetail.textContent = settledDetail(settled);
      els.successDetail.hidden = false;
    } else {
      // Prefer Runtime's recorded terms when resuming; only describe a sale when
      // authoritative terms (or submitted terms) offered copies.
      const recordedTerms = published?.terms || published?.content_security?.terms || terms;
      const isFree = recordedTerms?.access_method === "free"
        || recordedTerms?.copies === "0x0"
        || recordedTerms?.copies === "0";
      const hasCopies = Boolean(recordedTerms?.copies && recordedTerms.copies !== "0x0" && recordedTerms.copies !== "0");
      els.successTitle.textContent = !isFree && hasCopies ? "Listed for sale." : "Published.";
      els.successDetail.textContent = "";
      els.successDetail.hidden = true;
    }
    const readiness = custodyMintReadinessText(redundancy);
    els.custodyStatus.textContent = readiness;
    els.custodyStatus.hidden = !readiness;
    els.checkCustody.hidden = !readiness;
    els.checkCustody.disabled = false;
    const sourceUri = lastTargetUri;
    els.checkCustody.onclick = async () => {
      els.checkCustody.disabled = true;
      const buttonAction = els.checkCustody.onclick;
      let observation;
      try {
        const answer = await providerApi("publish_progress", { uri: sourceUri, custody_mint_id: mintId });
        observation = answer?.custody_redundancy;
      } catch { /* The mint observation remains available while its holders are offline. */ }
      if (!listed || els.checkCustody.onclick !== buttonAction) return;
      els.custodyStatus.textContent = custodyMintReadinessText(observation) ||
        custodyMintReadinessText({ ...redundancy, catch_up: "unknown" });
      els.checkCustody.disabled = false;
    };
    els.mintIdText.textContent = mintId ? `Listing ${mintId}` : "";
    if (els.listingUriText) {
      els.listingUriText.textContent = lastListingShareLink;
      els.listingUriText.hidden = !lastListingShareLink;
      els.listingUriText.classList.toggle("hidden", !lastListingShareLink);
    }
    els.successPanel.classList.remove("hidden");
    setActiveStep("step-done");
    renderReceiptSummary(published, terms);
    refreshSubmitEnabled();
  }

  // Seconds since the epoch, as the mint journal records it.
  function settledDetail(settled) {
    const when = Number(settled.at);
    const on = Number.isFinite(when) && when > 0
      ? ` on ${new Date(when * 1000).toLocaleString()}`
      : "";
    const tx = settled.transactionHash
      ? ` Transaction ${settled.transactionHash}.`
      : "";
    // A settled mint is never refused over a changed transaction default --
    // the chain effect is done -- so naming the account it minted on is the
    // only way a creator who has switched wallets since can see that this
    // listing is not on the account they would pick today.
    const seller = settled.sellerAddress
      ? ` It was minted on ${settled.sellerAddress}.`
      : "";
    return `This file was already minted${on}, so nothing new was sent to the chain.${seller}${tx}`;
  }


  // Reached only after the poll budget is spent, so this is "still waiting",
  // not "your turn and nobody told you". The Protect step stays in its
  // in-progress state and the file, copies and price stay in place, so
  // protecting the same file again picks the same mint back up — the mint
  // keeps its identity across retries, which is what makes that safe.
  function showPending(pending, error) {
    finalityPending = true;
    refreshSubmitEnabled();
    // This page stopped asking; that is not the same as the wait still being
    // on. The last answer is as old as the moment polling stopped, and stating
    // it as current is how a creator was told to approve a transaction that had
    // already settled on chain. Say what is actually known -- what it was
    // waiting for, and that checking paused -- and offer to look again.
    const paused = Boolean(error && error.pollingPaused);
    const where = pending && pending.connectorId ? pending.connectorId : "your wallet";
    const was =
      pending && pending.awaitsPerson
        ? `an approval in ${where}`
        : pending?.reason === "handoff_listing"
          ? "custody Homes to retain the listing for recovery"
        : pending && pending.finality
          ? "the network to finalize the confirmed transaction"
          : "the network to confirm the transaction";
    if (paused) {
      setStatus(
        `Checking paused. The last thing this was waiting for was ${was}; it may have finished since. Check again to pick up the same listing.`,
      );
    } else if (pending && pending.awaitsPerson) {
      setStatus(`Waiting for ${was}. The listing continues on its own once you approve it.`);
    } else if (pending?.reason === "handoff_listing") {
      setStatus("Custody Homes are retaining the listing for recovery. Runtime will check again.");
    } else if (pending && pending.finality) {
      setStatus(finalityWaitText(pending, Date.now()));
    } else {
      setStatus("The transaction is approved and the network has not confirmed it yet.");
    }
    clearFailureDetails();
    renderFailureDetails(error);
    renderResumeAction();
    showFeeReplacement(pending?.feeReplacementEffectId, lastTargetUri);
  }

  function showFeeReplacement(effectId, uri) {
    if (effectId && uri && feeReplacement?.effectId === effectId && feeReplacement.uri === uri) return;
    const panel = document.querySelector("#fee-replacement");
    if (!panel) return;
    panel.hidden = !effectId || !uri;
    const form = panel.querySelector("form");
    form.reset();
    form.querySelector("button").disabled = false;
    form.querySelector("[role=status]").textContent = "";
    panel.open = false;
    const pending = panel.hidden ? null : { effectId, uri };
    feeReplacement = pending;
    form.onsubmit = pending ? async (event) => {
      event.preventDefault();
      const button = form.querySelector("button");
      if (button.disabled || feeReplacement !== pending || lastTargetUri !== uri) return;
      const status = form.querySelector("[role=status]");
      const replacementHash = form.elements.replacement_hash.value.trim();
      if (!/^0x[0-9a-fA-F]{64}$/.test(replacementHash)) {
        status.textContent = "Enter a transaction hash with 0x followed by 64 hexadecimal characters.";
        return;
      }
      button.disabled = true;
      status.textContent = "Checking the replacement transaction…";
      try {
        const response = await fetch("/api/apps/protected-content/fee-replacement", {
          method: "POST",
          headers: { "content-type": "application/json", "x-elastos-home-token": homeToken },
          body: JSON.stringify({ effect_id: effectId, replacement_hash: replacementHash }),
        });
        const body = await response.json();
        if (!response.ok || body.status !== "verified") {
          if (feeReplacement !== pending) return;
          status.textContent = feeReplacementStatusCopy(body);
          button.disabled = false;
          return;
        }
      } catch {
        if (feeReplacement !== pending) return;
        status.textContent = feeReplacementStatusCopy(null);
        button.disabled = false;
        return;
      }
      if (feeReplacement !== pending || lastTargetUri !== uri) return;
      status.textContent = "Replacement verified. Checking the listing…";
      // The active publish already checks this effect. A paused one uses the
      // same retry that Check again uses.
      if (!submitting && retryLast) {
        try {
          await retryLast();
        } catch (error) {
          if (error?.pending) showPending(error.pending, error);
          else showFailure(error);
        }
      }
    } : null;
  }

  // Resuming is protecting the same file again, which picks the same mint back
  // up: the mint keeps its identity across retries, so this raises no second
  // effect and signs nothing new. That is what makes offering it safe, and it
  // is what the old message asked the creator to do by hand.
  function renderResumeAction(label = "Check again") {
    const retry = retryLast;
    if (!retry) return;
    const resume = document.createElement("button");
    resume.className = "btn";
    resume.type = "button";
    resume.textContent = label;
    resume.addEventListener("click", () => {
      resume.disabled = true;
      void Promise.resolve(retry())
        .catch((error) => {
          if (error?.pending) showPending(error.pending, error);
          else showFailure(error);
        })
        .finally(() => {
          resume.disabled = false;
        });
    });
    els.recoveryActions.append(resume);
    els.recoveryActions.classList.remove("hidden");
  }

  /**
   * Blame the stage that actually failed.
   *
   * This page drives one stage active -- "encrypt" -- for the whole
   * protect-and-list round trip, because from here that is a single request.
   * So `activeStageName` is only ever a guess, and for a listing failure it is
   * a wrong one: it painted "Encrypt & escrow" red for a mint whose escrow had
   * settled perfectly. When the server sends its progress with the refusal,
   * that guess is replaced by the journal's own account, and the failed stage
   * is the first one the server does not call done.
   */
  function failedStageFrom(progress) {
    const mapped = stagesFromProgress(progress);
    if (!mapped.length) return activeStageName;
    const explicit = mapped.find((stage) => stage.state === "err");
    if (explicit) return explicit.name;
    const unfinished = mapped.find((stage) => stage.state !== "done");
    return unfinished ? unfinished.name : activeStageName;
  }

  function clearFailureDetails() {
    els.failureDetailsList.replaceChildren();
    els.failureDetails.classList.add("hidden");
    els.failureDetails.open = false;
    els.recoveryActions.replaceChildren();
    els.recoveryActions.classList.add("hidden");
  }

  function renderFailureDetails(error) {
    const rows = failureDetailRows(error);
    if (!rows.length) return;
    for (const row of rows) {
      const term = document.createElement("dt");
      term.textContent = row.label;
      const description = document.createElement("dd");
      description.textContent = row.value;
      els.failureDetailsList.append(term, description);
    }
    els.failureDetails.classList.remove("hidden");
  }

  // Only offer what there is a working operation behind. A button that
  // explains itself and then does nothing is worse than no button, and the
  // three blocked states genuinely differ: one can be discarded, one is
  // waiting on an approval that is already out, and one is simply done.
  function renderRecoveryActions(error) {
    if (!lastTargetUri) return;
    const actions = recoveryActionsFor(error);
    // Nothing was raised for approval, so asking for the same publish again
    // is the way on.
    if (actions.includes("retry")) {
      renderResumeAction(error?.attemptConflict?.canResume ? "Resume" : undefined);
      return;
    }
    // The earlier attempt is the one that holds this file now, so the way on
    // is to finish it at its own terms rather than a dead end.
    if (actions.includes("resume")) {
      const targetUri = lastTargetUri;
      const name = resumeTarget?.name || selectedFile?.name || targetUri.split("/").pop();
      const resume = document.createElement("button");
      resume.className = "btn";
      resume.type = "button";
      resume.textContent = "Resume the earlier attempt";
      resume.addEventListener("click", () => {
        void resumeRecorded({ uri: targetUri, name });
      });
      els.recoveryActions.append(resume);
      els.recoveryActions.classList.remove("hidden");
    }
    // Whatever stopped this attempt, setting it aside and protecting again is
    // always open -- except for a mint that is already listed.
    if (!actions.includes("start_over")) return;
    const targetUri = lastTargetUri;
    const sourceFile = selectedFile;
    const discard = document.createElement("button");
    discard.className = "btn";
    discard.type = "button";
    discard.textContent = "Start over";
    discard.addEventListener("click", () => {
      void discardAndRetry(discard, targetUri, sourceFile);
    });
    if (error?.attemptConflict?.reason !== "transaction_reverted") {
      const warning = document.createElement("p");
      warning.className = "hint";
      warning.textContent =
        "Check Wallet first. If you already confirmed the transaction, starting over can mint the file twice.";
      els.recoveryActions.append(warning);
    }
    els.recoveryActions.append(discard);
    els.recoveryActions.classList.remove("hidden");
  }

  async function discardAndRetry(button, targetUri, sourceFile) {
    if (submitting || button.disabled || selectedFile !== sourceFile || lastTargetUri !== targetUri) return;
    if (!validCopiesAndPrice()) {
      setStatus("Enter valid copies and a price before starting over.", "err");
      return;
    }
    submitting = true;
    button.disabled = true;
    refreshSubmitEnabled();
    try {
      setStatus("Setting the earlier attempt aside...");
      await discardProtectionAndRetry(targetUri, providerApi, async () => {
        clearFailureDetails();
        resetStages();
        // Hand the same operation guard to the retry before its first await.
        submitting = false;
        await protectAndList();
      });
    } catch (error) {
      if (error?.pending) showPending(error.pending, error);
      else showFailure(error);
    } finally {
      submitting = false;
      button.disabled = false;
      refreshSubmitEnabled();
    }
  }

  // Prefer the server's actionable sentence over its stable one: the stable
  // message is deliberately the same across many causes, so on its own it
  // tells the creator nothing they can act on. Everything else the server said
  // goes behind the disclosure rather than into the sentence.
  function showFailure(error) {
    showFeeReplacement();
    if (!error?.pending) {
      finalityPending = false;
    }
    refreshSubmitEnabled();
    // Paint how far it got before blaming a stage, so the stages that did
    // finish keep saying so.
    applyServerProgress(error?.progress);
    const failed = failedStageFrom(error?.progress);
    if (failed) setStage(failed, "err");
    const actionable = creatorPublicErrorMessage(error?.detail || error?.message, error);
    setStatus(String(actionable || "Protecting this file failed."), "err");
    clearFailureDetails();
    renderFailureDetails(error);
    renderRecoveryActions(error);
  }

  function resetForAnotherFile() {
    if (submitting || finalityPending) return;
    drafts.detach();
    showFeeReplacement();
    selectedFile = null;
    resumeTarget = null;
    restorePreviewSelection(0);
    retryLast = null;
    termsEditedAfterFailure = false;
    libraryHandoffRevision = "";
    libraryHandoffActive = false;
    listed = false;
    lastListingShareLink = "";
    lastViewer = null;
    finalityPending = false;
    els.fileInput.value = "";
    els.dropTitle.textContent = "Drop a file here or browse";
    els.dropMetaText.textContent = DEFAULT_DROP_META;
    els.dropBadge.textContent = "";
    els.dropBadge.classList.add("hidden");
    els.drop.classList.remove("over");

    els.title.value = "";
    els.desc.value = "";
    clearCustomThumbnail();
    els.category.value = "";

    accessMethod = "buy_once";
    syncMethodUI();

    els.copiesInput.value = "";
    els.priceInput.value = "";
    els.currency.value = nextCurrencyAfterReset(offeredPayTokens, els.currency.value);
    els.resellerCut.value = "90";
    seedDefaultRoyaltyRows();

    els.aiLicensing.checked = false;
    els.adultFlag.checked = false;
    els.legalAttest.checked = false;

    els.successPanel.classList.add("hidden");
    if (els.copyListingLinkButton) {
      els.copyListingLinkButton.classList.add("hidden");
      els.copyListingLinkButton.disabled = true;
    }
    if (els.openMarketplaceButton) {
      els.openMarketplaceButton.classList.add("hidden");
      els.openMarketplaceButton.disabled = true;
    }
    if (els.listingUriText) {
      els.listingUriText.textContent = "";
      els.listingUriText.hidden = true;
      els.listingUriText.classList.add("hidden");
    }
    if (els.receiptSummaryGrid) {
      els.receiptSummaryGrid.replaceChildren();
      els.receiptSummaryGrid.hidden = true;
    }
    lastTargetUri = "";
    lastPublishedObjectUri = "";
    clearFailureDetails();
    resetStages();
    hidePublishProgressPanel();
    setActiveStep("step-choose");
    setStatus("");
    refreshSubmitEnabled();
    refreshRecoveryBundleNudge();
  }

  async function openViewer() {
    const viewer = lastViewer;
    if (!listed || !viewer || els.openViewerButton.disabled) return;
    els.openViewerButton.disabled = true;
    setStatus("Opening your item...");
    const accepted = await awaitHomeOpenTargetAck({
      ...viewer, homeParentOrigin, homeToken, topWindow: window.top, selfWindow: window,
    });
    if (!listed || lastViewer !== viewer) return;
    els.openViewerButton.disabled = false;
    if (accepted) setStatus("");
    else setStatus("Home could not open this item. Try again or open it from Library.", "err");
  }

  function openLibrary() {
    if (homeParentOrigin && window.top && window.top !== window) {
      const query = libraryOpenQueryForObjectUri(lastPublishedObjectUri || lastTargetUri);
      window.top.postMessage(
        { type: "home:open-target", target: "library", ...(query ? { query } : {}), homeToken },
        homeParentOrigin,
      );
    }
  }

  async function openWallet() {
    if (!homeToken || !homeParentOrigin || !window.top || window.top === window) {
      setStatus("Open Wallet from Home to review your accounts.", "err");
      return;
    }
    const ok = await awaitHomeOpenTargetAck({
      homeParentOrigin,
      homeToken,
      target: "wallet",
      query: null,
      topWindow: window.top,
      selfWindow: window,
    });
    if (!ok) {
      setStatus("Open Wallet from Home to review your accounts.", "err");
    }
  }

  function openMarketplace() {
    if (!lastListingShareLink || !homeParentOrigin || !window.top || window.top === window) return;
    window.top.postMessage({
      type: "home:open-target",
      target: "marketplace",
      query: { listing_uri: lastListingShareLink },
      homeToken,
    }, homeParentOrigin);
  }

  // -- Library upload transport, copied verbatim (see file header) --------

  async function providerApiEnvelope(op, payload) {
    const response = await fetch(`/api/provider/object/${encodeURIComponent(op)}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-elastos-home-token": homeToken,
      },
      body: JSON.stringify(payload || {}),
    });
    const envelope = await response.json().catch(() => ({}));
    if (!response.ok && envelope.status !== "error") {
      throw new Error(creatorHttpErrorMessage(response.status, envelope));
    }
    return envelope;
  }

  async function providerApi(op, payload) {
    const envelope = await providerApiEnvelope(op, payload);
    if (envelope.status === "error") {
      throw new Error(envelope.message || "Runtime object provider failed.");
    }
    return envelope.data || envelope;
  }

  function uploadObject({ uri, file, mime }) {
    if (file?.size > CHUNKED_UPLOAD_THRESHOLD_BYTES) {
      return uploadObjectChunked({ uri, file, mime });
    }
    return uploadObjectRaw({ uri, file, mime });
  }

  function uploadObjectRaw({ uri, file, mime }) {
    return new Promise((resolve, reject) => {
      const url = new URL("/api/provider/object/upload", window.location.origin);
      url.searchParams.set("uri", uri);
      const xhr = new XMLHttpRequest();
      xhr.open("PUT", url.pathname + url.search);
      xhr.setRequestHeader("x-elastos-home-token", homeToken);
      xhr.setRequestHeader("content-type", mime || file?.type || "application/octet-stream");
      xhr.onerror = () => reject(new Error("Upload failed before Runtime accepted the object."));
      xhr.onload = () => {
        let envelope = {};
        try {
          envelope = JSON.parse(xhr.responseText || "{}");
        } catch {
          envelope = { message: xhr.responseText || "" };
        }
        if (xhr.status < 200 || xhr.status >= 300) {
          reject(new Error(uploadFailureMessage(xhr, envelope)));
          return;
        }
        if (envelope.status === "error") {
          reject(new Error(envelope.message || "Runtime object provider upload failed."));
          return;
        }
        resolve(envelope.data || envelope);
      };
      xhr.send(file);
    });
  }

  async function uploadObjectChunked({ uri, file, mime }) {
    const contentType = mime || file?.type || "application/octet-stream";
    const start = await uploadJsonRequest("/api/provider/object/upload/start", {
      uri,
      mime: contentType,
      size_bytes: file.size,
      transport: CHUNKED_UPLOAD_TRANSPORT,
    });
    const uploadId = start.upload_id;
    try {
      let offset = 0;
      while (offset < file.size) {
        const end = Math.min(offset + CHUNKED_UPLOAD_BYTES, file.size);
        const chunk = file.slice(offset, end, contentType);
        await uploadChunkRequest({ uploadId, offset, chunk, mime: contentType });
        offset = end;
      }
      return await uploadJsonRequest(`/api/provider/object/upload/${encodeURIComponent(uploadId)}/finish`, null);
    } catch (error) {
      // Library's copied transport cancels the upload session here, but the
      // DELETE upload route stays Library-only (Creator is not in its
      // allowlist, by design). A cancel call from Creator would only ever
      // 403, so Creator relies on Runtime's stale-session expiry instead.
      throw error;
    }
  }

  async function uploadJsonRequest(path, payload) {
    const response = await fetch(path, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-elastos-home-token": homeToken,
      },
      body: payload ? JSON.stringify(payload) : undefined,
    });
    const text = await response.text();
    const envelope = parseEnvelope(text);
    if (!response.ok || envelope.status === "error") {
      throw new Error(uploadFailureMessage(responseLike(response, text), envelope));
    }
    return envelope.data || envelope;
  }

  function uploadChunkRequest({ uploadId, offset, chunk, mime }) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("PUT", `/api/provider/object/upload/${encodeURIComponent(uploadId)}/chunk`);
      xhr.setRequestHeader("x-elastos-home-token", homeToken);
      xhr.setRequestHeader("x-elastos-upload-offset", String(offset));
      xhr.setRequestHeader("content-type", mime || "application/octet-stream");
      xhr.onerror = () => reject(new Error("Upload chunk failed before Runtime accepted the object."));
      xhr.onload = () => {
        const envelope = parseEnvelope(xhr.responseText || "");
        if (xhr.status < 200 || xhr.status >= 300 || envelope.status === "error") {
          reject(new Error(uploadFailureMessage(xhr, envelope)));
          return;
        }
        resolve(envelope.data || envelope);
      };
      xhr.send(chunk);
    });
  }

  function parseEnvelope(text) {
    try {
      return JSON.parse(text || "{}");
    } catch {
      return { message: text || "" };
    }
  }

  function responseLike(response, text) {
    return { status: response.status, responseText: text };
  }

  function balanceForToken(token) {
    if (!token || !Array.isArray(walletBalances)) return "";
    const wanted = String(token.address || "").toLowerCase();
    const row = walletBalances.find((entry) => String(entry?.pay_token || "").toLowerCase() === wanted);
    if (!row || row.balance == null) return "";
    return formatWalletUnitsDisplay(row.balance, token.decimals);
  }

  function displayNetworkLabel() {
    const label = typeof walletNetwork?.label === "string" ? walletNetwork.label.trim() : "";
    return label || "Base";
  }

  function renderWalletContext() {
    const networkName = displayNetworkLabel();
    if (els.walletContextPill) {
      const parts = offeredPayTokens
        .map((token) => {
          const formatted = balanceForToken(token);
          return formatted ? `${formatted} ${token.symbol}` : "";
        })
        .filter(Boolean);
      const balanceText = parts.length ? ` · ${parts.join(" · ")}` : "";
      els.walletContextPill.replaceChildren();
      const dot = document.createElement("span");
      dot.className = "net-dot";
      els.walletContextPill.append(dot, document.createTextNode(`${networkName}${balanceText}`));
    }
    if (els.reviewNetworkValue) {
      els.reviewNetworkValue.textContent = networkName;
    }
  }

  function formatSelectedChannelLabel({ includeAddress = false } = {}) {
    const value = selectedChannel();
    if (!value) return "Choose a channel";
    const match = offeredChannels.find((ch) => String(ch.address || "").toLowerCase() === value.toLowerCase());
    if (!match?.name) return shortAddress(value);
    return includeAddress ? `${match.name} (${shortAddress(value)})` : match.name;
  }

  function navigateToStep(stepId) {
    if (stepId === activeStep) return;
    setActiveStep(stepId);
    if (activeStep !== stepId) return;
    // Only explicit navigation moves focus. Validation also refreshes the current step.
    els.studioStepper?.querySelector('[aria-current="step"]')?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }

  function setActiveStep(stepId) {
    const allowed = new Set(["step-choose", "step-describe", "step-publish", "step-done"]);
    if (!allowed.has(stepId)) return;
    if (stepId === "step-done" && !listed) return;
    activeStep = stepId;
    for (const id of allowed) {
      const panel = document.getElementById(id);
      if (panel) panel.classList.toggle("active", id === stepId);
    }
    if (els.studioStepper) {
      els.studioStepper.querySelectorAll(".stepper-item").forEach((item) => {
        const target = item.dataset.stepTarget;
        const isCurrent = target === stepId;
        item.classList.toggle("active", isCurrent);
        if (target === "step-done") {
          item.disabled = !listed;
        }
        if (isCurrent) item.setAttribute("aria-current", "step");
        else item.removeAttribute("aria-current");
      });
    }
  }

  function setChannelCreateStatus(text, kind) {
    if (!els.channelCreateStatus) return;
    els.channelCreateStatus.textContent = text || "";
    els.channelCreateStatus.className = `status${kind ? ` ${kind}` : ""}`;
  }

  const pendingChannelCreateIds = new Map();

  function channelCreateIntentKey(name, uri) {
    return `elastos:creator:channel-create:${name}\0${uri}`;
  }

  function getOrCreateChannelRequestId(name, uri) {
    const key = channelCreateIntentKey(name, uri);
    try {
      const saved = window.sessionStorage?.getItem(key);
      if (saved) return saved;
    } catch {}
    if (pendingChannelCreateIds.has(key)) return pendingChannelCreateIds.get(key);
    const id = window.crypto?.randomUUID?.()
      || `chan-${Date.now()}-${Math.random().toString(16).slice(2)}`;
    pendingChannelCreateIds.set(key, id);
    try {
      window.sessionStorage?.setItem(key, id);
    } catch {}
    return id;
  }

  function clearChannelRequestId(name, uri) {
    const key = channelCreateIntentKey(name, uri);
    pendingChannelCreateIds.delete(key);
    try {
      window.sessionStorage?.removeItem(key);
    } catch {}
  }

  async function createInlineChannel() {
    if (channelCreating) return;
    const name = (els.newChannelName?.value || "").trim();
    const uri = (els.newChannelUri?.value || "").trim();
    if (!name) {
      setChannelCreateStatus("Enter a channel name.", "err");
      els.newChannelName?.focus();
      return;
    }
    const requestId = getOrCreateChannelRequestId(name, uri);
    channelCreating = true;
    if (els.btnDeployChannel) els.btnDeployChannel.disabled = true;
    if (els.btnCancelChannel) els.btnCancelChannel.disabled = true;
    setChannelCreateStatus("Preparing channel transaction...", "");
    try {
      const deadline = Date.now() + 120_000;
      for (;;) {
        const response = await fetch("/api/creator/channels/create", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            accept: "application/json",
            "x-elastos-home-token": homeToken,
          },
          body: JSON.stringify({ name, uri, request_id: requestId }),
        });
        const answer = await response.json().catch(() => ({}));
        if (!response.ok) {
          // Only Runtime can tell us that this transaction can no longer settle.
          // An uncertain response must keep its original request for reconciliation.
          if (answer.code === "channel_create_reverted" || answer.code === "transaction_cannot_land") {
            clearChannelRequestId(name, uri);
          }
          throw new Error(answer.error || answer.message || "Channel creation failed.");
        }
        if (answer.status === "confirmed" && answer.address) {
          clearChannelRequestId(name, uri);
          await loadChannels();
          if (els.channel) {
            els.channel.value = String(answer.address).toLowerCase();
            els.channelManual?.classList.add("hidden");
          }
          if (els.newChannelName) els.newChannelName.value = "";
          if (els.newChannelUri) els.newChannelUri.value = "";
          els.channelCreateConfig?.classList.add("hidden");
          setChannelCreateStatus("", "");
          setStatus(`Created channel "${name}" and selected it.`, "ok");
          refreshSubmitEnabled();
          return;
        }
        if (answer.status === "declined" || answer.status === "expired") {
          clearChannelRequestId(name, uri);
          throw new Error(answer.status === "expired"
            ? "Approval expired. Try again to request a new approval."
            : "Channel creation was declined in your wallet.");
        }
        if (Date.now() >= deadline) {
          throw new Error("Timed out waiting for channel creation. Check Wallet and try again.");
        }
        if (answer.status === "awaiting_approval") {
          setChannelCreateStatus(formatChannelCreateApprovalStatus(answer), "");
        } else if (answer.status === "awaiting_chain_settlement" || answer.status === "awaiting_external_wallet_result") {
          setChannelCreateStatus(formatChannelCreatePendingStatus(answer), "");
        }
        await sleep(PENDING_POLL_INTERVAL_MS);
      }
    } catch (error) {
      setChannelCreateStatus(String(error?.message || "Channel creation failed."), "err");
    } finally {
      channelCreating = false;
      if (els.btnDeployChannel) els.btnDeployChannel.disabled = false;
      if (els.btnCancelChannel) els.btnCancelChannel.disabled = false;
    }
  }

  function updateStudioChrome() {
    renderWalletContext();
    if (els.titleCharCount && els.title) {
      els.titleCharCount.textContent = `${els.title.value.length} / 120`;
    }
    if (els.descCharCount && els.desc) {
      els.descCharCount.textContent = `${els.desc.value.length} / 2000`;
    }
    const token = selectedPayToken();
    if (els.currencyBalanceHint) {
      const available = token ? balanceForToken(token) : "";
      els.currencyBalanceHint.textContent = available
        ? `Available: ${available} ${token.symbol} (${displayNetworkLabel()}).`
        : "Offered by this Home's configuration.";
    }
    const copiesText = (els.copiesInput?.value || "").trim();
    document.querySelectorAll("[data-copies-preset]").forEach((btn) => {
      btn.classList.toggle("active", copiesText === (btn.dataset.copiesPreset || ""));
    });
    const royaltyRows = collectRoyaltyRows();
    const resellerUnits = resellerCutDeciPercent();
    if (els.resellerCutHint) {
      els.resellerCutHint.textContent = resaleSplitCopy(resellerUnits);
    }
    let proceedsDisplay = "Enter a price";
    let reviewProceedsDisplay = "Enter a price";
    if (els.proceedsPreview && els.proceedsNetText && els.proceedsDetail) {
      if (!isPaidMethod()) {
        els.proceedsPreview.hidden = true;
        proceedsDisplay = "Free release";
        reviewProceedsDisplay = "Free release";
      } else {
        els.proceedsPreview.hidden = false;
        const breakdown = computePayoutBreakdown(els.priceInput?.value || "", token, royaltyRows);
        let grossSuffix = "";
        try {
          const copiesRaw = (els.copiesInput?.value || "").trim();
          if (token && /^\d+$/.test(copiesRaw)) {
            const copiesCount = BigInt(copiesRaw);
            const unitBase = BigInt(scaleAmountToBaseUnits(els.priceInput?.value || "", token.decimals, token.symbol));
            if (copiesCount > 1n && unitBase > 0n) {
              grossSuffix = ` · ${formatBaseUnits((unitBase * copiesCount).toString(), token.decimals)} ${token.symbol} gross total`;
            }
          }
        } catch {}
        proceedsDisplay = breakdown.netText;
        reviewProceedsDisplay = breakdown.summaryText;
        els.proceedsNetText.textContent = proceedsDisplay;
        const primaryDetail = breakdown.detailText || "95% creator payout · 5% protocol share on primary sales";
        els.proceedsDetail.textContent = accessMethod === "buy_and_resell"
          ? `${primaryDetail} · ${resaleSplitCopy(resellerUnits)}${grossSuffix}`
          : `${primaryDetail}${grossSuffix}.`;
      }
    }
    const source = selectedFile || resumeTarget;
    const mediaReady = Boolean(source) && !fileTypeRefusal(source.name);
    const channelAddr = selectedChannel();
    const chooseReady = mediaReady && Boolean(channelAddr)
      && Boolean(validCopiesAndPrice()) && poolsReady && Boolean(selectedPoolDid());
    const describeReady = Boolean(els.title?.value.trim())
      && validResellerCut() && (!isPaidMethod() || royaltySplitValidation(royaltyRows).ok);
    const poolLabel = !poolsReady
      ? "Checking pools…"
      : offeredPools.find((p) => p.poolDid === selectedPoolDid())?.label || (selectedPoolDid() ? "Default pool ready" : "Connect a hosting pool");
    if (els.reviewTitle) els.reviewTitle.textContent = els.title?.value.trim() || "Protected content";
    if (els.reviewChannel) els.reviewChannel.textContent = formatSelectedChannelLabel();
    if (els.reviewTermsValue) {
      if (!isPaidMethod()) {
        els.reviewTermsValue.textContent = "Free access (no sale)";
      } else {
        const terms = validCopiesAndPrice();
        els.reviewTermsValue.textContent = terms && token
          ? `${els.copiesInput.value.trim()} ${els.copiesInput.value.trim() === "1" ? "copy" : "copies"} · ${terms.price} ${token.symbol}`
          : "Enter price & copies";
      }
    }
    if (els.reviewAccessValue) {
      let accessSummary = !isPaidMethod()
        ? "Free access (no resale)"
        : accessMethod === "buy_and_resell"
        ? `Buy & resell (${resaleSplitCopy(resellerUnits)})`
        : "Buy once (no resale)";
      if (isPaidMethod()) {
        const rows = royaltyRows.filter((row) => row?.protocol !== true);
        if (rows.length > 1) {
          accessSummary += ` · ${rows.length} royalty recipients`;
        }
      }
      els.reviewAccessValue.textContent = accessSummary;
    }
    if (els.reviewProceedsValue) {
      els.reviewProceedsValue.textContent = reviewProceedsDisplay;
    }
    renderPreviewSummary();
    const exploreOn = publicMetadataGateState === "ready";
    if (els.reviewVisibilityValue) {
      els.reviewVisibilityValue.textContent = exploreOn ? "Public in Marketplace" : "Shareable link only";
    }
    if (els.reviewChannelAddress) {
      els.reviewChannelAddress.textContent = channelAddr || "—";
    }
    if (els.reviewPoolValue) {
      els.reviewPoolValue.textContent = poolLabel;
    }
    if (els.reviewShareFormat) {
      els.reviewShareFormat.textContent = exploreOn
        ? "Public catalog listing + shareable elastos:// link"
        : "Shareable elastos:// link";
    }
    const stepStates = studioStepStates({
      listed,
      chooseReady,
      describeReady,
      legalAttested: Boolean(els.legalAttest?.checked),
    });
    for (const [id, done] of stepStates) {
      const card = document.getElementById(id);
      if (card) card.classList.toggle("step-complete", done);
      const pill = els.studioStepper?.querySelector(`[data-step-target="${id}"]`);
      if (pill) pill.classList.toggle("done", done);
    }
    setActiveStep(!listed && activeStep === "step-done" ? "step-choose" : activeStep);
  }

  function renderReceiptSummary(published, terms) {
    if (!els.receiptSummaryGrid) return;
    const token = selectedPayToken();
    const recordedTitle = String(
      published?.title || published?.metadata?.name || published?.listing?.title || "",
    ).trim();
    const recordedChannel = String(published?.channel || published?.terms?.channel || "").trim();
    const channelMatch = recordedChannel
      ? offeredChannels.find((ch) => String(ch.address || "").toLowerCase() === recordedChannel.toLowerCase())
      : null;
    const channelLabel = recordedChannel
      ? (channelMatch?.name || shortAddress(recordedChannel))
      : formatSelectedChannelLabel();
    if (els.receiptChannelAddress) {
      const contract = recordedChannel || selectedChannel();
      els.receiptChannelAddress.textContent = contract ? `Channel ${contract}` : "";
      els.receiptChannelAddress.hidden = !contract;
    }
    const termsText = formatReceiptTerms(published, terms, offeredPayTokens, {
      isPaid: isPaidMethod(),
      copies: els.copiesInput?.value,
      price: els.priceInput?.value,
      symbol: token?.symbol,
    });
    const proceedsText = formatReceiptProceeds(published, terms, offeredPayTokens, {
      isPaid: isPaidMethod(),
      price: els.priceInput?.value,
      symbol: token?.symbol,
    });
    const confirmedPublic = published?.public_metadata_published === true
      || published?.catalog_visible === true
      || (publicMetadataGateState === "ready" && published?.public_metadata_status === "published");
    const visibilityText = confirmedPublic
      ? "Public in Marketplace"
      : lastListingShareLink
      ? "Available by link"
      : "Minted on your Home";
    const entries = [
      ["Title", recordedTitle || els.title?.value.trim() || "Protected content"],
      ["Channel", channelLabel],
      ["Terms", termsText],
      ["Your proceeds", proceedsText],
      ["Visibility", visibilityText],
    ];
    els.receiptSummaryGrid.replaceChildren(...entries.map(([label, value]) => {
      const wrap = document.createElement("div");
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      dd.textContent = value;
      wrap.append(dt, dd);
      return wrap;
    }));
    els.receiptSummaryGrid.hidden = false;
  }

  function uploadFailureMessage(xhr, envelope) {
    const body = String(envelope.message || envelope.error || xhr.responseText || "");
    if (xhr.status === 413 || /request entity too large|nginx/i.test(body)) {
      return "This file exceeds the 200 MiB upload limit.";
    }
    return body || `Upload failed: ${xhr.status}`;
  }
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  bootCreatorApp();
}
