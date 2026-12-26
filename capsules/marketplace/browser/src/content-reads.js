// Marketplace reads item covers and metadata from this Home's own content
// store at `/content/<cid>[/<path>]`, with its Home token. The gateway serves
// that store to this Home's own apps only, so a raw `/ipfs/` route or a plain
// `<img src>`, which carries no token, is refused on an ordinary Home.

const CID_RE = /^(Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{45,95})$/;
// As many reads at once as the card access watch allows.
export const CONTENT_READ_CONCURRENCY = 4;
export const MAX_PREVIEW_BYTES = 3 * 1024 * 1024;

// A content holder can omit Content-Length or send more than it announced.
// Never materialize an unchecked response or retain an unbounded chunk list.
async function previewBlob(response, mime) {
  const reader = response.body?.getReader();
  if (!reader) return null;
  try {
    const length = response.headers.get("content-length");
    if (!response.ok || (length !== null && (!/^\d+$/.test(length)
        || Number(length) > MAX_PREVIEW_BYTES || Number(length) === 0))) return null;
    const bytes = new Uint8Array(MAX_PREVIEW_BYTES);
    let size = 0;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value.byteLength > MAX_PREVIEW_BYTES - size) return null;
      bytes.set(value, size);
      size += value.byteLength;
    }
    // Runtime creates a fast-start MP4. The generic content route can
    // serve it as application/octet-stream, so set its type here.
    if (size < 12 || String.fromCharCode(...bytes.subarray(4, 8)) !== "ftyp") return null;
    return new Blob([bytes.subarray(0, size)], { type: mime });
  } finally {
    reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export function contentReadPath(cid, path = "") {
  const value = String(cid || "").trim();
  if (!CID_RE.test(value)) {
    return "";
  }
  const file = String(path || "")
    .split("/")
    .filter(Boolean)
    .map(encodeURIComponent)
    .join("/");
  return file ? `/content/${value}/${file}` : `/content/${value}`;
}

// One reader per page: each CID's cover is read once and kept as a blob URL
// for the life of the page, and at most `limit` reads run at a time. Home
// renews the page's token (`setToken`); each read carries the current one.
export function createContentReader({
  token: launchToken,
  fetchImpl = (...args) => fetch(...args),
  createObjectURL = (blob) => URL.createObjectURL(blob),
  limit = CONTENT_READ_CONCURRENCY,
}) {
  let token = launchToken;
  let active = 0;
  const waiting = [];
  const images = new Map();
  const ready = new Map();

  async function withSlot(task) {
    if (active >= limit) {
      // A finished read hands its slot straight to the next one waiting.
      await new Promise((resolve) => waiting.push(resolve));
    } else {
      active += 1;
    }
    try {
      return await task();
    } finally {
      const next = waiting.shift();
      if (next) {
        next();
      } else {
        active -= 1;
      }
    }
  }

  async function read(cid, path, accept) {
    const route = contentReadPath(cid, path);
    if (!route) {
      return null;
    }
    return withSlot(async () => {
      const response = await fetchImpl(route, {
        headers: { accept, "x-elastos-home-token": token },
      });
      return response.ok ? response : null;
    });
  }

  return {
    setToken(value) {
      token = value;
    },
    // A preview is a fixed sibling of metadata.json. Its URL is never
    // supplied by the publisher and its bytes are held only while open.
    async preview(cid, mime, signal) {
      const route = contentReadPath(cid, "preview.mp4");
      if (!route || !["audio/mp4", "video/mp4"].includes(mime)) return null;
      return withSlot(async () => {
        if (!token || signal.aborted) return null;
        const response = await fetchImpl(route, {
          headers: { accept: mime, "x-elastos-home-token": token },
          redirect: "error",
          signal,
        });
        return previewBlob(response, mime);
      });
    },
    // The parsed document, or null when this Home cannot read it.
    async json(cid, path) {
      try {
        const response = await read(cid, path, "application/json");
        return response ? await response.json() : null;
      } catch {
        return null;
      }
    },
    // A blob URL for the image, or "" when this Home cannot read it.
    imageUrl(cid) {
      const key = String(cid || "").trim();
      if (!images.has(key)) {
        images.set(key, (async () => {
          let url = "";
          try {
            const response = await read(key, "", "image/*");
            url = response ? createObjectURL(await response.blob()) : "";
          } catch {
            url = "";
          }
          ready.set(key, url);
          return url;
        })());
      }
      return images.get(key);
    },
    // The answer already read for this cover, if any, so a repaint shows it
    // at once instead of waiting a turn.
    readyImageUrl(cid) {
      return ready.get(String(cid || "").trim());
    },
  };
}

// Gives every `<img data-content-cid>` under `root` its cover. An image this
// Home cannot read fails like any broken image, so the card shows its glyph.
export function hydrateContentImages(root, reader) {
  for (const image of root.querySelectorAll("img[data-content-cid]")) {
    if (image.dataset.contentRequested === "true") {
      continue;
    }
    image.dataset.contentRequested = "true";
    const show = (url) => {
      if (url) {
        image.src = url;
      } else {
        image.dispatchEvent(new Event("error"));
      }
    };
    const known = reader.readyImageUrl?.(image.dataset.contentCid);
    if (known === undefined) {
      reader.imageUrl(image.dataset.contentCid).then(show);
    } else {
      show(known);
    }
  }
}
