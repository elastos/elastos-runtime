import assert from "node:assert/strict";
import test from "node:test";

import { createLibraryPreview, MEDIA_PREVIEW_MAX_BYTES } from "./preview.js";

function createFakeDialog() {
  const listeners = new Map();
  const classes = new Set(["hidden"]);
  const elements = new Map();
  return {
    innerHTML: "",
    dataset: {},
    classList: {
      add(name) {
        classes.add(name);
      },
      remove(name) {
        classes.delete(name);
      },
      contains(name) {
        return classes.has(name);
      },
      toggle(name, force) {
        const next = force === undefined ? !classes.has(name) : Boolean(force);
        if (next) classes.add(name);
        else classes.delete(name);
        return next;
      },
    },
    addEventListener(type, fn) {
      const list = listeners.get(type) || [];
      list.push(fn);
      listeners.set(type, list);
    },
    querySelector(selector) {
      if (selector === ".preview-image") {
        if (!elements.has(selector)) {
          const imgClasses = new Set();
          elements.set(selector, {
            naturalWidth: 1920,
            naturalHeight: 1080,
            classList: {
              toggle(name, force) {
                if (force) imgClasses.add(name);
                else imgClasses.delete(name);
              },
              contains: (name) => imgClasses.has(name),
            },
            addEventListener() {},
          });
        }
        return elements.get(selector);
      }
      if (selector === "[data-preview-zoom]") {
        if (!elements.has(selector)) {
          const attrs = new Map();
          elements.set(selector, {
            textContent: "100%",
            setAttribute(k, v) {
              attrs.set(k, v);
            },
            getAttribute: (k) => attrs.get(k),
          });
        }
        return elements.get(selector);
      }
      return null;
    },
    dispatchClick(closestMap) {
      const event = {
        target: {
          closest(selector) {
            return closestMap[selector] || null;
          },
        },
      };
      for (const fn of listeners.get("click") || []) {
        fn(event);
      }
    },
  };
}

function createPreviewHarness({
  createPreviewStreamUrl,
  objects = [],
  downloadObjectRaw,
  downloadObject,
  showProperties,
} = {}) {
  const dialog = createFakeDialog();
  const state = { objects, previewUrl: "" };
  const statuses = [];
  const propsShown = [];
  const revoked = [];
  const prevCreateObjectURL = URL.createObjectURL;
  const prevRevokeObjectURL = URL.revokeObjectURL;
  let seq = 0;
  URL.createObjectURL = () => `blob:test-${++seq}`;
  URL.revokeObjectURL = (url) => {
    revoked.push(url);
  };

  const preview = createLibraryPreview({
    createPreviewStreamUrl,
    dialog,
    downloadObject: downloadObject || (async () => {}),
    downloadObjectRaw,
    providerApi: async () => {
      throw new Error("providerApi(read) should not be used when downloadObjectRaw is available");
    },
    setStatus(msg, opts) {
      statuses.push({ msg, opts });
    },
    showProperties: showProperties || ((obj) => propsShown.push(obj.uri)),
    state,
    visibleObjects: () => state.objects,
  });

  return {
    cleanup() {
      URL.createObjectURL = prevCreateObjectURL;
      URL.revokeObjectURL = prevRevokeObjectURL;
    },
    dialog,
    preview,
    propsShown,
    revoked,
    state,
    statuses,
  };
}

test("Library previews 12.4 MB MP4 video via downloadObjectRaw inside cinema lightbox", async () => {
  const video = {
    uri: "localhost://Library/Videos/the-second-seat.mp4",
    name: "the-second-seat.mp4",
    mime: "video/mp4",
    size: 12_386_086,
  };
  const photo = {
    uri: "localhost://Library/Videos/poster.png",
    name: "poster.png",
    mime: "image/png",
    size: 120_000,
  };
  const rawCalls = [];
  const h = createPreviewHarness({
    objects: [video, photo],
    downloadObjectRaw: async ({ uri }) => {
      rawCalls.push(uri);
      return { blob: new Blob(["video-bytes"], { type: "video/mp4" }), filename: "the-second-seat.mp4" };
    },
  });

  try {
    await h.preview.previewObject(video);
    assert.deepEqual(rawCalls, [video.uri]);
    assert.equal(h.propsShown.length, 0);
    assert.equal(h.dialog.classList.contains("hidden"), false);
    assert.match(h.dialog.innerHTML, /class="dialog-card preview-lightbox"/);
    assert.match(h.dialog.innerHTML, /<video class="preview-video" src="blob:test-1" controls playsinline autoplay>/);
    assert.match(h.dialog.innerHTML, /1 \/ 2/);
    assert.deepEqual(h.statuses, [{ msg: "", opts: undefined }]);

    // Sibling navigation advances cleanly to the next previewable item.
    const moved = await h.preview.navigatePreview(1);
    assert.equal(moved, true);
    assert.equal(h.dialog.dataset.previewUri, photo.uri);
    assert.deepEqual(h.revoked, ["blob:test-1"]);
    assert.match(h.dialog.innerHTML, /<img class="preview-image" src="blob:test-2"/);
    assert.match(h.dialog.innerHTML, /data-preview-zoom/);
  } finally {
    h.cleanup();
  }
});

test("Oversized files render an in-lightbox Download fallback instead of opening Properties", async () => {
  const huge = {
    uri: "localhost://Library/Videos/huge.mp4",
    name: "huge.mp4",
    mime: "video/mp4",
    size: MEDIA_PREVIEW_MAX_BYTES + 1024,
  };
  let downloaded = "";
  const h = createPreviewHarness({
    objects: [huge],
    downloadObjectRaw: async () => {
      throw new Error("should not fetch oversized video");
    },
    downloadObject: async (obj) => {
      downloaded = obj.uri;
    },
  });

  try {
    await h.preview.previewObject(huge);
    assert.equal(h.propsShown.length, 0);
    assert.match(h.dialog.innerHTML, /too large to preview/i);
    assert.match(h.dialog.innerHTML, /data-preview-download/);

    h.dialog.dispatchClick({ "[data-preview-download]": {} });
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(downloaded, huge.uri);
  } finally {
    h.cleanup();
  }
});

test("Closing preview mid-flight cancels stale blob swap without mutating closed dialog", async () => {
  let resolveFetch;
  const clip = {
    uri: "localhost://Library/Videos/clip.mp4",
    name: "clip.mp4",
    mime: "video/mp4",
    size: 5_000_000,
  };
  const h = createPreviewHarness({
    objects: [clip],
    downloadObjectRaw: () =>
      new Promise((resolve) => {
        resolveFetch = resolve;
      }),
  });

  try {
    const pending = h.preview.previewObject(clip);
    h.preview.revokePreviewUrl();
    h.dialog.classList.add("hidden");
    delete h.dialog.dataset.previewUri;
    h.dialog.innerHTML = "";

    resolveFetch({ blob: new Blob(["bytes"], { type: "video/mp4" }), filename: "clip.mp4" });
    await pending;

    assert.equal(h.dialog.innerHTML, "");
    assert.equal(h.state.previewUrl, "");
  } finally {
    h.cleanup();
  }
});

test("Library streams >100 MiB MP4 video and audio over Range-capable preview stream URL without blob buffering", async () => {
  const feature = {
    uri: "localhost://Library/Videos/feature-150mb.mp4",
    name: "feature-150mb.mp4",
    mime: "video/mp4",
    size: 150 * 1024 * 1024,
  };
  const h = createPreviewHarness({
    objects: [feature],
    createPreviewStreamUrl: async ({ uri }) =>
      `/api/provider/object/download/raw?uri=${encodeURIComponent(uri)}&preview_ticket=deadbeef&disposition=inline`,
    downloadObjectRaw: async () => {
      throw new Error("streamed video must not buffer full blob via downloadObjectRaw");
    },
  });

  try {
    await h.preview.previewObject(feature);
    assert.equal(h.dialog.dataset.previewUri, feature.uri);
    assert.equal(h.dialog.classList.contains("hidden"), false);
    assert.match(h.dialog.innerHTML, /<video class="preview-video"/);
    assert.match(h.dialog.innerHTML, /preview_ticket=deadbeef/);
    assert.match(h.dialog.innerHTML, /disposition=inline/);
    assert.equal(h.state.previewUrl, "");
  } finally {
    h.cleanup();
  }
});
