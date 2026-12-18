import assert from "node:assert/strict";
import test from "node:test";
import { createContentReader, MAX_PREVIEW_BYTES } from "./content-reads.js";
import { createPreviewDialog, publicPreview } from "./listing-preview.js";

const CID = "bafy" + "a".repeat(55);
const header = Uint8Array.from([0, 0, 0, 24, 102, 116, 121, 112, 105, 115, 111, 109]);
const media = { previewURL: "self://preview.mp4", previewDuration: 5, mimeType: "video/mp4" };

test("only an explicit short public sibling can offer a preview", () => {
  assert.deepEqual(publicPreview({ media }), { seconds: 5, type: "video" });
  assert.deepEqual(publicPreview({ media: { ...media, mimeType: "audio/mpeg", previewDuration: 60 } }),
    { seconds: 60, type: "audio" });
  assert.equal(publicPreview({ media: { uri: "ipfs://" + CID } }), null);
  for (const previewURL of ["https://example.org/a.mp4", "ipfs://" + CID, "self://../preview.mp4", "self://preview.mp4?x=1"]) {
    assert.equal(publicPreview({ media: { ...media, previewURL } }), null);
  }
  for (const previewDuration of [0, 4, 61, 5.5, 12, null, "5"]) {
    assert.equal(publicPreview({ media: { ...media, previewDuration } }), null);
  }
  assert.equal(publicPreview({ media: { ...media, mimeType: "image/jpeg" } }), null);
});

test("the preview read follows a renewed launch and uses only the metadata folder", async () => {
  const calls = [];
  const reader = createContentReader({
    token: "old", fetchImpl: async (url, options) => {
      calls.push({ url, options });
      return new Response(header, { headers: { "content-type": "application/octet-stream" } });
    },
  });
  const signal = new AbortController().signal;
  reader.setToken("current");
  assert.equal(await reader.preview(CID + "/other", "audio/mp4", signal), null);
  assert.equal(await reader.preview(CID, "text/html", signal), null);
  assert.equal(await reader.preview(CID, "audio/mp4", AbortSignal.abort()), null);
  const blob = await reader.preview(CID, "audio/mp4", signal);
  assert.equal(blob.type, "audio/mp4");
  assert.equal(blob.size, header.length);
  assert.deepEqual(calls, [{ url: "/content/" + CID + "/preview.mp4", options: {
    headers: { accept: "audio/mp4", "x-elastos-home-token": "current" }, redirect: "error", signal,
  } }]);
});

test("declared and streamed oversized previews cancel immediately, even with a false length", async () => {
  for (const length of [null, "12", String(MAX_PREVIEW_BYTES + 1)]) {
    let cancelled = false;
    let reads = 0;
    const headers = length === null ? {} : { "content-length": length };
    const response = new Response(new ReadableStream({
      pull(controller) {
        reads++;
        controller.enqueue(reads === 1 ? header : new Uint8Array(MAX_PREVIEW_BYTES));
      },
      cancel() { cancelled = true; },
    }, { highWaterMark: 0 }), { headers });
    const reader = createContentReader({ token: "t", fetchImpl: async () => response });
    assert.equal(await reader.preview(CID, "video/mp4", new AbortController().signal), null);
    assert.equal(cancelled, true);
    assert.equal(reads, Number(length) > MAX_PREVIEW_BYTES ? 0 : 2);
  }
});

test("the exact byte limit is accepted, and an invalid or missing MP4 fails", async () => {
  const exact = new Uint8Array(MAX_PREVIEW_BYTES);
  exact.set(header);
  for (const bytes of [exact, new Uint8Array(0), new TextEncoder().encode("<html>oops</html>")]) {
    const reader = createContentReader({ token: "t", fetchImpl: async () => new Response(bytes) });
    const blob = await reader.preview(CID, "video/mp4", new AbortController().signal);
    assert.equal(blob?.size || 0, bytes === exact ? MAX_PREVIEW_BYTES : 0);
  }
});

class Element extends EventTarget {
  dataset = {};
  hidden = false;
  focus() {}
  setAttribute() {}
  removeAttribute() {}
  remove() { this.removed = true; }
  append(child) { this.child = child; }
  showModal() { this.open = true; }
  close() { this.open = false; this.dispatchEvent(new Event("close")); }
  play() { this.played = true; return Promise.resolve(); }
  pause() { this.played = false; }
  load() {}
}

test("a failed preview retries, validates duration, and always releases the player and blob", async (t) => {
  const dialog = new Element();
  const nodes = new Map();
  dialog.querySelector = (key) => {
    if (!nodes.has(key)) nodes.set(key, new Element());
    return nodes.get(key);
  };
  const revoked = [];
  t.mock.method(URL, "revokeObjectURL", (url) => revoked.push(url));
  t.mock.method(URL, "createObjectURL", () => "blob:preview");
  globalThis.document = { createElement: (tag) => {
    assert.equal(tag, "audio");
    return new Element();
  } };
  t.after(() => { delete globalThis.document; });
  const button = { isConnected: true, dataset: { previewType: "audio", previewCid: CID,
    previewTitle: "My track", previewDuration: "5" } };
  let calls = 0;
  const preview = createPreviewDialog(dialog, {
    preview: async () => ++calls === 1 ? null : new Blob([header]),
  });
  await preview.play(button);
  const retry = dialog.querySelector("[data-retry-preview]");
  assert.equal(retry.hidden, false);
  retry.dispatchEvent(new Event("click"));
  await new Promise((resolve) => setImmediate(resolve));
  const frame = dialog.querySelector("[data-preview-frame]");
  const bad = frame.child;
  bad.duration = 10;
  bad.dispatchEvent(new Event("loadedmetadata"));
  assert.equal(bad.removed, true);
  assert.equal(retry.hidden, false);
  await preview.play(button);
  const player = frame.child;
  player.duration = 5;
  player.dispatchEvent(new Event("loadedmetadata"));
  assert.equal(player.controls, true);
  assert.equal(player.played, true);
  dialog.close();
  assert.equal(player.played, false);
  assert.equal(player.removed, true);
  assert.deepEqual(revoked, ["blob:preview", "blob:preview"]);
});

test("leaving before a preview arrives aborts the read and prevents delayed playback", async () => {
  let finish, signal;
  const dialog = new Element();
  dialog.querySelector = () => new Element();
  const preview = createPreviewDialog(dialog, {
    preview: (_, __, active) => new Promise((resolve) => { finish = resolve; signal = active; }),
  });
  const pending = preview.play({ dataset: {}, isConnected: true });
  preview.close();
  assert.equal(signal.aborted, true);
  finish(new Blob([header]));
  await pending;
  assert.equal(dialog.open, false);
});
