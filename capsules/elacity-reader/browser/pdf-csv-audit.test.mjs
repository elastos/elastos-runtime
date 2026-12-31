import assert from "node:assert/strict";
import test from "node:test";

import { renderPdf, renderText } from "./render.js";

function createFakeElement(tag) {
  const listeners = new Map();
  const attrs = new Map();
  return {
    tagName: tag.toUpperCase(),
    className: "",
    textContent: "",
    type: "",
    placeholder: "",
    disabled: false,
    hidden: false,
    scrollTop: 0,
    width: 0,
    height: 0,
    clientWidth: 640,
    style: {},
    dataset: {},
    parentElement: null,
    children: [],
    get firstChild() {
      return this.children[0] || null;
    },
    appendChild(child) {
      child.parentElement = this;
      child.ownerDocument = this.ownerDocument;
      this.children.push(child);
      return child;
    },
    removeChild(child) {
      this.children = this.children.filter((entry) => entry !== child);
      if (child.parentElement === this) child.parentElement = null;
    },
    setAttribute(name, value) {
      attrs.set(name, String(value));
    },
    getAttribute(name) {
      return attrs.get(name) ?? null;
    },
    addEventListener(name, handler) {
      const list = listeners.get(name) || [];
      list.push(handler);
      listeners.set(name, list);
    },
    dispatch(name, event = {}) {
      for (const handler of listeners.get(name) || []) {
        handler(event);
      }
    },
    getContext(kind) {
      if (kind !== "2d") return null;
      return {};
    },
  };
}

function createStage() {
  const doc = { createElement: (tag) => createFakeElement(tag) };
  const stage = createFakeElement("div");
  stage.ownerDocument = doc;
  const prevGetComputedStyle = globalThis.getComputedStyle;
  globalThis.getComputedStyle = () => ({ paddingLeft: "0", paddingRight: "0" });
  return {
    stage,
    restore() {
      globalThis.getComputedStyle = prevGetComputedStyle;
    },
  };
}

function collectText(node, selectorClass = null) {
  const out = [];
  function walk(current) {
    if (!current) return;
    if (!selectorClass || String(current.className || "").split(/\s+/).includes(selectorClass)) {
      if (current.textContent) out.push(current.textContent);
    }
    for (const child of current.children || []) walk(child);
  }
  walk(node);
  return out;
}

function makeDeferredPdfLibrary({ failPage = null, failError = null } = {}) {
  const renders = [];
  let activeRenders = 0;
  let maxConcurrentRenders = 0;
  let destroyed = false;

  const pdfLib = {
    GlobalWorkerOptions: {},
    getDocument() {
      return {
        promise: Promise.resolve({
          numPages: 3,
          destroy() {
            destroyed = true;
          },
          async getPage(pageNumber) {
            return {
              getViewport({ scale }) {
                return { width: 400 * scale, height: 600 * scale };
              },
              cleanup() {},
              render({ viewport }) {
                activeRenders += 1;
                maxConcurrentRenders = Math.max(maxConcurrentRenders, activeRenders);
                let resolve;
                let reject;
                let settled = false;
                const promise = new Promise((res, rej) => {
                  resolve = () => {
                    if (settled) return;
                    settled = true;
                    activeRenders -= 1;
                    res();
                  };
                  reject = (err) => {
                    if (settled) return;
                    settled = true;
                    activeRenders -= 1;
                    rej(err);
                  };
                });
                const entry = {
                  pageNumber,
                  scale: viewport.width / 400,
                  cancelled: false,
                  promise,
                  finish() {
                    if (failPage === pageNumber) {
                      reject(failError || new Error("boom"));
                    } else {
                      resolve();
                    }
                  },
                  cancel() {
                    if (this.cancelled) return;
                    this.cancelled = true;
                    const err = new Error("Rendering cancelled");
                    err.name = "RenderingCancelledException";
                    reject(err);
                  },
                };
                renders.push(entry);
                return { promise, cancel: () => entry.cancel() };
              },
            };
          },
        }),
      };
    },
  };

  return {
    renders,
    get maxConcurrentRenders() {
      return maxConcurrentRenders;
    },
    get destroyed() {
      return destroyed;
    },
    loadLibrary: async () => pdfLib,
  };
}

test("M12: PDF zoom during delayed page turn serializes cleanly without rejecting navigation", async () => {
  const { stage, restore } = createStage();
  const mock = makeDeferredPdfLibrary();
  const unhandled = [];
  const onUnhandled = (err) => unhandled.push(err);
  process.on("unhandledRejection", onUnhandled);
  try {
    const view = await renderPdf({ stage, bytes: new Uint8Array([1, 2, 3]), loadLibrary: mock.loadLibrary });
    const nav = view.pager.show(1);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(mock.renders.length, 1);

    const zoom = view.setZoom(1.25);
    assert.equal(zoom, 1.25);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(mock.renders[0].cancelled, true);

    // Navigation promise must resolve cleanly even though zoom superseded its draw.
    await nav;
    mock.renders.at(-1).finish();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(mock.maxConcurrentRenders, 1);
    assert.equal(mock.renders.at(-1).pageNumber, 2);
    // Natural height 600 -> baseScale = min(2, 2400 / 600) = 2 -> effective scale = 2 * 1.25 = 2.5.
    assert.equal(mock.renders.at(-1).scale, 2.5);
    assert.deepEqual(unhandled, []);
  } finally {
    process.off("unhandledRejection", onUnhandled);
    restore();
  }
});

test("M12: rapid zoom/navigation and release mid-draw ignore cancelled renders cleanly", async () => {
  const { stage, restore } = createStage();
  const mock = makeDeferredPdfLibrary();
  const errors = [];
  try {
    const view = await renderPdf({
      stage,
      bytes: new Uint8Array([1, 2, 3]),
      loadLibrary: mock.loadLibrary,
      onError: (err) => errors.push(err),
    });
    const nav = view.pager.show(2);
    await new Promise((r) => setTimeout(r, 5));
    view.setZoom(1.5);
    view.setZoom(1.75);
    await nav;
    await new Promise((r) => setTimeout(r, 10));
    view.release();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(mock.maxConcurrentRenders, 1);
    assert.equal(mock.destroyed, true);
    assert.deepEqual(errors, []);
  } finally {
    restore();
  }
});

test("M12: genuine non-cancellation PDF zoom error reaches onError", async () => {
  const { stage, restore } = createStage();
  const genuine = new Error("canvas draw failed");
  const mock = makeDeferredPdfLibrary({ failPage: 1, failError: genuine });
  const errors = [];
  try {
    const view = await renderPdf({
      stage,
      bytes: new Uint8Array([1, 2, 3]),
      loadLibrary: mock.loadLibrary,
      onError: (err) => errors.push(err),
    });
    view.setZoom(1.25);
    await new Promise((r) => setTimeout(r, 10));
    mock.renders[0].finish();
    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(errors, [genuine]);
  } finally {
    restore();
  }
});

test("L1: CSV preview stops at last complete record and displays partial truncation notice", () => {
  const { stage, restore } = createStage();
  try {
    const encoder = new TextEncoder();
    const csv = 'name,note\nalpha,ok\nbeta,"unterminated\nsecond-line"\ngamma,after\n';
    // Cutoff falls squarely inside beta's quoted multiline field.
    renderText({
      stage,
      bytes: encoder.encode(csv),
      contentType: "text/csv",
      maxCharacters: 34,
    });
    const summary = collectText(stage, "csv-summary").join(" ");
    const notes = collectText(stage, "view-note").join(" ");
    const allCells = collectText(stage);
    assert.match(summary, /partial preview/i);
    assert.match(notes, /complete rows/i);
    assert.ok(allCells.includes("alpha"));
    assert.ok(!allCells.includes("beta"), "partial quoted row must be dropped");
    assert.ok(!allCells.includes("gamma"), "row beyond limit must be excluded");
  } finally {
    restore();
  }
});
