import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

function loadThemeInSandbox({ formFactor = "desktop", isIframe = true } = {}) {
  const listeners = new Map();
  const posted = [];
  const attrs = new Map();
  if (formFactor) {
    attrs.set("data-el-form-factor", formFactor);
  }
  const docElement = {
    dataset: {},
    style: { setProperty() {}, removeProperty() {} },
    getAttribute(name) {
      return attrs.has(name) ? attrs.get(name) : null;
    },
    setAttribute(name, value) {
      attrs.set(name, String(value));
    },
    removeAttribute(name) {
      attrs.delete(name);
    },
    setPointerCapture() {},
    releasePointerCapture() {},
  };
  const win = {
    location: { search: "", hash: "" },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    addEventListener(type, fn) {
      const list = listeners.get(type) || [];
      list.push(fn);
      listeners.set(type, list);
    },
    removeEventListener(type, fn) {
      const list = listeners.get(type) || [];
      listeners.set(type, list.filter((entry) => entry !== fn));
    },
    parent: null,
  };
  win.parent = isIframe
    ? { postMessage(message, targetOrigin) { posted.push({ message, targetOrigin }); } }
    : win;
  const doc = {
    documentElement: docElement,
    addEventListener() {},
    removeEventListener() {},
  };
  const code = readFileSync(new URL("../../_shared/elastos-theme.js", import.meta.url), "utf8");
  vm.runInNewContext(code, { window: win, document: doc, console });
  return {
    posted,
    emit(type, event) {
      for (const fn of listeners.get(type) || []) {
        fn(event);
      }
    },
  };
}

function fakeTarget({ interactive = false, header = false } = {}) {
  return {
    closest(selector) {
      if (interactive && selector.includes("button")) return {};
      if (header && selector.includes(".toolbar")) return {};
      return null;
    },
  };
}

test("elastos-theme relays screen-delta window drag from top chrome band", () => {
  const { posted, emit } = loadThemeInSandbox();
  const target = fakeTarget();
  emit("pointerdown", {
    button: 0,
    pointerId: 7,
    clientX: 300,
    clientY: 20,
    screenX: 500,
    screenY: 120,
    defaultPrevented: false,
    target,
  });
  emit("pointermove", {
    pointerId: 7,
    clientX: 301,
    clientY: 21,
    screenX: 501,
    screenY: 121,
  });
  assert.deepEqual(JSON.parse(JSON.stringify(posted)), [{ message: { type: "elastos:window-drag", phase: "focus" }, targetOrigin: "*" }]);

  emit("pointermove", {
    pointerId: 7,
    clientX: 320,
    clientY: 30,
    screenX: 540,
    screenY: 150,
    preventDefault() {},
  });
  emit("pointerup", {
    pointerId: 7,
    screenX: 560,
    screenY: 165,
  });

  assert.deepEqual(JSON.parse(JSON.stringify(posted.map((entry) => entry.message))), [
    { type: "elastos:window-drag", phase: "focus" },
    { type: "elastos:window-drag", phase: "start", clientX: 300, clientY: 20 },
    { type: "elastos:window-drag", phase: "move", dx: 40, dy: 30 },
    { type: "elastos:window-drag", phase: "end", dx: 60, dy: 45 },
  ]);
});

test("elastos-theme ignores interactive controls, body area, phone mode, and right-click", () => {
  const desktop = loadThemeInSandbox({ formFactor: "desktop" });
  desktop.emit("pointerdown", { button: 0, pointerId: 1, clientX: 100, clientY: 20, target: fakeTarget({ interactive: true }) });
  desktop.emit("pointerdown", { button: 0, pointerId: 2, clientX: 100, clientY: 90, target: fakeTarget() });
  desktop.emit("pointerdown", { button: 2, pointerId: 3, clientX: 100, clientY: 20, target: fakeTarget() });
  desktop.emit("dblclick", { button: 0, clientX: 100, clientY: 20, defaultPrevented: false, target: fakeTarget({ interactive: true }) });
  assert.equal(desktop.posted.length, 0);

  desktop.emit("pointerdown", { button: 0, pointerId: 4, clientX: 100, clientY: 60, defaultPrevented: false, target: fakeTarget({ header: true }) });
  desktop.emit("dblclick", { button: 0, clientX: 100, clientY: 24, defaultPrevented: false, target: fakeTarget() });
  assert.deepEqual(JSON.parse(JSON.stringify(desktop.posted.map((entry) => entry.message))), [
    { type: "elastos:window-drag", phase: "focus" },
    { type: "elastos:window-drag", phase: "dblclick" },
  ]);

  const phone = loadThemeInSandbox({ formFactor: "phone" });
  phone.emit("pointerdown", { button: 0, pointerId: 5, clientX: 100, clientY: 20, defaultPrevented: false, target: fakeTarget() });
  assert.equal(phone.posted.length, 0);
});

test("shell-window-geometry binds iframe drag handler strictly to matched window source and keeps window-head markup intact", () => {
  const geometry = readFileSync(new URL("./shell-window-geometry.js", import.meta.url), "utf8");
  const windows = readFileSync(new URL("./shell-windows.js", import.meta.url), "utf8");
  const surface = readFileSync(new URL("./shell-surface.js", import.meta.url), "utf8");
  assert.match(geometry, /export function bindIframeWindowDrag/);
  assert.match(geometry, /const entry = findWindowBySource\(event\.source\);/);
  assert.match(geometry, /safeClamp\(iframeDrag\.startLeft \+ dx/);
  assert.match(windows, /bindIframeWindowDrag\(/);
  assert.match(windows, /windowEntryForIframeSource/);
  assert.match(surface, /function waitsForIconPress\(redraw\)/);
  assert.match(surface, /bindIconPressGuard\(\);/);
  assert.doesNotMatch(surface, /shellInteractionActive/);
});
