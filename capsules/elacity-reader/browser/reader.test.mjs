import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  OBJECT_CHUNK_BYTES,
  assertNoKeyMaterial,
  chunkByteLength,
  closableSession,
  formatPosition,
  parseViewerOpenData,
  parseViewerPartData,
  readLaunchContext,
} from "./reader.js";
import { parseCsvRows } from "./render.js";

const MINT = "a".repeat(64);
const HANDLE = "b".repeat(64);

function openData(overrides = {}) {
  return {
    schema: "elastos.library.runtime-custody-viewer/v1",
    content_kind: "object",
    mint_id: MINT,
    viewer_session_handle: HANDLE,
    expires_at: 1_756_293_600,
    content_type: "application/pdf",
    plaintext_bytes: OBJECT_CHUNK_BYTES + 10,
    chunk_count: 2,
    chunk_plaintext_bytes: OBJECT_CHUNK_BYTES,
    ...overrides,
  };
}

function partData(overrides = {}) {
  return {
    schema: "elastos.library.runtime-custody-viewer-part/v1",
    content_kind: "object",
    mint_id: MINT,
    viewer_session_handle: HANDLE,
    chunk_index: 0,
    encoding: "base64",
    data: Buffer.from("hello").toString("base64"),
    ...overrides,
  };
}

function expectation(overrides = {}) {
  return {
    mintId: MINT,
    viewerSessionHandle: HANDLE,
    chunkIndex: 0,
    chunkBytes: 5,
    ...overrides,
  };
}

function refuses(run, expected) {
  assert.throws(run, (error) => {
    assert.ok(error instanceof Error, "a plain Error must reach the reader");
    assert.match(error.message, expected);
    return true;
  });
}

test("the launch context comes from the query and the hash, never the other way round", () => {
  assert.deepEqual(
    readLaunchContext({ search: `?mint_id=${MINT}`, hash: "#home_token=tok-1" }),
    { mintId: MINT, homeToken: "tok-1" },
  );
  // A token in the query and a mint in the hash are both ignored: the token
  // must never travel anywhere a server writes down.
  assert.deepEqual(readLaunchContext({ search: "?home_token=tok-1", hash: `#mint_id=${MINT}` }), {
    mintId: "",
    homeToken: "",
  });
  assert.deepEqual(readLaunchContext({}), { mintId: "", homeToken: "" });
  assert.deepEqual(readLaunchContext(null), { mintId: "", homeToken: "" });
});

test("a reply carrying key material is refused wherever the field sits", () => {
  assert.doesNotThrow(() => assertNoKeyMaterial({ status: "ok", data: { a: [1, { b: 2 }] } }));
  for (const field of ["content_key", "cek", "iv", "share"]) {
    refuses(() => assertNoKeyMaterial({ status: "ok", data: { [field]: "x" } }), /could not open this item/i);
    refuses(() => assertNoKeyMaterial({ [field]: "x" }), /could not open this item/i);
    refuses(() => assertNoKeyMaterial({ a: { b: [{ [field]: "x" }] } }), /could not open this item/i);
    refuses(() => assertNoKeyMaterial({ data: { [field.toUpperCase()]: "x" } }), /could not open this item/i);
  }
});

test("a reply large enough to hide a field in is refused rather than half-walked", () => {
  let deep = { end: true };
  for (let level = 0; level < 20000; level += 1) deep = { next: deep };
  refuses(() => assertNoKeyMaterial(deep), /could not open this item/i);
});

test("the open reply is read only when every field it declares is present and sound", () => {
  const parsed = parseViewerOpenData(openData(), MINT);
  assert.deepEqual(parsed, {
    mintId: MINT,
    viewerSessionHandle: HANDLE,
    contentType: "application/pdf",
    plaintextBytes: OBJECT_CHUNK_BYTES + 10,
    chunkCount: 2,
    chunkBytes: OBJECT_CHUNK_BYTES,
    // C3: the rights expiry, until which a failed read stalls on this handle.
    expiresAt: openData().expires_at,
  });
});

test("a session that is not a file session is refused before anything else is read", () => {
  refuses(() => parseViewerOpenData(openData({ content_kind: "media" }), MINT), /Elacity Player/);
  // The kind check runs above the shortcuts: a media session whose other
  // fields are nonsense still gets the message that names the right viewer.
  refuses(
    () => parseViewerOpenData(openData({ content_kind: "media", content_type: "" }), MINT),
    /Elacity Player/,
  );
  refuses(() => parseViewerOpenData(openData({ content_kind: "" }), MINT), /Elacity Player/);
});

test("the open reply must carry exactly the fields a file session has", () => {
  const extra = { ...openData(), codecs: "avc1.640028" };
  refuses(() => parseViewerOpenData(extra, MINT), /could not open this item/i);
  const { chunk_plaintext_bytes: _dropped, ...missing } = openData();
  refuses(() => parseViewerOpenData(missing, MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData(null, MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData([openData()], MINT), /could not open this item/i);
});

test("a geometry that does not add up is refused rather than read around", () => {
  // The part size has to be the one this reader is built around.
  refuses(() => parseViewerOpenData(openData({ chunk_plaintext_bytes: 4096 }), MINT), /could not open this item/i);
  // The part count has to be the count that size implies for that many bytes.
  refuses(() => parseViewerOpenData(openData({ chunk_count: 1 }), MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ chunk_count: 3 }), MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ plaintext_bytes: 0, chunk_count: 0 }), MINT), /could not open this item/i);
  refuses(
    () => parseViewerOpenData(openData({ plaintext_bytes: 1.5, chunk_count: 1 }), MINT),
    /could not open this item/i,
  );
  refuses(() => parseViewerOpenData(openData({ chunk_count: "2" }), MINT), /could not open this item/i);
  refuses(
    () => parseViewerOpenData(openData({ chunk_plaintext_bytes: OBJECT_CHUNK_BYTES + 1 }), MINT),
    /could not open this item/i,
  );
});

test("Reader accepts the Creator upload range through 100 MiB before allocating file bytes", () => {
  for (const count of [65, 80, 100]) {
    const parsed = parseViewerOpenData(
      openData({ plaintext_bytes: count * OBJECT_CHUNK_BYTES, chunk_count: count }),
      MINT,
    );
    assert.equal(parsed.plaintextBytes, count * OBJECT_CHUNK_BYTES);
    assert.equal(parsed.chunkCount, count);
  }
  refuses(
    () =>
      parseViewerOpenData(
        openData({ plaintext_bytes: 100 * OBJECT_CHUNK_BYTES + 1, chunk_count: 101 }),
        MINT,
      ),
    /too large/i,
  );
  refuses(
    () =>
      parseViewerOpenData(
        openData({ plaintext_bytes: Number.MAX_SAFE_INTEGER + 1, chunk_count: 2 ** 33 }),
        MINT,
      ),
    /could not open this item/i,
  );
  // A part count that does not match the size is still refused.
  refuses(
    () => parseViewerOpenData(openData({ plaintext_bytes: 60 * OBJECT_CHUNK_BYTES, chunk_count: 59 }), MINT),
    /could not open this item/i,
  );
});

test("the open reply must be the session that was asked for", () => {
  refuses(() => parseViewerOpenData(openData(), "c".repeat(64)), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ mint_id: "nope" }), "nope"), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ viewer_session_handle: "short" }), MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ schema: "other/v1" }), MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ expires_at: 0 }), MINT), /could not open this item/i);
});

test("a content type the reader cannot even print is refused", () => {
  refuses(() => parseViewerOpenData(openData({ content_type: "" }), MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ content_type: "text/pl ain" }), MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ content_type: "text/\x00" }), MINT), /could not open this item/i);
  refuses(
    () => parseViewerOpenData(openData({ content_type: `text/${"x".repeat(300)}` }), MINT),
    /could not open this item/i,
  );
});

test("a part is checked against the part that was asked for", () => {
  assert.deepEqual(
    [...parseViewerPartData(partData(), expectation())],
    [...Buffer.from("hello")],
  );
  refuses(() => parseViewerPartData(partData({ chunk_index: 1 }), expectation()), /Part of this file/);
  refuses(
    () => parseViewerPartData(partData(), expectation({ chunkIndex: 1 })),
    /Part of this file/,
  );
  refuses(
    () => parseViewerPartData(partData({ content_kind: "media" }), expectation()),
    /Part of this file/,
  );
  refuses(
    () => parseViewerPartData(partData({ encoding: "hex" }), expectation()),
    /Part of this file/,
  );
  refuses(
    () => parseViewerPartData(partData({ mint_id: "c".repeat(64) }), expectation()),
    /Part of this file/,
  );
  // A media part reply has no content_kind and no chunk_index, so it can never
  // be read as a file part.
  const mediaPart = {
    schema: "elastos.library.runtime-custody-viewer-part/v1",
    mint_id: MINT,
    viewer_session_handle: HANDLE,
    encoding: "base64",
    data: Buffer.from("hello").toString("base64"),
  };
  refuses(() => parseViewerPartData(mediaPart, expectation()), /Part of this file/);
});

test("a part that is short, long or not base64 is refused", () => {
  refuses(() => parseViewerPartData(partData(), expectation({ chunkBytes: 4 })), /Part of this file/);
  refuses(() => parseViewerPartData(partData(), expectation({ chunkBytes: 6 })), /Part of this file/);
  refuses(() => parseViewerPartData(partData({ data: "!!!!" }), expectation()), /Part of this file/);
  refuses(() => parseViewerPartData(partData({ data: "" }), expectation()), /Part of this file/);
  // Non-canonical base64 for the same bytes is refused rather than accepted.
  refuses(() => parseViewerPartData(partData({ data: "aGVsbG9=" }), expectation()), /Part of this file/);
  const oversized = "A".repeat(Math.ceil(OBJECT_CHUNK_BYTES / 3) * 4 + 4);
  refuses(
    () => parseViewerPartData(partData({ data: oversized }), expectation({ chunkBytes: 1 })),
    /Part of this file/,
  );
});

test("the last part is exactly the remainder, and every other part is full", () => {
  const session = { plaintextBytes: OBJECT_CHUNK_BYTES + 10, chunkBytes: OBJECT_CHUNK_BYTES, chunkCount: 2 };
  assert.equal(chunkByteLength(session, 0), OBJECT_CHUNK_BYTES);
  assert.equal(chunkByteLength(session, 1), 10);
  const exact = { plaintextBytes: OBJECT_CHUNK_BYTES * 2, chunkBytes: OBJECT_CHUNK_BYTES, chunkCount: 2 };
  assert.equal(chunkByteLength(exact, 1), OBJECT_CHUNK_BYTES);
  const single = { plaintextBytes: 7, chunkBytes: OBJECT_CHUNK_BYTES, chunkCount: 1 };
  assert.equal(chunkByteLength(single, 0), 7);
});

test("a session this reader will not read is still one it can hand back", () => {
  // A reply that opens a session and then turns out to be the wrong kind has
  // already cost the runtime a session. The two fields needed to give it back
  // are read before the reply is judged, so the refusal can close it instead
  // of leaving it standing until it expires on its own.
  assert.deepEqual(closableSession(openData({ content_kind: "media" }), MINT), {
    mintId: MINT,
    viewerSessionHandle: HANDLE,
  });
  assert.deepEqual(closableSession(openData(), MINT), {
    mintId: MINT,
    viewerSessionHandle: HANDLE,
  });
  // Nothing is handed back when there is nothing sound to hand back with.
  assert.equal(closableSession(openData({ viewer_session_handle: "short" }), MINT), null);
  assert.equal(closableSession(openData({ viewer_session_handle: HANDLE.toUpperCase() }), MINT), null);
  assert.equal(closableSession(openData({ mint_id: "c".repeat(64) }), MINT), null);
  assert.equal(closableSession(openData(), "c".repeat(64)), null);
  assert.equal(closableSession(null, MINT), null);
  assert.equal(closableSession("not an object", MINT), null);
});

test("a pool open's read_ahead_segments is accepted when it is a whole number from 1 to 65535", () => {
  for (const value of [1, 6, 65535]) {
    const session = parseViewerOpenData(openData({ read_ahead_segments: value }), MINT);
    assert.equal(session.chunkCount, 2);
  }
  assert.ok(parseViewerOpenData(openData(), MINT), "the key stays optional");
});

test("a read_ahead_segments outside 1..65535 or not a whole number is refused", () => {
  for (const value of [0, -1, 65536, 1.5, "6", null, true, NaN]) {
    refuses(() => parseViewerOpenData(openData({ read_ahead_segments: value }), MINT), /could not open this item/i);
  }
});

test("an unknown extra key is still refused beside read_ahead_segments", () => {
  refuses(() => parseViewerOpenData(openData({ read_ahead_segments: 6, extra: 1 }), MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ extra: 1 }), MINT), /could not open this item/i);
});

// OPEN-LOOP F3: the Runtime's viewer contract, the one fixture its builders
// are tested against too. Every object entry must parse here.
const VIEWER_CONTRACT = JSON.parse(
  readFileSync(
    new URL(
      "../../../elastos/crates/elastos-server/src/protected_content_runtime/viewer_contract.json",
      import.meta.url,
    ),
    "utf8",
  ),
);

test("every object reply of the Runtime viewer contract parses", () => {
  const opens = VIEWER_CONTRACT.open.filter((entry) => entry.kind === "object");
  const parts = VIEWER_CONTRACT.part.filter((entry) => entry.kind === "object");
  assert.ok(opens.length >= 2 && parts.length >= 1, "the contract names object replies");
  for (const { name, reply } of opens) {
    const session = parseViewerOpenData(reply, reply.mint_id);
    assert.equal(session.viewerSessionHandle, reply.viewer_session_handle, name);
  }
  for (const { name, reply } of parts) {
    const bytes = parseViewerPartData(reply, {
      mintId: reply.mint_id,
      viewerSessionHandle: reply.viewer_session_handle,
      chunkIndex: reply.chunk_index,
      chunkBytes: Buffer.from(reply.data, "base64").length,
    });
    assert.ok(bytes.length > 0, name);
  }
});

test("parseCsvRows handles quoted commas, escaped quotes, CRLF, and trailing blank lines", () => {
  const rows = parseCsvRows('Title,Note,Tag\r\n"Dawn, chorus","Said ""hi""",field\r\nPlain,Row,ok\r\n\r\n');
  assert.deepEqual(rows, [
    ["Title", "Note", "Tag"],
    ["Dawn, chorus", 'Said "hi"', "field"],
    ["Plain", "Row", "ok"],
  ]);
});

test("parseViewerOpenData accepts valid display_title and rejects invalid values", () => {
  const base = VIEWER_CONTRACT.open.find((e) => e.name === "object").reply;
  assert.equal(parseViewerOpenData({ ...base, display_title: "Field Notes" }, base.mint_id).displayTitle, "Field Notes");
  for (const bad of ["", "   ", 42, "Bad\u0007Title", "x".repeat(121)]) {
    assert.throws(() => parseViewerOpenData({ ...base, display_title: bad }, base.mint_id));
  }
});

test("formatPosition preserves short page status and EPUB semantics while compacting long page counts", () => {
  assert.deepEqual(formatPosition({ unit: "Page", count: 2 }, 0), {
    text: "Page 1 of 2",
    label: "Page 1 of 2",
    compact: false,
  });
  assert.deepEqual(formatPosition({ unit: "Page", count: 9 }, 8), {
    text: "Page 9 of 9",
    label: "Page 9 of 9",
    compact: false,
  });
  assert.deepEqual(formatPosition({ unit: "Page", count: 10 }, 0), {
    text: "1 / 10",
    label: "Page 1 of 10",
    compact: true,
  });
  assert.deepEqual(formatPosition({ unit: "Page", count: 990 }, 887), {
    text: "888 / 990",
    label: "Page 888 of 990",
    compact: true,
  });
  assert.deepEqual(formatPosition({ unit: "Chapter", count: 3 }, 0), {
    text: "Chapter 1 of 3",
    label: "Chapter 1 of 3",
    compact: false,
  });
  assert.deepEqual(formatPosition({ unit: "Chapter", count: 24 }, 11), {
    text: "Chapter 12 of 24",
    label: "Chapter 12 of 24",
    compact: false,
  });
});

test("trusted elastos:runtime-events wakes rights_approval immediately and ignores untrusted messages", async () => {
  const { createReaderController } = await import("./reader.js");
  const listeners = new Map();
  const topWindow = { name: "home" };
  const parentWindow = { name: "home-gui" };
  const nodes = new Map();
  const makeNode = (id) => {
    const node = {
      id,
      hidden: false,
      disabled: false,
      textContent: "",
      title: "",
      dir: "ltr",
      dataset: {},
      className: "",
      children: [],
      replaceChildren(...items) { this.children = items; },
      append(...items) { this.children.push(...items); },
      appendChild(item) { this.children.push(item); return item; },
      addEventListener() {},
      removeEventListener() {},
      querySelector() { return null; },
      focus() {},
    };
    nodes.set(id, node);
    return node;
  };
  for (const id of [
    "reader-stage", "reader-direct-launch", "reader-direct-launch-copy",
    "reader-open-library", "reader-status", "reader-kind", "reader-format",
    "reader-controls", "reader-actions", "reader-previous", "reader-next",
    "reader-position", "reader-view-tools", "reader-zoom-out", "reader-zoom-in",
    "reader-zoom-value", "reader-fullscreen",
  ]) {
    makeNode(id);
  }
  const fakeDoc = {
    getElementById(id) { return nodes.get(id) || null; },
    createElement() { return makeNode(`el-${nodes.size}`); },
    querySelector() { return null; },
    fullscreenElement: null,
  };
  const fakeWindow = {
    top: topWindow,
    parent: parentWindow,
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn);
    },
  };
  const timers = [];
  let openCalls = 0;
  const fetchImpl = async (url) => {
    if (String(url).endsWith("/open_viewer")) {
      openCalls += 1;
      if (openCalls === 1) {
        return {
          ok: false,
          text: async () => JSON.stringify({
            status: "error",
            code: "rights_approval_required",
            message: "Waiting for Wallet approval",
            open_progress: {
              schema: "elastos.protected-content.open-progress/v1",
              stage: "rights_approval",
              resumable: true,
              awaits_person: true,
              connector_id: "",
              approval_request_id: "wallet-request:123",
              expires_at: Math.floor(Date.now() / 1000) + 300,
            },
          }),
        };
      }
      return {
        ok: true,
        text: async () => JSON.stringify({
          status: "ok",
          data: openData({ content_type: "text/plain", plaintext_bytes: 5, chunk_count: 1 }),
        }),
      };
    }
    if (String(url).endsWith("/read_viewer")) {
      return {
        ok: true,
        text: async () => JSON.stringify({
          status: "ok",
          data: partData({ chunk_index: 0, data: Buffer.from("hello").toString("base64") }),
        }),
      };
    }
    return { ok: true, text: async () => JSON.stringify({ status: "ok", data: {} }) };
  };
  const controller = createReaderController({
    documentObject: fakeDoc,
    windowObject: fakeWindow,
    locationObject: { search: `?mint_id=${MINT}&home_origin=https://home.example`, hash: "#home_token=tok-1", origin: "https://home.example" },
    fetchImpl,
    render: () => async () => ({ pager: null, release() {} }),
    setTimeoutImpl(fn, delay) {
      const handle = { fn, delay, cleared: false };
      timers.push(handle);
      return handle;
    },
    clearTimeoutImpl(handle) {
      if (handle) handle.cleared = true;
    },
  });
  await controller.open();
  assert.equal(openCalls, 1);
  assert.equal(controller.getState().waiting, true);
  assert.equal(controller.getState().waitingStage, "rights_approval");

  const dispatch = (event) => {
    for (const fn of listeners.get("message") || []) fn(event);
  };
  // Untrusted origin and unrelated source must be ignored.
  dispatch({
    source: topWindow,
    origin: "https://evil.example",
    data: {
      type: "elastos:runtime-events",
      schema: "elastos.home.runtime-events/v1",
      events: [{ kind: "wallet.approvals.changed", scope: "wallet", at: 1 }],
    },
  });
  dispatch({
    source: { name: "other" },
    origin: "https://home.example",
    data: {
      type: "elastos:runtime-events",
      schema: "elastos.home.runtime-events/v1",
      events: [{ kind: "wallet.approvals.changed", scope: "wallet", at: 1 }],
    },
  });
  for (let i = 0; i < 6; i += 1) await Promise.resolve();
  assert.equal(openCalls, 1, "untrusted events must not wake rights_approval");

  // Trusted approval event from sandboxed parent (null origin) wakes immediately without waiting for timer.
  dispatch({
    source: parentWindow,
    origin: "null",
    data: {
      type: "elastos:runtime-events",
      schema: "elastos.home.runtime-events/v1",
      events: [{ kind: "wallet.approvals.changed", scope: "wallet", at: 2 }],
    },
  });
  for (let i = 0; i < 20; i += 1) await new Promise((r) => setImmediate(r));
  assert.equal(openCalls, 2, "trusted approval event must immediately retry open_viewer");
  assert.equal(controller.getState().waiting, false);
  controller.dispose();
  assert.equal(listeners.get("message")?.size || 0, 0, "dispose removes message listener");
});
