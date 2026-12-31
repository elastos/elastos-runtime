import assert from "node:assert/strict";
import test from "node:test";
import { createDrafts, draftFileName, draftToken, readDrafts, writeDraft } from "./drafts.js";

test("different draft uploads keep the original extension and get independent Library names", () => {
  const first = draftFileName("My clip.MP4", "a".repeat(32));
  const second = draftFileName("My clip.MP4", "b".repeat(32));
  assert.notEqual(first, second);
  assert.match(first, /^My clip.*\.MP4$/);
  assert.ok(new TextEncoder().encode(draftFileName("猫".repeat(240) + ".png", "c".repeat(32))).length <= 255);
});

test("saved currency selection binds token and scale, even if the symbol stays the same", () => {
  const token = { symbol: "USD", address: "0xA", decimals: 6 };
  assert.equal(draftToken(token), draftToken({ ...token, address: "0xa" }));
  assert.notEqual(draftToken(token), draftToken({ ...token, decimals: 18 }));
  assert.notEqual(draftToken(token), draftToken({ ...token, address: "0xb" }));
  assert.equal(draftToken(null), "");
});

test("draft updates and discards carry the revision and a renewed Creator token", async () => {
  const requests = [];
  const id = "a".repeat(32);
  const draft = { source: { name: "demo.mp4", revision: "rev", uri: "localhost://Users/test/demo.mp4" } };
  const fetcher = async (url, options) => {
    assert.equal(url, "/api/apps/creator/drafts");
    requests.push(options);
    return Response.json({ schema: "elastos.creator.drafts/v1", drafts: [{id,revision:3,draft}], revision:4 });
  };
  const [record] = await readDrafts("initial", fetcher);
  await writeDraft("renewed", record, draft, fetcher);
  await writeDraft("renewed", record, null, fetcher);
  assert.equal(requests[0].method,"GET");
  for (const [index, body] of [draft, null].entries()) {
    assert.equal(requests[index + 1].method, "PUT");
    assert.equal(requests[index + 1].headers["x-elastos-home-token"], "renewed");
    assert.deepEqual(JSON.parse(requests[index + 1].body), { id, if_revision: 3, draft: body });
  }
  await assert.rejects(writeDraft("renewed",record,null,async () => new Response("", {status:409})), /changed/);
  await assert.rejects(readDrafts("renewed",async () => Response.json({})), /draft/i);
});

test("createDrafts snapshot and published guard preserve newer saved revisions on retry", async () => {
  const id = "d".repeat(32);
  const uri = "localhost://Users/test/demo.mp4";
  const serverDrafts = new Map([
    [
      id,
      {
        id,
        revision: 1,
        draft: { source: { name: "demo.mp4", revision: "r1", uri }, preview_seconds: 10, fields: { title: "v1" } },
      },
    ],
  ]);
  const deleteCalls = [];
  let savedCount = 0;

  const elements = new Map();
  const makeEl = (tag) => ({
    tagName: tag,
    className: "",
    textContent: "",
    disabled: false,
    inert: false,
    open: false,
    hidden: false,
    dataset: {},
    listeners: new Map(),
    classList: { toggle() {}, add() {}, remove() {} },
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    },
    async trigger(type) {
      for (const fn of this.listeners.get(type) || []) await fn({});
    },
    replaceChildren(...children) { this.children = children; },
    append(...children) { (this.children ||= []).push(...children); },
    showModal() { this.open = true; },
    close() { this.open = false; },
    children: [],
  });
  for (const sel of ["#save-draft-button", "#drafts-button", "#drafts-dialog", "#draft-list", "#draft-status", "#draft-dialog-status", "#drafts-close"]) {
    elements.set(sel, makeEl("div"));
  }
  const origDoc = globalThis.document;
  const origFetch = globalThis.fetch;
  globalThis.document = {
    querySelector: (sel) => elements.get(sel),
    createElement: (tag) => makeEl(tag),
  };
  globalThis.fetch = async (url, options = {}) => {
    if (options.method === "GET") {
      return Response.json({ schema: "elastos.creator.drafts/v1", drafts: [...serverDrafts.values()] });
    }
    const body = JSON.parse(options.body);
    if (body.draft === null) {
      deleteCalls.push(body);
      serverDrafts.delete(body.id);
      return Response.json({ schema: "elastos.creator.drafts/v1", revision: body.if_revision + 1 });
    }
    const nextRev = body.if_revision + 1;
    serverDrafts.set(body.id, { id: body.id, revision: nextRev, draft: body.draft });
    return Response.json({ schema: "elastos.creator.drafts/v1", revision: nextRev });
  };

  try {
    let previewSeconds = 10;
    const drafts = createDrafts({
      token: () => "tok",
      capture: async () => ({ source: { name: "demo.mp4", revision: "r1", uri }, preview_seconds: previewSeconds, fields: { title: "Demo" } }),
      restore: async () => "",
      refresh: () => {},
      onSave: () => { savedCount += 1; },
    });

    await elements.get("#drafts-button").trigger("click");
    await elements.get("#draft-list").children[0].children[2].children[0].trigger("click");
    const v1Snapshot = drafts.snapshot();
    assert.deepEqual(v1Snapshot, { id, revision: 1, uri });

    // Disable preview and save revision 2 after a failed publish.
    previewSeconds = 0;
    await elements.get("#save-draft-button").trigger("click");
    assert.equal(savedCount, 1);
    assert.equal(elements.get("#draft-status").textContent, "Draft saved.");
    const v2Snapshot = drafts.snapshot();
    assert.deepEqual(v2Snapshot, { id, revision: 2, uri });

    // A stale published() call from v1 or detached attempt must NOT delete v2.
    await drafts.published(uri, v1Snapshot);
    await drafts.published(uri, null);
    assert.equal(deleteCalls.length, 0);
    assert.equal(serverDrafts.has(id), true);

    // Only publishing the matching v2 revision deletes the draft.
    await drafts.published(uri, v2Snapshot);
    assert.equal(deleteCalls.length, 1);
    assert.equal(deleteCalls[0].if_revision, 2);
    assert.equal(serverDrafts.has(id), false);
  } finally {
    globalThis.document = origDoc;
    globalThis.fetch = origFetch;
  }
});
