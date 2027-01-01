import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

import {
  OPEN_PROGRESS_SCHEMA,
  createPlayerController,
} from "../capsules/elacity-player/browser/player.js";

if (!globalThis.window) {
  globalThis.window = { addEventListener() {}, removeEventListener() {}, dispatchEvent() {} };
}
if (!globalThis.document) {
  globalThis.document = { querySelector: () => null };
}

const { notifyOpenWallets } = await import("../capsules/home/browser/home-wallet-connector-host.js");

const MINT = "a".repeat(64);
const HANDLE = "b".repeat(64);
const TOKEN = "home-token-1";
const HOME_ORIGIN = "https://home.example";

function selectionFunction(source, name) {
  const match = source.match(new RegExp(`^([ \\t]*)(?:async )?function ${name}\\(`, "m"));
  assert.ok(match, `missing function ${name} in source`);
  const end = source.indexOf(`\n${match[1]}}`, match.index);
  assert.notEqual(end, -1, `missing closing brace for ${name}`);
  return source.slice(match.index, end + match[1].length + 2);
}

function makeElement(id) {
  return {
    id,
    textContent: "",
    dataset: {},
    hidden: false,
    type: "",
    className: "",
    childNodes: [],
    listeners: {},
    classList: { toggle() {} },
    appendChild(child) {
      this.childNodes.push(child);
      return child;
    },
    removeChild(child) {
      this.childNodes = this.childNodes.filter((node) => node !== child);
      return child;
    },
    addEventListener(name, handler) {
      (this.listeners[name] ||= []).push(handler);
    },
    removeAttribute() {},
    getAttribute() {
      return "";
    },
    focus() {},
    load() {},
    pause() {},
    play: async () => {},
  };
}

class FakeMediaSource {
  constructor() {
    this.readyState = "open";
    this.buffers = [];
    this.sourceBuffers = [];
    this.ended = 0;
  }

  addEventListener(name, handler) {
    if (name === "sourceopen") queueMicrotask(handler);
  }

  addSourceBuffer(mimeType) {
    const buffer = {
      mimeType,
      appended: [],
      buffered: { length: 0, end: () => 0 },
      appendBuffer: (bytes) => {
        this.buffers.push(bytes);
        buffer.appended.push(bytes);
        for (const handler of buffer.updateEnd) handler();
      },
      updateEnd: [],
      addEventListener(name, handler) {
        if (name === "updateend") buffer.updateEnd.push(handler);
      },
      removeEventListener() {},
    };
    this.sourceBuffers.push(buffer);
    return buffer;
  }

  endOfStream() {
    this.ended += 1;
    this.readyState = "ended";
  }

  static isTypeSupported() {
    return true;
  }
}

function openData() {
  return {
    schema: "elastos.library.runtime-custody-viewer/v1",
    content_kind: "media",
    mint_id: MINT,
    viewer_session_handle: HANDLE,
    expires_at: 1_756_293_600,
    mime_type: "video/mp4",
    codecs: "avc1.640028,mp4a.40.2",
    has_init_segment: true,
    segment_count: 1,
  };
}

function pendingReply() {
  return {
    ok: false,
    payload: {
      status: "error",
      code: "library_error",
      message: "Runtime custody viewer release is pending exact Wallet approval",
      open_progress: {
        schema: OPEN_PROGRESS_SCHEMA,
        stage: "rights_approval",
        resumable: true,
        awaits_person: true,
        connector_id: "metamask",
        approval_request_id: "approval-7",
        expires_at: 1_000_290,
      },
    },
  };
}

function partReply(data) {
  return {
    payload: {
      status: "ok",
      data: {
        schema: "elastos.library.runtime-custody-viewer-part/v1",
        mint_id: MINT,
        viewer_session_handle: HANDLE,
        encoding: "base64",
        data: Buffer.from(data).toString("base64"),
      },
    },
  };
}

async function flushTurns(count = 20) {
  for (let i = 0; i < count; i += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
}

function createCycleHarness({ playerReplies }) {
  const playerListeners = new Map();
  const broadcasts = [];
  const playerRequests = [];
  const mediaSources = [];
  let inboxReads = 0;

  const topWindow = {
    name: "home",
    postMessage(data) {
      postFromApp({ kind: "app-frame", targetId: "inbox" }, data);
    },
  };

  // Deliver broadcasted runtime events asynchronously (like postMessage) so re-entrant
  // cycles would spin visibly unless guarded against Inbox echo.
  const pendingDeliveries = [];
  function deliverRuntimeEvents(events) {
    const packet = {
      type: "elastos:runtime-events",
      schema: "elastos.home.runtime-events/v1",
      events,
    };
    broadcasts.push(packet);
    pendingDeliveries.push(
      Promise.resolve().then(() => {
        inbox.onRuntimeEvents({
          origin: HOME_ORIGIN,
          source: topWindow,
          data: packet,
        });
        for (const handler of playerListeners.get("message") || []) {
          handler({
            origin: HOME_ORIGIN,
            source: topWindow,
            data: packet,
          });
        }
      }),
    );
  }

  function postFromApp(context, data) {
    if (data?.type === "home:refresh-summary" && data.homeToken === TOKEN) {
      notifyOpenWallets(context, deliverRuntimeEvents);
    }
  }

  const inboxSource = readFileSync(
    new URL("../capsules/inbox/browser/inbox.js", import.meta.url),
    "utf8",
  );
  const inbox = vm.createContext({
    homeParentOrigin: HOME_ORIGIN,
    presentation: "window",
    state: {
      homeToken: TOKEN,
      readGeneration: 0,
      entries: [],
      historyEntries: [],
      walletSession: false,
      walletconnectInternet: null,
      refreshInFlight: null,
    },
    window: {
      top: topWindow,
    },
    inboxEntries: (payload) => payload.notifications.entries,
    approvalHistoryEntries: (payload) => (Array.isArray(payload?.approval_history) ? payload.approval_history : []),
    renderInbox() {},
    markVisibleRead() {},
    setStatus() {},
    async api(path) {
      if (path === "/api/apps/inbox/summary") {
        inboxReads += 1;
        return { wallet_session: false, notifications: { entries: [] } };
      }
      throw new Error(`unexpected inbox api path: ${path}`);
    },
  });
  vm.runInContext(
    ["notifyHome", "runtimeEventIsRelevant", "onRuntimeEvents", "loadInbox", "readInbox", "requestInboxRefresh"]
      .map((name) => selectionFunction(inboxSource, name))
      .join("\n"),
    inbox,
  );

  const elements = new Map(
    ["player-video", "player-status", "player-overlay", "player-overlay-text", "player-open-library"].map((id) => [
      id,
      makeElement(id),
    ]),
  );

  const controller = createPlayerController({
    documentObject: {
      getElementById: (id) => elements.get(id),
      createElement: (tag) => makeElement(`created-${tag}`),
    },
    windowObject: {
      top: topWindow,
      parent: topWindow,
      addEventListener(type, handler) {
        if (!playerListeners.has(type)) playerListeners.set(type, new Set());
        playerListeners.get(type).add(handler);
      },
      removeEventListener(type, handler) {
        playerListeners.get(type)?.delete(handler);
      },
    },
    locationObject: {
      origin: HOME_ORIGIN,
      search: `?mint_id=${MINT}&home_origin=${encodeURIComponent(HOME_ORIGIN)}`,
      hash: `#home_token=${TOKEN}`,
    },
    async fetchImpl(url) {
      playerRequests.push({ url });
      const reply = playerReplies.shift();
      if (!reply) throw new Error("unexpected player request after queued replies finished");
      return {
        ok: reply.ok !== false,
        text: async () => JSON.stringify(reply.payload),
      };
    },
    mediaSourceClass: class extends FakeMediaSource {
      constructor() {
        super();
        mediaSources.push(this);
      }
    },
    urlObject: {
      createObjectURL: () => "blob:media",
      revokeObjectURL: () => {},
    },
    nowSeconds: () => 1_000_000,
    setTimeoutImpl: () => 1,
    clearTimeoutImpl: () => {},
  });

  const openViewerCount = () =>
    playerRequests.filter((req) => req.url.endsWith("/open_viewer")).length;

  return {
    broadcasts,
    controller,
    deliverRuntimeEvents,
    getInboxReads: () => inboxReads,
    mediaSources,
    openViewerCount,
    postFromApp,
    async settle() {
      await flushTurns(20);
      await Promise.all(pendingDeliveries.splice(0));
      await flushTurns(20);
    },
    triggerInboxRefresh: () => inbox.requestInboxRefresh(),
  };
}

test("Inbox refresh triggers 0 echo broadcasts and 0 unnecessary Player wake-ups", async () => {
  const world = createCycleHarness({
    playerReplies: [pendingReply()],
  });

  await world.controller.startPlayback();
  assert.equal(world.openViewerCount(), 1);
  assert.equal(world.controller.getState().waiting, true);
  assert.equal(world.controller.getState().waitingStage, "rights_approval");

  await world.triggerInboxRefresh();
  await world.settle();

  assert.equal(world.getInboxReads(), 1, "Inbox refreshes once without self-sustaining loop");
  assert.equal(world.broadcasts.length, 0, "Inbox home:refresh-summary must not broadcast wallet events");
  assert.equal(world.openViewerCount(), 1, "Player must stay idle with 0 unnecessary wake-ups");
  assert.equal(world.controller.getState().waiting, true);

  world.controller.dispose();
});

test("Genuine Wallet approval wakes Player once while Inbox refresh does not echo", async () => {
  const world = createCycleHarness({
    playerReplies: [
      pendingReply(),
      { payload: { status: "ok", data: openData() } },
      partReply("init"),
      partReply("seg0"),
    ],
  });

  await world.controller.startPlayback();
  assert.equal(world.openViewerCount(), 1);
  assert.equal(world.controller.getState().waiting, true);

  world.postFromApp(
    { kind: "app-frame", targetId: "wallet" },
    { type: "home:refresh-summary", homeToken: TOKEN },
  );
  await world.settle();

  assert.equal(world.broadcasts.length, 1, "exactly one genuine broadcast from Wallet");
  assert.deepEqual(
    world.broadcasts[0].events.map((event) => event.kind),
    ["wallet.accounts.changed", "wallet.approvals.changed"],
  );
  assert.equal(world.getInboxReads(), 1, "Inbox refreshes once for the Wallet change without looping");
  assert.equal(world.openViewerCount(), 2, "Player wakes once for the genuine approval");
  assert.equal(world.controller.getState().waiting, false);
  assert.deepEqual(
    world.mediaSources[0].buffers.map((buf) => Buffer.from(buf).toString("utf8")),
    ["init", "seg0"],
  );

  world.controller.dispose();
});

test("Runtime SSE wallet.requests.changed wakes Player once and Inbox refresh stays single-shot", async () => {
  const world = createCycleHarness({
    playerReplies: [
      pendingReply(),
      { payload: { status: "ok", data: openData() } },
      partReply("init"),
      partReply("seg0"),
    ],
  });

  await world.controller.startPlayback();
  assert.equal(world.openViewerCount(), 1);
  assert.equal(world.controller.getState().waiting, true);

  world.deliverRuntimeEvents([{ kind: "wallet.requests.changed", scope: "wallet", at: 3 }]);
  await world.settle();

  assert.equal(world.broadcasts.length, 1, "no echo broadcast after Inbox handles wallet.requests.changed");
  assert.equal(world.getInboxReads(), 1, "Inbox refreshes once without looping");
  assert.equal(world.openViewerCount(), 2, "Player wakes once on wallet.requests.changed");
  assert.equal(world.controller.getState().waiting, false);
  assert.deepEqual(
    world.mediaSources[0].buffers.map((buf) => Buffer.from(buf).toString("utf8")),
    ["init", "seg0"],
  );

  world.controller.dispose();
});

test("home-gui-shell forwards trusted elastos:runtime-events to mounted app frames via broadcastHomeGuiRuntimeEvents", async () => {
  const source = readFileSync(
    new URL("../capsules/home-gui/browser/home-gui-shell.js", import.meta.url),
    "utf8",
  );
  assert.match(source, /import\s*\{[\s\S]*broadcastHomeGuiRuntimeEvents[\s\S]*\}\s*from\s*"\.\/home-gui\.js/);
  assert.match(
    source,
    /if\s*\(\s*message\.type\s*===\s*"elastos:runtime-events"\s*&&\s*Array\.isArray\(message\.events\)\s*\)\s*\{[\s\S]*?broadcastHomeGuiRuntimeEvents\(message\.events\);[\s\S]*?postToHome\(\{\s*type:\s*"home:refresh-summary"\s*\}\);/,
  );
});
