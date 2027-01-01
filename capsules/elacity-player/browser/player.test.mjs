// What the player does between asking to open protected media and being given
// it, plus the parsing it refuses along the way.
//
// Playing is not a request that succeeds or fails once. Every first open of
// every protected item reaches a wallet that holds a rights-signature request,
// and the media arrives only after the person answers it. These tests drive
// that wait on a clock of their own, so the behaviour is checked without
// waiting through it.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  OPEN_PROGRESS_SCHEMA,
  PRESENTATION_CONTROLS_ONLY,
  PRESENTATION_IMAGE_TRACK,
  buildInboxOpenMessage,
  buildViewerMimeType,
  createPlayerController,
  EARLY_READ_RETRIES,
  LOOKAHEAD_SECONDS,
  MAX_VIEWER_SEGMENT_COUNT_V2,
  parseViewerOpen,
  parseViewerOpenData,
  parseViewerOpenDataV2,
  parseViewerPartData,
  presentationFor,
  readLaunchContext,
  POOL_READ_UNAVAILABLE,
  POOL_SESSION_RENEWAL_REQUIRED,
  buyerFacingPlayerMessage,
  readOpenProgress,
  renditionHasImageTrack,
  singleFlight,
  terminalOpenDetail,
  waitingMessage,
} from "./player.js";

const MINT = "a".repeat(64);
const HANDLE = "b".repeat(64);
const TOKEN = "home-token-1";

function openData(overrides = {}) {
  return {
    schema: "elastos.library.runtime-custody-viewer/v1",
    content_kind: "media",
    mint_id: MINT,
    viewer_session_handle: HANDLE,
    expires_at: 1_756_293_600,
    mime_type: "video/mp4",
    codecs: "avc1.640028,mp4a.40.2",
    has_init_segment: true,
    segment_count: 2,
    ...overrides,
  };
}

function progressPayload(overrides = {}) {
  return {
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
      ...overrides,
    },
  };
}

// ---------------------------------------------------------------------------
// The session answer
// ---------------------------------------------------------------------------

test("the launch context comes from the query and the hash, never the other way round", () => {
  assert.deepEqual(readLaunchContext({ search: `?mint_id=${MINT}`, hash: `#home_token=${TOKEN}` }), {
    mintId: MINT,
    homeToken: TOKEN,
  });
  // A token in the query is ignored: it must never travel anywhere a server
  // writes down.
  assert.deepEqual(readLaunchContext({ search: `?home_token=${TOKEN}`, hash: `#mint_id=${MINT}` }), {
    mintId: "",
    homeToken: "",
  });
});

test("a media session is read whole, and anything else is refused", () => {
  const session = parseViewerOpenData(openData(), MINT);
  assert.equal(session.segmentCount, 2);
  assert.equal(buildViewerMimeType(session.mimeType, session.codecs), 'video/mp4; codecs="avc1.640028,mp4a.40.2"');

  // A file session's geometry is a run of equal parts, not a segment ladder,
  // so it is refused here rather than misread field by field.
  assert.throws(() => parseViewerOpenData(openData({ content_kind: "object" }), MINT));
  // Another item's session, and an answer carrying a field this player does
  // not know, are both refused.
  assert.throws(() => parseViewerOpenData(openData({ mint_id: "c".repeat(64) }), MINT));
  assert.throws(() => parseViewerOpenData({ ...openData(), extra: 1 }, MINT));
  assert.throws(() => parseViewerOpenData(openData({ has_init_segment: false }), MINT));
  assert.throws(() => parseViewerOpenData(openData({ segment_count: 0 }), MINT));
});

test("a part is refused unless it belongs to this exact session", () => {
  const part = {
    schema: "elastos.library.runtime-custody-viewer-part/v1",
    mint_id: MINT,
    viewer_session_handle: HANDLE,
    encoding: "base64",
    data: Buffer.from("segment").toString("base64"),
  };
  assert.equal(parseViewerPartData(part, MINT, HANDLE).length, 7);
  assert.throws(() => parseViewerPartData(part, MINT, "d".repeat(64)));
  assert.throws(() => parseViewerPartData({ ...part, encoding: "hex" }, MINT, HANDLE));
  assert.throws(() => parseViewerPartData({ ...part, data: "" }, MINT, HANDLE));
});

test("presentation follows the rendition, and stands in for no picture it does not have", () => {
  assert.ok(renditionHasImageTrack("avc1.640028,mp4a.40.2"));
  assert.ok(!renditionHasImageTrack("mp4a.40.2"));
  assert.equal(presentationFor({ codecs: "avc1.640028" }, ""), PRESENTATION_IMAGE_TRACK);
  // Sound alone, with no poster: the frame collapses to its controls rather
  // than showing something invented.
  assert.equal(presentationFor({ codecs: "mp4a.40.2" }, ""), PRESENTATION_CONTROLS_ONLY);
});

// ---------------------------------------------------------------------------
// Reading the typed state
// ---------------------------------------------------------------------------

test("the typed open state is read from the answer, never from its sentence", () => {
  assert.deepEqual(readOpenProgress(progressPayload()), {
    stage: "rights_approval",
    resumable: true,
    awaitsPerson: true,
    connectorId: "metamask",
    approvalRequestId: "approval-7",
    expiresAt: 1_000_290,
    readyAt: 0,
  });
  assert.equal(readOpenProgress(progressPayload({ schema: "something.else/v1" })), null);
  assert.equal(readOpenProgress({ status: "error", message: "plain" }), null);
  assert.equal(
    readOpenProgress(progressPayload({ stage: "custody_recovery" })).resumable,
    false,
    "an unknown stage carries no resume policy, so it is not resumable here",
  );
  const poolUpgrade = readOpenProgress(
    progressPayload({
      stage: "pool_home_update_required",
      resumable: false,
      awaits_person: false,
    }),
  );
  assert.equal(poolUpgrade.resumable, false);
  assert.equal(terminalOpenDetail(poolUpgrade), "This pool's Home needs an update.");
});

test("the waiting sentence names where to go, and is this player's own wording", () => {
  const external = readOpenProgress(progressPayload());
  assert.match(waitingMessage(external), /MetaMask/);
  assert.doesNotMatch(waitingMessage(external), /Runtime|custody|release/i);
  const managed = readOpenProgress(progressPayload({ awaits_person: false, connector_id: null }));
  assert.doesNotMatch(waitingMessage(managed), /Approve/);
  const managedAwaits = readOpenProgress(
    progressPayload({ awaits_person: true, external_signer: false, connector_id: null }),
  );
  assert.equal(managedAwaits.awaitsPerson, true);
  assert.equal(
    waitingMessage(managedAwaits),
    "Approve playing this in Inbox or Wallet. It plays on its own once you do.",
  );
  const unknown = readOpenProgress(progressPayload({ connector_id: "wallet-connector-42" }));
  assert.doesNotMatch(waitingMessage(unknown), /wallet-connector-42/);
  assert.match(waitingMessage(unknown), /Inbox or Wallet/);
});

// ---------------------------------------------------------------------------
// A document stub, only as wide as the controller actually reaches
// ---------------------------------------------------------------------------

function element(id) {
  return {
    id,
    textContent: "",
    dataset: {},
    hidden: false,
    type: "",
    className: "",
    childNodes: [],
    listeners: {},
    focused: 0,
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
    focus() {
      this.focused += 1;
    },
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
    // The engine opens the source on a later turn; one microtask is enough to
    // reproduce that ordering here.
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

/**
 * Gives the stub video an engine's `srcObject`: "accepts" takes a
 * MediaSource as WebKit does; "throws" refuses one with the TypeError
 * Chromium raises ("not of type MediaSourceHandle or MediaStream").
 */
function withSrcObject(video, engine) {
  video.srcObjectSet = [];
  Object.defineProperty(video, "srcObject", {
    get() {
      return video.srcObjectSet.at(-1) ?? null;
    },
    set(value) {
      if (engine === "throws" && value !== null) {
        throw new TypeError("The provided value is not of type '(MediaSourceHandle or MediaStream)'.");
      }
      video.srcObjectSet.push(value);
    },
  });
}

function harness({
  replies,
  now = 1_000_000,
  search = `?mint_id=${MINT}`,
  supported = () => true,
  srcObject = null,
  requestTimers = null,
  windowObject = { addEventListener() {} },
}) {
  const elements = new Map(
    ["player-video", "player-status", "player-overlay", "player-overlay-text", "player-open-library"].map((id) => [
      id,
      element(id),
    ]),
  );
  if (srcObject) withSrcObject(elements.get("player-video"), srcObject);
  const timers = [];
  const timerDelays = [];
  const requests = [];
  const revoked = [];
  const created = [];
  let clock = now;
  let sources = [];

  const controller = createPlayerController({
    documentObject: {
      getElementById: (id) => elements.get(id),
      createElement: (tag) => element(`created-${tag}`),
    },
    windowObject,
    locationObject: { origin: "https://home.example", search, hash: `#home_token=${TOKEN}` },
    async fetchImpl(url, options) {
      requests.push({
        url,
        body: JSON.parse(options.body),
        token: options.headers["x-elastos-home-token"],
        signal: options.signal,
      });
      const reply = replies.shift();
      if (!reply) throw new Error("no reply queued");
      if (reply.wait) await reply.wait;
      return {
        ok: reply.ok !== false,
        text: async () => {
          if (reply.bodyWait) await reply.bodyWait;
          return JSON.stringify(reply.payload);
        },
      };
    },
    mediaSourceClass: class extends FakeMediaSource {
      constructor() {
        super();
        sources.push(this);
      }

      static isTypeSupported(mimeType) {
        return supported(mimeType);
      }
    },
    urlObject: {
      createObjectURL: (value) => {
        created.push(value);
        return "blob:media";
      },
      revokeObjectURL: (value) => revoked.push(value),
    },
    nowSeconds: () => clock,
    setTimeoutImpl: (handler, delay) => {
      timers.push(handler);
      timerDelays.push(delay);
      return timers.length;
    },
    clearTimeoutImpl: () => {},
    ...(requestTimers
      ? {
          setRequestTimeoutImpl: (handler, delay) => {
            const timer = { handler, delay };
            requestTimers.push(timer);
            return timer;
          },
          clearRequestTimeoutImpl: (timer) => {
            const index = requestTimers.indexOf(timer);
            if (index !== -1) requestTimers.splice(index, 1);
          },
        }
      : {}),
  });

  return {
    controller,
    elements,
    requests,
    revoked,
    created,
    sources: () => sources,
    overlayText: () => elements.get("player-overlay-text").textContent,
    overlayChildren: () => elements.get("player-overlay").childNodes,
    advance: (seconds) => {
      clock += seconds;
    },
    async tick() {
      const pending = timers.splice(0, timers.length);
      for (const handler of pending) handler();
      for (let turn = 0; turn < 4; turn += 1) {
        await new Promise((resolve) => setImmediate(resolve));
      }
    },
    pendingTimers: () => timers.length,
    timerDelays: () => [...timerDelays],
  };
}

function partReply(text) {
  return {
    payload: {
      status: "ok",
      data: {
        schema: "elastos.library.runtime-custody-viewer-part/v1",
        mint_id: MINT,
        viewer_session_handle: HANDLE,
        encoding: "base64",
        data: Buffer.from(text).toString("base64"),
      },
    },
  };
}

// ---------------------------------------------------------------------------
// Waiting through the ceremony
// ---------------------------------------------------------------------------

test("an open waiting on the wallet keeps waiting, and plays once the person answers", async () => {
  const world = harness({
    replies: [
      { ok: false, payload: progressPayload() },
      { payload: { status: "ok", data: openData() } },
      partReply("init"),
      partReply("seg0"),
      partReply("seg1"),
    ],
  });

  await world.controller.startPlayback();

  assert.match(world.overlayText(), /MetaMask/);
  assert.doesNotMatch(world.overlayText(), /unavailable/i);
  assert.equal(world.controller.getState().failed, false);
  assert.equal(world.controller.getState().waiting, true);
  assert.equal(world.pendingTimers(), 1);

  await world.tick();

  // The identical open is re-issued, so Runtime resumes the attempt it has.
  assert.deepEqual(world.requests[0].body, { mint_id: MINT });
  assert.deepEqual(world.requests[1].body, world.requests[0].body);
  assert.equal(world.controller.getState().waiting, false);
  assert.equal(world.controller.getSession().segmentCount, 2);
  // Init segment, segment 0, segment 1.
  assert.equal(world.sources()[0].buffers.length, 3);
  assert.equal(world.sources()[0].ended, 1);
});

test("a renewed Home token is used by the next viewer request", async () => {
  const world = harness({
    replies: [
      { ok: false, payload: progressPayload() },
      { ok: false, payload: progressPayload() },
    ],
  });

  await world.controller.startPlayback();
  assert.equal(world.controller.getState().waiting, true);
  // Home renewed this frame's launch authority while the open waited.
  world.controller.setHomeToken("home-token-2");
  await world.tick();

  assert.deepEqual(world.requests.map((request) => request.token), [TOKEN, "home-token-2"]);
});

test("a denied open explains lost access or the correct viewer without a retry or read", async () => {
  const lost = "This account no longer holds access to this item";
  const viewer = "Open this item in Elacity Reader";
  const fallback = "This account cannot open this item.";
  for (const [detail, expected, ok] of [
    [lost, lost, true],
    [viewer, viewer, false],
    ["This item belongs to a different account", "This item belongs to a different account", true],
    [lost + " (diagnostic data)", fallback, false],
    [null, fallback, true],
  ]) {
    const payload = {
      status: "error",
      code: "library_error",
      message: "Runtime custody open is denied before purchase",
      detail,
      open_progress: {
        schema: OPEN_PROGRESS_SCHEMA,
        stage: "denied",
        resumable: false,
        awaits_person: false,
      },
    };
    const world = harness({ replies: [{ ok, payload }] });
    const video = world.elements.get("player-video");
    video.controls = true;
    await world.controller.startPlayback();
    assert.equal(video.controls, false, "a denied open has no playable media");
    assert.equal(world.overlayText(), expected);
    assert.equal(world.controller.getState().retryOffered, false);
    assert.equal(world.pendingTimers(), 0);
    assert.deepEqual(world.requests.map(({ url }) => url), ["/api/provider/object/open_viewer"]);
  }
});

test("a refusal Runtime calls final stops at once and offers nothing to press", async () => {
  const world = harness({
    replies: [
      {
        ok: false,
        payload: {
          status: "error",
          code: "library_error",
          message: "Runtime custody open is denied before purchase",
          open_progress: {
            schema: OPEN_PROGRESS_SCHEMA,
            stage: "denied",
            resumable: false,
            awaits_person: false,
          },
        },
      },
    ],
  });

  await world.controller.startPlayback();

  const state = world.controller.getState();
  assert.equal(state.failed, true);
  assert.equal(state.waiting, false);
  assert.equal(state.retryOffered, false);
  assert.equal(world.requests.length, 1, "a decided answer is not asked again");
});

test("the waiting stops when the wallet request lapses, and then the person may ask again", async () => {
  const world = harness({
    replies: [
      { ok: false, payload: progressPayload() },
      { ok: false, payload: progressPayload() },
    ],
  });

  await world.controller.startPlayback();
  assert.equal(world.controller.getState().waiting, true);

  world.advance(400);
  await world.tick();

  const state = world.controller.getState();
  assert.equal(state.failed, true);
  assert.equal(state.retryOffered, true);
  assert.equal(world.overlayChildren().length, 1, "one control, not a second sentence");
  assert.equal(world.pendingTimers(), 0);
});

test("the page going away gives back the media source and the object URL", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openData({ segment_count: 1 }) } },
      partReply("init"),
      partReply("seg0"),
      { payload: { status: "ok", data: { closed: true } } },
    ],
  });

  await world.controller.startPlayback();
  assert.equal(world.sources()[0].buffers.length, 2);

  world.controller.dispose();

  assert.equal(world.controller.getState().disposed, true);
  assert.deepEqual(world.revoked, ["blob:media"], "the object URL is given back exactly once");
  // The video element firing an error as its source is torn down repaints
  // nothing: a page that has gone away has nothing to show.
  assert.equal(world.controller.getState().failed, false);
});

// ---------------------------------------------------------------------------
// Attaching the MediaSource (DEMO-ISSUES A)
// ---------------------------------------------------------------------------

function playedOnce(srcObject) {
  return harness({
    srcObject,
    replies: [
      { payload: { status: "ok", data: openData({ segment_count: 1 }) } },
      partReply("init"),
      partReply("seg0"),
      { payload: { status: "ok", data: { closed: true } } },
    ],
  });
}

test("an engine that takes the MediaSource as srcObject plays with no object URL", async () => {
  const world = playedOnce("accepts");

  await world.controller.startPlayback();

  const video = world.elements.get("player-video");
  assert.equal(world.sources()[0].buffers.length, 2, "the item played");
  assert.equal(video.srcObjectSet[0], world.sources()[0], "attached as srcObject");
  assert.deepEqual(world.created, [], "no blob: URL is made");

  world.controller.dispose();
  assert.deepEqual(world.revoked, [], "there is no object URL to give back");
  assert.equal(video.srcObject, null, "the MediaSource is let go with the page");
});

test("an engine that refuses a MediaSource as srcObject falls back to a blob: URL", async () => {
  const world = playedOnce("throws");

  await world.controller.startPlayback();

  const video = world.elements.get("player-video");
  assert.equal(world.controller.getState().failed, false);
  assert.equal(world.sources()[0].buffers.length, 2, "the item played");
  assert.deepEqual(world.created, [world.sources()[0]], "one blob: URL for the source");
  assert.equal(video.src, "blob:media");

  world.controller.dispose();
  assert.deepEqual(world.revoked, ["blob:media"], "the object URL is given back exactly once");
});

test("a launch with nothing chosen explains where media comes from, once", async () => {
  const world = harness({ replies: [], search: "" });

  await world.controller.startPlayback();

  assert.match(world.overlayText(), /Library/);
  assert.doesNotMatch(world.overlayText(), /unavailable/i);
  assert.equal(world.elements.get("player-open-library").hidden, false);
  assert.equal(world.elements.get("player-status").hidden, true);
  assert.equal(world.elements.get("player-video").controls, false);
  assert.equal(world.requests.length, 0, "nothing is asked for");
  assert.equal(world.controller.getState().failed, false);
});

test("Open Library uses the current Player launch after Home renews it", async () => {
  const posts = [];
  const world = harness({
    search: "?home_origin=https%3A%2F%2Fhome.example",
    replies: [],
    windowObject: { addEventListener() {}, top: { postMessage: (...args) => posts.push(args) } },
  });
  await world.controller.startPlayback();
  world.controller.setHomeToken("renewed-token");
  world.elements.get("player-open-library").listeners.click[0]();
  assert.deepEqual(posts, [[{ type: "home:open-target", target: "library", homeToken: "renewed-token" }, "https://home.example"]]);
});

test("a standalone Player can return to Home", async () => {
  let target = "";
  const world = harness({
    replies: [], search: "",
    windowObject: { addEventListener() {}, location: { assign: (url) => { target = url; } } },
  });
  await world.controller.startPlayback();
  world.elements.get("player-open-library").listeners.click[0]();
  assert.equal(target, "/home/");
});

test("a rejected autoplay promise asks the person to tap Play", async () => {
  const world = playedOnce(null);
  world.elements.get("player-video").play = async () => {
    throw new Error("autoplay denied");
  };

  await world.controller.startPlayback();

  assert.equal(world.elements.get("player-status").textContent, "Tap Play to start");
  assert.equal(world.controller.getState().failed, false);
});

test("a media element playback failure offers Retry", async () => {
  const world = playedOnce(null);
  await world.controller.startPlayback();

  world.elements.get("player-video").listeners.error[0]();
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(world.controller.getState().retryOffered, true);
  assert.equal(world.overlayChildren()[0].textContent, "Retry");
});

test("Player keeps the same read pending through slow Runtime server failover", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { promise, resolve } = Promise.withResolvers();
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openData({ segment_count: 1 }) } },
      { ...partReply("init"), wait: promise },
      partReply("segment"),
    ],
  });
  const playing = world.controller.startPlayback();
  try {
    await turns(8);
    // Each unanswered server can spend 5 s connecting and 30 s on its reply.
    for (let lost = 0; lost < 3; lost += 1) {
      t.mock.timers.tick(35_000);
      await turns(2);
      assert.equal(world.requests[1].signal.aborted, false);
      assert.deepEqual(readsOf(world), [["init", HANDLE]]);
    }
    t.mock.timers.tick(34_999);
    resolve();
    await playing;
    assert.deepEqual(readsOf(world), [["init", HANDLE], [0, HANDLE]]);
    assert.equal(world.controller.getState().failed, false);
    assert.equal(world.elements.get("player-status").textContent, "Playing");
  } finally {
    resolve();
    world.controller.dispose();
  }
});

test("closing Player cancels a pending read and returns its session", async () => {
  const { promise, resolve } = Promise.withResolvers();
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openData({ segment_count: 1 }) } },
      { ...partReply("init"), wait: promise },
      { payload: { status: "ok", data: {} } },
    ],
  });
  const playing = world.controller.startPlayback();
  try {
    await turns(8);
    world.controller.dispose();
    assert.equal(world.requests[1].signal.aborted, true);
    assert.deepEqual(closesOf(world).map((request) => request.body.viewer_session_handle), [HANDLE]);
  } finally {
    resolve();
    await within(playing);
  }
});

test("a stalled provider response body is aborted at the open deadline and offers Retry", async () => {
  const requestTimers = [];
  const world = harness({
    requestTimers,
    replies: [{ payload: {}, bodyWait: new Promise(() => {}) }],
  });
  const attempt = world.controller.startPlayback();
  await new Promise((resolve) => setImmediate(resolve));
  assert.ok(requestTimers[0].delay > 16 * 65_000, "opening can prepare all eligible members");
  requestTimers[0].handler();
  assert.equal(world.requests[0].signal.aborted, true);
  await attempt;

  assert.equal(world.controller.getState().failed, true);
  assert.equal(world.controller.getState().retryOffered, true);
  assert.equal(requestTimers.length, 0);
});

test("a copy being prepared is waited through, with an estimate and no wallet ask", () => {
  const now = 1_000_000;
  const finalizing = readOpenProgress(
    progressPayload({
      stage: "finalizing",
      resumable: true,
      awaits_person: false,
      connector_id: undefined,
      approval_request_id: undefined,
      expires_at: undefined,
      ready_at: now + 7 * 60 + 5,
    }),
  );
  assert.equal(finalizing.resumable, true);
  assert.equal(finalizing.readyAt, now + 7 * 60 + 5);
  const message = waitingMessage(finalizing, now);
  assert.doesNotMatch(message, /finalized|chain/i);
  assert.match(message, /ready/);
  assert.match(message, /about 8 min/);
  assert.match(message, /plays on its own/);
  assert.doesNotMatch(message, /Approve|Runtime|custody|release/i);
  // Past the estimate, the wait reads as imminent rather than as a time gone by.
  assert.match(waitingMessage(finalizing, now + 3600), /any moment/);
});

test("an open that fails without a stage offers Try again, and pressing it plays", async () => {
  const world = harness({
    replies: [
      {
        ok: false,
        payload: {
          status: "error",
          code: "library_error",
          message: "Runtime custody viewer release approval is unavailable",
        },
      },
      { payload: { status: "ok", data: openData({ segment_count: 1 }) } },
      partReply("init"),
      partReply("seg0"),
    ],
  });

  await world.controller.startPlayback();

  let state = world.controller.getState();
  assert.equal(state.failed, true);
  assert.equal(state.retryOffered, true, "the release can work on a second ask");
  assert.equal(world.pendingTimers(), 0, "a failure is not asked again on its own");
  assert.equal(world.requests.length, 1);
  const [button] = world.overlayChildren();
  assert.equal(button.textContent, "Try again");

  // Pressing it asks for the same media again, in this same page.
  button.listeners.click[0]();
  await world.tick();

  state = world.controller.getState();
  assert.equal(state.failed, false);
  assert.equal(state.retryOffered, false);
  assert.deepEqual(world.requests[1].body, { mint_id: MINT });
  assert.equal(world.sources()[0].buffers.length, 2);
});

test("a session that is not a media session offers nothing to press", async () => {
  const world = harness({
    replies: [{ payload: { status: "ok", data: openData({ content_kind: "object" }) } }],
  });

  await world.controller.startPlayback();

  const state = world.controller.getState();
  assert.equal(state.failed, true);
  assert.equal(state.retryOffered, false);
  assert.equal(world.overlayChildren().length, 0);
});

// ---------------------------------------------------------------------------
// v2: a video and an audio rendition, each in a SourceBuffer of its own
// ---------------------------------------------------------------------------

const VIDEO_V2 = { rendition: "video", mime_type: "video/mp4", codecs: "avc1.640028", segment_count: 2 };
const AUDIO_V2 = { rendition: "audio", mime_type: "audio/mp4", codecs: "mp4a.40.2", segment_count: 2 };

function openDataV2(overrides = {}) {
  return {
    schema: "elastos.library.runtime-custody-viewer/v2",
    content_kind: "media",
    mint_id: MINT,
    viewer_session_handle: HANDLE,
    expires_at: 1_756_293_600,
    renditions: [VIDEO_V2, AUDIO_V2],
    ...overrides,
  };
}

const text = (bytes) => Buffer.from(bytes).toString();

test("a v2 answer is read whole, ordered video first, and refused when it strays from the pins", () => {
  const session = parseViewerOpenDataV2(openDataV2({ renditions: [AUDIO_V2, VIDEO_V2] }), MINT);
  assert.deepEqual(
    session.renditions.map((r) => [r.kind, r.segmentCount]),
    [
      ["video", 2],
      ["audio", 2],
    ],
  );
  assert.equal(session.codecs, "avc1.640028,mp4a.40.2");
  assert.equal(parseViewerOpen(openDataV2(), MINT).renditions.length, 2);
  assert.equal(parseViewerOpen(openData(), MINT).segmentCount, 2, "v1 still parses as v1");

  assert.equal(parseViewerOpenDataV2(openDataV2({ renditions: [AUDIO_V2] }), MINT).renditions.length, 1);
  assert.throws(() => parseViewerOpenDataV2(openDataV2({ renditions: [] }), MINT));
  assert.throws(() => parseViewerOpenDataV2(openDataV2({ renditions: [VIDEO_V2, VIDEO_V2] }), MINT));
  assert.throws(() =>
    parseViewerOpenDataV2(openDataV2({ renditions: [VIDEO_V2, AUDIO_V2, AUDIO_V2] }), MINT),
  );
  assert.throws(() =>
    parseViewerOpenDataV2(openDataV2({ renditions: [{ ...VIDEO_V2, codecs: "hev1.1.6.L93.B0" }] }), MINT),
  );
  assert.throws(() =>
    parseViewerOpenDataV2(openDataV2({ renditions: [{ ...AUDIO_V2, codecs: "mp4a.40.5" }] }), MINT),
  );
  assert.throws(() =>
    parseViewerOpenDataV2(openDataV2({ renditions: [{ ...AUDIO_V2, mime_type: "video/mp4" }] }), MINT),
  );
  assert.throws(() =>
    parseViewerOpenDataV2(openDataV2({ renditions: [{ ...VIDEO_V2, segment_count: 0 }] }), MINT),
  );
  assert.throws(() =>
    parseViewerOpenDataV2(openDataV2({ renditions: [{ ...VIDEO_V2, extra: 1 }] }), MINT),
  );
  assert.throws(() => parseViewerOpenDataV2({ ...openDataV2(), extra: 1 }, MINT));
  assert.throws(() => parseViewerOpenDataV2(openDataV2({ mint_id: "c".repeat(64) }), MINT));
  assert.throws(() => parseViewerOpenDataV2(openDataV2({ content_kind: "object" }), MINT));
  assert.throws(() => parseViewerOpenDataV2(openDataV2({ schema: "x/v2" }), MINT));
});

test("v2 parts are read in the fixed interleave and land in the right buffer", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2() } },
      partReply("vinit"),
      partReply("ainit"),
      partReply("v0"),
      partReply("a0"),
      partReply("v1"),
      partReply("a1"),
    ],
  });
  const playedAfter = [];
  world.elements.get("player-video").play = async () => {
    playedAfter.push(world.requests.length);
  };

  await within(world.controller.startPlayback());

  assert.deepEqual(
    world.requests.slice(1).map((request) => request.body.segment_index ?? "init"),
    ["init", "init", 0, 0, 1, 1],
  );
  const [video, audio] = world.sources()[0].sourceBuffers;
  assert.equal(video.mimeType, 'video/mp4; codecs="avc1.640028"');
  assert.equal(audio.mimeType, 'audio/mp4; codecs="mp4a.40.2"');
  assert.deepEqual(video.appended.map(text), ["vinit", "v0", "v1"]);
  assert.deepEqual(audio.appended.map(text), ["ainit", "a0", "a1"]);
  assert.equal(world.sources()[0].ended, 1);
  assert.deepEqual(playedAfter, [1 + 2 + 2], "play follows the first segment pair, not before");
  assert.equal(world.controller.getState().failed, false);
});

test("v2 renditions whose counts differ by one skip the missing segment", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2({ renditions: [{ ...VIDEO_V2, segment_count: 3 }, AUDIO_V2] }) } },
      partReply("vinit"),
      partReply("ainit"),
      partReply("v0"),
      partReply("a0"),
      partReply("v1"),
      partReply("a1"),
      partReply("v2"),
    ],
  });

  await within(world.controller.startPlayback());

  const [video, audio] = world.sources()[0].sourceBuffers;
  assert.deepEqual(video.appended.map(text), ["vinit", "v0", "v1", "v2"]);
  assert.deepEqual(audio.appended.map(text), ["ainit", "a0", "a1"]);
  assert.equal(world.sources()[0].ended, 1);
  // Exactly seven parts were asked for: no read is made for the audio segment
  // that does not exist.
  assert.equal(world.requests.length, 1 + 7);
  assert.equal(world.controller.getState().failed, false);
});

test("an audio-only v2 item keeps the controls-only presentation and uses one buffer", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2({ renditions: [AUDIO_V2] }) } },
      partReply("ainit"),
      partReply("a0"),
      partReply("a1"),
    ],
  });
  const toggles = [];
  world.elements.get("player-video").classList = { toggle: (name, on) => toggles.push([name, on]) };

  await within(world.controller.startPlayback());

  assert.deepEqual(toggles, [["audio-only", true]]);
  assert.equal(world.sources()[0].sourceBuffers.length, 1);
  assert.equal(world.sources()[0].ended, 1);
});

test("a v2 item needs both mime types supported, or the browser is said not to play it", async () => {
  const world = harness({
    supported: (mime) => mime.startsWith("video/"),
    replies: [{ payload: { status: "ok", data: openDataV2() } }, { payload: { status: "ok", data: { closed: true } } }],
  });

  await within(world.controller.startPlayback());

  assert.equal(world.controller.getState().failed, true);
  assert.match(world.overlayText(), /cannot play/);
  assert.equal(world.requests.some((r) => r.url.endsWith("read_viewer")), false);
});

test("v2 reading waits while both renditions are buffered far ahead, and resumes on timeupdate", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2() } },
      partReply("vinit"),
      partReply("ainit"),
      partReply("v0"),
      partReply("a0"),
      partReply("v1"),
      partReply("a1"),
    ],
  });
  const video = world.elements.get("player-video");
  video.currentTime = 0;
  let videoEnd = 0;
  const original = FakeMediaSource.prototype.addSourceBuffer;
  FakeMediaSource.prototype.addSourceBuffer = function (mime) {
    const buffer = original.call(this, mime);
    buffer.buffered = {
      get length() { return buffer.appended.length > 1 ? 1 : 0; },
      // Even a small encoder delay on one track must keep the read bounded.
      start: () => mime.startsWith("audio/") ? 0.012 : 0,
      end: () => videoEnd,
    };
    return buffer;
  };
  try {
    videoEnd = LOOKAHEAD_SECONDS + 50;
    const running = world.controller.startPlayback();
    for (let turn = 0; turn < 8; turn += 1) await new Promise((r) => setImmediate(r));
    // Both inits and the first pair are in; segment 1 is held back.
    assert.equal(world.requests.length, 1 + 2 + 2);

    video.currentTime = 40;
    videoEnd = 40 + LOOKAHEAD_SECONDS;
    for (const handler of video.listeners.timeupdate) handler();
    await within(running);

    assert.equal(world.requests.length, 1 + 2 + 4);
    assert.equal(world.sources()[0].ended, 1);
  } finally {
    FakeMediaSource.prototype.addSourceBuffer = original;
  }
});

test("a v2 page going away releases a read waiting on the playhead", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2() } },
      partReply("vinit"),
      partReply("ainit"),
      partReply("v0"),
      partReply("a0"),
      { payload: { status: "ok", data: { closed: true } } },
    ],
  });
  const original = FakeMediaSource.prototype.addSourceBuffer;
  FakeMediaSource.prototype.addSourceBuffer = function (mime) {
    const buffer = original.call(this, mime);
    buffer.buffered = { get length() { return buffer.appended.length > 1 ? 1 : 0; }, end: () => 1000 };
    return buffer;
  };
  try {
    const running = world.controller.startPlayback();
    for (let turn = 0; turn < 8; turn += 1) await new Promise((r) => setImmediate(r));
    world.controller.dispose();
    await within(running);
    assert.equal(world.controller.getState().disposed, true);
    assert.equal(world.requests.filter((r) => r.url.endsWith("read_viewer")).length, 4);
  } finally {
    FakeMediaSource.prototype.addSourceBuffer = original;
  }
});

test("a v2 part that does not arrive stalls on the same session with Try again (C3)", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2() } },
      partReply("vinit"),
      partReply("ainit"),
      { ok: false, payload: { status: "error", message: "part is unavailable" } },
    ],
  });

  world.controller.startPlayback();
  await turns(16);

  const state = world.controller.getState();
  assert.equal(state.failed, false);
  assert.equal(state.closed, false);
  assert.equal(state.retryOffered, true);
  assert.match(world.overlayText(), /part is unavailable/);
  assert.equal(world.requests.at(-1).url.endsWith("read_viewer"), true, "nothing is closed");
  world.controller.dispose();
});

// ---------------------------------------------------------------------------
// v2 fix round 1: exact pins, strict numbers, and the behaviours mutation found unguarded
// ---------------------------------------------------------------------------

// A parked read that is never released would hang a test; this turns that into
// a failed assertion.
function within(promise, ms = 1000) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error("timed out")), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}
const turns = async (count = 8) => {
  for (let turn = 0; turn < count; turn += 1) await new Promise((r) => setImmediate(r));
};

/** Runs `body` with every new SourceBuffer passed through `patch(buffer, mime)`. */
async function withPatchedBuffers(patch, body) {
  const original = FakeMediaSource.prototype.addSourceBuffer;
  FakeMediaSource.prototype.addSourceBuffer = function (mime) {
    const buffer = original.call(this, mime);
    patch(buffer, mime);
    return buffer;
  };
  try {
    await body();
  } finally {
    FakeMediaSource.prototype.addSourceBuffer = original;
  }
}

const farAhead = (seconds) => (buffer) => {
  buffer.buffered = {
    get length() {
      return buffer.appended.length > 1 ? 1 : 0;
    },
    end: () => seconds,
  };
};

test("the v2 video codec is pinned exactly, not by family", () => {
  for (const codecs of ["avc1.64001f", "avc1.42e01e", "avc1.640029", "AVC1.640028", "avc1.640028 "]) {
    assert.throws(
      () => parseViewerOpenDataV2(openDataV2({ renditions: [{ ...VIDEO_V2, codecs }] }), MINT),
      undefined,
      codecs,
    );
  }
  assert.equal(parseViewerOpenDataV2(openDataV2({ renditions: [VIDEO_V2] }), MINT).codecs, "avc1.640028");
});

test("v2 numbers must be real integers, not strings or booleans", () => {
  for (const bad of ["2", true, " 2 ", 2.5, null]) {
    assert.throws(() =>
      parseViewerOpenDataV2(openDataV2({ renditions: [{ ...VIDEO_V2, segment_count: bad }] }), MINT),
    );
  }
  for (const bad of ["1756293600", true, 1.5, null]) {
    assert.throws(() => parseViewerOpenDataV2(openDataV2({ expires_at: bad }), MINT));
  }
});

test("the v2 segment count is bounded at 2^20", () => {
  const withCount = (segment_count) =>
    openDataV2({ renditions: [{ ...VIDEO_V2, segment_count }] });
  assert.equal(MAX_VIEWER_SEGMENT_COUNT_V2, 1 << 20);
  assert.equal(parseViewerOpenDataV2(withCount(1 << 20), MINT).renditions[0].segmentCount, 1 << 20);
  assert.throws(() => parseViewerOpenDataV2(withCount((1 << 20) + 1), MINT));
});

test("a video-only v2 item plays through one buffer", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2({ renditions: [VIDEO_V2] }) } },
      partReply("vinit"),
      partReply("v0"),
      partReply("v1"),
    ],
  });
  const toggles = [];
  world.elements.get("player-video").classList = { toggle: (name, on) => toggles.push([name, on]) };

  await within(world.controller.startPlayback());

  assert.deepEqual(toggles, [["audio-only", false]]);
  const [video] = world.sources()[0].sourceBuffers;
  assert.equal(world.sources()[0].sourceBuffers.length, 1);
  assert.deepEqual(video.appended.map(text), ["vinit", "v0", "v1"]);
  assert.equal(world.sources()[0].ended, 1);
  assert.equal(world.controller.getState().failed, false);
});

test("an audio timeline accounts for priming only once", async () => {
  const renditions = [{ ...AUDIO_V2, segment_count: 4 }];
  const wait = Promise.withResolvers();
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2({ renditions }) } },
      { ...partReply("init"), wait: wait.promise },
      partReply("a0"), partReply("a1"), partReply("a2"), partReply("a3"),
    ],
  });
  const running = world.controller.startPlayback();
  await turns();
  const [source] = world.sources();
  const [audio] = source.sourceBuffers;
  source.duration = Infinity;
  audio.buffered = {
    get length() { return audio.appended.length > 1 ? 1 : 0; },
    end: () => 2 * (audio.appended.length - 1) - 0.02,
  };
  wait.resolve();
  await within(running);
  assert.ok(Math.abs(source.duration - 7.98) < 0.001);
});

test("a buffer 20 s ahead is below the lookahead and is read without waiting", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2() } },
      partReply("vinit"),
      partReply("ainit"),
      partReply("v0"),
      partReply("a0"),
      partReply("v1"),
      partReply("a1"),
    ],
  });
  world.elements.get("player-video").currentTime = 0;
  await withPatchedBuffers(farAhead(20), async () => {
    await within(world.controller.startPlayback());
  });
  assert.equal(world.requests.length, 1 + 6);
  assert.equal(world.sources()[0].ended, 1);
});

test("a buffer exactly at the lookahead is read; one second past it waits", async () => {
  for (const [ahead, reads] of [
    [30, 6],
    [31, 4],
  ]) {
    const world = harness({
      replies: [
        { payload: { status: "ok", data: openDataV2() } },
        partReply("vinit"),
        partReply("ainit"),
        partReply("v0"),
        partReply("a0"),
        partReply("v1"),
        partReply("a1"),
      ],
    });
    world.elements.get("player-video").currentTime = 0;
    await withPatchedBuffers(farAhead(ahead), async () => {
      const running = world.controller.startPlayback();
      await turns();
      assert.equal(world.requests.length, 1 + reads, `ahead ${ahead}`);
      world.controller.dispose();
      await within(running);
    });
  }
});

test("a failure releases a read parked on the playhead", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2() } },
      partReply("vinit"),
      partReply("ainit"),
      partReply("v0"),
      partReply("a0"),
      { payload: { status: "ok", data: { closed: true } } },
    ],
  });
  const video = world.elements.get("player-video");
  video.currentTime = 0;
  await withPatchedBuffers(farAhead(1000), async () => {
    const running = world.controller.startPlayback();
    await turns();
    assert.equal(world.requests.length, 1 + 4, "segment 1 is held back");
    // The video element reports an error while the read is parked.
    for (const handler of video.listeners.error) handler();
    await within(running);
    assert.equal(world.controller.getState().failed, true);
    assert.equal(world.requests.filter((r) => r.url.endsWith("read_viewer")).length, 4);
  });
});

test("a page going away releases a parked read (asserted, not hung)", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2() } },
      partReply("vinit"),
      partReply("ainit"),
      partReply("v0"),
      partReply("a0"),
      { payload: { status: "ok", data: { closed: true } } },
    ],
  });
  world.elements.get("player-video").currentTime = 0;
  await withPatchedBuffers(farAhead(1000), async () => {
    const running = world.controller.startPlayback();
    await turns();
    world.controller.dispose();
    await within(running);
  });
});

function quotaError() {
  const error = new Error("The SourceBuffer is full.");
  error.name = "QuotaExceededError";
  return error;
}

test("a v2 buffer that throws QuotaExceededError goes through fail()", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2() } },
      partReply("vinit"),
      partReply("ainit"),
      partReply("v0"),
      partReply("a0"),
      { payload: { status: "ok", data: { closed: true } } },
    ],
  });
  await withPatchedBuffers(
    (buffer, mime) => {
      if (!mime.startsWith("audio/")) return;
      const append = buffer.appendBuffer;
      buffer.appendBuffer = (bytes) => {
        if (buffer.appended.length >= 1) throw quotaError();
        append(bytes);
      };
    },
    async () => within(world.controller.startPlayback()),
  );
  const state = world.controller.getState();
  assert.equal(state.failed, true);
  assert.equal(state.retryOffered, true);
  assert.match(world.overlayText(), /full/);
  assert.equal(world.requests.at(-1).url.endsWith("close_viewer"), true);
});

test("a v2 buffer that throws synchronously from appendBuffer on the first init goes through fail()", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2() } },
      partReply("vinit"),
      { payload: { status: "ok", data: { closed: true } } },
    ],
  });
  await withPatchedBuffers(
    (buffer, mime) => {
      if (!mime.startsWith("video/")) return;
      buffer.appendBuffer = () => {
        throw new Error("InvalidStateError");
      };
    },
    async () => within(world.controller.startPlayback()),
  );
  const state = world.controller.getState();
  assert.equal(state.failed, true);
  assert.match(world.overlayText(), /InvalidStateError/);
  assert.equal(world.requests.at(-1).url.endsWith("close_viewer"), true);
  assert.equal(world.requests.filter((r) => r.url.endsWith("read_viewer")).length, 1);
});

test("a v2 buffer error event goes through fail()", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2() } },
      partReply("vinit"),
      { payload: { status: "ok", data: { closed: true } } },
    ],
  });
  await withPatchedBuffers(
    (buffer, mime) => {
      if (!mime.startsWith("video/")) return;
      const handlers = [];
      buffer.addEventListener = (name, handler) => {
        if (name === "error") handlers.push(handler);
      };
      buffer.appendBuffer = () => handlers.forEach((handler) => handler());
    },
    async () => within(world.controller.startPlayback()),
  );
  assert.equal(world.controller.getState().failed, true);
  assert.match(world.overlayText(), /Media data is unavailable/);
});

// ---------------------------------------------------------------------------
// User decision 2026-11-13 13:05: the delivery key stays in the Runtime log;
// the approval message is the plain sentence
// ---------------------------------------------------------------------------

const DELIVERY_KEY = "0x0123456789abcdef";

test("approval_stage_shows_no_delivery_key", async () => {
  // Even an answer that still names a delivery key (an older Runtime) shows
  // only the plain approval sentence, and the key is not read.
  const world = harness({
    replies: [{ ok: false, payload: progressPayload({ delivery_key_fingerprint: DELIVERY_KEY }) }],
  });
  await world.controller.startPlayback();
  assert.equal(world.controller.getState().waiting, true);
  assert.match(world.overlayText(), /Approve playing this in MetaMask\. It plays on its own once you do\./);
  assert.doesNotMatch(world.overlayText(), /Delivery key/);
  const progress = readOpenProgress(progressPayload({ delivery_key_fingerprint: DELIVERY_KEY }));
  assert.equal("deliveryKeyFingerprint" in progress, false);
  assert.equal(waitingMessage(progress), "Approve playing this in MetaMask. It plays on its own once you do.");
  const managed = readOpenProgress(
    progressPayload({ awaits_person: false, connector_id: null, delivery_key_fingerprint: DELIVERY_KEY }),
  );
  assert.doesNotMatch(waitingMessage(managed), /Delivery key/);
});

// ---------------------------------------------------------------------------
// Plan B T4.5 (C3): one Wallet prompt at rights expiry, then the same place
// ---------------------------------------------------------------------------

const RENEWED = "c".repeat(64);

function partReplyFor(text, handle) {
  const reply = partReply(text);
  reply.payload.data.viewer_session_handle = handle;
  return reply;
}

function renewalRequired() {
  return {
    ok: false,
    payload: {
      status: "error",
      code: "pool_session_renewal_required",
      message: "Runtime custody viewer session needs a new approval",
    },
  };
}

const opensOf = (world) => world.requests.filter((request) => request.url.endsWith("open_viewer"));

test("renewal_required_reopens_and_resumes_at_the_same_position", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { promise, resolve } = Promise.withResolvers();
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openData({ segment_count: 3 }) } },
      partReply("init"),
      partReply("seg0"),
      // The rights expired: this read is answered with the one reopen.
      { ...renewalRequired(), wait: promise },
      { payload: { status: "ok", data: openData({ segment_count: 3, viewer_session_handle: RENEWED }) } },
      partReplyFor("seg1", RENEWED),
      partReplyFor("seg2", RENEWED),
    ],
  });

  const playing = world.controller.startPlayback();
  await turns(16);
  assert.equal(readsOf(world).length, 3, "the expired read is in flight");
  // Runtime closes four sessions before returning its typed renewal answer.
  t.mock.timers.tick(4 * 65_000);
  resolve();
  await playing;

  assert.equal(world.controller.getState().failed, false);
  assert.equal(opensOf(world).length, 2, "one open for the session, one at rights expiry");
  assert.deepEqual(opensOf(world)[1].body, { mint_id: MINT });
  // The read that met the expiry is asked again, at the same segment, on the
  // new session; nothing before it is read twice.
  const reads = world.requests.filter((request) => request.url.endsWith("read_viewer"));
  assert.deepEqual(
    reads.map((request) => [request.body.segment_index ?? "init", request.body.viewer_session_handle]),
    [
      ["init", HANDLE],
      [0, HANDLE],
      [1, HANDLE],
      [1, RENEWED],
      [2, RENEWED],
    ],
  );
  assert.deepEqual(world.sources()[0].buffers.map(text), ["init", "seg0", "seg1", "seg2"]);
  assert.equal(world.sources().length, 1, "the same media source plays on");
  assert.equal(world.controller.getSession().viewerSessionHandle, RENEWED);
  assert.equal(world.sources()[0].ended, 1);
});

test("rights_expiry_shows_the_approval_stage_not_retry", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openData({ segment_count: 2 }) } },
      partReply("init"),
      partReply("seg0"),
      renewalRequired(),
      { ok: false, payload: progressPayload({ delivery_key_fingerprint: DELIVERY_KEY }) },
      { payload: { status: "ok", data: openData({ viewer_session_handle: RENEWED }) } },
      partReplyFor("seg1", RENEWED),
    ],
  });

  const playing = world.controller.startPlayback();
  await turns(16);

  // The one Wallet prompt: the approval stage, with nothing to press.
  let state = world.controller.getState();
  assert.equal(state.failed, false);
  assert.equal(state.retryOffered, false);
  assert.equal(state.waiting, true);
  assert.equal(state.waitingStage, "rights_approval");
  assert.equal(world.overlayChildren().length, 0, "no Retry button");
  assert.match(world.overlayText(), /Your viewing session expired\. Approve continuing playback in MetaMask/);
  assert.doesNotMatch(world.overlayText(), /Delivery key/);
  assert.doesNotMatch(world.overlayText(), /unavailable/i);

  // The person approves; the identical open is asked again and plays on.
  await world.tick();
  await within(playing);
  state = world.controller.getState();
  assert.equal(state.failed, false);
  assert.equal(state.waiting, false);
  assert.equal(opensOf(world).length, 3);
  assert.deepEqual(opensOf(world)[2].body, opensOf(world)[1].body);
  assert.deepEqual(world.sources()[0].buffers.map(text), ["init", "seg0", "seg1"]);
});

test("the player polls through finality and plays after Wallet approval without Retry", async () => {
  const finalizing = {
    ok: false,
    payload: progressPayload({
      stage: "finalizing",
      awaits_person: false,
      connector_id: null,
      approval_request_id: null,
      expires_at: null,
      ready_at: 1_000_015,
    }),
  };
  const world = harness({
    replies: [
      finalizing,
      finalizing,
      { ok: false, payload: progressPayload() },
      { payload: { status: "ok", data: openData({ segment_count: 1 }) } },
      partReply("init"),
      partReply("seg0"),
    ],
  });

  await world.controller.startPlayback();
  assert.equal(world.controller.getState().waitingStage, "finalizing");
  assert.equal(world.overlayChildren().length, 0);
  world.advance(15);
  await world.tick();
  assert.equal(world.controller.getState().waitingStage, "finalizing", "the estimate is not a deadline");
  world.advance(15);
  await world.tick();
  assert.equal(world.controller.getState().waitingStage, "rights_approval");
  assert.equal(world.overlayChildren().length, 0);
  assert.equal(world.sources().length, 0, "protected bytes wait for the approved open");
  await world.tick();

  assert.equal(opensOf(world).length, 4);
  assert.ok(opensOf(world).every(({ body }) => body.mint_id === MINT));
  assert.equal(world.controller.getState().waiting, false);
  assert.deepEqual(world.sources()[0].buffers.map(text), ["init", "seg0"]);
});

test("an early read error is not a reopen: no extra open, no Wallet", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openData({ segment_count: 2 }) } },
      partReply("init"),
      partReply("seg0"),
      {
        ok: false,
        payload: {
          status: "error",
          code: "library_error",
          message: "Runtime custody viewer session is unavailable",
        },
      },
    ],
  });

  world.controller.startPlayback();
  await turns(16);

  // C3 (S4B-F1): the read stalls on the same handle; nothing is closed.
  assert.equal(opensOf(world).length, 1, "zero extra opens before rights expiry");
  const state = world.controller.getState();
  assert.equal(state.failed, false);
  assert.equal(state.closed, false);
  assert.equal(state.retryOffered, true);
  assert.equal(closesOf(world).length, 0, "the session is kept");
  world.controller.dispose();
});

// S4B-F1 (C3): a read that fails before the rights expire keeps the same
// handle and its budget. Retry asks the same read again; only the rights
// expiry reopens, once, with the one Wallet prompt.

const EXPIRES = 1_000_100;

function serverLost() {
  return {
    ok: false,
    payload: {
      status: "error",
      // J3-F10 (D6): Runtime's typed answer for a pool read with no part.
      code: "pool_read_unavailable",
      message: "This file isn't available from its hosting pool right now. Try again later.",
    },
  };
}

const closesOf = (world) => world.requests.filter((request) => request.url.endsWith("close_viewer"));
const readsOf = (world) =>
  world.requests
    .filter((request) => request.url.endsWith("read_viewer"))
    .map((request) => [request.body.segment_index ?? "init", request.body.viewer_session_handle]);

function pressRetry(world) {
  const [button] = world.overlayChildren();
  assert.equal(button?.textContent, "Try again");
  button.listeners.click[0]();
}

test("early budget exhaustion stalls on the same handle until rights expiry, then reopens once", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openData({ segment_count: 3, expires_at: EXPIRES }) } },
      partReply("init"),
      partReply("seg0"),
      // The byte budget is spent: the server gives no part before the expiry.
      serverLost(),
      serverLost(),
      // At the rights expiry the same read meets the session's end.
      renewalRequired(),
      {
        payload: {
          status: "ok",
          data: openData({ segment_count: 3, expires_at: EXPIRES + 600, viewer_session_handle: RENEWED }),
        },
      },
      partReplyFor("seg1", RENEWED),
      partReplyFor("seg2", RENEWED),
    ],
  });

  const playing = world.controller.startPlayback();
  await turns(16);
  let state = world.controller.getState();
  assert.equal(state.failed, false);
  assert.equal(state.closed, false);
  assert.equal(state.retryOffered, true);

  // Retry asks the same read on the same handle: no open, no close.
  pressRetry(world);
  await turns(16);
  assert.equal(opensOf(world).length, 1, "zero Wallet calls before expiry");
  assert.equal(closesOf(world).length, 0, "zero release calls before expiry");
  assert.deepEqual(readsOf(world), [
    ["init", HANDLE],
    [0, HANDLE],
    [1, HANDLE],
    [1, HANDLE],
  ]);
  assert.equal(world.controller.getState().retryOffered, true);

  // The rights expire: the stalled read is asked once more and reopens once.
  world.advance(EXPIRES - 1_000_000);
  await world.tick();
  await within(playing);

  state = world.controller.getState();
  assert.equal(state.failed, false);
  assert.equal(opensOf(world).length, 2, "exactly one open after expiry");
  assert.equal(closesOf(world).length, 0);
  assert.deepEqual(readsOf(world).slice(4), [
    [1, HANDLE],
    [1, RENEWED],
    [2, RENEWED],
  ]);
  assert.deepEqual(world.sources()[0].buffers.map(text), ["init", "seg0", "seg1", "seg2"]);
  assert.equal(world.sources().length, 1, "the same media source plays on");
});

test("an early server loss stalls; Retry reads on, and the rights expiry reopens once", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openData({ segment_count: 4, expires_at: EXPIRES }) } },
      partReply("init"),
      partReply("seg0"),
      serverLost(),
      // The server is back: Retry reads on with the same handle.
      partReply("seg1"),
      serverLost(),
      renewalRequired(),
      {
        payload: {
          status: "ok",
          data: openData({ segment_count: 4, expires_at: EXPIRES + 600, viewer_session_handle: RENEWED }),
        },
      },
      partReplyFor("seg2", RENEWED),
      partReplyFor("seg3", RENEWED),
    ],
  });

  const playing = world.controller.startPlayback();
  await turns(16);
  pressRetry(world);
  await turns(16);

  // The read after Retry played on; the next loss stalls again.
  assert.equal(world.controller.getState().failed, false);
  assert.equal(world.controller.getState().retryOffered, true);
  assert.equal(opensOf(world).length, 1, "zero Wallet calls before expiry");
  assert.equal(closesOf(world).length, 0, "zero release calls before expiry");

  world.advance(EXPIRES - 1_000_000);
  await world.tick();
  await within(playing);

  assert.equal(world.controller.getState().failed, false);
  assert.equal(opensOf(world).length, 2, "exactly one open after expiry");
  assert.equal(closesOf(world).length, 0);
  assert.deepEqual(readsOf(world), [
    ["init", HANDLE],
    [0, HANDLE],
    [1, HANDLE],
    [1, HANDLE],
    [2, HANDLE],
    [2, HANDLE],
    [2, RENEWED],
    [3, RENEWED],
  ]);
  assert.deepEqual(world.sources()[0].buffers.map(text), ["init", "seg0", "seg1", "seg2", "seg3"]);
});

test("a browser clock past the expiry never reopens without the Runtime's typed answer", async () => {
  const world = harness({
    replies: [
      // The browser clock (1_000_000) is already past this session's end.
      { payload: { status: "ok", data: openData({ segment_count: 3, expires_at: 999_000 }) } },
      partReply("init"),
      partReply("seg0"),
      // The Runtime still answers ordinary early failures.
      serverLost(),
      serverLost(),
      serverLost(),
      serverLost(),
      // Only its typed expiry answer reopens.
      renewalRequired(),
      {
        payload: {
          status: "ok",
          data: openData({ segment_count: 3, expires_at: 1_000_600, viewer_session_handle: RENEWED }),
        },
      },
      partReplyFor("seg1", RENEWED),
      partReplyFor("seg2", RENEWED),
    ],
  });

  const playing = world.controller.startPlayback();
  await turns(16);
  // The local timer only wakes the same read on the same handle, a bounded
  // number of times once it has elapsed.
  for (let wake = 0; wake < 3; wake += 1) await world.tick();
  assert.equal(world.pendingTimers(), 0, "no more automatic reads once the bound is reached");
  const state = world.controller.getState();
  assert.equal(state.failed, false);
  assert.equal(state.closed, false);
  assert.equal(state.retryOffered, true);
  assert.equal(opensOf(world).length, 1, "zero extra opens without the typed expiry");
  assert.equal(closesOf(world).length, 0, "zero closes");
  assert.deepEqual(readsOf(world), [
    ["init", HANDLE],
    [0, HANDLE],
    [1, HANDLE],
    [1, HANDLE],
    [1, HANDLE],
    [1, HANDLE],
  ]);

  // Retry reads the same handle; the typed answer reopens exactly once.
  pressRetry(world);
  await within(playing);
  assert.equal(world.controller.getState().failed, false);
  assert.equal(opensOf(world).length, 2, "exactly one reopen");
  assert.equal(closesOf(world).length, 0);
  assert.deepEqual(readsOf(world).slice(6), [
    [1, HANDLE],
    [1, RENEWED],
    [2, RENEWED],
  ]);
  assert.deepEqual(world.sources()[0].buffers.map(text), ["init", "seg0", "seg1", "seg2"]);
});

test("two concurrent renewal-required reads reopen once", async () => {
  let calls = 0;
  let release;
  const gate = new Promise((resolve) => {
    release = resolve;
  });
  const reopen = singleFlight(async () => {
    calls += 1;
    await gate;
    return "renewed";
  });
  const first = reopen();
  const second = reopen();
  assert.equal(first, second, "the second caller shares the reopen in flight");
  release();
  assert.deepEqual(await Promise.all([first, second]), ["renewed", "renewed"]);
  assert.equal(calls, 1);
  // Once settled, a later expiry reopens again.
  await reopen();
  assert.equal(calls, 2);
  assert.equal(POOL_SESSION_RENEWAL_REQUIRED, "pool_session_renewal_required");
});

test("a page going away while the reopen waits on the Wallet asks nothing more", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openData({ segment_count: 2 }) } },
      partReply("init"),
      partReply("seg0"),
      renewalRequired(),
      { ok: false, payload: progressPayload() },
    ],
  });

  const playing = world.controller.startPlayback();
  await turns(16);
  assert.equal(world.controller.getState().waitingStage, "rights_approval");

  world.controller.dispose();
  await world.tick();
  await within(playing);

  assert.equal(opensOf(world).length, 2, "no open after the page went away");
  assert.equal(world.controller.getState().disposed, true);
  assert.equal(world.controller.getState().failed, false);
  assert.deepEqual(world.revoked, ["blob:media"]);
});

test("a v1 open reply carrying read_ahead_segments is accepted, and the first request after it is read_viewer", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openData({ read_ahead_segments: 6 }) } },
      partReply("init"),
      partReply("seg0"),
      partReply("seg1"),
    ],
  });

  await world.controller.startPlayback();

  assert.equal(world.controller.getState().failed, false);
  assert.equal(world.requests[0].url.endsWith("open_viewer"), true);
  assert.equal(world.requests[1].url.endsWith("read_viewer"), true);
  assert.equal(
    world.requests.some((request) => request.url.endsWith("close_viewer")),
    false,
  );
});

test("a v2 open reply carrying read_ahead_segments is accepted by the parser", () => {
  assert.equal(parseViewerOpenDataV2(openDataV2({ read_ahead_segments: 6 }), MINT).renditions.length, 2);
  assert.equal(parseViewerOpen(openDataV2({ read_ahead_segments: 65535 }), MINT).renditions.length, 2);
  assert.equal(parseViewerOpen(openData({ read_ahead_segments: 1 }), MINT).segmentCount, 2);
});

test("read_ahead_segments outside 1..65535 or not a whole number is refused, and unknown keys still are", () => {
  for (const value of [0, 65536, 1.5, "6"]) {
    assert.throws(() => parseViewerOpenData(openData({ read_ahead_segments: value }), MINT), undefined, String(value));
    assert.throws(() => parseViewerOpenDataV2(openDataV2({ read_ahead_segments: value }), MINT), undefined, String(value));
  }
  assert.throws(() => parseViewerOpenData(openData({ read_ahead_segments: 6, extra: 1 }), MINT));
  assert.throws(() => parseViewerOpenDataV2(openDataV2({ read_ahead_segments: 6, extra: 1 }), MINT));
});

test("a pool home upgrade ends playback with terminal copy and no auto-resume", async () => {
  const world = harness({
    replies: [
      {
        ok: false,
        payload: {
          status: "error",
          code: "library_error",
          message: "This is not ready yet. Trying again...",
          detail: "This pool's Home needs an update.",
          open_progress: {
            schema: OPEN_PROGRESS_SCHEMA,
            stage: "pool_home_update_required",
            resumable: false,
            awaits_person: false,
          },
        },
      },
      { payload: { status: "ok", data: openData({ segment_count: 1 }) } },
      partReply("init"),
    ],
  });

  await world.controller.startPlayback();

  const state = world.controller.getState();
  assert.equal(state.failed, true);
  assert.equal(state.retryOffered, false);
  assert.match(world.overlayText(), /needs an update/i);
  assert.doesNotMatch(world.overlayText(), /Trying again/i);
  assert.equal(world.pendingTimers(), 0);
  await world.tick();
  assert.equal(world.requests.length, 1, "no second open_viewer without Retry");
});

// OPEN-LOOP F2: once the Wallet signed, a pool refusal ends the open. The
// Runtime answers its typed `content_unavailable` code with no resumable
// stage; the player shows the words with Try again and asks for nothing on
// its own, so no second Wallet request starts until the person presses it.
test("a pool refusal after the approval shows Try again and opens nothing on its own", async () => {
  const message = "This file isn't available from its hosting pool right now. Try again later.";
  const world = harness({
    replies: [
      { ok: false, payload: { status: "error", code: "content_unavailable", message } },
      { payload: { status: "ok", data: openData({ segment_count: 1 }) } },
      partReply("init"),
      partReply("seg0"),
    ],
  });

  await world.controller.startPlayback();

  const state = world.controller.getState();
  assert.equal(state.failed, true);
  assert.equal(state.retryOffered, true);
  assert.equal(world.overlayText(), message);
  assert.equal(world.pendingTimers(), 0, "nothing is scheduled");
  await world.tick();
  await world.tick();
  assert.equal(world.requests.length, 1, "no second open_viewer, so no second Wallet request");

  // Only the person's Retry opens again.
  const [button] = world.overlayChildren();
  assert.equal(button.textContent, "Try again");
  button.listeners.click[0]();
  await world.tick();
  assert.deepEqual(world.requests[1].body, { mint_id: MINT });
  assert.equal(world.controller.getState().failed, false);
});

test("buyerFacingPlayerMessage shows custody Home retry copy during active retry and strips internal jargon", () => {
  const poolMsg = "This file isn't available from its hosting pool right now. Try again later.";
  assert.equal(
    buyerFacingPlayerMessage(poolMsg, "Protected media is unavailable.", {
      code: POOL_READ_UNAVAILABLE,
      hostRetryActive: true,
    }),
    "Reconnecting to another custody Home...",
  );
  assert.equal(
    buyerFacingPlayerMessage("Runtime custody decrypt server failed", "Protected media is unavailable.", {
      code: POOL_READ_UNAVAILABLE,
      hostRetryActive: false,
    }),
    "Protected media is unavailable.",
  );
});

// OPEN-LOOP F3: the Runtime's viewer contract, the one fixture its builders
// are tested against too. Every media entry (v1 and DASH v2) must parse here.
const VIEWER_CONTRACT = JSON.parse(
  readFileSync(
    new URL(
      "../../../elastos/crates/elastos-server/src/protected_content_runtime/viewer_contract.json",
      import.meta.url,
    ),
    "utf8",
  ),
);

test("every media reply of the Runtime viewer contract parses", () => {
  const opens = VIEWER_CONTRACT.open.filter((entry) => entry.kind === "media" || entry.kind === "dash");
  const parts = VIEWER_CONTRACT.part.filter((entry) => entry.kind === "media");
  assert.ok(opens.length >= 4 && parts.length >= 1, "the contract names media replies");
  for (const { name, kind, reply } of opens) {
    const parse = kind === "dash" ? parseViewerOpenDataV2 : parseViewerOpenData;
    const session = parse(reply, reply.mint_id);
    assert.equal(session.viewerSessionHandle, reply.viewer_session_handle, name);
    assert.deepEqual(parseViewerOpen(reply, reply.mint_id), session, name);
  }
  for (const { name, reply } of parts) {
    const bytes = parseViewerPartData(reply, reply.mint_id, reply.viewer_session_handle);
    assert.ok(bytes.length > 0, name);
  }
});

test("parseViewerOpen accepts valid display_title and rejects invalid values", () => {
  const baseV1 = VIEWER_CONTRACT.open.find((e) => e.name === "media v1").reply;
  const baseV2 = VIEWER_CONTRACT.open.find((e) => e.name === "dash v2").reply;
  assert.equal(parseViewerOpen({ ...baseV1, display_title: "Harbor Session" }, baseV1.mint_id).displayTitle, "Harbor Session");
  assert.equal(parseViewerOpen({ ...baseV2, display_title: "Sundown" }, baseV2.mint_id).displayTitle, "Sundown");
  for (const bad of ["", "   ", 42, "Line1\nLine2", "x".repeat(121)]) {
    assert.throws(() => parseViewerOpen({ ...baseV1, display_title: bad }, baseV1.mint_id));
    assert.throws(() => parseViewerOpen({ ...baseV2, display_title: bad }, baseV2.mint_id));
  }
});

// ---------------------------------------------------------------------------
// D6: a seek back, and a dropped read, after the stabilisation decisions
// ---------------------------------------------------------------------------

// LocalProviderV1 (read_ahead_segments absent) seeks inside the active session
// with `seek: true` — zero close_viewer, zero second open_viewer / Wallet prompt.
test("a v2 seek into an evicted range seeks in-session on the same handle without re-auth", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2({ renditions: [{ ...VIDEO_V2, segment_count: 4 }] }) } },
      partReply("vinit"),
      partReply("v0"),
      partReply("v1"),
      partReply("v2"),
      partReply("v3"),
      partReply("v1-seek"),
      partReply("v2-seek"),
      partReply("v3-seek"),
    ],
  });
  const video = world.elements.get("player-video");
  video.duration = 40;
  await within(world.controller.startPlayback());
  assert.equal(world.sources()[0].ended, 1, "precondition: every part was read");
  const [buffer] = world.sources()[0].sourceBuffers;
  // Segments 0 to 2 (0-30 s) were evicted; the person seeks to 25 s, which
  // lies in segment 2, so the read starts one back, at segment 1.
  buffer.buffered = { length: 1, start: () => 30, end: () => 40 };
  video.currentTime = 25;
  for (const handler of video.listeners.seeking) handler();
  await turns(32);
  assert.equal(closesOf(world).length, 0, "the active session stays open");
  assert.equal(opensOf(world).length, 1, "no second open or Wallet prompt");
  assert.deepEqual(readsOf(world).slice(5), [
    [1, HANDLE],
    [2, HANDLE],
    [3, HANDLE],
  ]);
  const readRequests = world.requests.filter((r) => r.url.endsWith("/read_viewer"));
  assert.equal(readRequests[5].body.seek, true, "first read after seek carries seek: true");
  assert.equal(readRequests[6].body.seek, undefined, "subsequent reads resume sequential interleave");
  assert.equal(world.controller.getSession().viewerSessionHandle, HANDLE);
  assert.equal(world.controller.getState().failed, false);
  assert.equal(world.elements.get("player-overlay").hidden, true, "playing again");
  assert.equal(world.sources()[0].ended, 2, "the stream is ended again after the re-read");
  assert.equal(world.sources().length, 1, "the same media source plays on");
});

async function evictedVideo(count = 4, { handle = HANDLE } = {}) {
  const open = (sessionHandle) => ({
    payload: { status: "ok", data: openDataV2({
      renditions: [{ ...VIDEO_V2, segment_count: count }],
      viewer_session_handle: sessionHandle,
    }) },
  });
  const replies = [
    open(handle), partReply("vinit"),
    ...Array.from({ length: count }, (_, i) => partReply("v" + i)),
  ];
  const world = harness({ replies });
  const video = world.elements.get("player-video");
  video.duration = count * 10;
  video.paused = false;
  await within(world.controller.startPlayback());
  const [buffer] = world.sources()[0].sourceBuffers;
  buffer.buffered = { length: 1, start: () => 30, end: () => video.duration };
  function seek(time, indices, replyHandle = handle) {
    replies.push(...indices.map((i) => partReplyFor("v" + i, replyHandle)));
    video.currentTime = time;
    video.listeners.seeking[0]();
  }
  return { world, video, buffer, seek, replies, open };
}

test("a seek into an earlier buffered island refills the next gap", async () => {
  const { world, video, buffer, seek } = await evictedVideo(8);
  buffer.buffered = { length: 2, start: i => i ? 50 : 0, end: i => i ? 80 : 40 };
  try {
    seek(15, [3, 4, 5, 6, 7]);
    await turns();
    assert.deepEqual(readsOf(world).slice(9).map(([index]) => index), [3, 4, 5, 6, 7]);
    assert.equal(video.currentTime, 15);
    assert.equal(opensOf(world).length, 1);
  } finally {
    world.controller.dispose();
  }
});

test("a drag while seeking into a buffered range clears Loading", async () => {
  const { world, buffer, seek } = await evictedVideo(8);
  buffer.buffered = { length: 2, start: i => i ? 50 : 0, end: i => i ? 80 : 40 };
  try {
    seek(5, [0, 1, 2, 3, 4, 5, 6, 7]);
    await turns();
    assert.equal(opensOf(world).length, 1);
    assert.equal(world.elements.get("player-overlay").hidden, true);
  } finally {
    world.controller.dispose();
  }
});

test("a second drag during an in-flight seek read supersedes the target on the same session", async () => {
  const gate = Promise.withResolvers();
  const { world, video, buffer, replies } = await evictedVideo(8);
  buffer.buffered = { length: 2, start: i => i ? 70 : 0, end: i => i ? 80 : 20 };
  replies.push(
    { ...partReply("v4"), wait: gate.promise },
    ...Array.from({ length: 7 }, (_, i) => partReply("v" + (i + 1))),
  );
  try {
    video.currentTime = 55;
    video.listeners.seeking[0]();
    await turns();
    video.currentTime = 10;
    video.listeners.seeking[0]();
    gate.resolve();
    await turns();
    assert.deepEqual(readsOf(world).slice(9).map(([index]) => index), [4, 1, 2, 3, 4, 5, 6, 7]);
    assert.equal(opensOf(world).length, 1);
  } finally {
    gate.resolve();
    world.controller.dispose();
  }
});

test("a second drag during the first seek read still fills the gap after the retained range", async () => {
  const gate = Promise.withResolvers();
  const { world, video, buffer, seek, replies } = await evictedVideo(8);
  buffer.buffered = { length: 1, start: () => 0, end: () => 20 };
  replies.push(
    { ...partReply("v6"), wait: gate.promise },
    ...Array.from({ length: 8 }, () => partReply("fresh")),
  );
  try {
    seek(70, []);
    await turns();
    assert.deepEqual(readsOf(world).slice(9), [[6, HANDLE]]);
    seek(10, []);
    gate.resolve();
    await turns();
    const refilled = readsOf(world).slice(10).map(([index]) => index);
    assert.deepEqual(refilled.filter(i => i >= 2 && i < 6), [2, 3, 4, 5]);
    assert.equal(video.currentTime, 10);
    assert.equal(opensOf(world).length, 1);
    assert.equal(world.elements.get("player-overlay").hidden, true);
  } finally {
    gate.resolve();
    world.controller.dispose();
  }
});

test("a seek during the final append takes precedence over ending the stream", async () => {
  const gate = Promise.withResolvers();
  const renditions = [{ ...VIDEO_V2, segment_count: 4 }];
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2({ renditions }) } },
      partReply("vinit"), partReply("v0"), partReply("v1"), partReply("v2"),
      { ...partReply("v3"), wait: gate.promise },
      ...[0, 1, 2, 3].map(i => partReply("v" + i)),
    ],
  });
  const video = world.elements.get("player-video");
  video.duration = 40;
  video.currentTime = 25;
  const playing = world.controller.startPlayback();
  try {
    await turns();
    const [source] = world.sources();
    const [buffer] = source.sourceBuffers;
    buffer.buffered = { length: 1, start: () => 20, end: () => 30 };
    // Hold the last updateend while the person seeks into evicted media.
    const append = buffer.appendBuffer;
    let finishAppend;
    buffer.appendBuffer = bytes => {
      buffer.appendBuffer = append;
      finishAppend = () => append(bytes);
    };
    gate.resolve();
    await turns();
    video.currentTime = 5;
    video.listeners.seeking[0]();
    finishAppend();
    await within(playing);
    await turns();
    assert.deepEqual(readsOf(world).slice(5), [0, 1, 2, 3].map(i => [i, HANDLE]));
    assert.equal(opensOf(world).length, 1);
    assert.equal(source.ended, 1);
    assert.equal(world.elements.get("player-overlay").hidden, true);
  } finally {
    gate.resolve();
    world.controller.dispose();
  }
});

test("long retained audio cannot block subsequent video segments after a seek", async () => {
  const renditions = [VIDEO_V2, AUDIO_V2].map((r) => ({ ...r, segment_count: 10 }));
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2({ renditions }) } },
      ...Array.from({ length: 22 }, (_, i) => partReply(String(i))),
      ...[1, 2, 3, 4, 5].flatMap(i => ["v", "a"].map(track => partReply(track + i))),
    ],
  });
  await within(world.controller.startPlayback());
  const video = world.elements.get("player-video");
  video.duration = 100;
  const [picture, audio] = world.sources()[0].sourceBuffers;
  picture.buffered = {
    get length() { return picture.appended.length > 11 && picture.appended.length < 16 ? 2 : 1; },
    start: i => i === 1 || picture.appended.length === 11 ? 60 : 10,
    end: i => picture.buffered.length === 2 && i === 0 ? (picture.appended.length - 10) * 10 : 100,
  };
  audio.buffered = { length: 1, start: () => 0, end: () => 100 };
  try {
    video.currentTime = 25;
    video.listeners.seeking[0]();
    await turns();
    assert.deepEqual(picture.appended.slice(11).map(text), ["v1", "v2", "v3", "v4", "v5"]);
    assert.deepEqual(audio.appended.slice(11).map(text), ["a1", "a2", "a3", "a4", "a5"]);
    assert.equal(opensOf(world).length, 1);
    assert.equal(world.controller.getState().retryOffered, false);
  } finally {
    world.controller.dispose();
  }
});

test("legacy single-buffer playback resumes a paused seek on the same session", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openData() } },
      partReply("init"), partReply("first"), partReply("last"),
      partReply("first-again"), partReply("last-again"),
    ],
  });
  const video = world.elements.get("player-video");
  video.duration = 20;
  await within(world.controller.startPlayback());
  video.paused = true;
  const [buffer] = world.sources()[0].sourceBuffers;
  buffer.buffered = { length: 1, start: () => 10, end: () => 20 };
  video.currentTime = 5;
  video.listeners.seeking[0]();
  await turns();
  assert.deepEqual(readsOf(world).slice(3), [[0, HANDLE], [1, HANDLE]]);
  assert.equal(video.paused, true);
  assert.equal(closesOf(world).length, 0);
  assert.equal(opensOf(world).length, 1);
});

test("a backward seek fills the gap before counting the buffered tail toward lookahead", async () => {
  const { world, video, buffer, seek } = await evictedVideo(8);
  // The new range joins the retained 30-80 s range after the second append.
  buffer.buffered = {
    get length() { return buffer.appended.length === 10 ? 2 : 1; },
    start: (i) => buffer.appended.length === 9 || i === 1 ? 30 : 10,
    end: (i) => buffer.appended.length === 10 && i === 0 ? 20 : video.duration,
  };
  try {
    seek(25, [1, 2]);
    await turns();
    assert.deepEqual(readsOf(world).slice(9), [[1, HANDLE], [2, HANDLE]]);
    assert.equal(opensOf(world).length, 1);
    assert.equal(world.controller.getState().retryOffered, false);
  } finally {
    world.controller.dispose();
  }
});

test("a v2 seek feeds the target segment while play waits for its bytes", async () => {
  const { world, video, seek } = await evictedVideo();
  const gate = Promise.withResolvers();
  video.play = () => gate.promise;
  try {
    seek(25, [1, 2, 3]);
    await turns();
    assert.deepEqual(readsOf(world).slice(5), [[1, HANDLE], [2, HANDLE], [3, HANDLE]]);
    assert.equal(opensOf(world).length, 1);
  } finally {
    gate.resolve();
    world.controller.dispose();
  }
});

test("a paused seek preserves pause and follows the next native play", async () => {
  const { world, video, seek } = await evictedVideo();
  video.paused = true;
  video.play = async () => { video.paused = false; };
  seek(25, [1, 2, 3]);
  await turns();
  assert.equal(video.paused, true);
  assert.equal(world.elements.get("player-status").textContent, "Paused");
  video.paused = false;
  video.listeners.playing[0]();
  assert.equal(world.elements.get("player-status").textContent, "Playing");
});

test("replay after eviction waits for the ended session to close and reopens once", async () => {
  const gate = Promise.withResolvers();
  const open = (handle) => ({
    payload: { status: "ok", data: openDataV2({
      renditions: [{ ...VIDEO_V2, segment_count: 4 }],
      viewer_session_handle: handle,
    }) },
  });
  const replies = [
    open(HANDLE), partReply("vinit"),
    ...Array.from({ length: 4 }, (_, i) => partReply("v" + i)),
    { payload: { status: "ok", data: {} }, wait: gate.promise },
    open(RENEWED),
  ];
  const world = harness({ replies });
  const video = world.elements.get("player-video");
  video.duration = 40;
  video.paused = false;
  await within(world.controller.startPlayback());
  const [buffer] = world.sources()[0].sourceBuffers;
  buffer.buffered = { length: 1, start: () => 30, end: () => video.duration };
  video.listeners.ended[0]();
  const overlay = world.elements.get("player-overlay");
  assert.equal(overlay.hidden, false);
  const replayBtn = overlay.childNodes.find((n) => n.textContent === "Replay");
  assert.ok(replayBtn, "visible Replay button must be shown on ended");
  replies.push(...[0, 1, 2, 3].map((i) => partReplyFor("v" + i, RENEWED)));
  video.currentTime = 0;
  video.listeners.seeking[0]();
  await turns();
  assert.equal(opensOf(world).length, 1);
  assert.equal(closesOf(world).length, 1);
  gate.resolve();
  await turns();
  assert.equal(opensOf(world).length, 2);
  assert.deepEqual(readsOf(world).slice(5), [[0, RENEWED], [1, RENEWED], [2, RENEWED], [3, RENEWED]]);
  video.listeners.ended[0]();
  world.controller.dispose();
  assert.deepEqual(closesOf(world).map((r) => r.body.viewer_session_handle), [HANDLE, RENEWED]);
});

test("clicking Replay after ended reopens when evicted and clears the overlay", async () => {
  const gate = Promise.withResolvers();
  const { world, video, replies } = await evictedVideo(4);
  replies.push(
    { payload: { status: "ok", data: {} }, wait: gate.promise },
    { payload: { status: "ok", data: openDataV2({ renditions: [{ ...VIDEO_V2, segment_count: 4 }], viewer_session_handle: RENEWED }) } },
    partReplyFor("init", RENEWED),
    ...[0, 1, 2, 3].map((i) => partReplyFor("v" + i, RENEWED)),
  );
  video.listeners.ended[0]();
  const overlay = world.elements.get("player-overlay");
  const replayBtn = overlay.childNodes.find((n) => n.textContent === "Replay");
  assert.ok(replayBtn, "visible Replay button must be shown on ended");
  assert.equal(overlay.hidden, false);
  replayBtn.listeners.click[0]();
  gate.resolve();
  await turns(24);
  assert.equal(opensOf(world).length, 2);
  assert.equal(overlay.hidden, true);
  world.controller.dispose();
});

test("clicking Replay after ended replays from buffer without reopening when start is buffered", async () => {
  const { world, video, buffer } = await evictedVideo(4);
  buffer.buffered = { length: 1, start: () => 0, end: () => 40 };
  video.currentTime = 40;
  video.paused = true;
  video.play = async () => { video.paused = false; };
  video.listeners.ended[0]();
  const overlay = world.elements.get("player-overlay");
  const replayBtn = overlay.childNodes.find((n) => n.textContent === "Replay");
  assert.ok(replayBtn, "visible Replay button must be shown on ended");
  replayBtn.listeners.click[0]();
  await turns(12);
  assert.equal(opensOf(world).length, 1);
  assert.equal(video.currentTime, 0);
  assert.equal(video.paused, false);
  assert.equal(overlay.hidden, true);
  world.controller.dispose();
});

test("closing the page while replay waits for the old session prevents a new open", async () => {
  const gate = Promise.withResolvers();
  const { world, video, seek } = await evictedVideo(4, { wait: gate.promise });
  video.listeners.ended[0]();
  seek(0, []);
  world.controller.dispose();
  gate.resolve();
  await turns();
  assert.equal(opensOf(world).length, 1);
  assert.equal(closesOf(world).length, 1);
});

test("the first play promise can wait for later bytes without hiding their Retry", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2({ renditions: [VIDEO_V2] }) } },
      partReply("vinit"), partReply("v0"), serverLost(),
    ],
  });
  const gate = Promise.withResolvers();
  world.elements.get("player-video").play = () => gate.promise;
  const running = world.controller.startPlayback();
  try {
    await turns();
    assert.equal(world.controller.getState().retryOffered, true);
    gate.resolve();
    await turns();
    assert.equal(world.elements.get("player-overlay").hidden, false);
  } finally {
    gate.resolve();
    world.controller.dispose();
    await within(running);
  }
});

test("renewal during audio initialization reads both fresh inits in order", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2() } },
      partReply("vinit"), renewalRequired(),
      { payload: { status: "ok", data: openDataV2({ viewer_session_handle: RENEWED }) } },
      ...["vinit", "ainit", "v0", "a0", "v1", "a1"].map((part) => partReplyFor(part, RENEWED)),
    ],
  });
  await within(world.controller.startPlayback());
  assert.deepEqual(readsOf(world).slice(2), [
    ["init", RENEWED], ["init", RENEWED], [0, RENEWED], [0, RENEWED], [1, RENEWED], [1, RENEWED],
  ]);
  const [video, audio] = world.sources()[0].sourceBuffers;
  assert.deepEqual(video.appended.map(text), ["vinit", "v0", "v1"]);
  assert.deepEqual(audio.appended.map(text), ["ainit", "a0", "a1"]);
});

test("a second renewal on the same v2 segment stops for Retry", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2() } },
      partReply("vinit"), partReply("ainit"), partReply("v0"), renewalRequired(),
      { payload: { status: "ok", data: openDataV2({ viewer_session_handle: RENEWED }) } },
      partReplyFor("v0", RENEWED), renewalRequired(),
      { payload: { status: "ok", data: {} } },
    ],
  });
  await within(world.controller.startPlayback());
  assert.equal(opensOf(world).length, 2);
  assert.equal(world.controller.getState().retryOffered, true);
  assert.deepEqual(closesOf(world).map((r) => r.body.viewer_session_handle), [RENEWED]);
});

test("a seek while renewal awaits approval uses the unopened range of the new session", async () => {
  const renditions = [{ ...VIDEO_V2, segment_count: 4 }];
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2({ renditions }) } },
      partReply("vinit"), partReply("v0"), renewalRequired(),
      { ok: false, payload: progressPayload() },
      { payload: { status: "ok", data: openDataV2({ renditions, viewer_session_handle: RENEWED }) } },
      ...["v1", "v2", "v3"].map((part) => partReplyFor(part, RENEWED)),
    ],
  });
  const video = world.elements.get("player-video");
  video.duration = 40;
  const playing = world.controller.startPlayback();
  try {
    await turns();
    for (const time of [15, 25]) {
      video.currentTime = time;
      video.listeners.seeking[0]();
    }
    await turns();
    assert.match(world.overlayText(), /MetaMask/);
    assert.equal(opensOf(world).length, 2);
    await world.tick();
    await within(playing);
    assert.equal(closesOf(world).length, 0);
    assert.equal(opensOf(world).length, 3);
    assert.deepEqual(readsOf(world).slice(3), [[1, RENEWED], [2, RENEWED], [3, RENEWED]]);
  } finally {
    world.controller.dispose();
  }
});

test("a seek can refill evicted video while the audio track still holds the target", async () => {
  const renditions = [VIDEO_V2, AUDIO_V2].map((r) => ({ ...r, segment_count: 8 }));
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2({ renditions }) } },
      ...Array.from({ length: 18 }, (_, i) => partReply(String(i))),
      ...["v1", "a1", "v2", "a2"].map((part) => partReply(part)),
    ],
  });
  await within(world.controller.startPlayback());
  const video = world.elements.get("player-video");
  video.duration = 80;
  const [picture, audio] = world.sources()[0].sourceBuffers;
  picture.buffered = { length: 1, start: () => picture.appended.length < 11 ? 30 : 10, end: () => 80 };
  audio.buffered = { length: 1, start: () => 0, end: () => 80 };
  try {
    video.currentTime = 25;
    video.listeners.seeking[0]();
    await turns();
    assert.deepEqual(picture.appended.slice(9).map(text), ["v1", "v2"]);
    assert.equal(opensOf(world).length, 1);
    assert.equal(world.controller.getState().retryOffered, false);
  } finally {
    world.controller.dispose();
  }
});

test("a v2 seek interrupts a stalled read and continues on the same session", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2({ renditions: [{ ...VIDEO_V2, segment_count: 4 }], expires_at: EXPIRES }) } },
      partReply("vinit"),
      partReply("v0"),
      partReply("v1"),
      serverLost(), // segment 2 never succeeds
      partReply("v0-again"),
      partReply("v1-again"),
      partReply("v2"),
      partReply("v3"),
    ],
  });
  const video = world.elements.get("player-video");
  video.duration = 40;
  const playing = world.controller.startPlayback();
  try {
    await turns(16);
    assert.equal(world.controller.getState().retryOffered, true, "segment 2 is stalled");
    const [buffer] = world.sources()[0].sourceBuffers;
    buffer.buffered = { length: 1, start: () => 20, end: () => 30 };
    video.currentTime = 15; // segment 1, read from one back: segment 0
    for (const handler of video.listeners.seeking) handler();
    await turns(32);
    assert.equal(closesOf(world).length, 0, "seeking keeps the active session open");
    assert.equal(opensOf(world).length, 1, "no second open or Wallet prompt");
    assert.deepEqual(readsOf(world), [
      ["init", HANDLE], [0, HANDLE], [1, HANDLE], [2, HANDLE],
      [0, HANDLE], [1, HANDLE], [2, HANDLE], [3, HANDLE],
    ], "the old stalled read is not retried before the target is read");
    await within(playing);
    assert.deepEqual(world.sources()[0].buffers.map(text), [
      "vinit", "v0", "v1", "v0-again", "v1-again", "v2", "v3",
    ]);
    assert.equal(world.controller.getState().failed, false);
    assert.equal(world.controller.getState().retryOffered, false);
  } finally {
    world.controller.dispose();
    await within(playing);
  }
});

test("a v2 seek during audio init queues behind the one reader and seeks in-session", async () => {
  let releaseInit;
  const initGate = new Promise((resolve) => { releaseInit = resolve; });
  const renditions = [{ ...VIDEO_V2, segment_count: 4 }, { ...AUDIO_V2, segment_count: 4 }];
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2({ renditions }) } },
      partReply("vinit"),
      { ...partReply("ainit"), wait: initGate },
      partReply("v1"), partReply("a1"),
      partReply("v2"), partReply("a2"),
      partReply("v3"), partReply("a3"),
    ],
  });
  const video = world.elements.get("player-video");
  video.duration = 40;
  const playing = world.controller.startPlayback();
  try {
    await turns(16);
    assert.deepEqual(readsOf(world), [["init", HANDLE], ["init", HANDLE]], "audio init is in flight");
    video.currentTime = 25;
    for (const handler of video.listeners.seeking) handler();
    await turns(16);
    assert.equal(world.requests.length, 3, "the seek queues while audio init owns the reader");
    assert.equal(closesOf(world).length, 0, "an in-flight init retains its session");
    releaseInit();
    await within(playing);
    assert.equal(closesOf(world).length, 0);
    assert.equal(opensOf(world).length, 1, "one seek, same session");
    assert.deepEqual(readsOf(world), [
      ["init", HANDLE], ["init", HANDLE],
      [1, HANDLE], [1, HANDLE], [2, HANDLE], [2, HANDLE], [3, HANDLE], [3, HANDLE],
    ], "both inits complete before the seek and one reader keeps rendition order");
    const [v, a] = world.sources()[0].sourceBuffers;
    assert.deepEqual(v.appended.map(text), ["vinit", "v1", "v2", "v3"]);
    assert.deepEqual(a.appended.map(text), ["ainit", "a1", "a2", "a3"]);
    assert.equal(world.sources()[0].ended, 1, "only one segment loop ends the stream");
    assert.equal(world.controller.getState().failed, false);
  } finally {
    releaseInit();
    world.controller.dispose();
    await within(playing);
  }
});

test("PoolServedV2 reopens only when seeking forward past read_ahead_segments", async () => {
  const gate = Promise.withResolvers();
  const renditions = [{ ...VIDEO_V2, segment_count: 8 }];
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2({ renditions, read_ahead_segments: 2 }) } },
      partReply("vinit"), partReply("v0"), partReply("v1"),
      { ...partReply("v2"), wait: gate.promise },
      // Wait for seek past window (target 5 > highest 1 + 2 = 3): closes & reopens.
      { payload: { status: "ok", data: {} } },
      { payload: { status: "ok", data: openDataV2({ renditions, read_ahead_segments: 2, viewer_session_handle: RENEWED }) } },
      partReplyFor("v5", RENEWED), partReplyFor("v6", RENEWED), partReplyFor("v7", RENEWED),
    ],
  });
  const video = world.elements.get("player-video");
  video.duration = 80;
  const playing = world.controller.startPlayback();
  try {
    await turns(8);
    const [buffer] = world.sources()[0].sourceBuffers;
    buffer.buffered = { length: 1, start: () => 0, end: () => 20 };
    // Seek to 65s -> segment 6, one back = segment 5 (> 1 + 2).
    video.currentTime = 65;
    video.listeners.seeking[0]();
    gate.resolve();
    await turns(24);
    assert.equal(closesOf(world).length, 1);
    assert.equal(opensOf(world).length, 2);
    assert.deepEqual(readsOf(world).slice(4), [[5, RENEWED], [6, RENEWED], [7, RENEWED]]);
  } finally {
    gate.resolve();
    world.controller.dispose();
    await within(playing).catch(() => {});
  }
});

test("seek hitting session renewal reopens once and retries without seek flag", async () => {
  const renditions = [{ ...VIDEO_V2, segment_count: 4 }];
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2({ renditions }) } },
      partReply("vinit"), partReply("v0"), partReply("v1"), partReply("v2"), partReply("v3"),
      renewalRequired(),
      { payload: { status: "ok", data: openDataV2({ renditions, viewer_session_handle: RENEWED }) } },
      partReplyFor("v1", RENEWED), partReplyFor("v2", RENEWED), partReplyFor("v3", RENEWED),
    ],
  });
  const video = world.elements.get("player-video");
  video.duration = 40;
  await within(world.controller.startPlayback());
  const [buffer] = world.sources()[0].sourceBuffers;
  buffer.buffered = { length: 1, start: () => 30, end: () => 40 };
  video.currentTime = 25;
  video.listeners.seeking[0]();
  await turns(24);
  const readRequests = world.requests.filter((r) => r.url.endsWith("/read_viewer"));
  assert.equal(readRequests[5].body.seek, true);
  assert.equal(readRequests[6].body.seek, undefined);
  assert.equal(opensOf(world).length, 2);
  assert.equal(world.controller.getSession().viewerSessionHandle, RENEWED);
});

test("a v2 seek inside what is buffered reads nothing and opens nothing", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openDataV2({ renditions: [VIDEO_V2] }) } },
      partReply("vinit"),
      partReply("v0"),
      partReply("v1"),
    ],
  });
  const video = world.elements.get("player-video");
  await within(world.controller.startPlayback());
  const [buffer] = world.sources()[0].sourceBuffers;
  buffer.buffered = { length: 1, start: () => 0, end: () => 20 };
  video.currentTime = 5;
  for (const handler of video.listeners.seeking) handler();
  await turns(16);
  assert.equal(world.requests.length, 4, "nothing is asked for a seek inside the buffer");
  assert.equal(world.elements.get("player-overlay").hidden, true);
});

// J3-F10 (D6). A read dropped before the rights expire is asked again on its
// own, EARLY_READ_RETRIES times at EARLY_READ_RETRY_MS, with Try again
// offered the whole time; after that the stall holds until the rights expiry
// (C3), as before.
test("a dropped read is re-asked on its own a few times within seconds, then stalls until the expiry", async () => {
  const world = harness({
    replies: [
      { payload: { status: "ok", data: openData({ segment_count: 3, expires_at: EXPIRES }) } },
      partReply("init"),
      partReply("seg0"),
      serverLost(),
      serverLost(),
      serverLost(),
      serverLost(),
      // The fifth ask: the pool is back.
      partReply("seg1"),
      partReply("seg2"),
    ],
  });
  const playing = world.controller.startPlayback();
  await turns(16);
  assert.equal(world.controller.getState().retryOffered, true, "Try again is offered during the backoff");
  // Three automatic wakes; a fourth loss stalls until the expiry.
  for (let wake = 0; wake < EARLY_READ_RETRIES; wake += 1) {
    assert.equal(world.pendingTimers(), 1, `an automatic wake is queued (${wake})`);
    await world.tick();
  }
  assert.deepEqual(readsOf(world), [
    ["init", HANDLE],
    [0, HANDLE],
    [1, HANDLE],
    [1, HANDLE],
    [1, HANDLE],
    [1, HANDLE],
  ]);
  assert.equal(opensOf(world).length, 1, "no Wallet call before the expiry");
  assert.equal(closesOf(world).length, 0);
  assert.equal(world.controller.getState().retryOffered, true);
  assert.equal(world.pendingTimers(), 1, "the wake at the rights expiry");
  // Retry by hand reads on.
  pressRetry(world);
  await within(playing);
  assert.deepEqual(world.sources()[0].buffers.map(text), ["init", "seg0", "seg1", "seg2"]);
  assert.equal(world.controller.getState().failed, false);
});

test("approval-triggered runtime event wakes a pending rights_approval wait immediately and ignores untrusted origins", async () => {
  const listeners = new Map();
  const topWindow = { name: "top" };
  const fakeWindow = {
    top: topWindow,
    addEventListener(type, handler) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(handler);
    },
    removeEventListener(type, handler) {
      listeners.get(type)?.delete(handler);
    },
  };
  const world = harness({
    search: `?mint_id=${MINT}&home_origin=https://home.example`,
    windowObject: fakeWindow,
    replies: [
      { ok: false, payload: progressPayload() },
      { payload: { status: "ok", data: openData({ segment_count: 1 }) } },
      partReply("init"),
      partReply("seg0"),
    ],
  });

  await world.controller.startPlayback();
  assert.equal(opensOf(world).length, 1);
  assert.equal(world.controller.getState().waiting, true);
  assert.equal(world.controller.getState().waitingStage, "rights_approval");

  const dispatchMessage = (event) => {
    for (const handler of listeners.get("message") || []) {
      handler(event);
    }
  };

  // Untrusted origin and non-top source must both be ignored.
  dispatchMessage({
    source: topWindow,
    origin: "https://evil.example",
    data: {
      type: "elastos:runtime-events",
      schema: "elastos.home.runtime-events/v1",
      events: [{ kind: "wallet.approvals.changed", scope: "wallet", at: 1 }],
    },
  });
  dispatchMessage({
    source: { name: "other-frame" },
    origin: "https://home.example",
    data: {
      type: "elastos:runtime-events",
      schema: "elastos.home.runtime-events/v1",
      events: [{ kind: "wallet.approvals.changed", scope: "wallet", at: 1 }],
    },
  });
  await turns(6);
  assert.equal(opensOf(world).length, 1, "untrusted messages do not wake rights_approval");
  assert.equal(world.controller.getState().waiting, true);

  // Trusted approval event from top window immediately resumes open_viewer without waiting for the 2000ms timer.
  dispatchMessage({
    source: topWindow,
    origin: "https://home.example",
    data: {
      type: "elastos:runtime-events",
      schema: "elastos.home.runtime-events/v1",
      events: [{ kind: "wallet.approvals.changed", scope: "wallet", at: 2 }],
    },
  });
  await turns(16);
  assert.equal(opensOf(world).length, 2);
  assert.equal(world.controller.getState().waiting, false);
  assert.deepEqual(world.sources()[0].buffers.map(text), ["init", "seg0"]);
});

test("approval wake accepts sandboxed parent frame null origin and queues if poll is in flight", async () => {
  const listeners = new Map();
  const parentWindow = { name: "home-gui" };
  const fakeWindow = {
    top: { name: "outer-top" },
    parent: parentWindow,
    addEventListener(type, handler) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(handler);
    },
    removeEventListener(type, handler) {
      listeners.get(type)?.delete(handler);
    },
  };
  let releaseSecondOpen;
  const secondOpenWait = new Promise((resolve) => {
    releaseSecondOpen = resolve;
  });
  const world = harness({
    search: `?mint_id=${MINT}&home_origin=https://home.example`,
    windowObject: fakeWindow,
    replies: [
      { ok: false, payload: progressPayload() },
      { ok: false, wait: secondOpenWait, payload: progressPayload() },
      { payload: { status: "ok", data: openData({ segment_count: 1 }) } },
      partReply("init"),
      partReply("seg0"),
    ],
  });

  await world.controller.startPlayback();
  assert.equal(opensOf(world).length, 1);
  assert.equal(world.timerDelays().at(-1), 2000);

  const dispatchMessage = (event) => {
    for (const handler of listeners.get("message") || []) {
      handler(event);
    }
  };

  // Untrusted origin on parent must be ignored (only "null" sandbox or homeOrigin allowed).
  dispatchMessage({
    source: parentWindow,
    origin: "https://evil.example",
    data: {
      type: "elastos:runtime-events",
      schema: "elastos.home.runtime-events/v1",
      events: [{ kind: "wallet.approvals.changed", scope: "wallet", at: 1 }],
    },
  });
  await turns(4);
  assert.equal(opensOf(world).length, 1);

  // Trigger poll timer -> second open_viewer starts and is in flight (resumeTimer === null).
  await world.tick();
  assert.equal(opensOf(world).length, 2);

  // Approval arrives from sandboxed Home GUI parent (origin: "null") while second open_viewer is in flight.
  dispatchMessage({
    source: parentWindow,
    origin: "null",
    data: {
      type: "elastos:runtime-events",
      schema: "elastos.home.runtime-events/v1",
      events: [{ kind: "wallet.approvals.changed", scope: "wallet", at: 2 }],
    },
  });

  // When the in-flight second open_viewer returns pending, Player schedules an immediate 0ms retry.
  releaseSecondOpen();
  await turns(8);
  assert.equal(world.timerDelays().at(-1), 0);

  await world.tick();
  await turns(16);
  assert.equal(opensOf(world).length, 3);
  assert.equal(world.controller.getState().waiting, false);
  assert.deepEqual(world.sources()[0].buffers.map(text), ["init", "seg0"]);
});

test("rights_approval retries keep waiting prompt steady without flickering to Loading media", async () => {
  let releaseSecondOpen;
  const secondOpenWait = new Promise((resolve) => {
    releaseSecondOpen = resolve;
  });
  let releaseInitPart;
  const initPartWait = new Promise((resolve) => {
    releaseInitPart = resolve;
  });
  const pending = progressPayload();
  const expectedPrompt = waitingMessage(readOpenProgress(pending), 1_000_000);
  const world = harness({
    replies: [
      { ok: false, payload: pending },
      { wait: secondOpenWait, payload: { status: "ok", data: openData({ segment_count: 1 }) } },
      { wait: initPartWait, payload: partReply("init").payload },
      partReply("seg0"),
    ],
  });

  await world.controller.startPlayback();
  assert.equal(world.overlayText(), expectedPrompt);
  assert.equal(world.elements.get("player-status").textContent, expectedPrompt);

  // While the rights_approval poll open_viewer is in flight, the status stays on the prompt.
  await world.tick();
  assert.equal(opensOf(world).length, 2);
  assert.equal(world.overlayText(), expectedPrompt);
  assert.equal(world.elements.get("player-status").textContent, expectedPrompt);

  // Once open_viewer succeeds, the overlay transitions to Loading media until playback starts.
  releaseSecondOpen();
  await turns(8);
  assert.equal(world.overlayText(), "Loading media...");
  assert.equal(world.elements.get("player-status").textContent, "Loading media...");

  releaseInitPart();
  await turns(16);
  assert.equal(world.controller.getState().waiting, false);
  assert.deepEqual(world.sources()[0].buffers.map(text), ["init", "seg0"]);
});

test("wallet.requests.changed immediately wakes pending rights_approval wait", async () => {
  const listeners = new Map();
  const topWindow = { name: "home" };
  const world = harness({
    search: `?mint_id=${MINT}&home_origin=https://home.example`,
    windowObject: {
      top: topWindow,
      parent: topWindow,
      addEventListener(type, handler) {
        if (!listeners.has(type)) listeners.set(type, new Set());
        listeners.get(type).add(handler);
      },
      removeEventListener(type, handler) {
        listeners.get(type)?.delete(handler);
      },
    },
    replies: [
      { ok: false, payload: progressPayload() },
      { payload: { status: "ok", data: openData({ segment_count: 1 }) } },
      partReply("init"),
      partReply("seg0"),
    ],
  });

  await world.controller.startPlayback();
  assert.equal(opensOf(world).length, 1);
  assert.equal(world.controller.getState().waiting, true);

  for (const handler of listeners.get("message") || []) {
    handler({
      source: topWindow,
      origin: "https://home.example",
      data: {
        type: "elastos:runtime-events",
        schema: "elastos.home.runtime-events/v1",
        events: [{ kind: "wallet.requests.changed", scope: "wallet", at: 3 }],
      },
    });
  }
  await turns(16);
  assert.equal(opensOf(world).length, 2);
  assert.equal(world.controller.getState().waiting, false);
  assert.deepEqual(world.sources()[0].buffers.map(text), ["init", "seg0"]);
});

test("readOpenProgress extracts approvalRequestId and builds request-specific Inbox target payload", () => {
  const progress = readOpenProgress({
    open_progress: {
      schema: OPEN_PROGRESS_SCHEMA,
      stage: "rights_approval",
      resumable: true,
      awaits_person: true,
      connector_id: "",
      approval_request_id: "req-play-42",
      expires_at: 1_000_290,
    },
  });
  assert.equal(progress.approvalRequestId, "req-play-42");
  assert.deepEqual(
    buildInboxOpenMessage({ homeToken: TOKEN, approvalRequestId: progress.approvalRequestId }),
    {
      type: "home:open-target",
      target: "inbox",
      query: { notification_id: "wallet-approval-request:req-play-42" },
      homeToken: TOKEN,
    },
  );
  const invalid = readOpenProgress({
    open_progress: {
      schema: OPEN_PROGRESS_SCHEMA,
      stage: "rights_approval",
      resumable: true,
      awaits_person: true,
      connector_id: "",
      approval_request_id: "bad/id with spaces",
      expires_at: 1_000_290,
    },
  });
  assert.equal(invalid.approvalRequestId, "");
  assert.deepEqual(
    buildInboxOpenMessage({ homeToken: TOKEN, approvalRequestId: "bad/id" }),
    { type: "home:open-target", target: "inbox", query: {}, homeToken: TOKEN },
  );
});
