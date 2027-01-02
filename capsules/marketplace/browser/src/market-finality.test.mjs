import assert from "node:assert/strict";
import test from "node:test";

import * as finality from "./market-finality.js";
import { PENDING_FINALITY_CODE, finalityCopy, pendingFinalityFromAnswer } from "./market-finality.js";

const NOW_SECS = 1_800_000_000;

test("the module offers only what the page reads", () => {
  assert.deepEqual(Object.keys(finality).sort(), [
    "PENDING_FINALITY_CODE",
    "finalityCopy",
    "pendingFinalityFromAnswer",
  ]);
  assert.equal(PENDING_FINALITY_CODE, "pending_finality");
});

test("the copy counts whole minutes up, and says any moment once the time has passed", () => {
  const nowMs = NOW_SECS * 1000;
  assert.equal(finalityCopy(NOW_SECS + 125, nowMs), "Confirming on Base · ready in about 3 min");
  assert.equal(finalityCopy(NOW_SECS + 60, nowMs), "Confirming on Base · ready in about 1 min");
  assert.equal(finalityCopy(NOW_SECS + 1, nowMs), "Confirming on Base · ready in about 1 min");
  assert.equal(finalityCopy(NOW_SECS, nowMs), "Confirming on Base · ready any moment now");
  assert.equal(finalityCopy(NOW_SECS - 600, nowMs), "Confirming on Base · ready any moment now");
  assert.equal(finalityCopy(Number.NaN, nowMs), "Confirming on Base · ready any moment now");
});

test("only Runtime's exact pending answer is read as one", () => {
  assert.equal(pendingFinalityFromAnswer({ code: "pending_finality", ready_at: NOW_SECS }), NOW_SECS);
  for (const answer of [
    null,
    "pending_finality",
    {},
    { code: "unbound" },
    { code: "pending_finality" },
    { code: "pending_finality", ready_at: "1800000000" },
    { code: "pending_finality", ready_at: 1.5 },
    { code: "pending_finality", ready_at: 0 },
    { code: "pending_finality", ready_at: -5 },
    { code: "pending_finality", ready_at: Number.MAX_SAFE_INTEGER + 1 },
    { code: "pending_finality", ready_at: NOW_SECS, surprise: true },
  ]) {
    assert.equal(pendingFinalityFromAnswer(answer), null, JSON.stringify(answer));
  }
});
