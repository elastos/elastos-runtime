// An item the market cannot sell yet because Base has not finalized it.
//
// Runtime decides every purchase and open on the finalized block, which on
// Base trails the head by about 15-20 minutes. A listing read of an item
// minted inside that window answers `pending_finality` with `ready_at` (unix
// seconds) instead of `unbound`. This module holds how the page reads that
// answer and what it tells the person while the item waits. Nothing here
// decides whether anything may be bought.

export const PENDING_FINALITY_CODE = "pending_finality";

/**
 * What a person reads while the item waits. Minutes round up, so the wait
 * is never shown shorter than it is; a time that has passed says so.
 */
export function finalityCopy(readyAt, nowMs) {
  const remaining = Number(readyAt) - nowMs / 1000;
  if (!Number.isFinite(remaining) || remaining <= 0) {
    return "Confirming on Base · ready any moment now";
  }
  return `Confirming on Base · ready in about ${Math.ceil(remaining / 60)} min`;
}

/**
 * `ready_at` from Runtime's exact `{code: "pending_finality", ready_at}`
 * answer, or null for anything else -- including that code with any other
 * field, which is not the answer this page knows.
 */
export function pendingFinalityFromAnswer(answer) {
  if (!answer || typeof answer !== "object" || Array.isArray(answer)) {
    return null;
  }
  const keys = Object.keys(answer).sort();
  if (keys.length !== 2 || keys[0] !== "code" || keys[1] !== "ready_at") {
    return null;
  }
  if (answer.code !== PENDING_FINALITY_CODE) {
    return null;
  }
  return Number.isSafeInteger(answer.ready_at) && answer.ready_at > 0 ? answer.ready_at : null;
}
