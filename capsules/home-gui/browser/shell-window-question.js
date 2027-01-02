/* Inline approval card mounted inside Home's notification toast.
 *
 * Matches the v3 `elastos-agent-host-spike` protocol: the shell provides only
 * placement and lifecycle, while the sandboxed Inbox capsule iframe renders the
 * single Runtime-verified request (`?presentation=question&notification_id=...`)
 * and owns every Approve/Reject action and passkey request.
 */
import { pushUiPreferencesToFrameWindow } from "./shell-core.js?v=home-20261101d";
import {
  iframeAllowForLaunch,
  iframeSandboxForLaunch,
  launchHomeTarget,
} from "./shell-windows.js?v=home-20261101d";

const asked = new Map();
let listenerBound = false;

function ensureListener() {
  if (listenerBound || typeof window === "undefined") return;
  listenerBound = true;
  window.addEventListener("message", onQuestionMessage);
}

function finish(record) {
  if (!record) return;
  if (asked.get(record.id) === record) {
    asked.delete(record.id);
  }
  record.layer?.remove?.();
}

function giveUp(record) {
  finish(record);
  record.failed?.();
}

function arrange(record) {
  if (!record.frame || !record.height) return;
  record.frame.style.height = `${record.height}px`;
}

function onQuestionMessage(event) {
  const message = event?.data;
  if (event?.origin !== "null" || message?.type !== "inbox:question") return;
  const record = [...asked.values()].find((item) => item.frame?.contentWindow === event.source);
  if (!record) return;
  if (message.state === "shown") {
    const height = Number(message.height);
    if (Number.isSafeInteger(height) && height > 0) {
      record.height = Math.min(height, 480);
    }
    arrange(record);
    record.layer?.classList.add("is-shown");
    record.shown = true;
  } else if (message.state === "busy") {
    record.busy?.(Boolean(message.busy));
  } else if (message.state === "over") {
    finish(record);
    record.over?.();
  } else if (message.state === "failed") {
    giveUp(record);
  }
}

async function mount(record) {
  const launched = await launchHomeTarget("inbox", {});
  if (asked.get(record.id) !== record) return;
  if (
    launched?.attach_kind !== "iframe"
    || (typeof launched.launch_status === "string"
      && launched.launch_status.trim() !== ""
      && launched.launch_status !== "launched")
  ) {
    throw new Error("Inbox could not be opened for an inline question");
  }
  record.frame.setAttribute("sandbox", iframeSandboxForLaunch(launched));
  record.frame.setAttribute("allow", iframeAllowForLaunch(launched));
  const route = new URL(String(launched.route || ""), window.location.origin);
  route.searchParams.set("presentation", "question");
  if (record.notification) {
    route.searchParams.set("notification_id", record.notification);
  }
  record.frame.addEventListener("load", () => {
    pushUiPreferencesToFrameWindow(record.frame.contentWindow);
  });
  record.frame.src = route.href;
}

/**
 * Mounts one pending Inbox request inside `host` (typically the notification toast).
 * Returns a cleanup callback that tears down the iframe if dismissed externally.
 */
export function askInNotice(host, notificationId, { over, failed, busy } = {}) {
  if (!host || !notificationId || typeof document === "undefined") {
    failed?.();
    return () => {};
  }
  ensureListener();
  const previous = asked.get("notice");
  if (previous) finish(previous);
  const layer = document.createElement("div");
  layer.className = "window-question";
  layer.dataset.layout = "notice";
  const frame = document.createElement("iframe");
  frame.className = "window-question-frame";
  frame.title = "Approval request";
  layer.append(frame);
  host.append(layer);
  const record = {
    id: "notice",
    notification: String(notificationId),
    host,
    layer,
    frame,
    over,
    failed,
    busy,
    height: 0,
    shown: false,
  };
  asked.set("notice", record);
  mount(record).catch(() => {
    giveUp(record);
  });
  return () => {
    if (asked.get("notice") === record) finish(record);
  };
}
