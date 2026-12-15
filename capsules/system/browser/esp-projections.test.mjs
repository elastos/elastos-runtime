import assert from "node:assert/strict";
import test from "node:test";

import { publicIpfsStatusView } from "./esp-projections.mjs";

test("publicIpfsStatusView projects disabled, default-port ready, deterministic fallback, and error states", () => {
  assert.equal(publicIpfsStatusView(null).text, "Off");
  assert.equal(
    publicIpfsStatusView({ offered: true, consent_enabled: false }).text,
    "Waiting for consent",
  );
  const ready = publicIpfsStatusView({
    offered: true,
    consent_enabled: true,
    liveness: "running",
    ready: true,
    peers: 3,
    swarm_port: 4001,
    preferred_port_busy: false,
  });
  assert.equal(ready.text, "Ready on port 4001 (3 peers)");
  assert.equal(ready.tone, "ok");

  const fallback = publicIpfsStatusView({
    offered: true,
    consent_enabled: true,
    liveness: "running",
    ready: true,
    peers: 2,
    swarm_port: 4321,
    preferred_swarm_port: 4001,
    preferred_port_busy: true,
  });
  assert.match(fallback.text, /fallback port 4321/);
  assert.match(fallback.detail, /4001.*in use.*4321/i);
  assert.doesNotMatch(fallback.detail, /stays stable/i);
  assert.equal(fallback.tone, "warn");

  const unknown = publicIpfsStatusView({
    offered: true,
    consent_enabled: true,
    liveness: "unknown",
    ready: false,
    peers: 0,
    detail: "Status probe timed out.",
  });
  assert.match(unknown.text, /^Status unavailable: Status probe timed out\.$/);
  assert.equal(unknown.tone, "muted");

  const err = publicIpfsStatusView({
    offered: true,
    consent_enabled: true,
    liveness: "down",
    ready: false,
    peers: 0,
    detail: "kubo not found. Run: elastos setup --with kubo",
  });
  assert.match(err.text, /Not ready: kubo not found/);
  assert.equal(err.tone, "error");
});
