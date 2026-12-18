# RFC: Digital Capsule Public IPFS Service (`2.2.0`)

> **Epistemic Status: Construct / Proposed** (tracking issue [#770](https://github.com/elastos/elastos-runtime/issues/770), building on [#763](https://github.com/elastos/elastos-runtime/issues/763) and candidate PR [#768](https://github.com/elastos/elastos-runtime/pull/768)).
> Baseline statements reflect `origin/develop` (`ffbded379`) plus candidate PR `#768` (`b9ccf743f`). Everything in Sections 3–6 is a **Construct / Proposed** design and does not constitute a release or commercial commitment until approved and implemented.

---

## 1. Summary

Today, publishing an item to the Marketplace requires exposing only its **public metadata** (the listing metadata folder and cover image, each bounded to 4 MiB and verified to reach no protected-content blocks, per `docs/CONTENT_AVAILABILITY.md` "Public Metadata Store") on public IPFS. Owner private objects and encrypted protected payloads live in the offline private store or availability providers, while custody providers handle controlled key release (`docs/CONTENT_AVAILABILITY.md`). On Homes where sharing is offered (`protected_content` enabled and `public_metadata` not disabled), once the Home admin signs Inbox passkey consent and the `ipfs-provider` binary is available (`elastos/crates/elastos-server/src/public_ipfs_store.rs`, `elastos/crates/elastos-server/src/api/gateway_public_ipfs.rs`), Runtime launches a second local Kubo daemon (`public-ipfs`) on the Home device.

Even after tightening Kubo's swarm configuration in candidate PR `#768`, running a public P2P DHT node inside every user's Home has two structural drawbacks:
1. It turns an everyday consumer laptop/desktop Home on residential Wi-Fi or mobile networks into an always-chattering P2P node.
2. As documented in `docs/CONTENT_AVAILABILITY.md` ("Availability"), public metadata served solely by a home laptop disappears whenever the user closes their lid unless other IPFS peers happened to fetch and keep it.

This RFC proposes decoupling **public metadata packaging & consent** (which always stay on the user's sovereign Home) from **public IPFS seeding, DHT providing, and durable availability** (which could be delegated to an external **Digital Capsule Public IPFS** service — operated by WCI as a default reference and pluggable to independent operators — while keeping self-hosted local public Kubo as an explicit opt-in fallback).

---

## 2. Motivation (`#763` / PR `#768`)

During local `2.1.0-rc.4` multi-Home testing (`#763`), four concurrent `elastos-demo-home` instances running unpatched public Kubo over macOS Wi-Fi saturated residential airtime and router NAT/conntrack state (`50%` packet loss and `1,000+ ms` router latency reported in `#763`). Operator diagnostics recorded `179` UDP sockets (`22` `UDP:5353` mDNS listeners) on `seller` (`:18094`) and `83` UDP sockets (`10` `UDP:5353`) on `demo` (`:18090`). Note those live-host socket observations are operational measurements from `#763` rather than checked-in test fixtures.

Candidate PR `#768` (`b9ccf743f`, `capsules/ipfs-provider/src/main.rs` and `capsules/ipfs-provider/src/public_store.rs`, targeted for `2.1.1`) disables `WebRTCDirect`, `WebTransport`, `DisableNatPortMap=true`, `RelayService`, `AutoNAT`, and `AutoTLS`, sets `ConnMgr` to `LowWater=10` / `HighWater=25` / `GracePeriod=30s`, and bounds `ResourceMgr` (`MaxMemory=256MB`, `MaxFileDescriptors=1024`). Under live testing against the compiled candidate binary (`runtime_public_import_car`, pin, and `routing/provide`), observed socket load dropped to `3` UDP sockets and `0` `UDP:5353` listeners (`21` peers).

Reducing per-Home socket load makes `2.1.1` much gentler on residential routers, **but it does not solve the deeper architectural limitation**: everyday Homes should stay minimal and battery-friendly, and published marketplace metadata should remain reachable even while the creator's Home is offline.

---

## 3. Design Principles & Sovereignty Red Lines (`Construct / Proposed`)

Aligned with `docs/CONTENT_AVAILABILITY.md` ("Red Lines"):

1. **Private keys, clear media, and protected ciphertext never enter the Digital Capsule Public IPFS metadata service.** While encrypted protected objects may move between Homes and availability providers (`docs/CONTENT_AVAILABILITY.md`), the Digital Capsule Public IPFS metadata service admits only the validated public metadata folder and cover (bounded to 4 MiB per root with zero links into protected-content blocks).
2. **Local determinism and verification stay on Home.** Home builds the canonical CAR and computes the exact root CIDv1 locally before upload.
3. **Explicit passkey consent with versioned operator disclosure (`public_metadata_consent.rs`).** Current `CONSENT_WORDING_VERSION = 2` (`elastos/crates/elastos-server/src/public_metadata_consent.rs`) authorizes publishing via the Home's own IP/Kubo node. Delegating pins to a named Digital Capsule operator changes what leaves the Home and requires bumping `CONSENT_WORDING_VERSION` so existing owners explicitly re-consent under Inbox step-up approval, naming the destination operator(s) and noting that external copies cannot be recalled.
4. **Stop, withdrawal & expiry semantics.** Triggering "Stop sharing metadata" in Inbox (`public_metadata_consent.rs`) must still revoke standing consent locally, issue authenticated unpin requests to configured Digital Capsule operator(s), and record whether remote unpin succeeded or is queued for retry — while stating honestly in the UI that copies already cached by third-party IPFS peers stay public after unpinning (`docs/CONTENT_AVAILABILITY.md`). Pin leases carry an explicit `expires_at` TTL so stale abandoned pins expire predictably unless renewed.
5. **No WCI lock-in & opt-in local fallback.** Any community or creator Home could point `public_ipfs_remote_endpoints` in `config.toml` at independent operators (or configure multiple operators for `k`-of-`n` quorum pinning), or opt into `public_ipfs_mode = "local"` on headless VPS/server Homes to run hardened local Kubo.

---

## 4. Proposed Architecture (`Construct / Proposed`)

### 4.1 High-Level Flow

```text
Creator Capsule
   │  (listing metadata folder + cover, <= 4 MiB per root, no protected links)
   ▼
Home Runtime (`elastos-server`)
   ├─ 1. Verify admin passkey consent (`public_metadata_consent`, new operator-aware version)
   ├─ 2. Export CAR locally & verify exact root CIDv1 + protected-block exclusion
   ├─ 3. Dispatch according to `public_ipfs_mode`:
   │      ├─ "capsule" (proposed 2.2.0 default): upload CAR + CID claim over Carrier / TLS
   │      │    └─> Digital Capsule Public IPFS Service (WCI reference or 3rd-party operator)
   │      │          ├─ Enforce per-CID size cap, format checks, & caller DID/peer quotas
   │      │          ├─ Import & pin on always-on hardened Kubo cluster / supernode
   │      │          ├─ Perform DHT `routing/provide`
   │      │          └─ Return signed single-operator AvailabilityAttestationV1 (operator DID, CID, sha256, expiry, sig)
   │      └─ "local" (opt-in VPS/self-host mode): hardened local `public-ipfs` daemon
   ├─ 4. Verify signature + local CID match, AND either:
   │      ├─ Spot-check independent public retrieval (per Red Line: CID/single pin != availability), OR
   │      └─ Label single-operator receipts explicitly as single-operator attestations until quorum verification lands
   └─ 5. Bind verified CID + availability evidence to Marketplace listing
```

### 4.2 Availability Proof vs. Single-Operator Attestation

Per `docs/CONTENT_AVAILABILITY.md` ("Red Lines": *"Do not call a single pinning service decentralized storage"* and *"Do not treat a CID as an availability guarantee"*):
- A signed **`AvailabilityAttestationV1`** from one operator proves only that the named operator accepted and signed a pin statement (`operator_did`, `root_cid`, `car_sha256`, `byte_size`, `pinned_at`, `expires_at`).
- Before treating an item as durably network-available across independent clients, Phase 2/3 should either verify independent retrieval via a separate gateway/peer path or keep single-operator pins honestly distinguished in receipts from `k`-of-`n` quorum availability.

### 4.3 Transport, Quotas & Fee Sustainability

- **Transport:** Expose the Digital Capsule Public IPFS intake both as a Carrier provider target (`availability` / `public-ipfs-capsule` for NAT traversal and DID-authenticated peer sessions) and/or an operator-pinned HTTPS endpoint authenticated by the Home's identity. The Creator capsule contract remains unchanged behind `public_ipfs_store.rs` / `availability-provider`.
- **Quotas & Abuse Controls:** Authenticate callers by DID/PeerId, cap per-root CAR size (`<= 4 MiB` matching current metadata limits), reject non-metadata/executable content, and enforce per-account pin count and TTL quotas.
- **Economic Sustainability:** Allow operators (including WCI's reference Digital Capsule) to pair public pinning either with bundled custody-pool hosting, prepaid pinning credits, or explicit per-mint/renewal fee terms displayed before Inbox consent.

---

## 5. Phased Rollout

| Phase | Target Milestone | Scope | Status |
|---|---|---|---|
| **Phase 1: Socket & Router Hardening** | `2.1.1` (`#763`, PR `#768`) | Disable Kubo WebRTC/WebTransport/NAT-PMP/Relay/AutoNAT/AutoTLS; bound `ConnMgr` (`10/25/30s`) & `ResourceMgr` (`256MB`, `1024` FDs). | **Candidate PR `#768` (`b9ccf743f`, CI pending)** |
| **Phase 2: Digital Capsule Client & Reference Service** | `2.2.0` (`#770`) | Local deterministic CAR validation; new `CONSENT_WORDING_VERSION` naming delegated operators + remote Stop/TTL semantics; WCI reference service; independent retrieval probe or single-operator attestation labelling; `public_ipfs_mode = "capsule" \| "local"` config switch. | **Construct / Proposed** |
| **Phase 3: Multi-Operator Quorum & Settlement** | `2.2.0+` / Future | Plug-in third-party operator directory (no WCI monopoly), `k`-of-`n` pinning receipts, repair/re-pin worker, and optional prepaid/on-chain fee settlement. | **Construct / Proposed** |

---

## 6. Open Decisions Needed Before `2.2.0` Implementation Starts

1. **Transport preference (`Carrier` vs. `HTTPS` vs. hybrid):** Should Digital Capsule uploads first ship over Carrier streams or operator-pinned HTTPS with Carrier DID auth?
2. **Default fee & quota policy on WCI's reference Digital Capsule:** Free bounded metadata tier for active ElastOS Homes (spam-capped by DID/passkey/pool membership), or explicit small fee per mint/renewal?
3. **Migration of existing locally-pinned metadata:** On upgrade from `2.1.x` to `2.2.0`, should Home lazily migrate previously consented local metadata CARs to the configured Digital Capsule and then shut down local public Kubo cleanly?

---

## 7. References

- `docs/CONTENT_AVAILABILITY.md` — IPLD / Availability Provider Seam / Public Metadata Store / Red Lines
- `elastos/crates/elastos-server/src/public_ipfs_store.rs` — current local public IPFS store supervisor
- `elastos/crates/elastos-server/src/public_metadata_consent.rs` — Inbox passkey consent (`CONSENT_WORDING_VERSION = 2`) & withdrawal marker semantics
- `elastos/crates/elastos-server/src/api/gateway_public_ipfs.rs` — Gateway routes & Inbox/Creator status surface
- `capsules/ipfs-provider/src/main.rs`, `capsules/ipfs-provider/src/public_store.rs` — Kubo hardening in candidate PR `#768` (`b9ccf743f`)
- GitHub Issue `#763` & `#770`
