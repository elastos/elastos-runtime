# RC5 + RC4 Isolated Base Fork Compatibility Test (for v3)

Minimal, reproducible, credential-free harness verifying that **one RC5 buyer Home** can purchase, retain, restart/reopen with the same authenticated identity, and play **both**:

1. A newly published **RC5 video** (`LocalProviderV1`, `buy_and_resell` / USDC, `custody_media_bytes_served == 0`, key-release quorum only).
2. A compatible **RC4 video** (`PoolServedV2`, `buy_once` / ETH, `custody_media_bytes_served > 0`).

Both purchases happen on a fresh public factory channel on a pinned Base fork (`block 58457319`) with **no resale** and **no mainnet writes**.

> **Scope note:** This is a developer cross-version compatibility harness only. It commits no private keys, credentials, or machine-specific paths and does not change RC5 runtime or product behavior.

## Files

| File | Purpose |
|---|---|
| `fork-proxy.py` | Loopback-only Base Anvil fork (`chainId 8453`, block `58457319`) with read-only upstream and evidence RPC proxies. Blocks `eth_sendRawTransaction` and all writes upstream. |
| `fork-chain-tools.mjs` | Portable `viem` CLI enforcing loopback `127.0.0.1` + `chainId 8453`: `create-channel`, `fund-wallet`, `verify-retention`. |
| `compat-browser.mjs` | Minimal Playwright Chromium driver: persistent virtual WebAuthn passkey export/import, wallet creation, 2-of-3 custody pool enrollment, RC5 & RC4 publishing, buyer checkout, playback verification, and optional `HEADED=1` visible mode. |
| `run-compat-test.py` | End-to-end orchestrator (macOS & Linux): refuses nonempty `--work-dir` on fresh runs, persists local-only reopen state under `<work-dir>/private/` (`0o600`), verifies Buyer restart reopen, supports `--reopen-buyer` (with optional `--upgrade-buyer-template`, `--headed`, `--keep-alive`), and writes sanitized, path-free, credential-free `compat-proof.json` / `compat-reopen-proof.json`. |

## Prerequisites

- **Foundry (`anvil`)** in `PATH` (or set `ANVIL_BIN=/path/to/anvil`).
- **Python 3.9+**, **Node 20+**, **`ffmpeg` & `ffprobe`** (only if `--video-file` is omitted or when building templates with `scripts/setup-source-home.sh`).
- **`viem`** resolvable by Node (or set `VIEM_PACKAGE_JSON=/path/to/package.json` where `viem` is installed).
- **Playwright Chromium** (uses repo `scripts/product-smoke-browser.mjs` automatically, or override with `ELASTOS_PLAYWRIGHT_HELPER`).
- **Kubo (`ipfs`)** binary present at `<rc5-template>/bin/kubo` (used as an offline loopback metadata relay).

## Building or Staging Both Templates

Each template directory contains `bin/`, `capsules/`, `components.json`, `model-catalog.json`, and `tools/`.

### Step A — Prepare an owner-only media tools directory

`scripts/setup-source-home.sh` requires an owner-only directory (`0700`) containing owner-only `ffmpeg` and `ffprobe` (`0700`):

```bash
export MEDIA_TOOLS_DIR="$(mktemp -d)"
chmod 0700 "$MEDIA_TOOLS_DIR"
cp "$(command -v ffmpeg)" "$MEDIA_TOOLS_DIR/ffmpeg"
cp "$(command -v ffprobe)" "$MEDIA_TOOLS_DIR/ffprobe"
chmod 0700 "$MEDIA_TOOLS_DIR/ffmpeg" "$MEDIA_TOOLS_DIR/ffprobe"
```

### Step B — Build `--rc5-template` from source (`release/rc5-integrated`)

```bash
export RC5_STAGE_HOME="$(mktemp -d)"
HOME="$RC5_STAGE_HOME" \
XDG_DATA_HOME="$RC5_STAGE_HOME/data" \
SETUP_SOURCE_HOME_MEDIA_TOOLS_DIR="$MEDIA_TOOLS_DIR" \
ELASTOS_COLLABORATION_STARTUP_MODE=isolated \
bash scripts/setup-source-home.sh
```

The resulting `--rc5-template` path is:

- macOS: `"$RC5_STAGE_HOME/Library/Application Support/elastos"`
- Linux: `"$RC5_STAGE_HOME/data/elastos"`

Confirm `"$RC5_TEMPLATE/bin/kubo"` exists before running the test.

### Step C — Build or stage `--rc4-template` (`2.1.0-rc.4`)

`2.1.0-rc.4` is published from commit `bfeefa0ff55efa95f86d4a3dda86907ab436bc0d` (GitHub Actions run `50054412283`; it is not a GitHub Release tag). Use either option:

**Option 1 — Build from the exact RC4 commit via `git worktree`:**

```bash
export RC4_SRC_DIR="$(mktemp -d)"
export RC4_STAGE_HOME="$(mktemp -d)"
git worktree add "$RC4_SRC_DIR" bfeefa0ff55efa95f86d4a3dda86907ab436bc0d
(
  cd "$RC4_SRC_DIR" && \
  HOME="$RC4_STAGE_HOME" \
  XDG_DATA_HOME="$RC4_STAGE_HOME/data" \
  SETUP_SOURCE_HOME_MEDIA_TOOLS_DIR="$MEDIA_TOOLS_DIR" \
  ELASTOS_COLLABORATION_STARTUP_MODE=isolated \
  bash scripts/setup-source-home.sh
)
```

Use `"$RC4_STAGE_HOME/Library/Application Support/elastos"` (macOS) or `"$RC4_STAGE_HOME/data/elastos"` (Linux) as `--rc4-template`.

**Option 2 — Download the signed `2.1.0-rc.4` workflow artifact:**

```bash
# macOS Apple Silicon (or use release-x86_64-linux-... / release-aarch64-linux-...)
gh run download 50054412283 --repo elastos/elastos-runtime \
  -n release-mac-bfeefa0ff55efa95f86d4a3dda86907ab436bc0d-1 \
  -D "$RC4_STAGE_HOME/artifact"
```

Extract the release archive and point `--rc4-template` at the extracted Home data directory containing `bin/`, `capsules/`, `components.json`, `model-catalog.json`, and `tools/`.

## Pinned Base Fork & Public Contracts

- **Chain ID:** `8453` (Base mainnet fork)
- **Fork block:** `58457319` (`0x7f5980fd318776505365ed73f9981eb0dc3572484f53ed1b2409310ad408bb5a`)
- **Upstream RPC:** `https://mainnet.base.org` (override with `--upstream-rpc` or `UPSTREAM_RPC_URL`; read-only methods only)
- **Public Entrypoint (channel factory):** `0xE1365ed47353De2F8A6a69E271e36650A9EE368F`
- **Public Storage (`channelCreationFee`):** `0x0C1EeA2A3361B80AC0e42179335dB536A951760b`
- **Authority Gateway:** `0x09dbe796f40eceffeaccf243c3d758c4c1d8d87d`
- **Asset Created Emitter:** `0x5a694a6d988354dca491fe0f6db7a6ef46b656c2`
- **Base USDC (6 decimals):** `0x833589fcd6edb6e08f4c7c32d4f71b54bda02913`

## One-Command Reproducible Fresh Run

```bash
python3 scripts/dev/rc5-v3-compat-fork/run-compat-test.py \
  --rc5-template <path-to-rc5-template> \
  --rc4-template <path-to-rc4-template> \
  --work-dir <new-empty-work-dir>
```

**Nonempty `--work-dir` protection:** Fresh runs immediately exit non-zero if `--work-dir` is nonempty so reruns never overwrite or delete a retained Buyer Home. Pass a fresh empty directory for a new run, or use `--reopen-buyer` to reopen the existing Buyer.

Optional flags:

- `--video-file <sample.mp4>`: reuse an existing H.264/AAC MP4 (otherwise `ffmpeg` generates `<work-dir>/compat-sample.mp4`).
- `--upstream-rpc <url[,url2]>`: override upstream Base RPC(s) for fork reads.
- `--headed`: open Chromium visibly instead of headless.
- `--keep-alive`: keep the fork, 2-of-3 custody pool, and Homes running after writing `compat-proof.json` (local URLs are written to `<work-dir>/private/compat-live.json`, never `compat-proof.json`).

Expected output: `<work-dir>/compat-proof.json` with `"passed": true` and `"restart_reopen_verified": { "same_wallet": true, ... }`.

## Reopening the Same Authenticated Buyer (Restart or Home Upgrade)

During a fresh run, headless Chromium's virtual WebAuthn passkey is exported via CDP (`WebAuthn.getCredentials`) and saved locally under `<work-dir>/private/` (`0o700` dir, `0o600` files) along with the pinned Anvil fork state (`anvil_dumpState`) and session metadata.

**Restart and verify headless:**

```bash
python3 scripts/dev/rc5-v3-compat-fork/run-compat-test.py \
  --reopen-buyer \
  --work-dir <existing-work-dir>
```

**Upgrade Buyer Home (e.g. to a v3 template) and reopen visibly:**

```bash
python3 scripts/dev/rc5-v3-compat-fork/run-compat-test.py \
  --reopen-buyer \
  --work-dir <existing-work-dir> \
  --upgrade-buyer-template <path-to-v3-template> \
  --headed \
  --keep-alive
```

`--upgrade-buyer-template` overlays `bin/`, `capsules/`, `components.json`, `model-catalog.json`, and `tools/` while preserving Buyer `identity/`, `ElastOS/`, `protected-content/`, `config.toml`, wallet state, and segcache. The script restores Anvil state, advances block timestamp so time stays monotonic, syncs WebAuthn `signCount`, unlocks the exact same Buyer, verifies the same wallet address and on-chain retention, replays both RC5 and RC4 videos, and writes `<work-dir>/compat-reopen-proof.json`.

**Manual browser handoff (optional):** While `--headed --keep-alive` is running, open **System -> Security** inside Buyer Home to export a Recovery Kit if you want to restore the same Buyer into a separate regular browser.

## Shareable vs Local-Only Files

- **Shareable:** `<work-dir>/compat-proof.json` and `<work-dir>/compat-reopen-proof.json`. Before writing either file, the runner asserts there are zero local filesystem paths, loopback URLs, or credential/secret fields.
- **Local-only (never share or commit):** `<work-dir>/private/` (`webauthn-credentials.json`, `anvil-state.hex`, `session-meta.json`, `compat-live.json`) and `<work-dir>/homes/`.

## Step-by-Step Manual Commands

### 1. Boot the isolated Base fork

```bash
python3 scripts/dev/rc5-v3-compat-fork/fork-proxy.py --state-file /tmp/rc5-fork.json
```

Read `tx_rpc_url` and `evidence_rpc_urls` from `/tmp/rc5-fork.json`.

### 2. Create a fresh disposable public channel

```bash
node scripts/dev/rc5-v3-compat-fork/fork-chain-tools.mjs create-channel "<tx_rpc_url>"
```

Uses an ephemeral in-memory key funded on the fork via `anvil_setBalance`; nothing is written to disk.

### 3. Configure Homes and 2-of-3 custody pool

For each Home (`custody-a`, `custody-b`, `custody-c`, `creator`, `rc4-creator`, `buyer`), run with isolated `HOME`, `XDG_*`, and `ELASTOS_*`:

1. Write `config.toml` with `protected_content = true`, `public_ipfs_bootstrap = []`, loopback `public_ipfs_peers = [<kubo-relay-multiaddr>]`, and unique `carrier_bind_addr` / `public_ipfs_swarm_port`.
2. Run:

```bash
elastos protected-content-config generate-chain-config \
  --data-dir <home-data-dir> \
  --id base-mainnet \
  --display-name "Isolated Base fork" \
  --rpc-url "<tx_rpc_url>" \
  --evidence-rpc-url "<evidence_url_1>" \
  --evidence-rpc-url "<evidence_url_2>" \
  --mint-ledger "<channel-address>" \
  --mint-pay-token 0x0000000000000000000000000000000000000000 \
  --mint-asset-created-emitter 0x5a694a6d988354dca491fe0f6db7a6ef46b656c2
```

3. Set `protected_content_network.protected_content_creator_mint.pay_tokens` in `<home-data-dir>/protected-content/chain-provider.json` to both `USDC` (`0x833589fcd6edb6e08f4c7c32d4f71b54bda02913`, 6 decimals) and `ETH` (`0x0000000000000000000000000000000000000000`, 18 decimals).
4. Bootstrap a local disposable collaboration network using `custody-a`: export `custody-a`'s bootstrap receipt, create a local authority key under `<work-dir>/private/collaboration/authority.key` (`0o600`) via `elastos collaboration-config create-authority-key`, generate `config.json` via `elastos collaboration-config generate-initial`, remove `collaboration-isolated-v1` on all six Homes, and copy `config.json` to `collaboration-network-v1.json`.
5. Initialize each custody node via `elastos custody host init --wci-operated --max-storage-bytes 1073741824 --json`, start all six gateways, peer all Homes via `elastos node peer add --did ... --ticket ... --provides ipfs`, restart so Carrier peering and gossip come up cleanly, enroll `custody-a` (owner) + `custody-b` + `custody-c` into a 2-of-3 pool via the Custody app, and then restart `creator`, `rc4-creator`, and `buyer` with `ELASTOS_DEFAULT_CUSTODY_POOL_ADDRESS=<pool-address>`.

### 4. Fund disposable wallets (ETH + Base USDC)

```bash
node scripts/dev/rc5-v3-compat-fork/fork-chain-tools.mjs fund-wallet "<tx_rpc_url>" "<wallet-address>" --eth 15 --usdc 500
```

### 5. Verify single-buyer retention (before any resale)

```bash
node scripts/dev/rc5-v3-compat-fork/fork-chain-tools.mjs verify-retention "<tx_rpc_url>" "<buyer-address>" \
  --rc5-ledger "<rc5-ledger>" --rc5-token-id "<rc5-token-id>" --rc5-operative "<rc5-operative>" \
  --rc4-ledger "<rc4-ledger>" --rc4-token-id "<rc4-token-id>" --rc4-operative "<rc4-operative>"
```

Asserts for **both** videos on the same buyer wallet:

- `has_access === true` on `AuthorityGateway`
- `access_balance >= 1` on the operative contract
- `buyer_listed_for_resale === false` (zero resale listings before any resale)

Plus runtime telemetry checks from `/api/protected-content/telemetry`:

- **RC5 video (`LocalProviderV1`):** `decoded_frames > 0`, `custody_media_bytes_served == 0`, `custody_pool_releases >= 2`
- **RC4 video (`PoolServedV2`):** `decoded_frames > 0`, `custody_media_parts_served > 0`, `custody_media_bytes_served > 0`
