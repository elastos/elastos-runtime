#!/usr/bin/env python3
"""
Portable, credential-free isolated Base fork compatibility runner:
One RC5 buyer Home purchases, retains, and plays BOTH:
  1) A newly published RC5 video (LocalProviderV1, buy_and_resell, USDC)
  2) A compatible RC4 video (PoolServedV2, buy_once, ETH)
before any resale occurs.

Supports reopening the exact same authenticated Buyer after restart or Home
upgrade via local-only credentials under `<work-dir>/private/` (0o600), refuses
nonempty `--work-dir` on fresh runs, and enforces path-free / credential-free
shareable proof output (`compat-proof.json` / `compat-reopen-proof.json`).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = Path(__file__).resolve().parent
USDC_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
ETH_ZERO = "0x" + "0" * 40
ASSET_CREATED_EMITTER = "0x5a694a6d988354dca491fe0f6db7a6ef46b656c2"
CUSTODY_ROLES = ("custody-a", "custody-b", "custody-c")
ALL_ROLES = ("custody-a", "custody-b", "custody-c", "creator", "rc4-creator", "buyer")
RC5_TITLE = "RC5 Compat LocalProviderV1 Video"
RC4_TITLE = "RC4 Compat PoolServedV2 Video"
LEAK_SUBSTRINGS = (
    "127.0.0.1:",
    "localhost:",
    "[::1]:",
    "file://",
    "Bearer ",
    "privateKey",
    "private_key",
    "publicKey",
    "signCount",
    "attach_secret",
    "connect_ticket",
    "credentialId",
    "credential_id",
    "userHandle",
    "user_handle",
    "anvil-state",
    "authority.key",
)
LEAK_PATH_RE = re.compile(r"(/Users/|/home/|C:\\\\)")


def _load_fork_proxy():
    spec = importlib.util.spec_from_file_location("fork_proxy", HERE / "fork-proxy.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fork_proxy = _load_fork_proxy()
HOST = fork_proxy.HOST
free_port = fork_proxy.free_port


def copy_tree(src: Path, dst: Path) -> None:
    if dst.exists():
        subprocess.run(["chmod", "-R", "u+rwX", str(dst)], check=False)
        shutil.rmtree(dst)
    dst.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if sys.platform == "darwin" and Path("/bin/cp").is_file():
        subprocess.run(["/bin/cp", "-cR", str(src), str(dst)], check=True)
    else:
        shutil.copytree(src, dst, symlinks=True)


def write_private_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(OSError):
        os.chmod(path.parent, 0o700)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
    except Exception:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    os.chmod(path, 0o600)


def write_private_json(path: Path, payload: object) -> None:
    write_private_text(path, json.dumps(payload, indent=2) + "\n")


def sanitize_fork_info(fork_info: dict) -> dict:
    return {
        "chain_id": fork_info["chain_id"],
        "fork_block": fork_info["fork_block"],
        "fork_block_hash": fork_info["fork_block_hash"],
        "contracts": fork_info["contracts"],
        "upstream_write_methods_blocked": fork_info["upstream_write_methods_blocked"],
    }


def assert_shareable_proof(payload: dict, work_dir: Path) -> str:
    text = json.dumps(payload, indent=2) + "\n"
    forbidden = [str(work_dir), str(work_dir.resolve()), str(Path.home())]
    for needle in forbidden:
        if needle and needle in text:
            raise RuntimeError(f"Refusing to write shareable proof: contains local path segment {needle!r}")
    if LEAK_PATH_RE.search(text):
        raise RuntimeError("Refusing to write shareable proof: contains absolute user home path")
    for needle in LEAK_SUBSTRINGS:
        if needle in text:
            raise RuntimeError(f"Refusing to write shareable proof: contains disallowed field/token {needle!r}")
    return text


def write_shareable_proof(path: Path, payload: dict, work_dir: Path) -> str:
    text = assert_shareable_proof(payload, work_dir)
    path.write_text(text, encoding="utf-8")
    return text


def ensure_sample_video(path: Path | None, work_dir: Path) -> Path:
    if path is not None:
        resolved = path.resolve()
        assert resolved.is_file(), f"Video file not found: {resolved}"
        return resolved
    out = work_dir / "compat-sample.mp4"
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise FileNotFoundError("ffmpeg not found; install ffmpeg or pass --video-file")
    subprocess.run(
        [
            ffmpeg,
            "-y",
            "-f",
            "lavfi",
            "-i",
            "testsrc=duration=12:size=640x360:rate=30",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:duration=12",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-profile:v",
            "baseline",
            "-c:a",
            "aac",
            "-b:a",
            "96k",
            "-movflags",
            "+faststart",
            str(out),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return out


def chain_tool(*args: str) -> dict:
    proc = subprocess.run(
        ["node", str(HERE / "fork-chain-tools.mjs"), *args],
        text=True,
        capture_output=True,
        timeout=180,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"fork-chain-tools failed ({args[0]}): {proc.stderr.strip() or proc.stdout.strip()}")
    return json.loads(proc.stdout)


def home_dir(work_dir: Path, role: str) -> Path:
    return work_dir / "homes" / role


def data_dir(work_dir: Path, role: str) -> Path:
    if sys.platform == "darwin":
        return home_dir(work_dir, role) / "Library/Application Support/elastos"
    return home_dir(work_dir, role) / "data/elastos"


def role_env(work_dir: Path, role: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    h = home_dir(work_dir, role)
    d = data_dir(work_dir, role)
    tmp = h / "tmp"
    tmp.mkdir(parents=True, exist_ok=True, mode=0o700)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(h),
        "TMPDIR": str(tmp) + "/",
        "XDG_DATA_HOME": str(h / ("Library/Application Support" if sys.platform == "darwin" else "data")),
        "XDG_CONFIG_HOME": str(h / "config"),
        "XDG_CACHE_HOME": str(h / "cache"),
        "ELASTOS_COLLABORATION_STARTUP_MODE": "configured"
        if (d / "collaboration-network-v1.json").is_file()
        else "isolated",
        "ELASTOS_CARRIER_NETWORK": "direct",
        "ELASTOS_CARRIER_MDNS": "0",
        "ELASTOS_CAPSULE_BIN_DIR": str(d / "bin"),
        "ELASTOS_COMPONENTS_MANIFEST": str(d / "components.json"),
        "ELASTOS_IPFS_KUBO_PATH": str(d / "bin/kubo"),
        "ELASTOS_QUIET_RUNTIME_NOTICES": "1",
    }
    if extra:
        env.update(extra)
    return env


def run_elastos(work_dir: Path, role: str, args: list[str], timeout: int = 100) -> str:
    d = data_dir(work_dir, role)
    proc = subprocess.run(
        [str(d / "bin/elastos"), *args],
        env=role_env(work_dir, role),
        cwd=home_dir(work_dir, role),
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"{role} elastos {' '.join(args[:2])} failed: {(proc.stderr + proc.stdout)[-400:]}")
    return proc.stdout


def patch_multi_pay_tokens(data_path: Path) -> None:
    cfg_path = data_path / "protected-content/chain-provider.json"
    cfg = json.loads(cfg_path.read_text())
    pay_tokens = [
        {"symbol": "USDC", "address": USDC_BASE, "decimals": 6},
        {"symbol": "ETH", "address": ETH_ZERO, "decimals": 18},
    ]
    net = cfg.get("protected_content_network")
    if isinstance(net, dict) and net.get("chain_id") == 8453:
        net.setdefault("protected_content_creator_mint", {})["pay_tokens"] = pay_tokens
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n")


def _pick_reusable_port(cfg_path: Path, key: str) -> int:
    if cfg_path.is_file():
        m = re.search(rf'^{re.escape(key)}\s*=\s*"?{re.escape(HOST)}:(\d+)"?\s*$', cfg_path.read_text(), re.MULTILINE)
        if m:
            port = int(m.group(1))
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_tcp:
                    s_tcp.bind((HOST, port))
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s_udp:
                    s_udp.bind((HOST, port))
                return port
            except OSError:
                pass
    return free_port()


def write_role_config(d: Path, relay_peer: str, *, isolated: bool) -> None:
    for stale in ("gateway-runtime-coords.json", "host-process.lock", "ipfs-coords.json", "ipfs-startup.lock"):
        (d / stale).unlink(missing_ok=True)
    if isolated:
        (d / "collaboration-isolated-v1").write_text("isolated\n")
    carrier_port = free_port() if isolated else _pick_reusable_port(d / "config.toml", "carrier_bind_addr")
    (d / "config.toml").write_text(
        f"protected_content = true\n"
        f'carrier_bind_addr = "{HOST}:{carrier_port}"\n'
        f"public_ipfs_bootstrap = []\n"
        f'public_ipfs_peers = ["{relay_peer}"]\n'
        f"public_ipfs_swarm_port = {free_port()}\n"
    )


def configure_role_chain(work_dir: Path, role: str, tx_url: str, ev_urls: list[str], channel_addr: str) -> None:
    d = data_dir(work_dir, role)
    (d / "protected-content/chain-provider.json").unlink(missing_ok=True)
    run_elastos(
        work_dir,
        role,
        [
            "protected-content-config",
            "generate-chain-config",
            "--data-dir",
            str(d),
            "--id",
            "base-mainnet",
            "--display-name",
            "Isolated Base fork",
            "--rpc-url",
            tx_url,
            "--evidence-rpc-url",
            ev_urls[0],
            "--evidence-rpc-url",
            ev_urls[1],
            "--mint-ledger",
            channel_addr,
            "--mint-pay-token",
            ETH_ZERO,
            "--mint-asset-created-emitter",
            ASSET_CREATED_EMITTER,
        ],
    )
    patch_multi_pay_tokens(d)


def sync_role_credentials(work_dir: Path, role: str, raw_creds: list[dict] | None) -> list[dict] | None:
    if not raw_creds:
        return raw_creds
    auth_path = data_dir(work_dir, role) / "ElastOS/System/Auth/auth-state.json"
    max_sc = 0
    if auth_path.is_file():
        def walk_sc(obj: object) -> None:
            nonlocal max_sc
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if k == "sign_count" and isinstance(v, int):
                        max_sc = max(max_sc, v)
                    else:
                        walk_sc(v)
            elif isinstance(obj, list):
                for item in obj:
                    walk_sc(item)

        walk_sc(json.loads(auth_path.read_text()))
    return [{**c, "signCount": max(int(c.get("signCount", 0)), max_sc + 1)} for c in raw_creds]


def overlay_template(template_dir: Path, target_data_dir: Path) -> None:
    for req in ("bin/elastos", "capsules", "components.json"):
        assert (template_dir / req).exists(), f"Missing required template entry {req} in {template_dir}"
    for folder in ("bin", "capsules", "tools"):
        src = template_dir / folder
        if not src.is_dir():
            continue
        dst = target_data_dir / folder
        if dst.exists():
            subprocess.run(["chmod", "-R", "u+rwX", str(dst)], check=False)
            shutil.rmtree(dst)
        copy_tree(src, dst)
    for fname in ("components.json", "model-catalog.json"):
        src = template_dir / fname
        if src.is_file():
            dst = target_data_dir / fname
            if dst.exists():
                dst.chmod(0o600)
            shutil.copyfile(src, dst)


def peer_roles(work_dir: Path, roles: list[str] | tuple[str, ...], dids: dict[str, str], tickets: dict[str, str]) -> None:
    for i, a in enumerate(roles):
        for b in roles[i + 1 :]:
            run_elastos(work_dir, a, ["node", "peer", "add", "--did", dids[b], "--ticket", tickets[b], "--label", f"compat-{b}", "--provides", "ipfs", "--json"])
            run_elastos(work_dir, b, ["node", "peer", "add", "--did", dids[a], "--ticket", tickets[a], "--label", f"compat-{a}", "--provides", "ipfs", "--json"])


def stop_group(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    with contextlib.suppress(ProcessLookupError):
        os.killpg(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=12)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=8)


def telemetry(work_dir: Path, role: str) -> dict:
    coords = json.loads((data_dir(work_dir, role) / "gateway-runtime-coords.json").read_text())
    attach_req = urllib.request.Request(
        coords["api_url"].rstrip("/") + "/api/auth/attach",
        data=json.dumps({"secret": coords["attach_secret"], "scope": "shell"}).encode("utf-8"),
        headers={"content-type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(attach_req, timeout=5) as resp:
        token = json.loads(resp.read().decode("utf-8"))["token"]
    req = urllib.request.Request(
        coords["api_url"].rstrip("/") + "/api/protected-content/telemetry",
        headers={"Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


class BrowserClient:
    def __init__(self, headed: bool = False):
        env = os.environ.copy()
        if headed:
            env["HEADED"] = "1"
        else:
            env.pop("HEADED", None)
        self.proc = subprocess.Popen(
            ["node", str(HERE / "compat-browser.mjs")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            start_new_session=True,
        )

    def call(self, op: str, **kwargs):
        assert self.proc.stdin and self.proc.stdout
        self.proc.stdin.write(json.dumps({"op": op, **kwargs}) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"compat-browser exited on {op}: {err[-600:]}")
        ans = json.loads(line)
        if not ans.get("ok"):
            raise RuntimeError(f"compat-browser {op} failed: {ans.get('error')}")
        return ans["result"]

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.call("close")
        stop_group(self.proc)


def start_kubo_relay(work_dir: Path, kubo_src: Path) -> tuple[subprocess.Popen, str]:
    relay = work_dir / "metadata-relay"
    relay.mkdir(parents=True, exist_ok=True, mode=0o700)
    kubo_bin = relay / "kubo"
    shutil.copy2(kubo_src, kubo_bin)
    kubo_bin.chmod(0o700)
    repo = relay / "repo"
    lock_file = repo / "repo.lock"
    if lock_file.exists():
        with contextlib.suppress(OSError):
            lock_file.unlink()
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(relay), "IPFS_PATH": str(repo), "TMPDIR": str(relay)}
    if not (repo / "config").is_file():
        subprocess.run([str(kubo_bin), "init", "--profile", "test"], env=env, cwd=relay, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    cfg = json.loads((repo / "config").read_text())
    p, a, g = free_port(), free_port(), free_port()
    cfg["Bootstrap"] = []
    cfg["Addresses"].update(
        Swarm=[f"/ip4/{HOST}/tcp/{p}"],
        API=f"/ip4/{HOST}/tcp/{a}",
        Gateway=f"/ip4/{HOST}/tcp/{g}",
    )
    cfg.setdefault("Discovery", {}).setdefault("MDNS", {})["Enabled"] = False
    (repo / "config").write_text(json.dumps(cfg, indent=2) + "\n")
    proc = subprocess.Popen([str(kubo_bin), "daemon", "--migrate=true"], env=env, cwd=relay, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        try:
            with contextlib.closing(socket.create_connection((HOST, a), timeout=0.2)):
                return proc, f"/ip4/{HOST}/tcp/{p}/p2p/{cfg['Identity']['PeerID']}"
        except OSError:
            time.sleep(0.1)
    stop_group(proc)
    raise RuntimeError("Loopback Kubo metadata relay did not start")


def start_gateway(work_dir: Path, role: str, port: int, extra_env: dict[str, str] | None = None) -> tuple[subprocess.Popen, str]:
    d = data_dir(work_dir, role)
    log_dir = work_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (log_dir / f"{role}.log").open("wb") as log_file:
        proc = subprocess.Popen(
            [str(d / "bin/elastos"), "gateway", "--addr", f"{HOST}:{port}"],
            env=role_env(work_dir, role, extra_env),
            cwd=home_dir(work_dir, role),
            stdin=subprocess.DEVNULL,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    deadline = time.monotonic() + 75.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{role} gateway exited early ({proc.returncode}); check logs/{role}.log")
        try:
            with urllib.request.urlopen(f"http://{HOST}:{port}/home/", timeout=2) as resp:
                coords_p = d / "gateway-runtime-coords.json"
                if resp.status == 200 and coords_p.is_file():
                    coords = json.loads(coords_p.read_text())
                    if coords.get("pid") == proc.pid:
                        bs = home_dir(work_dir, role) / "bootstrap.json"
                        bs.unlink(missing_ok=True)
                        run_elastos(
                            work_dir,
                            role,
                            [
                                "collaboration-config",
                                "export-local-bootstrap-receipt",
                                "--data-root",
                                str(d),
                                "--runtime-kind",
                                "gateway",
                                "--output",
                                str(bs),
                            ],
                            timeout=10,
                        )
                        ticket = json.loads(bs.read_text()).get("connect_ticket")
                        if ticket:
                            return proc, ticket
        except Exception:
            pass
        time.sleep(0.35)
    stop_group(proc)
    raise RuntimeError(f"{role} gateway did not become ready in 75s")


def wait_keep_alive(
    private_dir: Path,
    tx_url: str,
    ev_urls: list[str],
    channel_addr: str,
    pool_address: str,
    ports: dict[str, int],
    rc5_link: str,
    rc4_link: str,
) -> None:
    live = {
        "tx_rpc_url": tx_url,
        "evidence_rpc_urls": ev_urls,
        "channel": channel_addr,
        "pool_address": pool_address,
        "urls": {role: f"http://localhost:{port}/home/" for role, port in ports.items()},
        "rc5_listing_uri": rc5_link,
        "rc4_listing_uri": rc4_link,
    }
    write_private_json(private_dir / "compat-live.json", live)
    print(f"KEEP_ALIVE ready; buyer={live['urls']['buyer']} (local details in private/compat-live.json); press Ctrl+C to stop.", flush=True)
    stopping = False

    def _stop(_sig, _frame) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    while not stopping:
        time.sleep(0.5)


def measure_playback_with_telemetry(
    work_dir: Path,
    browser: BrowserClient,
    rc5_mint: str,
    rc4_mint: str,
    rc5_title: str,
    rc4_title: str,
) -> tuple[dict, dict, int, int, int, int]:
    pre_rc5 = {r: telemetry(work_dir, r) for r in CUSTODY_ROLES}
    rc5_play = browser.call("verifyPlayback", role="buyer", mint=rc5_mint, title=rc5_title)
    post_rc5 = {r: telemetry(work_dir, r) for r in CUSTODY_ROLES}
    rc5_media_bytes = sum(post_rc5[r]["custody_media_bytes_served"] - pre_rc5[r]["custody_media_bytes_served"] for r in CUSTODY_ROLES)
    rc5_releases = sum(post_rc5[r]["custody_pool_releases_served"] - pre_rc5[r]["custody_pool_releases_served"] for r in CUSTODY_ROLES)
    assert rc5_media_bytes == 0, f"Expected 0 custody media bytes for RC5 video, got {rc5_media_bytes}"
    assert rc5_releases >= 2, f"Expected >=2 custody key releases for RC5 video, got {rc5_releases}"

    pre_rc4 = {r: telemetry(work_dir, r) for r in CUSTODY_ROLES}
    rc4_play = browser.call("verifyPlayback", role="buyer", mint=rc4_mint, title=rc4_title)
    post_rc4 = {r: telemetry(work_dir, r) for r in CUSTODY_ROLES}
    rc4_media_parts = sum(post_rc4[r]["custody_media_parts_served"] - pre_rc4[r]["custody_media_parts_served"] for r in CUSTODY_ROLES)
    rc4_media_bytes = sum(post_rc4[r]["custody_media_bytes_served"] - pre_rc4[r]["custody_media_bytes_served"] for r in CUSTODY_ROLES)
    assert rc4_media_parts > 0 and rc4_media_bytes > 0, (
        f"Expected RC4 PoolServedV2 video to serve via custody nodes, got parts={rc4_media_parts}, bytes={rc4_media_bytes}"
    )
    return rc5_play, rc4_play, rc5_media_bytes, rc5_releases, rc4_media_parts, rc4_media_bytes


def reopen_buyer_main(args: argparse.Namespace) -> None:
    if args.work_dir is None:
        raise SystemExit("--reopen-buyer requires --work-dir pointing to an existing compatibility run directory.")
    work_dir = args.work_dir.resolve()
    private_dir = work_dir / "private"
    meta_path = private_dir / "session-meta.json"
    creds_path = private_dir / "webauthn-credentials.json"
    state_path = private_dir / "anvil-state.hex"
    for req in (meta_path, creds_path, state_path):
        if not req.is_file():
            raise SystemExit(f"Missing required reopen state file: {req}")
    reopen_roles = (*CUSTODY_ROLES, "buyer")
    for role in reopen_roles:
        if not (data_dir(work_dir, role) / "identity").is_dir():
            raise SystemExit(f"Missing persisted Home identity for role {role!r}")

    upgrade_applied = False
    if args.upgrade_buyer_template is not None:
        tmpl = args.upgrade_buyer_template.resolve()
        overlay_template(tmpl, data_dir(work_dir, "buyer"))
        upgrade_applied = True

    meta = json.loads(meta_path.read_text())
    saved_creds = json.loads(creds_path.read_text())
    buyer_creds = saved_creds.get("buyer")
    if not buyer_creds:
        raise SystemExit("Saved WebAuthn credentials missing 'buyer' entry.")

    os.umask(0o077)
    procs: dict[str, subprocess.Popen] = {}
    ports: dict[str, int] = {r: free_port() for r in reopen_roles}
    tickets: dict[str, str] = {}
    relay_proc: subprocess.Popen | None = None
    browser: BrowserClient | None = None
    proof: dict = {"schema": "elastos.rc5-v3-compat-reopen-proof/v1", "passed": False, "upgrade_applied": upgrade_applied}
    proof_path = work_dir / "compat-reopen-proof.json"

    try:
        with fork_proxy.start_base_fork(args.upstream_rpc, work_dir=work_dir) as (tx_url, ev_urls, fork_info):
            loaded = fork_proxy.rpc_call(tx_url, "anvil_loadState", [state_path.read_text().strip()], timeout=60)
            if loaded is not True:
                raise RuntimeError(f"anvil_loadState failed: {loaded}")
            latest_blk = fork_proxy.rpc_call(tx_url, "eth_getBlockByNumber", ["latest", False], timeout=20)
            target_ts = max(int(time.time()), int(latest_blk["timestamp"], 16) + 2)
            fork_proxy.rpc_call(tx_url, "evm_setNextBlockTimestamp", [hex(target_ts)], timeout=20)
            fork_proxy.rpc_call(tx_url, "evm_mine", [], timeout=20)
            proof["fork"] = sanitize_fork_info(fork_info)
            proof["channel"] = meta["channel"]

            kubo_src = data_dir(work_dir, "custody-a") / "bin/kubo"
            assert kubo_src.is_file(), "Missing kubo binary in custody-a Home"
            relay_proc, relay_peer = start_kubo_relay(work_dir, kubo_src)

            for role in reopen_roles:
                write_role_config(data_dir(work_dir, role), relay_peer, isolated=False)
                configure_role_chain(work_dir, role, tx_url, ev_urls, meta["channel"])

            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
                futs = {
                    role: ex.submit(
                        start_gateway,
                        work_dir,
                        role,
                        ports[role],
                        {"ELASTOS_DEFAULT_CUSTODY_POOL_ADDRESS": meta["pool_address"]} if role == "buyer" else None,
                    )
                    for role in reopen_roles
                }
                for role, fut in futs.items():
                    procs[role], tickets[role] = fut.result()

            peer_roles(work_dir, reopen_roles, meta["dids"], tickets)

            # Restart all four reopen gateways after updating peer tickets so Carrier
            # initializes fresh direct routes before unlocking and replaying.
            for role in list(procs):
                stop_group(procs.pop(role))
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
                futs = {
                    role: ex.submit(
                        start_gateway,
                        work_dir,
                        role,
                        ports[role],
                        {"ELASTOS_DEFAULT_CUSTODY_POOL_ADDRESS": meta["pool_address"]} if role == "buyer" else None,
                    )
                    for role in reopen_roles
                }
                for role, fut in futs.items():
                    procs[role], tickets[role] = fut.result()

            browser = BrowserClient(headed=args.headed)
            browser.call(
                "register",
                role="buyer",
                base=f"http://localhost:{ports['buyer']}",
                credentials=sync_role_credentials(work_dir, "buyer", buyer_creds),
            )
            buyer_addr = browser.call("walletInfo", role="buyer")["address"]
            assert buyer_addr.lower() == meta["wallets"]["buyer"].lower(), (
                f"Reopened buyer wallet mismatch: expected {meta['wallets']['buyer']}, got {buyer_addr}"
            )

            rc5_meta = meta["rc5_video"]
            rc4_meta = meta["rc4_video"]
            retention = chain_tool(
                "verify-retention",
                tx_url,
                buyer_addr,
                "--rc5-ledger", rc5_meta["ledger"],
                "--rc5-token-id", rc5_meta["token_id"],
                "--rc5-operative", rc5_meta["operative"],
                "--rc4-ledger", rc4_meta["ledger"],
                "--rc4-token-id", rc4_meta["token_id"],
                "--rc4-operative", rc4_meta["operative"],
            )
            assert retention["retained_both_before_resale"] is True, retention

            rc5_play, rc4_play, rc5_bytes, rc5_rel, rc4_parts, rc4_bytes = measure_playback_with_telemetry(
                work_dir,
                browser,
                rc5_meta["mint_id"],
                rc4_meta["mint_id"],
                rc5_meta["title"],
                rc4_meta["title"],
            )

            refreshed = browser.call("exportWebAuthn", roles=["buyer"])
            saved_creds["buyer"] = refreshed["buyer"]
            write_private_json(creds_path, saved_creds)

            proof["buyer_wallet"] = buyer_addr
            proof["same_wallet"] = True
            proof["rc5_video"] = {
                "mint_id": rc5_meta["mint_id"],
                "listing_uri": rc5_meta["listing_uri"],
                "playback": rc5_play,
                "custody_media_bytes_served": rc5_bytes,
                "custody_pool_releases": rc5_rel,
            }
            proof["rc4_video"] = {
                "mint_id": rc4_meta["mint_id"],
                "listing_uri": rc4_meta["listing_uri"],
                "playback": rc4_play,
                "custody_media_parts_served": rc4_parts,
                "custody_media_bytes_served": rc4_bytes,
            }
            proof["retention"] = retention
            proof["passed"] = True
            text = write_shareable_proof(proof_path, proof, work_dir)
            print(text, end="", flush=True)

            if args.keep_alive:
                wait_keep_alive(
                    private_dir,
                    tx_url,
                    ev_urls,
                    meta["channel"],
                    meta["pool_address"],
                    ports,
                    rc5_meta["listing_uri"],
                    rc4_meta["listing_uri"],
                )
    finally:
        with contextlib.suppress(Exception):
            write_shareable_proof(proof_path, proof, work_dir)
        if browser is not None:
            browser.close()
        for proc in procs.values():
            stop_group(proc)
        stop_group(relay_proc)


def fresh_main(args: argparse.Namespace) -> None:
    if args.upgrade_buyer_template is not None:
        raise SystemExit("--upgrade-buyer-template is only supported together with --reopen-buyer.")
    if args.rc5_template is None or args.rc4_template is None:
        raise SystemExit("Fresh run requires both --rc5-template and --rc4-template.")

    rc5_tmpl = args.rc5_template.resolve()
    rc4_tmpl = args.rc4_template.resolve()
    assert (rc5_tmpl / "bin/elastos").is_file(), f"Missing RC5 elastos binary in {rc5_tmpl}"
    assert (rc4_tmpl / "bin/elastos").is_file(), f"Missing RC4 elastos binary in {rc4_tmpl}"
    assert (rc5_tmpl / "bin/kubo").is_file(), f"Missing kubo binary in {rc5_tmpl}"

    created_tmp = args.work_dir is None
    if created_tmp:
        work_dir = Path(tempfile.mkdtemp(prefix="rc5-v3-compat-"))
    else:
        work_dir = args.work_dir.resolve()
        if work_dir.exists() and not work_dir.is_dir():
            raise SystemExit(f"Refusing --work-dir because it is not a directory: {work_dir}")
        if work_dir.exists() and any(work_dir.iterdir()):
            raise SystemExit(
                "Refusing nonempty --work-dir to preserve existing retained Homes. "
                "Pass a new empty directory for a fresh run, or use --reopen-buyer --work-dir <dir> to reopen the retained Buyer."
            )
        work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    os.umask(0o077)
    private_dir = work_dir / "private"
    private_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(private_dir, 0o700)
    creds_path = private_dir / "webauthn-credentials.json"
    state_path = private_dir / "anvil-state.hex"
    meta_path = private_dir / "session-meta.json"
    proof_path = work_dir / "compat-proof.json"

    sample_video = ensure_sample_video(args.video_file, work_dir)
    procs: dict[str, subprocess.Popen] = {}
    ports: dict[str, int] = {r: free_port() for r in ALL_ROLES}
    dids: dict[str, str] = {}
    tickets: dict[str, str] = {}
    relay_proc: subprocess.Popen | None = None
    browser: BrowserClient | None = None
    proof: dict = {"schema": "elastos.rc5-v3-compat-proof/v1", "passed": False}

    try:
        with fork_proxy.start_base_fork(args.upstream_rpc, work_dir=work_dir) as (tx_url, ev_urls, fork_info):
            channel = chain_tool("create-channel", tx_url)
            proof["fork"] = sanitize_fork_info(fork_info)
            proof["channel"] = channel["channel"]

            relay_proc, relay_peer = start_kubo_relay(work_dir, rc5_tmpl / "bin/kubo")

            for role in ALL_ROLES:
                src = rc4_tmpl if role == "rc4-creator" else rc5_tmpl
                d = data_dir(work_dir, role)
                copy_tree(src, d)
                write_role_config(d, relay_peer, isolated=True)
                configure_role_chain(work_dir, role, tx_url, ev_urls, channel["channel"])
                ident = run_elastos(work_dir, role, ["identity", "show"])
                m = re.search(r"did:key:[A-Za-z0-9]+", ident)
                assert m, f"DID missing for {role}"
                dids[role] = m.group(0)

            # Bootstrap a local disposable collaboration network so People discovery and
            # signed custody messaging work cleanly across all six isolated Homes.
            owner = "custody-a"
            boot_proc, _ = start_gateway(work_dir, owner, ports[owner])
            stop_group(boot_proc)
            collab_dir = private_dir / "collaboration"
            collab_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(collab_dir, 0o700)
            auth_key = collab_dir / "authority.key"
            collab_cfg = collab_dir / "config.json"
            run_elastos(work_dir, owner, ["collaboration-config", "create-authority-key", "--key", str(auth_key)])
            os.chmod(auth_key, 0o600)
            run_elastos(
                work_dir,
                owner,
                [
                    "collaboration-config",
                    "generate-initial",
                    "--authority-key",
                    str(auth_key),
                    "--network-id",
                    "rc5-v3-compat",
                    "--conversation-id",
                    "rc5-v3-compat",
                    "--bootstrap-peer",
                    str(home_dir(work_dir, owner) / "bootstrap.json"),
                    "--output",
                    str(collab_cfg),
                ],
            )
            os.chmod(collab_cfg, 0o600)
            for role in ALL_ROLES:
                d = data_dir(work_dir, role)
                marker = d / "collaboration-isolated-v1"
                assert marker.read_bytes() == b"isolated\n", f"Missing isolated marker on {role}"
                marker.unlink()
                shutil.copyfile(collab_cfg, d / "collaboration-network-v1.json")

            for role in CUSTODY_ROLES:
                run_elastos(
                    work_dir,
                    role,
                    ["custody", "host", "init", "--wci-operated", "--max-storage-bytes", "1073741824", "--json"],
                )

            for role in ("creator", "rc4-creator", "custody-a"):
                media_root = data_dir(work_dir, role) / "tools/media-tools"
                media_bin = media_root / "bin"
                if media_bin.is_dir():
                    subprocess.run(["chmod", "-R", "go-rwx", str(media_root)], check=False)
                    run_elastos(
                        work_dir,
                        role,
                        ["setup", "--with", "media-provider", "--prerequisites-only", "--media-tools-dir", str(media_bin)],
                    )

            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
                futs = {role: ex.submit(start_gateway, work_dir, role, ports[role]) for role in ALL_ROLES}
                for role, fut in futs.items():
                    procs[role], tickets[role] = fut.result()

            peer_roles(work_dir, ALL_ROLES, dids, tickets)

            # Restart all six Homes after peering so Carrier direct links and gossip start cleanly.
            for role in list(procs):
                stop_group(procs.pop(role))
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
                futs = {role: ex.submit(start_gateway, work_dir, role, ports[role]) for role in ALL_ROLES}
                for role, fut in futs.items():
                    procs[role], tickets[role] = fut.result()

            browser = BrowserClient(headed=args.headed)
            for role in ALL_ROLES:
                browser.call("register", role=role, base=f"http://localhost:{ports[role]}")

            pool_res = browser.call("formCustodyPool")
            pool_address = pool_res["pool_address"]

            deadline = time.monotonic() + 45.0
            while time.monotonic() < deadline:
                ready = 0
                for role in CUSTODY_ROLES[1:]:
                    p = data_dir(work_dir, role) / "protected-content/custody-served-pools.json"
                    entries = json.loads(p.read_bytes()).get("entries", {}) if p.is_file() else {}
                    if any(v.get("descriptor") and v.get("root_path") and v.get("served_pool") for v in entries.values()):
                        ready += 1
                if ready == 2:
                    break
                time.sleep(0.5)
            else:
                raise RuntimeError("Pool descriptor did not replicate to custody-b and custody-c")

            # Persist virtual WebAuthn credentials before restarting creator, rc4-creator, and buyer
            # with ELASTOS_DEFAULT_CUSTODY_POOL_ADDRESS configured.
            saved_creds = browser.call("exportWebAuthn")
            write_private_json(creds_path, saved_creds)

            for role in ("creator", "rc4-creator", "buyer"):
                browser.call("closeSession", role=role)
                stop_group(procs.pop(role))
                procs[role], tickets[role] = start_gateway(
                    work_dir,
                    role,
                    ports[role],
                    extra_env={"ELASTOS_DEFAULT_CUSTODY_POOL_ADDRESS": pool_address},
                )
                for peer_role in ALL_ROLES:
                    if peer_role == role:
                        continue
                    run_elastos(work_dir, peer_role, ["node", "peer", "add", "--did", dids[role], "--ticket", tickets[role], "--label", f"compat-{role}", "--provides", "ipfs", "--json"])
                browser.call(
                    "register",
                    role=role,
                    base=f"http://localhost:{ports[role]}",
                    credentials=sync_role_credentials(work_dir, role, saved_creds.get(role)),
                )

            saved_creds = browser.call("exportWebAuthn")
            write_private_json(creds_path, saved_creds)

            # Fund disposable wallets on the Base fork.
            wallets = {}
            for role in ("creator", "rc4-creator", "buyer"):
                addr = browser.call("walletInfo", role=role)["address"]
                wallets[role] = addr
                chain_tool("fund-wallet", tx_url, addr, "--eth", "15", "--usdc", "500")
            proof["wallets"] = wallets

            # 1) Publish RC5 LocalProviderV1 video (USDC, buy_and_resell).
            rc5_pub = browser.call(
                "creatorPublish",
                role="creator",
                file=str(sample_video),
                title=RC5_TITLE,
                accessMethod="buy_and_resell",
                currency="USDC",
                price="5",
                copies=3,
                disablePreview=True,
                channel=channel["channel"],
            )
            rc5_mint = rc5_pub["mint_id"]
            rc5_rec = json.loads((data_dir(work_dir, "creator") / f"protected-content/runtime-listings/{rc5_mint}.json").read_text())
            rc5_pkg = rc5_rec["package"]
            rc5_link = rc5_pub.get("listing_uri") or rc5_rec["origin"]["listing_uri"]

            # 2) Publish RC4 PoolServedV2 video (ETH, buy_once).
            rc4_pub = browser.call(
                "creatorPublish",
                role="rc4-creator",
                file=str(sample_video),
                title=RC4_TITLE,
                accessMethod="buy_once",
                currency="ETH",
                price="0.001",
                copies=2,
                disablePreview=True,
                channel=channel["channel"],
            )
            rc4_mint = rc4_pub["mint_id"]
            rc4_rec = json.loads((data_dir(work_dir, "rc4-creator") / f"protected-content/runtime-listings/{rc4_mint}.json").read_text())
            rc4_pkg = rc4_rec["package"]
            rc4_link = rc4_pub.get("listing_uri") or rc4_rec["origin"]["listing_uri"]

            # 3) Single RC5 buyer purchases BOTH videos before any resale.
            rc5_buy = browser.call("buyListing", role="buyer", mint=rc5_mint, link=rc5_link, title=RC5_TITLE)
            rc4_buy = browser.call("buyListing", role="buyer", mint=rc4_mint, link=rc4_link, title=RC4_TITLE)

            # 4) Verify initial playback + delivery path telemetry for both videos.
            rc5_play, rc4_play, rc5_media_bytes, rc5_releases, rc4_media_parts, rc4_media_bytes = measure_playback_with_telemetry(
                work_dir, browser, rc5_mint, rc4_mint, RC5_TITLE, RC4_TITLE
            )

            # 5) Verify on-chain retention of BOTH videos on the single buyer before any resale.
            retention = chain_tool(
                "verify-retention",
                tx_url,
                wallets["buyer"],
                "--rc5-ledger", rc5_pkg["ledger"],
                "--rc5-token-id", rc5_pkg["token_id"],
                "--rc5-operative", rc5_pkg["operative"],
                "--rc4-ledger", rc4_pkg["ledger"],
                "--rc4-token-id", rc4_pkg["token_id"],
                "--rc4-operative", rc4_pkg["operative"],
            )
            assert retention["retained_both_before_resale"] is True, retention

            # 6) Save local-only reopen state (0o600) and prove Buyer restart reopen using saved passkey.
            saved_creds = browser.call("exportWebAuthn")
            write_private_json(creds_path, saved_creds)
            state_hex = fork_proxy.rpc_call(tx_url, "anvil_dumpState", [], timeout=60)
            write_private_text(state_path, state_hex)
            session_meta = {
                "schema": "elastos.rc5-v3-compat-session/v1",
                "channel": channel["channel"],
                "pool_address": pool_address,
                "dids": dids,
                "wallets": wallets,
                "rc5_video": {
                    "mint_id": rc5_mint,
                    "listing_uri": rc5_link,
                    "ledger": rc5_pkg["ledger"],
                    "token_id": rc5_pkg["token_id"],
                    "operative": rc5_pkg["operative"],
                    "title": RC5_TITLE,
                },
                "rc4_video": {
                    "mint_id": rc4_mint,
                    "listing_uri": rc4_link,
                    "ledger": rc4_pkg["ledger"],
                    "token_id": rc4_pkg["token_id"],
                    "operative": rc4_pkg["operative"],
                    "title": RC4_TITLE,
                },
            }
            write_private_json(meta_path, session_meta)

            browser.call("closeSession", role="buyer")
            stop_group(procs.pop("buyer"))
            ports["buyer"] = free_port()
            procs["buyer"], tickets["buyer"] = start_gateway(
                work_dir,
                "buyer",
                ports["buyer"],
                extra_env={"ELASTOS_DEFAULT_CUSTODY_POOL_ADDRESS": pool_address},
            )
            for custody_role in CUSTODY_ROLES:
                run_elastos(work_dir, custody_role, ["node", "peer", "add", "--did", dids["buyer"], "--ticket", tickets["buyer"], "--label", "compat-buyer", "--provides", "ipfs", "--json"])
                run_elastos(work_dir, "buyer", ["node", "peer", "add", "--did", dids[custody_role], "--ticket", tickets[custody_role], "--label", f"compat-{custody_role}", "--provides", "ipfs", "--json"])

            browser.call(
                "register",
                role="buyer",
                base=f"http://localhost:{ports['buyer']}",
                credentials=sync_role_credentials(work_dir, "buyer", saved_creds.get("buyer")),
            )
            reopened_wallet = browser.call("walletInfo", role="buyer")["address"]
            assert reopened_wallet.lower() == wallets["buyer"].lower(), (
                f"Buyer wallet changed after restart: expected {wallets['buyer']}, got {reopened_wallet}"
            )
            rc5_reopen_play, rc4_reopen_play, rc5_r_bytes, rc5_r_rel, rc4_r_parts, rc4_r_bytes = measure_playback_with_telemetry(
                work_dir, browser, rc5_mint, rc4_mint, RC5_TITLE, RC4_TITLE
            )

            # Refresh saved WebAuthn credentials with incremented signCount for future --reopen-buyer runs.
            refreshed = browser.call("exportWebAuthn", roles=["buyer"])
            saved_creds["buyer"] = refreshed["buyer"]
            write_private_json(creds_path, saved_creds)

            proof["rc5_video"] = {
                "mint_id": rc5_mint,
                "listing_uri": rc5_link,
                "buy": rc5_buy,
                "playback": rc5_play,
                "custody_media_bytes_served": rc5_media_bytes,
                "custody_pool_releases": rc5_releases,
            }
            proof["rc4_video"] = {
                "mint_id": rc4_mint,
                "listing_uri": rc4_link,
                "buy": rc4_buy,
                "playback": rc4_play,
                "custody_media_parts_served": rc4_media_parts,
                "custody_media_bytes_served": rc4_media_bytes,
            }
            proof["retention"] = retention
            proof["restart_reopen_verified"] = {
                "same_wallet": True,
                "rc5_playback": rc5_reopen_play,
                "rc5_custody_media_bytes_served": rc5_r_bytes,
                "rc5_custody_pool_releases": rc5_r_rel,
                "rc4_playback": rc4_reopen_play,
                "rc4_custody_media_parts_served": rc4_r_parts,
                "rc4_custody_media_bytes_served": rc4_r_bytes,
            }
            proof["passed"] = True
            text = write_shareable_proof(proof_path, proof, work_dir)
            print(text, end="", flush=True)

            if args.keep_alive:
                wait_keep_alive(private_dir, tx_url, ev_urls, channel["channel"], pool_address, ports, rc5_link, rc4_link)
    finally:
        with contextlib.suppress(Exception):
            write_shareable_proof(proof_path, proof, work_dir)
        if browser is not None:
            browser.close()
        for proc in procs.values():
            stop_group(proc)
        stop_group(relay_proc)
        if created_tmp and not args.keep_alive:
            shutil.rmtree(work_dir, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Isolated Base fork RC5 + RC4 single-buyer compatibility proof")
    parser.add_argument("--rc5-template", type=Path, default=None, help="Staged RC5 Home data dir template (required for fresh run)")
    parser.add_argument("--rc4-template", type=Path, default=None, help="Staged signed 2.1.0-rc.4 Home data dir template (required for fresh run)")
    parser.add_argument("--work-dir", type=Path, default=None, help="Empty work dir for fresh run, or existing work dir with --reopen-buyer")
    parser.add_argument("--reopen-buyer", action="store_true", help="Reopen the exact same authenticated Buyer from an existing --work-dir")
    parser.add_argument("--upgrade-buyer-template", type=Path, default=None, help="Optional template to overlay onto Buyer Home when used with --reopen-buyer")
    parser.add_argument("--video-file", type=Path, default=None, help="Optional MP4 sample; synthesized with ffmpeg if omitted")
    parser.add_argument("--upstream-rpc", default=None, help="Upstream Base RPC URL(s) for read-only fork proxy")
    parser.add_argument("--headed", action="store_true", help="Open Chromium visibly instead of headless")
    parser.add_argument("--keep-alive", action="store_true", help="Keep fork, pool, and Homes running after proof")
    args = parser.parse_args()

    if args.reopen_buyer:
        reopen_buyer_main(args)
    else:
        fresh_main(args)


if __name__ == "__main__":
    main()
