#!/usr/bin/env python3
"""Loopback-only Base fork with read-only upstream and evidence RPC proxies."""
from __future__ import annotations

import argparse
import collections
import contextlib
import http.server
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request

HOST = "127.0.0.1"
CHAIN_ID = 8453
FORK_BLOCK = 58457319
FORK_BLOCK_HASH = "0x7f5980fd318776505365ed73f9981eb0dc3572484f53ed1b2409310ad408bb5a"
DEFAULT_UPSTREAM_RPC = "https://mainnet.base.org"
PUBLIC_CONTRACTS = {
    "entrypoint": "0xE1365ed47353De2F8A6a69E271e36650A9EE368F",
    "storage": "0x0C1EeA2A3361B80AC0e42179335dB536A951760b",
    "authority_gateway": "0x09dbe796f40eceffeaccf243c3d758c4c1d8d87d",
    "asset_created_emitter": "0x5a694a6d988354dca491fe0f6db7a6ef46b656c2",
    "usdc": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
}
READ_ONLY_METHODS = frozenset(
    {
        "eth_chainId",
        "net_version",
        "eth_getAccountInfo",
        "eth_blockNumber",
        "eth_getBlockByHash",
        "eth_getBlockByNumber",
        "eth_getCode",
        "eth_getProof",
        "eth_getBalance",
        "eth_getTransactionCount",
        "eth_getStorageAt",
        "eth_getLogs",
        "eth_call",
        "eth_getTransactionByHash",
        "eth_getTransactionByBlockHashAndIndex",
        "eth_getTransactionByBlockNumberAndIndex",
        "eth_getTransactionReceipt",
        "eth_feeHistory",
        "eth_gasPrice",
        "eth_maxPriorityFeePerGas",
    }
)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((HOST, 0))
        return int(sock.getsockname()[1])


def rpc_post(url: str, payload: object, timeout: float = 15.0) -> object:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "content-type": "application/json",
            "User-Agent": "elastos-rc5-v3-compat-fork",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def rpc_call(url: str, method: str, params: list | tuple = (), timeout: float = 15.0):
    res = rpc_post(
        url,
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)},
        timeout=timeout,
    )
    if isinstance(res, dict) and res.get("error"):
        raise RuntimeError(f"{method}: {str(res['error'].get('message', 'RPC error'))[:240]}")
    return res["result"]


class _ReadOnlyProxyHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args) -> None:
        return

    def do_POST(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 4 * 1024 * 1024:
                raise ValueError("invalid RPC request size")
            raw = json.loads(self.rfile.read(length))
            calls = raw if isinstance(raw, list) else [raw]
            if not calls or not all(isinstance(c, dict) for c in calls):
                raise ValueError("empty or invalid RPC request")
            denied = [c.get("method") for c in calls if c.get("method") not in READ_ONLY_METHODS]
            if denied:
                self.server.denied.update(denied)
                body: object = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32601, "message": "read-only proxy"},
                }
            else:
                self.server.calls.update(c["method"] for c in calls)
                body = None
                for target in self.server.targets:
                    try:
                        body = rpc_post(target, raw, timeout=15.0)
                        errors = [
                            c.get("error")
                            for c in (body if isinstance(body, list) else [body])
                            if isinstance(c, dict) and c.get("error")
                        ]
                        if errors and target != self.server.targets[-1]:
                            continue
                        break
                    except OSError:
                        if target == self.server.targets[-1]:
                            raise
            encoded = json.dumps(body).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
        except (BrokenPipeError, ConnectionResetError):
            return
        except (OSError, ValueError, KeyError, TypeError):
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                self.send_error(502)


class _QueuedThreadingHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64


def _start_proxy(targets: list[str]) -> tuple[http.server.ThreadingHTTPServer, str]:
    server = _QueuedThreadingHTTPServer((HOST, 0), _ReadOnlyProxyHandler)
    server.targets = targets
    server.calls = collections.Counter()
    server.denied = collections.Counter()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{HOST}:{server.server_address[1]}"


def find_anvil() -> str:
    candidate = os.environ.get("ANVIL_BIN") or shutil.which("anvil")
    if not candidate:
        raise FileNotFoundError("anvil not found; install Foundry or set ANVIL_BIN")
    return candidate


@contextlib.contextmanager
def start_base_fork(upstream_rpc: str | None = None, work_dir: Path | None = None):
    """Yield `(tx_rpc_url, [evidence_url_1, evidence_url_2], info_dict)`."""
    targets = [
        u.strip()
        for u in (upstream_rpc or os.environ.get("UPSTREAM_RPC_URL") or DEFAULT_UPSTREAM_RPC).split(",")
        if u.strip()
    ]
    if not targets:
        raise ValueError("at least one upstream RPC URL is required")

    upstream_proxy, upstream_url = _start_proxy(targets)
    port = free_port()
    tx_url = f"http://{HOST}:{port}"
    anvil_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    if work_dir is not None:
        anvil_home = work_dir / "anvil-home"
        anvil_home.mkdir(parents=True, exist_ok=True, mode=0o700)
        anvil_env["HOME"] = str(anvil_home)

    anvil_proc = subprocess.Popen(
        [
            find_anvil(),
            "--host",
            HOST,
            "--port",
            str(port),
            "--accounts",
            "0",
            "--fork-url",
            upstream_url,
            "--fork-block-number",
            str(FORK_BLOCK),
            "--chain-id",
            str(CHAIN_ID),
            "--block-time",
            "2",
            "--mixed-mining",
            "--slots-in-an-epoch",
            "1",
            "--no-storage-caching",
            "--no-request-size-limit",
            "--silent",
        ],
        env=anvil_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    ev1 = ev2 = None
    try:
        deadline = time.monotonic() + 60.0
        while time.monotonic() < deadline:
            if anvil_proc.poll() is not None:
                err = anvil_proc.stderr.read().decode("utf-8", errors="replace")[:400]
                raise RuntimeError(f"anvil exited early ({anvil_proc.returncode}): {err}")
            try:
                chain_hex = rpc_call(tx_url, "eth_chainId", timeout=2.0)
                if int(chain_hex, 16) == CHAIN_ID:
                    break
            except Exception:
                time.sleep(0.25)
        else:
            raise RuntimeError("anvil Base fork did not become ready in 60s")

        block = rpc_call(tx_url, "eth_getBlockByNumber", [hex(FORK_BLOCK), False], timeout=20.0)
        if not block or block.get("hash", "").lower() != FORK_BLOCK_HASH:
            raise RuntimeError(
                f"fork block hash mismatch at {FORK_BLOCK}: got {(block or {}).get('hash')}"
            )
        head = rpc_call(tx_url, "eth_getBlockByNumber", ["latest", False], timeout=20.0)
        now = int(time.time())
        if int(head["timestamp"], 16) < now:
            rpc_call(tx_url, "evm_setNextBlockTimestamp", [hex(now)], timeout=20.0)
            rpc_call(tx_url, "evm_mine", [], timeout=20.0)
        for _ in range(16):
            finalized = rpc_call(tx_url, "eth_getBlockByNumber", ["finalized", False], timeout=20.0)
            if abs(int(finalized["timestamp"], 16) - int(time.time())) <= 12:
                break
            time.sleep(0.5)

        ev1, ev1_url = _start_proxy([tx_url])
        ev2, ev2_url = _start_proxy([tx_url])
        info = {
            "chain_id": CHAIN_ID,
            "fork_block": FORK_BLOCK,
            "fork_block_hash": FORK_BLOCK_HASH,
            "tx_rpc_url": tx_url,
            "evidence_rpc_urls": [ev1_url, ev2_url],
            "contracts": PUBLIC_CONTRACTS,
            "upstream_write_methods_blocked": True,
        }
        yield tx_url, [ev1_url, ev2_url], info
    finally:
        for srv in (ev1, ev2, upstream_proxy):
            if srv is not None:
                with contextlib.suppress(Exception):
                    srv.shutdown()
                    srv.server_close()
        if anvil_proc.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(anvil_proc.pid, signal.SIGTERM)
            try:
                anvil_proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(anvil_proc.pid, signal.SIGKILL)
                anvil_proc.wait(timeout=5)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run an isolated read-only-upstream Base Anvil fork")
    parser.add_argument("--upstream-rpc", default=None, help="Comma-separated upstream Base RPC URL(s)")
    parser.add_argument("--state-file", default=None, help="Optional JSON path to write active loopback RPC URLs")
    args = parser.parse_args()

    stopping = False

    def _handle(_sig, _frame) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, _handle)
    signal.signal(signal.SIGTERM, _handle)

    with start_base_fork(args.upstream_rpc) as (_tx, _ev, info):
        if args.state_file:
            Path(args.state_file).write_text(json.dumps(info, indent=2) + "\n")
        print(json.dumps(info), flush=True)
        while not stopping:
            time.sleep(0.5)


if __name__ == "__main__":
    main()
