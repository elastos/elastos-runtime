#!/usr/bin/env python3
"""Run the gateway last-copy acceptance test on a new, disposable fixture fork."""

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
TEST = "buy_offer_losing_last_copy_retries_after_restock"


def revision():
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()

    if git("status", "--porcelain"):
        raise RuntimeError("Use a clean checkout for the candidate.")
    return {"commit": git("rev-parse", "HEAD"), "tree": git("rev-parse", "HEAD^{tree}")}


def build(command, target):
    """Use the executable Cargo reports, including when its cache is warm."""
    result = subprocess.run(
        ["cargo", *command, "--locked", "--message-format=json-render-diagnostics"],
        cwd=ROOT / "elastos", text=True, stdout=subprocess.PIPE, check=True,
    )
    paths = set()
    for line in result.stdout.splitlines():
        record = json.loads(line)
        if (record.get("reason") == "compiler-artifact"
                and record["target"]["name"] == target and record.get("executable")):
            paths.add(Path(record["executable"]).resolve())
    if len(paths) != 1:
        raise RuntimeError(f"Could not identify the {target} executable.")
    return paths.pop()


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def require_local(url):
    parts = urlsplit(url)
    if (parts.scheme != "http" or parts.username or parts.password or not parts.port
            or not ipaddress.ip_address(parts.hostname).is_loopback):
        raise ValueError("Expected a loopback fixture RPC.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture-dir", type=Path, required=True,
                        help="directory containing fork_fixture.py and channel_preflight.py")
    parser.add_argument("--runtime", type=Path, required=True,
                        help="existing Runtime executable used to generate the fixture configuration")
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    fixture_dir = args.fixture_dir.resolve(strict=True)
    source = revision()
    chain = build(["build", "--manifest-path", str(ROOT / "capsules/chain-provider/Cargo.toml")],
                  "chain-provider")
    test = build(["test", "-p", "elastos-server", "--lib", "--no-run"], "elastos_server")
    if revision() != source:
        raise RuntimeError("Candidate changed during compilation.")

    fingerprints = {"chain_provider_sha256": digest(chain), "gateway_test_sha256": digest(test),
                    "config_generator_sha256": digest(runtime)}
    print(json.dumps({**source, **fingerprints}), flush=True)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(fixture_dir))
    with tempfile.TemporaryDirectory(prefix="market-stock-fork-") as tmp:
        os.environ["ELASTOS_WCI690_SCRATCH"] = tmp
        from fork_fixture import fork
        from channel_preflight import create

        with fork() as (tx, evidence, upstream, proc):
            if len(set(evidence)) != 2:
                raise RuntimeError("The fixture requires two evidence sources.")
            for url in [tx, *evidence]:
                require_local(url)
            channel = create(tx)["channel"]
            if not re.fullmatch(r"0x[0-9A-Fa-f]{40}", channel):
                raise ValueError("The fixture returned an invalid channel.")
            data = Path(tmp) / "config"
            data.mkdir(mode=0o700)
            subprocess.run([
                str(runtime), "protected-content-config", "generate-chain-config",
                "--data-dir", str(data), "--id", "base-mainnet", "--display-name", "Isolated Base fork",
                "--rpc-url", tx, "--evidence-rpc-url", evidence[0], "--evidence-rpc-url", evidence[1],
                "--mint-ledger", channel, "--mint-pay-token", "0x" + "0" * 40,
                "--mint-asset-created-emitter", "0x5a694a6d988354dca491fe0f6db7a6ef46b656c2",
            ], check=True, stdout=subprocess.DEVNULL)
            result = subprocess.run([str(test), TEST, "--ignored", "--test-threads=1"], cwd=ROOT / "elastos",
                                    env={**os.environ, "ELASTOS_TEST_CHAIN_PROVIDER": str(chain),
                                         "ELASTOS_TEST_CHAIN_PROVIDER_SHA256": fingerprints["chain_provider_sha256"],
                                         "ELASTOS_TEST_FORK_CONFIG": str(data / "protected-content/chain-provider.json")},
                                    text=True, stdout=subprocess.PIPE, timeout=480)
            print(result.stdout, end="", flush=True)
            result.check_returncode()
            if "test result: ok. 1 passed; 0 failed;" not in result.stdout:
                raise RuntimeError("Expected exactly one passing fork test.")
            if upstream.denied:
                raise RuntimeError("The read-only fork proxy rejected an upstream request.")
        if proc.poll() is None:
            raise RuntimeError("The fixture left its Anvil process running.")


if __name__ == "__main__":
    main()
