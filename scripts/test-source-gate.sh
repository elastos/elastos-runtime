#!/usr/bin/env bash
# The fast source checks: CI source-gate and the local pre-push gate both run
# this file, so a failure shows locally before it shows in CI.
#   test-source-gate.sh           runs every section
#   test-source-gate.sh SECTION   runs one section (CI names one per step):
#                                 product-data, prepush, product-ui, release
set -euo pipefail
cd "$(dirname "$0")/.."

product_data() {
  python3 scripts/capsule-authority-stable-check.py
  bash scripts/vendor-ui-tokens.sh --check
  python3 scripts/check-carrier-vendor.py
  python3 scripts/check-carrier-vendor-test.py
  python3 scripts/check-runtime-custody-boundary.py
  python3 scripts/check-runtime-custody-boundary-test.py
  python3 scripts/check-rust-file-size-ratchet.py
  python3 scripts/check-rust-file-size-ratchet-test.py
  python3 scripts/check-store-undo-safety.py
  python3 scripts/check-store-undo-safety-test.py
  python3 scripts/check-shell-pipe-readers.py
  python3 scripts/check-shell-pipe-readers-test.py
  node scripts/check-product-data.mjs
  node scripts/check-elastos-bus-wit.mjs
  node scripts/check-capsule-templates.mjs
  node scripts/carrier-dependency-generation-check.mjs
  node scripts/run-node-tests.mjs scripts/carrier-dependency-generation-check.test.mjs
}

prepush() {
  python3 scripts/ci-local-prepush-test.py
  node scripts/run-node-tests.mjs scripts/capsule-script-browser-ci.test.mjs
}

product_ui() {
  node --version
  node scripts/check-system-esp-projections.mjs
  node scripts/run-node-tests.mjs capsules/system/browser/*.test.mjs
  node scripts/marketplace-product-behavior-smoke.mjs
  node scripts/inbox-marketplace-property-tests.mjs
  bash scripts/browser-source-home-config-smoke.sh
  node scripts/check-chat-ui-artifacts.mjs check
  node scripts/home-shell-regression-smoke.mjs
  node scripts/home-shell-bridge-smoke.mjs
  node scripts/home-shell-recovery-smoke.mjs
  node scripts/home-agent-shell-smoke.mjs
  node scripts/people-discovery-smoke.mjs
  node scripts/run-node-tests.mjs scripts/walletconnect-capsule.test.mjs
  node scripts/home-clipboard-source-gate.mjs
  node scripts/run-node-tests.mjs scripts/home-clipboard-source-gate.test.mjs
  node scripts/public-copy-entropy-check.mjs
  node scripts/run-node-tests.mjs scripts/lib/community-recovery-copy.test.mjs
  node scripts/library-product-behavior-smoke.mjs
}

run_parallel_release() {
  local jobs=4
  if [ -n "${ELASTOS_SOURCE_GATE_JOBS+x}" ]; then
    jobs="$ELASTOS_SOURCE_GATE_JOBS"
  fi
  if ! [[ "$jobs" =~ ^[1-9][0-9]*$ ]] || [ "${#jobs}" -gt 2 ] || [ "$jobs" -gt 64 ]; then
    echo "invalid ELASTOS_SOURCE_GATE_JOBS=$jobs" >&2
    exit 2
  fi
  exec python3 - "$jobs" "$@" <<'PY'
import os
import shlex
import signal
import subprocess
import sys
import tempfile
import time

jobs = int(sys.argv[1])
cmds = sys.argv[2:]
interrupted_sig = None


def handle_signal(signum, _frame):
    global interrupted_sig
    if interrupted_sig is None:
        interrupted_sig = signum


for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
    signal.signal(sig, handle_signal)


def group_alive(pgid):
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def terminate_groups(active_map):
    if not active_map:
        return
    entries = list(active_map.values())
    for proc, _, _ in entries:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if all(proc.poll() is not None and not group_alive(proc.pid) for proc, _, _ in entries):
            break
        time.sleep(0.05)
    for proc, out_fp, err_fp in entries:
        if proc.poll() is None or group_alive(proc.pid):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
            kill_deadline = time.monotonic() + 1.0
            while group_alive(proc.pid) and time.monotonic() < kill_deadline:
                time.sleep(0.05)
        for fp in (out_fp, err_fp):
            try:
                fp.close()
            except OSError:
                pass
    active_map.clear()


with tempfile.TemporaryDirectory(prefix="source-gate-release-") as log_dir:
    active = {}
    logs = {}
    results = {}
    next_print = 0
    next_launch = 0
    failed_jobs = []

    def emit_job_logs(idx):
        out_path, err_path = logs[idx]
        with open(out_path, "r", encoding="utf-8", errors="replace") as fh:
            out_text = fh.read()
        if out_text:
            sys.stdout.write(out_text)
            if not out_text.endswith("\n"):
                sys.stdout.write("\n")
            sys.stdout.flush()
        with open(err_path, "r", encoding="utf-8", errors="replace") as fh:
            err_text = fh.read()
        if err_text:
            sys.stderr.write(err_text)
            if not err_text.endswith("\n"):
                sys.stderr.write("\n")
            sys.stderr.flush()

    def flush_ready():
        global next_print
        while (
            next_print in results
            and results[next_print] == 0
            and not failed_jobs
            and interrupted_sig is None
        ):
            emit_job_logs(next_print)
            next_print += 1

    try:
        while interrupted_sig is None and (
            (not failed_jobs and next_launch < len(cmds)) or active
        ):
            while (
                interrupted_sig is None
                and not failed_jobs
                and next_launch < len(cmds)
                and len(active) < jobs
            ):
                idx = next_launch
                next_launch += 1
                out_path = os.path.join(log_dir, f"job-{idx}.out")
                err_path = os.path.join(log_dir, f"job-{idx}.err")
                logs[idx] = (out_path, err_path)
                out_fp = open(out_path, "w", encoding="utf-8")
                err_fp = open(err_path, "w", encoding="utf-8")
                try:
                    proc = subprocess.Popen(
                        shlex.split(cmds[idx]),
                        stdout=out_fp,
                        stderr=err_fp,
                        start_new_session=True,
                    )
                except BaseException:
                    out_fp.close()
                    err_fp.close()
                    raise
                active[idx] = (proc, out_fp, err_fp)
                if interrupted_sig is not None:
                    break

            if interrupted_sig is not None:
                break

            finished_any = False
            for idx in list(active):
                proc, out_fp, err_fp = active[idx]
                rc = proc.poll()
                if rc is None:
                    continue
                finished_any = True
                active.pop(idx)
                # Drain any surviving descendant inside this job's process group before continuing.
                if group_alive(proc.pid):
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                out_fp.close()
                err_fp.close()
                results[idx] = rc
                if rc != 0:
                    failed_jobs.append((idx, rc))
                else:
                    flush_ready()

            if interrupted_sig is None and not finished_any and (
                active or (not failed_jobs and next_launch < len(cmds))
            ):
                time.sleep(0.05)
    finally:
        terminate_groups(active)

    if interrupted_sig is not None:
        sys.exit(128 + interrupted_sig)
    if failed_jobs:
        while next_print < next_launch:
            if next_print in results:
                emit_job_logs(next_print)
            next_print += 1
        failed_jobs.sort()
        for idx, rc in failed_jobs:
            sys.stderr.write(f"=== source-gate release FAILED (exit {rc}): {cmds[idx]} ===\n")
        sys.stderr.flush()
        first_rc = failed_jobs[0][1]
        sys.exit(first_rc if first_rc > 0 else 1)
    flush_ready()
PY
}

release() {
  run_parallel_release \
    "python3 scripts/release-platform-input-test.py" \
    "python3 scripts/ci-release-policy-test.py" \
    "python3 scripts/publish-platform-artifacts-test.py" \
    "python3 scripts/prepare-release-platform-test.py" \
    "node scripts/run-node-tests.mjs scripts/ci-model-package.test.mjs scripts/ci-installed-home-failure.test.mjs scripts/ci-installed-two-home.test.mjs" \
    "python3 scripts/ci-installed-two-home-test.py" \
    "python3 scripts/ci-download-cache-test.py" \
    "python3 scripts/components-release-integrity-check.py --self-test" \
    "python3 scripts/browser-vm-linux-network.test.py" \
    "python3 scripts/browser-root-helper.test.py" \
    "python3 scripts/owned-removal-test.py" \
    "python3 scripts/setup-source-home-native-browser-test.py" \
    "bash scripts/setup-source-home-browser-artifacts-smoke.sh" \
    "python3 scripts/media-tools-build-test.py" \
    "python3 scripts/verify-linux-arm64-package-test.py" \
    "python3 scripts/verify-linux-engine-test.py" \
    "python3 scripts/update-hop-compare-test.py" \
    "python3 .github/scripts/release-mac-capacity-test.py"
}

case "${1:-all}" in
  product-data) product_data ;;
  prepush) prepush ;;
  product-ui) product_ui ;;
  release) release ;;
  all) product_data; prepush; product_ui; release ;;
  *) echo "usage: $0 [product-data|prepush|product-ui|release]" >&2; exit 2 ;;
esac
