#!/usr/bin/env bash
# The fast source checks: CI source-gate and the local pre-push gate both run
# this file, so a failure shows locally before it shows in CI.
#   test-source-gate.sh           runs every section
#   test-source-gate.sh SECTION   reruns one section:
#                                 product-data, prepush, product-ui, release
set -euo pipefail
cd "$(dirname "$0")/.."

# The macOS launchers select the same developer tools for each of thousands
# of fixture commands. Resolve them once, preserving custom Git and Python.
if [[ "$OSTYPE" == darwin* && "$(command -v git)" == /usr/bin/git && "$(command -v python3)" == /usr/bin/python3 ]] &&
   git_bin=$(/usr/bin/xcrun --find git) && python_bin=$(/usr/bin/xcrun --find python3) &&
   [[ "$git_bin" == /*/git && "$git_bin" != *:* && "${git_bin%/*}/python3" == "$python_bin" && -x "$git_bin" && -x "$python_bin" ]]; then
  # Keep every tool ahead of /usr/bin in its original position.
  search_path=":$PATH:"
  search_path=${search_path/:\/usr\/bin:/:${git_bin%/*}:\/usr\/bin:}
  search_path=${search_path#:}
  export PATH="${search_path%:}"
fi

# Share one worker limit across all sections. Keep UI proofs in their original order.
checks=()

product_data() {
  checks+=(
    "python3 scripts/capsule-authority-stable-check.py"
    "bash scripts/vendor-ui-tokens.sh --check"
    "python3 scripts/check-carrier-vendor.py"
    "python3 scripts/check-carrier-vendor-test.py"
    "python3 scripts/check-runtime-custody-boundary.py"
    "python3 scripts/check-runtime-custody-boundary-test.py"
    "python3 scripts/check-rust-file-size-ratchet.py"
    "python3 scripts/check-rust-file-size-ratchet-test.py"
    "python3 scripts/check-store-undo-safety.py"
    "python3 scripts/check-store-undo-safety-test.py"
    "python3 scripts/check-shell-pipe-readers.py"
    "python3 scripts/check-shell-pipe-readers-test.py"
    "node scripts/check-product-data.mjs"
    "node scripts/check-elastos-bus-wit.mjs"
    "node scripts/check-capsule-templates.mjs"
    "node scripts/carrier-dependency-generation-check.mjs"
    "node scripts/run-node-tests.mjs scripts/carrier-dependency-generation-check.test.mjs"
  )
}

# Only suites whose cases each create their own repository and environment.
# Keep module/class fixtures and suites with custom discovery in one process.
isolated_cases() {
  local script=$1 cases name
  cases=$(python3 - "$script" <<'PYCASES'
import importlib
from pathlib import Path
import sys
import unittest

path = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(path.parent))
module = importlib.import_module(path.stem)
if any(hasattr(module, hook) for hook in ("load_tests", "setUpModule", "tearDownModule")):
    sys.exit(f"{path.name} requires a single process")
suite = unittest.defaultTestLoader.loadTestsFromModule(module)
for group in suite:
    for case in group:
        cls = type(case)
        if any(hook in base.__dict__ for base in cls.__mro__ if base is not unittest.TestCase
               for hook in ("setUpClass", "tearDownClass")):
            sys.exit(f"{cls.__name__} requires a single process")
        name = case.id().removeprefix(module.__name__ + ".")
        if name.count(".") != 1 or not all(part.isidentifier() for part in name.split(".")):
            sys.exit(f"Cannot select {case.id()} individually")
        print(name)
PYCASES
  )
  if [[ -z "$cases" ]]; then
    echo "No cases discovered in $script" >&2
    exit 1
  fi
  while IFS= read -r name; do
    checks+=("python3 $script $name")
  done <<< "$cases"
}

prepush() {
  isolated_cases scripts/ci-local-prepush-test.py
  checks+=("node scripts/run-node-tests.mjs scripts/capsule-script-browser-ci.test.mjs")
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

run_parallel() {
  local jobs
  if [ -n "${ELASTOS_SOURCE_GATE_JOBS+x}" ]; then
    jobs="$ELASTOS_SOURCE_GATE_JOBS"
  else
    jobs=$(python3 -c 'import os; print(min(6, max(4, os.cpu_count() or 4)))')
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
print(f"Running {len(cmds)} source checks with up to {jobs} workers", file=sys.stderr, flush=True)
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


with tempfile.TemporaryDirectory(prefix="source-gate-") as log_dir:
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
            sys.stderr.write(f"=== source-gate FAILED (exit {rc}): {cmds[idx]} ===\n")
        if next_launch < len(cmds):
            sys.stderr.write(f"Stopped before starting {len(cmds) - next_launch} remaining checks.\n")
        sys.stderr.flush()
        first_rc = failed_jobs[0][1]
        sys.exit(first_rc if first_rc > 0 else 1)
    flush_ready()
PY
}

release() {
  checks+=(
    "python3 scripts/release-platform-input-test.py"
    "python3 scripts/ci-release-policy-test.py"
    "python3 scripts/publish-platform-artifacts-test.py"
    "python3 scripts/update-hop-compare-test.py"
  )
  isolated_cases scripts/setup-source-home-native-browser-test.py
  isolated_cases scripts/prepare-release-platform-test.py
  checks+=(
    "node scripts/run-node-tests.mjs scripts/ci-model-package.test.mjs scripts/ci-installed-home-failure.test.mjs scripts/ci-installed-two-home.test.mjs"
    "python3 scripts/ci-installed-two-home-test.py"
    "python3 scripts/ci-download-cache-test.py"
    "python3 scripts/components-release-integrity-check.py --self-test"
    "python3 scripts/browser-vm-linux-network.test.py"
    "python3 scripts/browser-root-helper.test.py"
    "python3 scripts/owned-removal-test.py"
    "bash scripts/setup-source-home-browser-artifacts-smoke.sh"
    "python3 scripts/media-tools-build-test.py"
    "python3 scripts/verify-linux-arm64-package-test.py"
    "python3 scripts/verify-linux-engine-test.py"
    "python3 .github/scripts/release-mac-capacity-test.py"
  )
}

case "${1:-all}" in
  product-data) product_data ;;
  prepush) prepush ;;
  product-ui) product_ui; exit 0 ;;
  release) release ;;
  all)
    # Start the long installer suite early. Short cases fill the free slots.
    checks+=("bash scripts/test-source-gate.sh product-ui")
    release
    product_data
    prepush
    ;;
  *) echo "usage: $0 [product-data|prepush|product-ui|release]" >&2; exit 2 ;;
esac
run_parallel "${checks[@]}"
