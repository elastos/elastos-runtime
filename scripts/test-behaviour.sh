#!/usr/bin/env bash
# The one behaviour suite: CI test-behaviour, `just test-behaviour` and the
# local pre-push gate all run this file.
#   test-behaviour.sh inputs  installs the pinned Browser and wallet test inputs (network)
#   test-behaviour.sh         runs the suite offline; the spec reporter ends
#                             with the failing tests by name
# The completion supervisor prints "Node test guard:" messages for missing
# results, early exits and timeouts, with the file and first unfinished test.
# Its closing PASS means exit 0: every file completed and every test reported.
# Its closing FAIL means exit 1: a test failed or completion was incomplete.
# Plain smokes finish naturally; use process.exitCode instead of process.exit.
# Each file also has a fixed 20-minute upper limit, unaffected by output.
# Slowest measured file: release-publish.test.mjs, 577.5s of sequential tests.
# The full Mac run's 628.1s bounds its elapsed time; 1200s gives >=91% headroom.
# Both platforms use this cap; short --timeout fixture budgets scale it down.
set -euo pipefail
cd "$(dirname "$0")/.."

inputs="${BEHAVIOUR_INPUTS:-${RUNNER_TEMP:-${HOME}/.cache/elastos-runtime}/behaviour}"
browser="${inputs}/browser" core="${inputs}/core" walletconnect="${inputs}/walletconnect"
installed() { # prefix package version
  [ "$(node -p "try { require('$1/node_modules/$2/package.json').version } catch { '' }")" = "$3" ]
}

if [ "${1:-}" = inputs ]; then
  installed "$browser" playwright 1.60.0 ||
    npm install --prefix "$browser" --no-save --package-lock=false playwright@1.60.0
  if ! installed "$core" playwright-core 1.59.1 || ! installed "$core" node 24.21.0; then
    npm install --prefix "$core" --no-save --package-lock=false playwright-core@1.59.1 node@24.21.0
  fi
  # The scripted wallet uses the same locked graph as the shipped adapter.
  if ! installed "$walletconnect" @walletconnect/sign-client 2.23.9 ||
      ! cmp -s scripts/walletconnect/package-lock.json "$walletconnect/package-lock.json"; then
    mkdir -p "$walletconnect"
    cp scripts/walletconnect/package.json scripts/walletconnect/package-lock.json "$walletconnect/"
    npm ci --prefix "$walletconnect" --ignore-scripts --no-audit --no-fund
  fi
  # Tests use both SDK pins; keep both browser builds in the shared cache.
  # The 1.60 pin installs the headless shell. Default headless launches use it.
  # The core pin installs full Chromium. Product smokes click through that binary.
  # The same install keeps the matching headless shell. Launches that do not
  # name an executable use that shell.
  export PLAYWRIGHT_SKIP_BROWSER_GC=1
  playwright="${browser}/node_modules/.bin/playwright"
  if [[ "${2:-}" == --ubuntu-24.04 ]]; then
    # Playwright 1.60 Chromium and tools for Noble. The shared installer
    # refreshes only Ubuntu indexes. Verify the list against the SDK offline.
    packages=(
      xvfb fonts-noto-color-emoji fonts-unifont libfontconfig1 libfreetype6
      xfonts-cyrillic xfonts-scalable fonts-liberation fonts-ipafont-gothic
      fonts-wqy-zenhei fonts-tlwg-loma-otf fonts-freefont-ttf
      libasound2t64 libatk-bridge2.0-0t64 libatk1.0-0t64 libatspi2.0-0t64
      libcairo2 libcups2t64 libdbus-1-3 libdrm2 libgbm1 libglib2.0-0t64
      libnspr4 libnss3 libpango-1.0-0 libx11-6 libxcb1 libxcomposite1
      libxdamage1 libxext6 libxfixes3 libxkbcommon0 libxrandr2
    )
    CI_APT_PACKAGES="${packages[*]}" bash scripts/ci-apt-prerequisites.sh
    "$playwright" install-deps chromium --dry-run
    "$playwright" install chromium --only-shell
  else
    "$playwright" install chromium --only-shell ${CI:+--with-deps}
  fi
  # The 1.59.1 installer stalls extracting Chromium under Node 26.
  "${core}/node_modules/node/bin/node" "${core}/node_modules/playwright-core/cli.js" install chromium
  exit 0
fi

shard=""
list_only=0
lanes_only=0
case "${ELASTOS_TEST_BAIL:-}" in
  ""|0) bail="" ;;
  *) bail=1 ;;
esac
explicit_files=()
while [ $# -gt 0 ]; do
  case "$1" in
    --shard=*) shard="${1#--shard=}" ;;
    --list) list_only=1 ;;
    --lanes) lanes_only=1 ;;
    --bail) bail=1 ;;
    --)
      shift
      while [ $# -gt 0 ]; do
        explicit_files+=("$1")
        shift
      done
      break
      ;;
    -*)
      echo "usage: $0 [inputs | [--list] [--lanes] [--bail] [--shard=K/N] [-- FILE...]]" >&2
      exit 2
      ;;
    *)
      explicit_files+=("$1")
      ;;
  esac
  shift
done

if [ "$lanes_only" = 1 ] && [ -n "$shard" ]; then
  echo "cannot combine --lanes with --shard" >&2
  exit 2
fi
if [ "$lanes_only" = 1 ] && [ "$list_only" = 1 ]; then
  echo "cannot combine --lanes with --list" >&2
  exit 2
fi
if [ "${#explicit_files[@]}" -gt 0 ]; then
  if [ -n "$shard" ] || [ "$lanes_only" = 1 ]; then
    echo "cannot combine explicit test files with --shard or --lanes" >&2
    exit 2
  fi
  for file in "${explicit_files[@]}"; do
    if [[ "$file" = /* ]] || [[ "$file" =~ (^|/)\.\.(/|$) ]] || [ ! -f "$file" ]; then
      echo "invalid behaviour test file: $file" >&2
      exit 2
    fi
  done
fi

all_files=(
  elastos/esp/projections.test.mjs
  scripts/*.test.mjs
  scripts/build/*.test.mjs
  scripts/lib/*.test.mjs
  capsules/*/browser/*.test.mjs
  capsules/*/browser/src/*.test.mjs
  scripts/home-fixture-contracts-smoke.mjs
  scripts/home-owner-enrollment-smoke.mjs
  scripts/documents-save-conflict-smoke.mjs
  scripts/gba-save-conflict-smoke.mjs
  scripts/assistant-shell-smoke.mjs
  scripts/model-preparation-failure-smoke.mjs
  scripts/model-management-browser-smoke.mjs
  scripts/assistant-message-copy-browser-smoke.mjs
  scripts/assistant-reply-layout-browser-smoke.mjs
  scripts/assistant-follow-input-browser-smoke.mjs
  scripts/home-update-reload-browser-smoke.mjs
  scripts/browser-text-select-smoke.mjs
  scripts/wallet-product-layout-smoke.mjs
  scripts/wallet-connectors-uiux-layout-smoke.mjs
  scripts/wallet-inbox-account-consent-smoke.mjs
  scripts/wallet-connector-transaction-smoke.mjs
)

selected_files=()
if [ "${#explicit_files[@]}" -gt 0 ]; then
  selected_files=("${explicit_files[@]}")
elif [ -n "$shard" ]; then
  if [[ ! "$shard" =~ ^[1-9][0-9]*/[1-9][0-9]*$ ]]; then
    echo "invalid --shard specification: $shard (expected K/N with 1 <= K <= N)" >&2
    exit 2
  fi
  shard_index="${shard%/*}"
  shard_total="${shard#*/}"
  if [ "$shard_index" -lt 1 ] || [ "$shard_index" -gt "$shard_total" ]; then
    echo "invalid --shard range: $shard (expected 1 <= K <= N)" >&2
    exit 2
  fi
  # Round-robin every test file evenly across all N shards; each shard still runs
  # browser/smoke tests serially in its own browser lane alongside pure-node tests.
  rest_idx=0
  for file in "${all_files[@]}"; do
    target_shard=$(( (rest_idx % shard_total) + 1 ))
    [ "$shard_index" -eq "$target_shard" ] && selected_files+=("$file")
    rest_idx=$((rest_idx + 1))
  done
  if [ "${#selected_files[@]}" -eq 0 ]; then
    echo "shard $shard selected zero test files" >&2
    exit 1
  fi
else
  selected_files=("${all_files[@]}")
fi

if [ "$list_only" = 1 ]; then
  printf '%s\n' "${selected_files[@]}"
  exit 0
fi

RUNNER_SCRIPT="scripts/run-node-tests.mjs "

run_behaviour_lanes() {
  local mode="$1"
  local bail_flag="$2"
  shift 2
  exec env ELASTOS_TEST_RUNNER_CMD="node ${RUNNER_SCRIPT}" python3 - "$mode" "$bail_flag" "$@" <<'PY'
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time

mode = sys.argv[1]
bail = sys.argv[2] == "1"
files = sys.argv[3:]
runner_cmd = shlex.split(os.environ.get("ELASTOS_TEST_RUNNER_CMD", "")) or ["node"]
bail_args = ["--bail"] if bail else []
follow_path = "scripts/assistant-follow-input-browser-smoke.mjs"
follow = next((path for path in files if os.path.normpath(path) == follow_path), None)
if mode == "serial" and follow is None:
    os.execvp(runner_cmd[0], [*runner_cmd, *bail_args, *files])

# Browser/smoke marker tokens: any matching test stays strictly serialized in
# the single browser lane so two WebKit/Chromium instances never contend.
BROWSER_TOKENS = (
    "playwright",
    "chromium",
    "webkit",
    "firefox",
    "launchBrowser",
    "withBrowserLaunchRecovery",
    "BROWSER_OPERATOR_PLAYWRIGHT_CORE",
    "ELASTOS_BROWSER_LAUNCH_LEDGER",
    "browser-fixture",
    "wallet-connection-browser-fixture",
    "browser-operator-client",
    "product-smoke-browser",
    "createBrowserLaunchRun",
)
BROWSER_RE = re.compile("|".join(re.escape(token) for token in BROWSER_TOKENS))
JS_REL_IMPORT_RE = re.compile(
    r"""(?:from\s*|import\s*\(\s*|require\s*\(\s*)["'](\.[^"']+\.m?js)["']"""
)
JS_REPO_IMPORT_RE = re.compile(r"""["']((?:scripts|capsules)/[^"']+\.m?js)["']""")
ROOT_REAL = os.path.realpath(".")
CLOSURE_CACHE = {}


def js_closure(entry_path):
    start = os.path.realpath(entry_path)
    if start in CLOSURE_CACHE:
        return CLOSURE_CACHE[start]
    seen = set()
    stack = [start]
    out = []
    while stack:
        current = stack.pop()
        if current in seen or not os.path.isfile(current):
            continue
        seen.add(current)
        out.append(current)
        with open(current, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        parent = os.path.dirname(current)
        for rel in JS_REL_IMPORT_RE.findall(text):
            cand = os.path.realpath(os.path.join(parent, rel))
            if cand.startswith(ROOT_REAL + os.sep) and os.path.isfile(cand) and cand not in seen:
                stack.append(cand)
        for repo_rel in JS_REPO_IMPORT_RE.findall(text):
            cand = os.path.realpath(os.path.join(ROOT_REAL, repo_rel))
            if cand.startswith(ROOT_REAL + os.sep) and os.path.isfile(cand) and cand not in seen:
                stack.append(cand)
    CLOSURE_CACHE[start] = out
    return out


def is_browser_entry(entry_path):
    for member in js_closure(entry_path):
        if member.endswith("-smoke.mjs"):
            return True
        with open(member, "r", encoding="utf-8", errors="replace") as fh:
            if BROWSER_RE.search(fh.read()):
                return True
    return False


if mode == "serial":
    lanes = {"serial": files}
else:
    lanes = {"browser": [], "release-publish": [], "node": []}
    for path in files:
        if path == "scripts/release-publish.test.mjs":
            lanes["release-publish"].append(path)
        elif path.endswith("-smoke.mjs") or is_browser_entry(path):
            lanes["browser"].append(path)
        else:
            lanes["node"].append(path)

if mode == "print":
    print(json.dumps(lanes))
    sys.exit(0)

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


ordered_lanes = [name for name, paths in lanes.items() if paths]
with tempfile.TemporaryDirectory(prefix="behaviour-lanes-") as work_dir:
    outer_ledger = os.environ.get("ELASTOS_BROWSER_LAUNCH_LEDGER")
    if outer_ledger:
        ledger_path = outer_ledger
    else:
        ledger_path = os.path.join(work_dir, "relaunches")
        fd = os.open(ledger_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.close(fd)
    child_env = os.environ.copy()
    child_env["ELASTOS_BROWSER_LAUNCH_LEDGER"] = ledger_path

    active = {}
    logs = {}
    failed_lanes = []
    remaining = {}

    def start_batch(name, paths, options=()):
        out_path = os.path.join(work_dir, f"{name}.out")
        err_path = os.path.join(work_dir, f"{name}.err")
        logs[name] = (out_path, err_path)
        out_fp = open(out_path, "w", encoding="utf-8")
        err_fp = open(err_path, "w", encoding="utf-8")
        cmd = [*runner_cmd, *options, *bail_args, *paths]
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=out_fp,
                stderr=err_fp,
                env=child_env,
                start_new_session=True,
            )
        except BaseException:
            out_fp.close()
            err_fp.close()
            raise
        active[name] = (proc, out_fp, err_fp)

    try:
        counts = ", ".join(f"{name}={len(lanes[name])}" for name in ordered_lanes)
        sys.stdout.write(f"[behaviour-lanes] starting {counts}\n")
        sys.stdout.flush()
        for name in ordered_lanes:
            if interrupted_sig is not None:
                break
            if follow in lanes[name]:
                # Both input modes need 90 seconds each plus setup and cleanup.
                # Keep the longer test timeout within the serialized browser lane.
                remaining[name] = [p for p in lanes[name] if os.path.normpath(p) != follow_path]
                start_batch(name, [follow], ["--timeout=240000"])
            else:
                start_batch(name, lanes[name])

        while interrupted_sig is None and active:
            if bail and failed_lanes:
                break
            finished_any = False
            for name in list(active):
                proc, out_fp, err_fp = active[name]
                rc = proc.poll()
                if rc is None:
                    continue
                finished_any = True
                active.pop(name)
                if group_alive(proc.pid):
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                out_fp.close()
                err_fp.close()
                out_path, err_path = logs[name]
                sys.stdout.write(f"=== behaviour lane: {name} (exit {rc}) ===\n")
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
                if rc != 0:
                    failed_lanes.append((name, rc))
                # Non-bail runs finish this lane even if the smoke timed out.
                if remaining.get(name) and interrupted_sig is None and not (bail and failed_lanes):
                    start_batch(name, remaining.pop(name))
            if not finished_any and active and not (bail and failed_lanes):
                time.sleep(0.05)
    finally:
        terminate_groups(active)

    if interrupted_sig is not None:
        sys.exit(128 + interrupted_sig)

    budget_ok = True
    if not outer_ledger:
        with open(ledger_path, "r", encoding="utf-8", errors="replace") as fh:
            events = [line for line in fh.read().splitlines() if line.strip()]
        relaunches = len(events)
        budget_ok = relaunches <= 3
        sys.stdout.write(
            f"Browser launch summary: {relaunches} relaunch(es); limit 3; {'PASS' if budget_ok else 'FAIL'}\n"
        )
        sys.stdout.flush()

    if failed_lanes or not budget_ok:
        rc = failed_lanes[0][1] if failed_lanes else 1
        sys.exit(rc if rc > 0 else 1)
PY
}

if [ "$lanes_only" = 1 ]; then
  run_behaviour_lanes print 0 "${selected_files[@]}"
  exit 0
fi

if ! installed "$browser" playwright 1.60.0 || ! installed "$core" playwright-core 1.59.1; then
  echo "Browser test inputs are missing: run \`just test-behaviour-inputs\` first." >&2
  exit 1
fi
export NODE_PATH="${browser}/node_modules"
export BROWSER_OPERATOR_PLAYWRIGHT_CORE="${core}/node_modules/playwright-core"

if [ "${#explicit_files[@]}" -gt 0 ] || [ "${ELASTOS_BEHAVIOUR_LANES:-3}" = "1" ]; then
  run_behaviour_lanes serial "${bail:-0}" "${selected_files[@]}"
fi

run_behaviour_lanes run "${bail:-0}" "${selected_files[@]}"
