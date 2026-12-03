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
  node scripts/marketplace-product-behavior-smoke.mjs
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

# Runs independent self-tests at the same time: every job waits for source-gate,
# and serially these take 6-8 minutes. Each log prints whole, in list order,
# after all have finished; any failure fails the section. Bash 3 compatible.
run_together() {
  local logs status=0 i=0 pids=() command
  logs="$(mktemp -d)"
  for command in "$@"; do
    bash -c "$command" > "$logs/$i.log" 2>&1 &
    pids+=("$!")
    i=$((i + 1))
  done
  i=0
  for command in "$@"; do
    if wait "${pids[$i]}"; then echo "== PASS: $command"; else echo "== FAIL: $command"; status=1; fi
    cat "$logs/$i.log"
    i=$((i + 1))
  done
  rm -rf "$logs"
  return "$status"
}

release() {
  node scripts/run-node-tests.mjs scripts/ci-model-package.test.mjs scripts/ci-installed-home-failure.test.mjs scripts/ci-installed-two-home.test.mjs
  run_together \
  "python3 scripts/ci-release-policy-test.py" \
  "python3 scripts/ci-installed-two-home-test.py" \
  "python3 scripts/ci-download-cache-test.py" \
  "python3 scripts/components-release-integrity-check.py --self-test" \
  "python3 scripts/publish-platform-artifacts-test.py" \
  "python3 scripts/release-platform-input-test.py" \
  "python3 scripts/prepare-release-platform-test.py" \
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
