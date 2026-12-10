#!/usr/bin/env python3
"""Prevent god-file growth in production Rust files and cap new files at 1500 lines."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR / "lib"))

from rust_source_scan import iter_rust_prod_files, non_test_lines  # noqa: E402

NEW_FILE_MAX_PROD_LINES = 1500

# Baseline production line ceilings (excluding #[cfg(test)] / #[cfg(all(..., test))] items)
# captured at origin/develop (a5a115a1d). Monoliths >=4000 lines have zero headroom;
# 1501..3999 files allow +40 lines max for minor fixes before requiring a module split.
RATCHET_MAX_PROD_LINES: dict[str, int] = {
    'capsules/browser-engine-adapter/src/main.rs': 2634,
    'capsules/chain-provider/src/main.rs': 6176,
    'capsules/chat-room-ui/src/lib.rs': 8027,
    'capsules/home-cli/src/line_views.rs': 1565,
    'capsules/ipfs-provider/src/main.rs': 3177,
    'capsules/model-provider/src/adapters.rs': 3667,
    'capsules/model-provider/src/journal.rs': 2568,
    'capsules/model-provider/src/state.rs': 1809,
    'capsules/protected-content-decrypt-provider/src/lib.rs': 1647,
    'capsules/protected-content-protect-provider/src/lib.rs': 1964,
    'capsules/webspace-provider/src/main.rs': 4068,
    'elastos/crates/elastos-protected-content-contracts/src/pool.rs': 3079,
    'elastos/crates/elastos-protected-content-contracts/src/runtime_release_operation.rs': 1605,
    'elastos/crates/elastos-protected-content-custody/src/node_store.rs': 1856,
    'elastos/crates/elastos-protected-content-provider-contracts/src/decrypt.rs': 2815,
    'elastos/crates/elastos-protected-content-provider-contracts/src/media.rs': 3961,
    'elastos/crates/elastos-protected-content-provider-contracts/src/protect.rs': 1764,
    'elastos/crates/elastos-protected-content-runtime/src/mint_journal.rs': 6026,
    'elastos/crates/elastos-runtime/src/provider/bridge.rs': 2061,
    'elastos/crates/elastos-runtime/src/provider/registry.rs': 3005,
    'elastos/crates/elastos-server/src/api/auth_gateway.rs': 5953,
    'elastos/crates/elastos-server/src/api/capsule_inventory/preparation.rs': 4267,
    'elastos/crates/elastos-server/src/api/gateway.rs': 2038,
    'elastos/crates/elastos-server/src/api/gateway_browser.rs': 4718,
    'elastos/crates/elastos-server/src/api/gateway_browser_remote.rs': 2090,
    'elastos/crates/elastos-server/src/api/gateway_browser_sessions.rs': 3792,
    'elastos/crates/elastos-server/src/api/gateway_browser_stream.rs': 1745,
    'elastos/crates/elastos-server/src/api/gateway_home_runtime.rs': 1995,
    'elastos/crates/elastos-server/src/api/gateway_home_system.rs': 7902,
    'elastos/crates/elastos-server/src/api/gateway_home_terminal.rs': 1996,
    'elastos/crates/elastos-server/src/api/gateway_marketplace_buy.rs': 1565,
    'elastos/crates/elastos-server/src/api/gateway_marketplace_listing.rs': 1961,
    'elastos/crates/elastos-server/src/api/gateway_model_service.rs': 1821,
    'elastos/crates/elastos-server/src/api/gateway_provider_proxy/creator_publish.rs': 3862,
    'elastos/crates/elastos-server/src/api/gateway_provider_proxy/custody_buy.rs': 1797,
    'elastos/crates/elastos-server/src/api/gateway_public_web_viewer.rs': 1892,
    'elastos/crates/elastos-server/src/api/gateway_public_web_viewer_backend.rs': 1585,
    'elastos/crates/elastos-server/src/api/gateway_room.rs': 2597,
    'elastos/crates/elastos-server/src/api/gateway_transaction_effects.rs': 3198,
    'elastos/crates/elastos-server/src/api/model_provider_config.rs': 1808,
    'elastos/crates/elastos-server/src/api/model_provider_egress.rs': 1939,
    'elastos/crates/elastos-server/src/auth.rs': 9278,
    'elastos/crates/elastos-server/src/carrier.rs': 10364,
    'elastos/crates/elastos-server/src/chat_cmd.rs': 1855,
    'elastos/crates/elastos-server/src/collaboration_contact_store.rs': 4310,
    'elastos/crates/elastos-server/src/collaboration_core.rs': 3393,
    'elastos/crates/elastos-server/src/collaboration_direct_messages.rs': 1927,
    'elastos/crates/elastos-server/src/collaboration_discovery_runtime.rs': 4530,
    'elastos/crates/elastos-server/src/content.rs': 9819,
    'elastos/crates/elastos-server/src/custody_consent.rs': 3688,
    'elastos/crates/elastos-server/src/custody_pool_setup.rs': 3214,
    'elastos/crates/elastos-server/src/documents.rs': 1544,
    'elastos/crates/elastos-server/src/home_cmd.rs': 3449,
    'elastos/crates/elastos-server/src/install_transaction.rs': 1976,
    'elastos/crates/elastos-server/src/library.rs': 10024,
    'elastos/crates/elastos-server/src/main.rs': 2459,
    'elastos/crates/elastos-server/src/operator_control.rs': 2433,
    'elastos/crates/elastos-server/src/protected_content_config.rs': 1882,
    'elastos/crates/elastos-server/src/protected_content_pool_open.rs': 1643,
    'elastos/crates/elastos-server/src/protected_content_runtime.rs': 2541,
    'elastos/crates/elastos-server/src/protected_content_runtime/creator.rs': 5802,
    'elastos/crates/elastos-server/src/protected_content_runtime/custody.rs': 2756,
    'elastos/crates/elastos-server/src/protected_content_runtime/listing.rs': 3659,
    'elastos/crates/elastos-server/src/protected_content_runtime/viewer.rs': 5435,
    'elastos/crates/elastos-server/src/publish.rs': 1919,
    'elastos/crates/elastos-server/src/resource_bridge.rs': 1548,
    'elastos/crates/elastos-server/src/room_service.rs': 5747,
    'elastos/crates/elastos-server/src/runtime_control.rs': 1568,
    'elastos/crates/elastos-server/src/server_infra.rs': 2306,
    'elastos/crates/elastos-server/src/setup.rs': 5146,
    'elastos/crates/elastos-server/src/supervisor.rs': 1716,
    'elastos/crates/elastos-server/src/update.rs': 2347,
    'elastos/crates/elastos-server/src/update_controller.rs': 2808,
    'elastos/crates/elastos-vz/src/bin/browser-vz-engine-supervisor.rs': 5437,
    'elastos/crates/elastos-wallet-contract/src/lib.rs': 1651,
}


def scan(root: Path, ceilings: dict[str, int] | None = None) -> list[str]:
    """Return sorted violation strings for Rust files exceeding size ceilings."""
    limits = RATCHET_MAX_PROD_LINES if ceilings is None else ceilings
    violations: list[str] = []
    for path in iter_rust_prod_files(root, ("elastos/crates", "capsules")):
        rel = path.relative_to(root).as_posix()
        prod_lines = len(non_test_lines(path))
        cap = limits.get(rel, NEW_FILE_MAX_PROD_LINES)
        if prod_lines > cap:
            kind = "ratchet ceiling" if rel in limits else "new-file cap"
            violations.append(f"{rel}: {prod_lines} prod lines exceeds {kind} {cap}")
    return sorted(violations)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root to scan")
    args = parser.parse_args(argv)
    violations = scan(args.root.resolve())
    if violations:
        print(
            "Rust file-size ratchet failed (split large logic into focused modules):",
            file=sys.stderr,
        )
        print("\n".join(violations), file=sys.stderr)
        return 1
    print("Rust file-size ratchet: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
