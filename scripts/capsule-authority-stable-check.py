#!/usr/bin/env python3
"""Keep shipped authority declarations readable by the previous Stable updater."""
import json
from pathlib import Path
import subprocess

# Stable 2.0.1 (bde18c7ba), elastos-common/src/manifest.rs:1011-1016.
# An action word may be declared one Stable release after the validator accepts it.
STABLE_VERSION = "2.0.1"
STABLE_ACTIONS = frozenset(("read", "write", "execute", "delete", "message", "admin"))


def main():
    paths = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "**/capsule.json", "capsule.json"]
    ).decode().split("\0")
    failures = []
    count = 0
    for name in filter(None, paths):
        manifest = json.loads(Path(name).read_text())
        count += 1
        for capability in (manifest.get("authority") or {}).get("capabilities", []):
            for action in capability.get("actions", []):
                if action not in STABLE_ACTIONS:
                    failures.append(f"{name}: authority action {action!r} is unsupported by Stable {STABLE_VERSION}")
    if not count:
        raise SystemExit("No capsule manifests found")
    if failures:
        raise SystemExit("\n".join(failures))
    print(f"PASS: {count} capsule manifests use authority actions accepted by Stable {STABLE_VERSION}")


if __name__ == "__main__":
    main()
