#!/usr/bin/env python3
"""Block elastos-server production code from loading custody provider secrets directly."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR / "lib"))

from rust_source_scan import iter_rust_prod_files, non_test_lines  # noqa: E402

FORBIDDEN = re.compile(
    r"\b(?:custody_provider::load_state_from_root|load_state_from_root|node_custody_secret)\b"
)


def scan(root: Path) -> list[str]:
    """Return violation strings ordered by relative path and line number."""
    matches: list[tuple[str, int, str]] = []
    for path in iter_rust_prod_files(root, ("elastos/crates/elastos-server/src",)):
        rel = path.relative_to(root).as_posix()
        for pl in non_test_lines(path):
            if FORBIDDEN.search(pl.no_comments_or_strings):
                matches.append((rel, pl.lineno, pl.raw.strip()))
    matches.sort(key=lambda item: (item[0], item[1]))
    return [f"{rel}:{lineno}: {raw}" for rel, lineno, raw in matches]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root to scan")
    args = parser.parse_args(argv)
    violations = scan(args.root.resolve())
    if violations:
        print(
            "Custody secret isolation violation: elastos-server production code must keep "
            "node_custody_secret and load_state_from_root confined to custody-provider:",
            file=sys.stderr,
        )
        print("\n".join(violations), file=sys.stderr)
        return 1
    print("Runtime custody boundary: PASS (no custody secret access in elastos-server production code)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
