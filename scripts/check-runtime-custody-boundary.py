#!/usr/bin/env python3
"""Enforce Runtime custody, canonical execution-policy, and public-IPFS consent boundaries."""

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
FORBIDDEN_POLICY_DOWNGRADE = re.compile(r"\bsign_pool_mint_share_with_policy\b")
FORBIDDEN_DIRECT_PUBLIC_CAT = re.compile(r"\bPublicIpfsOp::Cat\b")


def scan(root: Path) -> list[str]:
    """Return violation strings ordered by relative path and line number."""
    matches: list[tuple[str, int, str]] = []
    for path in iter_rust_prod_files(root, ("elastos/crates/elastos-server/src",)):
        rel = path.relative_to(root).as_posix()
        for pl in non_test_lines(path):
            code = pl.no_comments_or_strings
            if FORBIDDEN.search(code):
                matches.append((rel, pl.lineno, pl.raw.strip()))
            if FORBIDDEN_POLICY_DOWNGRADE.search(code):
                matches.append((
                    rel,
                    pl.lineno,
                    f"forbidden execution-policy fallback (use LocalProviderV1): {pl.raw.strip()}",
                ))
            if (
                FORBIDDEN_DIRECT_PUBLIC_CAT.search(code)
                and rel != "elastos/crates/elastos-server/src/public_ipfs_store.rs"
            ):
                matches.append((
                    rel,
                    pl.lineno,
                    f"direct PublicIpfsOp::Cat outside consent gate: {pl.raw.strip()}",
                ))
    for doc_rel, phrase in (
        ("PRINCIPLES.md", "retirement condition"),
        ("AGENTS.md", "Architectural Compliance And Merge Criteria"),
    ):
        doc_path = root / doc_rel
        if doc_path.is_file() and phrase not in doc_path.read_text(encoding="utf-8"):
            matches.append((doc_rel, 1, f"missing enforceable architectural rule: {phrase}"))
    matches.sort(key=lambda item: (item[0], item[1]))
    return [f"{rel}:{lineno}: {raw}" for rel, lineno, raw in matches]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root to scan")
    args = parser.parse_args(argv)
    violations = scan(args.root.resolve())
    if violations:
        print(
            "Runtime architectural boundary violation:",
            file=sys.stderr,
        )
        print("\n".join(violations), file=sys.stderr)
        return 1
    print(
        "Runtime custody boundary: PASS (no secret loads, policy downgrades, or ungated public IPFS reads)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
