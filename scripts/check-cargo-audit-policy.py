#!/usr/bin/env python3
"""Enforce exact crate/version pins and re-review dates for elastos/.cargo/audit.toml."""
import argparse
from dataclasses import dataclass
from datetime import date, datetime, timezone
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POLICY = ROOT / "elastos/.cargo/audit.toml"
ADVISORY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
CRATE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")
VERSION_RE = re.compile(r"^[0-9][A-Za-z0-9.+-]*$")
DEADLINE_RE = re.compile(r"\bre-review by\s+(\S+)", re.IGNORECASE)
ALLOW_RE = re.compile(r"^\s*allow:\s*(\S+)\s+(.+?)\s*$")
ITEM_RE = re.compile(r'^\s*(?:"([^"\\]+)"|\'([^\']+)\')\s*,?\s*$')


@dataclass(frozen=True)
class AuditException:
    advisory_id: str
    allowed: frozenset
    review_by: date


def _parse_deadline(raw, context):
    deadline = raw.rstrip(".;,")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", deadline):
        raise ValueError(f"{context}: invalid audit re-review date: {raw}")
    try:
        return date.fromisoformat(deadline)
    except ValueError as error:
        raise ValueError(f"{context}: invalid audit re-review date: {raw}") from error


def parse_policy(text, today):
    """Parse [advisories].ignore entries plus their preceding allow pins and review deadlines."""
    entries = {}
    in_advisories = False
    in_ignore = False
    comment_lines = []
    seen_ignore = False

    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not in_ignore:
            header = re.match(r"^\[([^\]]+)\]$", stripped)
            if header:
                in_advisories = header.group(1).strip() == "advisories"
                comment_lines = []
                continue
            if in_advisories and re.match(r"^ignore\s*=\s*\[\s*\]$", stripped):
                if seen_ignore:
                    raise ValueError(f"line {lineno}: duplicate ignore list in [advisories]")
                seen_ignore = True
                comment_lines = []
                continue
            if in_advisories and re.match(r"^ignore\s*=\s*\[\s*$", stripped):
                if seen_ignore:
                    raise ValueError(f"line {lineno}: duplicate ignore list in [advisories]")
                seen_ignore = True
                in_ignore = True
                comment_lines = []
                continue
            if in_advisories and re.match(r"^ignore\s*=\s*\[", stripped):
                raise ValueError(
                    f"line {lineno}: [advisories].ignore must be empty or use one entry per line with preceding metadata comments"
                )
            if stripped.startswith("#"):
                for match in DEADLINE_RE.finditer(stripped):
                    due = _parse_deadline(match.group(1), f"line {lineno}")
                    if due < today:
                        raise ValueError(
                            f"line {lineno}: audit exception re-review by {due.isoformat()} has passed ({today.isoformat()})"
                        )
            continue

        if stripped == "]":
            if comment_lines:
                raise ValueError(f"line {lineno}: dangling comment block before closing ignore list")
            in_ignore = False
            continue
        if not stripped:
            comment_lines = []
            continue
        if stripped.startswith("#"):
            comment_lines.append((lineno, stripped[1:]))
            continue

        match = ITEM_RE.match(stripped)
        if not match:
            raise ValueError(f"line {lineno}: unexpected syntax in [advisories].ignore: {stripped}")
        advisory_id = match.group(1) or match.group(2)
        if not ADVISORY_ID_RE.match(advisory_id):
            raise ValueError(f"line {lineno}: invalid advisory id: {advisory_id!r}")
        if advisory_id in entries:
            raise ValueError(f"line {lineno}: duplicate advisory id: {advisory_id}")

        allowed = set()
        deadlines = []
        for comment_line, body in comment_lines:
            allow_match = ALLOW_RE.match(body)
            if allow_match:
                crate = allow_match.group(1)
                if not CRATE_NAME_RE.match(crate):
                    raise ValueError(f"{advisory_id} (line {comment_line}): invalid crate name {crate!r}")
                raw_versions = [part.strip() for part in allow_match.group(2).split(",")]
                if not raw_versions or any(not VERSION_RE.match(v) for v in raw_versions):
                    raise ValueError(
                        f"{advisory_id} (line {comment_line}): allow versions must be exact comma-separated versions"
                    )
                for version in raw_versions:
                    allowed.add((crate, version))
            for deadline_match in DEADLINE_RE.finditer(body):
                deadlines.append(_parse_deadline(deadline_match.group(1), advisory_id))

        if not allowed:
            raise ValueError(
                f"{advisory_id}: missing `# allow: <crate> <version>[, <version>...]` pin in comment block"
            )
        if len(deadlines) != 1:
            raise ValueError(
                f"{advisory_id}: expected exactly one `# re-review by YYYY-MM-DD` deadline, found {len(deadlines)}"
            )
        review_by = deadlines[0]
        if review_by < today:
            raise ValueError(
                f"{advisory_id}: re-review by {review_by.isoformat()} has passed ({today.isoformat()})"
            )
        entries[advisory_id] = AuditException(
            advisory_id=advisory_id,
            allowed=frozenset(allowed),
            review_by=review_by,
        )
        comment_lines = []

    if in_ignore:
        raise ValueError("unclosed [advisories].ignore list")
    if not seen_ignore:
        raise ValueError("missing [advisories].ignore list")
    return entries


def _load_carrier_vendor_module(repo_root):
    module_path = repo_root / "scripts/check-carrier-vendor.py"
    spec = importlib.util.spec_from_file_location("check_carrier_vendor", module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _tracked_lockfiles(repo_root):
    output = subprocess.check_output(
        ["git", "-C", str(repo_root), "ls-files", "*Cargo.lock"],
        text=True,
    )
    locks = [line for line in output.splitlines() if line]
    if not locks:
        raise ValueError("repository has no tracked Cargo.lock files")
    return locks


def _audit_lock_unfiltered(cargo_audit, db, lock_path, empty_policy_root, label):
    command = [
        cargo_audit,
        "audit",
        "--db",
        str(db),
        "--no-fetch",
        "--no-yanked",
        "--json",
        "--file",
        str(lock_path),
    ]
    result = subprocess.run(
        command,
        cwd=empty_policy_root,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if result.returncode not in (0, 1):
        detail = result.stderr.strip()
        raise ValueError(f"{label}: cargo-audit exited {result.returncode}{': ' + detail if detail else ''}")
    if not result.stdout.strip():
        raise ValueError(f"{label}: cargo-audit returned empty JSON output")
    report = json.loads(result.stdout)
    vulns = report.get("vulnerabilities")
    if (
        not isinstance(vulns, dict)
        or not isinstance(vulns.get("found"), bool)
        or not isinstance(vulns.get("count"), int)
        or not isinstance(vulns.get("list"), list)
        or vulns["count"] != len(vulns["list"])
        or vulns["found"] != (vulns["count"] > 0)
        or (result.returncode == 1) != vulns["found"]
    ):
        raise ValueError(f"{label}: cargo-audit JSON report is inconsistent")
    findings = []
    for index, item in enumerate(vulns["list"]):
        advisory_id = item.get("advisory", {}).get("id")
        package = item.get("package", {}).get("name")
        version = item.get("package", {}).get("version")
        if not all(isinstance(v, str) and v for v in (advisory_id, package, version)):
            raise ValueError(f"{label}: vulnerability {index} lacks advisory/package/version tuple")
        findings.append((advisory_id, package, version))
    return findings


def check_findings(entries, lock_findings):
    """Return violations for unignored advisories or crate/version pin mismatches."""
    violations = []
    matched = set()
    for label, findings in lock_findings:
        for advisory_id, package, version in findings:
            entry = entries.get(advisory_id)
            if entry is None:
                violations.append(f"{label}: unignored {advisory_id} on {package} {version}")
                continue
            if (package, version) not in entry.allowed:
                expected = ", ".join(f"{name} {ver}" for name, ver in sorted(entry.allowed))
                violations.append(
                    f"{label}: {advisory_id} matched {package} {version}, expected only {expected}"
                )
                continue
            matched.add(advisory_id)
    unused = sorted(set(entries) - matched)
    return violations, unused


def audit_repository(repo_root, policy_path, db, cargo_audit, today):
    entries = parse_policy(policy_path.read_text(), today)
    locks = _tracked_lockfiles(repo_root)
    lock_findings = []
    with tempfile.TemporaryDirectory(prefix="cargo-audit-policy-") as temp_dir:
        temp_path = Path(temp_dir)
        empty_policy_dir = temp_path / ".cargo"
        empty_policy_dir.mkdir(parents=True)
        (empty_policy_dir / "audit.toml").write_text("[advisories]\nignore = []\n")

        for rel in locks:
            findings = _audit_lock_unfiltered(
                cargo_audit, db, repo_root / rel, temp_path, rel
            )
            lock_findings.append((rel, findings))

        manifest_path = repo_root / "elastos/vendor/carrier-provenance.json"
        projection_count = 0
        if manifest_path.is_file():
            carrier = _load_carrier_vendor_module(repo_root)
            manifest = json.loads(manifest_path.read_text())
            for index, rel in enumerate(carrier.LOCKS):
                projected = temp_path / f"carrier-projection-{index}.lock"
                projected.write_text(carrier.audit_lock((repo_root / rel).read_text(), manifest))
                label = f"{rel} (Carrier projection)"
                findings = _audit_lock_unfiltered(
                    cargo_audit, db, projected, temp_path, label
                )
                lock_findings.append((label, findings))
                projection_count += 1

    violations, unused = check_findings(entries, lock_findings)
    if violations:
        raise ValueError("\n".join(violations))
    return len(locks), projection_count, len(entries), unused


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--cargo-audit", default="cargo-audit")
    parser.add_argument("--today", help="override UTC date (YYYY-MM-DD) for tests")
    args = parser.parse_args()
    today = (
        date.fromisoformat(args.today)
        if args.today
        else datetime.now(timezone.utc).date()
    )
    try:
        lock_count, projection_count, entry_count, unused = audit_repository(
            args.repo.resolve(),
            args.policy.resolve(),
            args.db.resolve(),
            args.cargo_audit,
            today,
        )
    except Exception as error:
        print(f"cargo-audit policy: FAIL\n{error}", file=sys.stderr)
        return 1
    if unused:
        print(
            f"cargo-audit policy: note: unused exception(s): {', '.join(unused)}",
            file=sys.stderr,
        )
    print(
        f"cargo-audit policy: PASS ({lock_count} lockfiles, {projection_count} Carrier projections, "
        f"{entry_count} active exception(s), 0 violations, 0 expired)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
