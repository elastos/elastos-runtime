#!/usr/bin/env python3
"""Unit tests for scripts/check-cargo-audit-policy.py."""
from datetime import date
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent / "check-cargo-audit-policy.py"
SPEC = importlib.util.spec_from_file_location("check_cargo_audit_policy", SCRIPT)
POLICY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(POLICY)

VALID_POLICY = """
# Reviewed exceptions.
[advisories]
ignore = [
  # allow: curve25519-dalek 4.1.3, 5.0.0
  # re-review by 2026-12-29.
  "RUSTSEC-2026-0620",
]
""".lstrip()


class CargoAuditPolicyTests(unittest.TestCase):
    def test_valid_policy_allows_due_day_and_exact_pins(self):
        entries = POLICY.parse_policy(VALID_POLICY, date(2026, 12, 29))
        self.assertEqual(
            entries["RUSTSEC-2026-0620"].allowed,
            frozenset({("curve25519-dalek", "4.1.3"), ("curve25519-dalek", "5.0.0")}),
        )
        violations, unused = POLICY.check_findings(
            entries,
            [("elastos/Cargo.lock", [("RUSTSEC-2026-0620", "curve25519-dalek", "4.1.3")])],
        )
        self.assertEqual(violations, [])
        self.assertEqual(unused, [])

    def test_rejects_expired_review_date(self):
        with self.assertRaisesRegex(ValueError, "2026-12-29 has passed"):
            POLICY.parse_policy(VALID_POLICY, date(2026, 12, 30))

    def test_rejects_missing_or_wildcard_allow_pin(self):
        missing = """[advisories]\nignore = [\n  # re-review by 2026-12-29\n  "RUSTSEC-2026-0620",\n]\n"""
        wildcard = """[advisories]\nignore = [\n  # allow: curve25519-dalek >=4.1.3\n  # re-review by 2026-12-29\n  "RUSTSEC-2026-0620",\n]\n"""
        with self.assertRaisesRegex(ValueError, "missing `# allow:"):
            POLICY.parse_policy(missing, date(2026, 12, 24))
        with self.assertRaisesRegex(ValueError, "exact comma-separated versions"):
            POLICY.parse_policy(wildcard, date(2026, 12, 24))

    def test_rejects_missing_duplicate_or_invalid_review_date(self):
        missing = """[advisories]\nignore = [\n  # allow: curve25519-dalek 4.1.3\n  "RUSTSEC-2026-0620",\n]\n"""
        dup = """[advisories]\nignore = [\n  # allow: curve25519-dalek 4.1.3\n  # re-review by 2026-12-29\n  # re-review by 2027-01-01\n  "RUSTSEC-2026-0620",\n]\n"""
        bad = """[advisories]\nignore = [\n  # allow: curve25519-dalek 4.1.3\n  # re-review by 2026-02-30\n  "RUSTSEC-2026-0620",\n]\n"""
        with self.assertRaisesRegex(ValueError, "expected exactly one"):
            POLICY.parse_policy(missing, date(2026, 12, 24))
        with self.assertRaisesRegex(ValueError, "expected exactly one"):
            POLICY.parse_policy(dup, date(2026, 12, 24))
        with self.assertRaisesRegex(ValueError, "invalid audit re-review date"):
            POLICY.parse_policy(bad, date(2026, 12, 24))

    def test_rejects_version_or_crate_mismatch_and_unignored_advisory(self):
        entries = POLICY.parse_policy(VALID_POLICY, date(2026, 12, 24))
        violations, _ = POLICY.check_findings(
            entries,
            [
                ("elastos/Cargo.lock", [("RUSTSEC-2026-0620", "curve25519-dalek", "5.0.1")]),
                ("elastos/Cargo.lock", [("RUSTSEC-2026-0620", "other-crate", "4.1.3")]),
                ("elastos/Cargo.lock", [("RUSTSEC-2026-0387", "crypto-bigint", "0.5.5")]),
            ],
        )
        self.assertEqual(len(violations), 3)
        self.assertIn("matched curve25519-dalek 5.0.1", violations[0])
        self.assertIn("matched other-crate 4.1.3", violations[1])
        self.assertIn("unignored RUSTSEC-2026-0387", violations[2])

    def test_rejects_comment_bleed_and_inline_ignore_array(self):
        inline = '[advisories]\nignore = ["RUSTSEC-2026-0620"]\n'
        bleed = """[advisories]\nignore = [\n  # allow: curve25519-dalek 4.1.3\n  # re-review by 2026-12-29\n  "RUSTSEC-2026-0620",\n  "RUSTSEC-2026-0999",\n]\n"""
        with self.assertRaisesRegex(ValueError, "one entry per line"):
            POLICY.parse_policy(inline, date(2026, 12, 24))
        with self.assertRaisesRegex(ValueError, "missing `# allow:"):
            POLICY.parse_policy(bleed, date(2026, 12, 24))

    def test_audit_repository_uses_empty_policy_dir_and_catches_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            (root / "elastos/.cargo").mkdir(parents=True)
            (root / "elastos/.cargo/audit.toml").write_text(VALID_POLICY)
            (root / "elastos/Cargo.lock").write_text('{"mode":"bad-version"}\n')
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "add", "elastos/Cargo.lock"], check=True)
            fake = Path(tmp) / "cargo-audit"
            fake.write_text(
                "#!/usr/bin/env python3\n"
                "import json, pathlib, sys\n"
                "cfg = pathlib.Path('.cargo/audit.toml').read_text()\n"
                "assert 'ignore = []' in cfg, cfg\n"
                "lock = pathlib.Path(sys.argv[sys.argv.index('--file') + 1]).read_text()\n"
                "if 'bad-version' in lock:\n"
                "    items = [{'advisory': {'id': 'RUSTSEC-2026-0620'}, 'package': {'name': 'curve25519-dalek', 'version': '4.1.4'}}]\n"
                "else:\n"
                "    items = [{'advisory': {'id': 'RUSTSEC-2026-0620'}, 'package': {'name': 'curve25519-dalek', 'version': '4.1.3'}}]\n"
                "print(json.dumps({'vulnerabilities': {'found': True, 'count': len(items), 'list': items}}))\n"
                "raise SystemExit(1)\n"
            )
            fake.chmod(0o755)
            with self.assertRaisesRegex(ValueError, "4\\.1\\.4.*expected only curve25519-dalek 4\\.1\\.3, curve25519-dalek 5\\.0\\.0"):
                POLICY.audit_repository(root, root / "elastos/.cargo/audit.toml", Path(tmp), str(fake), date(2026, 12, 24))
            (root / "elastos/Cargo.lock").write_text('{"mode":"ok"}\n')
            lock_count, proj_count, entry_count, unused = POLICY.audit_repository(
                root, root / "elastos/.cargo/audit.toml", Path(tmp), str(fake), date(2026, 12, 24)
            )
            self.assertEqual((lock_count, proj_count, entry_count, unused), (1, 0, 1, []))


if __name__ == "__main__":
    unittest.main()
