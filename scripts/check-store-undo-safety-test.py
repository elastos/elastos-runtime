#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "check_store_undo_safety",
    Path(__file__).with_name("check-store-undo-safety.py"),
)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class StoreUndoSafetyTest(unittest.TestCase):
    def test_repo_passes(self):
        self.assertEqual(checker.scan(checker.ROOT), [])
        proc = subprocess.run(
            [sys.executable, str(checker.ROOT / "scripts/check-store-undo-safety.py")],
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_rejects_new_persisted_store_even_if_named_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "elastos/crates/elastos-server/src/api/tx_ext.rs"
            target.parent.mkdir(parents=True)
            target.write_text(
                'const PATH: &str = "transaction-effect-extensions.json";\n'
                "#[derive(Serialize, Deserialize)]\n"
                "#[serde(deny_unknown_fields)]\n"
                "struct RuntimeTransactionEffectExtensionStore {\n"
                "    schema: String,\n"
                "}\n"
                "#[derive(Serialize, Deserialize)]\n"
                "#[serde(deny_unknown_fields)]\n"
                "struct SavedPendingRequest {\n"
                "    id: String,\n"
                "}\n"
            )
            hits = checker.scan(root, allowlist={})
            self.assertEqual(len(hits), 2)
            self.assertIn("RuntimeTransactionEffectExtensionStore", hits[0])
            self.assertIn("SavedPendingRequest", hits[1])

    def test_rejects_cross_file_type_and_added_field_on_baseline_struct(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            parent = root / "elastos/crates/elastos-server/src/store_parent.rs"
            child_dir = root / "elastos/crates/elastos-server/src/store_child"
            child_dir.mkdir(parents=True)
            parent.write_text(
                'const PATH: &str = "store.json";\n'
                "#[derive(Serialize, Deserialize)]\n"
                "#[serde(deny_unknown_fields)]\n"
                "struct StoreEnvelope {\n"
                "    version: u32,\n"
                "    embedded: EmbeddedRecord,\n"
                "}\n"
            )
            child = child_dir / "pending.rs"
            child.write_text(
                "// No .json literal in this submodule!\n"
                "#[derive(Serialize, Deserialize)]\n"
                "#[serde(deny_unknown_fields)]\n"
                "struct EmbeddedRecord {\n"
                "    id: String,\n"
                "}\n"
            )
            base_allowlist = {
                ("elastos/crates/elastos-server/src/store_parent.rs", "StoreEnvelope"): frozenset(
                    {"version", "embedded"}
                ),
            }
            # New reachable deny_unknown_fields struct in submodule without .json literal fails.
            hits = checker.scan(root, allowlist=base_allowlist)
            self.assertEqual(len(hits), 1)
            self.assertIn("EmbeddedRecord", hits[0])

            # Adding a field to an already allowlisted struct fails too.
            expanded_allowlist = dict(base_allowlist)
            expanded_allowlist[
                ("elastos/crates/elastos-server/src/store_child/pending.rs", "EmbeddedRecord")
            ] = frozenset({"id"})
            self.assertEqual(checker.scan(root, allowlist=expanded_allowlist), [])

            child.write_text(
                "#[derive(Serialize, Deserialize)]\n"
                "#[serde(deny_unknown_fields)]\n"
                "struct EmbeddedRecord {\n"
                "    id: String,\n"
                "    extra_v2: String,\n"
                "}\n"
            )
            field_hits = checker.scan(root, allowlist=expanded_allowlist)
            self.assertEqual(len(field_hits), 1)
            self.assertIn("extra_v2", field_hits[0])

            # Moving a baseline type under parent module preserves checks across relocation.
            moved_allowlist = {
                ("elastos/crates/elastos-server/src/store_parent.rs", "StoreEnvelope"): frozenset(
                    {"version", "embedded"}
                ),
                ("elastos/crates/elastos-server/src/store_child.rs", "EmbeddedRecord"): frozenset(
                    {"id", "extra_v2"}
                ),
            }
            self.assertEqual(checker.scan(root, allowlist=moved_allowlist), [])

    def test_allows_deserialize_only_dto_and_json_in_comments_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            req = root / "elastos/crates/elastos-server/src/api/req_only.rs"
            req.parent.mkdir(parents=True)
            req.write_text(
                'const PATH: &str = "state.json";\n'
                "#[derive(Deserialize)]\n"
                "#[serde(deny_unknown_fields)]\n"
                "struct UpdateThingRequest {\n"
                "    name: String,\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[derive(Serialize, Deserialize)]\n"
                "    #[serde(deny_unknown_fields)]\n"
                "    struct FixtureStore { a: u8 }\n"
                "}\n"
            )
            comment_only = root / "elastos/crates/elastos-server/src/api/comment_only.rs"
            comment_only.write_text(
                "// Not actually persisted to state.json\n"
                "#[derive(Serialize, Deserialize)]\n"
                "#[serde(deny_unknown_fields)]\n"
                "struct InMemoryMessage { a: u8 }\n"
            )
            string_keywords = root / "elastos/crates/elastos-server/src/api/string_keywords.rs"
            string_keywords.write_text(
                'const PATH: &str = "state.json";\n'
                'const DOC: &str = "Serialize Deserialize deny_unknown_fields";\n'
                "struct Harmless { value: u8 }\n"
                "#[cfg(test)] mod tests {}\n"
            )
            self.assertEqual(checker.scan(root, allowlist=set()), [])


if __name__ == "__main__":
    unittest.main()
