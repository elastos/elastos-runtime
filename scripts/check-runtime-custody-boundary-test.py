#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "check_runtime_custody_boundary",
    Path(__file__).with_name("check-runtime-custody-boundary.py"),
)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class RuntimeCustodyBoundaryTest(unittest.TestCase):
    def test_repo_passes(self):
        self.assertEqual(checker.scan(checker.ROOT), [])
        proc = subprocess.run(
            [sys.executable, str(checker.ROOT / "scripts/check-runtime-custody-boundary.py")],
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_rejects_handoff_receive_style_secret_load_and_cfg_any(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "elastos/crates/elastos-server/src/carrier/mint_replica/handoff_receive.rs"
            target.parent.mkdir(parents=True)
            target.write_text(
                "pub async fn receive() {\n"
                "    let state = custody_provider::load_state_from_root(&root).unwrap();\n"
                "    let _ = &state.node_custody_secret;\n"
                "}\n"
                "#[cfg(any(test, target_os = \"linux\"))]\n"
                "fn also_prod() {\n"
                "    let _ = load_state_from_root(&p);\n"
                "}\n"
                "#[cfg(test)]\n"
                "#[allow(dead_code)] fn test_helper() {}\n"
                "fn prod_after_inline_attr_test_item() {\n"
                "    let _ = load_state_from_root(&p);\n"
                "}\n"
                "fn prod_with_cfg_param(\n"
                "    #[cfg(test)] fault: Option<Map<String, u8>>,\n"
                ") {\n"
                "    let _ = load_state_from_root(&p);\n"
                "}\n"
                "struct MixedFields {\n"
                "    #[cfg(test)]\n"
                "    test_only: u8,\n"
                "    prod_secret: node_custody_secret,\n"
                "}\n"
                "fn prod_with_nocomma_cfg_param(\n"
                "    #[cfg(test)] fault: Option<u8>\n"
                ") {\n"
                "    let _ = load_state_from_root(&p);\n"
                "}\n"
                "struct NestedGenericField {\n"
                "    #[cfg(test)] nested: Option<Vec<u8>>,\n"
                "    prod_secret: node_custody_secret,\n"
                "}\n"
                "struct FnPtrField {\n"
                "    #[cfg(test)] hook: Option<fn(u8) -> u8>,\n"
                "    prod_secret: node_custody_secret,\n"
                "}\n"
            )
            hits = checker.scan(root)
            self.assertEqual(len(hits), 9)
            self.assertIn("handoff_receive.rs:2:", hits[0])
            self.assertIn("handoff_receive.rs:3:", hits[1])
            self.assertIn("handoff_receive.rs:7:", hits[2])
            self.assertIn("handoff_receive.rs:12:", hits[3])
            self.assertIn("handoff_receive.rs:17:", hits[4])
            self.assertIn("handoff_receive.rs:22:", hits[5])
            self.assertIn("handoff_receive.rs:27:", hits[6])
            self.assertIn("handoff_receive.rs:31:", hits[7])
            self.assertIn("handoff_receive.rs:35:", hits[8])

    def test_allows_comments_strings_cfg_test_and_test_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "elastos/crates/elastos-server/src"
            (base / "protected_content_runtime/tests").mkdir(parents=True)
            (base / "protected_content_runtime/tests/support.rs").write_text(
                "pub fn helper() { let s = custody_provider::load_state_from_root(&p); let _ = s.node_custody_secret; }\n"
            )
            (base / "example.rs").write_text(
                "pub fn prod() -> &'static str {\n"
                "    /* load_state_from_root inside nested /* } */ block comment */\n"
                '    "node_custody_secret"\n'
                "}\n"
                "#[cfg(test)] mod single_line_tests { fn f() { node_custody_secret(); } }\n"
                "#[cfg(test)] #[allow(dead_code)] fn inline_multi_attr() { node_custody_secret(); }\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    /* } */\n"
                "    fn t() { let s = custody_provider::load_state_from_root(&p); let _ = s.node_custody_secret; }\n"
                "}\n"
            )
            self.assertEqual(checker.scan(root), [])

    def test_rejects_policy_downgrade_and_ungated_public_cat_in_prod(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pub = root / "elastos/crates/elastos-server/src/publish.rs"
            pub.parent.mkdir(parents=True)
            pub.write_text("pub fn bad() { let _ = sign_pool_mint_share_with_policy(); }\n")
            folder = root / "elastos/crates/elastos-server/src/folder.rs"
            folder.write_text("pub fn bad() { let _ = PublicIpfsOp::Cat { }; }\n")
            allowed = root / "elastos/crates/elastos-server/src/public_ipfs_store.rs"
            allowed.write_text("pub fn ok() { let _ = PublicIpfsOp::Cat { }; }\n")
            hits = checker.scan(root)
            self.assertEqual(len(hits), 2, hits)
            self.assertIn("folder.rs:1:", hits[0])
            self.assertIn("publish.rs:1:", hits[1])


if __name__ == "__main__":
    unittest.main()
