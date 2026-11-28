#!/usr/bin/env python3
"""Unit, canonical transitive closure, 7-control adversarial drift, tamper, and expiry tests for DEP-INV-007."""

from __future__ import annotations

import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dep_inv_007_transitive_graph_verifier as v007  # noqa: E402


class TestDepInv007TransitiveGraph(unittest.TestCase):
    def test_live_repo_transitive_closure_and_root_last_bundle_verify(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep-inv-007-live-") as td:
            bdir = Path(td)
            res = v007.verify_dep_inv_007(
                REPO_ROOT,
                authority="unit-test-dep-inv-007",
                generation=7,
                expected_generation=7,
                bundle_dir=bdir,
                seed=20260831,
            )
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["verdict"], "pass")
            self.assertGreater(res["closureSummary"]["packageCount"], 0)
            self.assertGreaterEqual(res["closureSummary"]["workspaceMemberCount"], 20)
            self.assertTrue(res["sbomCrosscheck"]["ok"])
            self.assertTrue(res["unsafeSurface"]["ok"])
            self.assertEqual(
                res["negativeControls"]["fired"], res["negativeControls"]["total"]
            )
            self.assertGreaterEqual(res["negativeControls"]["total"], 7)

            for fname in v007.BUNDLE_FILES:
                self.assertTrue((bdir / fname).is_file(), f"missing {fname}")

            ver = v007.verify_bundle(bdir)
            self.assertTrue(ver["ok"], ver.get("errors"))

            # Expiry fails closed.
            future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10)
            exp = v007.verify_bundle(bdir, now_utc=future)
            self.assertFalse(exp["ok"])
            self.assertIn("bundle expired", exp["errors"])

            # Tamper fails closed.
            cpath = bdir / "canonical_transitive_closure.json"
            doc = json.loads(cpath.read_text(encoding="utf-8"))
            doc["packageCount"] = 99999
            cpath.write_text(json.dumps(doc), encoding="utf-8")
            tampered = v007.verify_bundle(bdir)
            self.assertFalse(tampered["ok"])
            self.assertTrue(any("sha256 mismatch" in e for e in tampered["errors"]))

    def test_unauthorized_and_stale_generation_fail_closed(self) -> None:
        r1 = v007.verify_dep_inv_007(REPO_ROOT, authority="")
        self.assertFalse(r1["ok"])
        self.assertEqual(r1["state"], "unauthorized")

        r2 = v007.verify_dep_inv_007(
            REPO_ROOT, authority="unit-test", generation=1, expected_generation=2
        )
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["state"], "stale_generation")

    def test_commented_or_string_spoofed_forbid_unsafe_and_main_rs_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep-inv-007-unsafe-") as td:
            root = Path(td)
            for name, fname, body in (
                ("c-comment", "lib.rs", "// #![forbid(unsafe_code)]\npub fn bad() {}\n"),
                ("c-string", "lib.rs", 'const S: &str = "#![forbid(unsafe_code)]";\npub fn bad() {}\n'),
                ("c-main", "main.rs", "fn main() {}\n"),
                ("c-good", "lib.rs", "# ! [ forbid(unsafe_code) ]\npub fn ok() {}\n"),
            ):
                d = root / "crates" / name / "src"
                d.mkdir(parents=True)
                (d / fname).write_text(body, encoding="utf-8")
            findings: list[dict] = []
            res = v007.audit_workspace_unsafe_surface(root, findings)
            self.assertFalse(res["ok"])
            self.assertEqual(
                sorted(res["missingForbidUnsafe"]),
                [
                    "crates/c-comment/src/lib.rs",
                    "crates/c-main/src/main.rs",
                    "crates/c-string/src/lib.rs",
                ],
            )
            self.assertTrue(
                all(f["code"] == "ERR-DEP-INV-007-WORKSPACE-UNSAFE-SURFACE-001" for f in findings)
            )


if __name__ == "__main__":
    unittest.main()
