#!/usr/bin/env python3
"""Unit, import-gate, PyO3-absence, 6-control adversarial, tamper, and expiry tests for DEP-CLASS-F2."""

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

import dep_class_f2_verifier as f2  # noqa: E402


class TestDepClassF2FrankenSuite(unittest.TestCase):
    def test_live_repo_f2_pass_and_root_last_bundle_verify(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep-class-f2-") as td:
            bdir = Path(td)
            res = f2.verify_dep_class_f2(
                REPO_ROOT,
                authority="unit-test-dep-class-f2",
                generation=2,
                expected_generation=2,
                bundle_dir=bdir,
                seed=20260831,
            )
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["verdict"], "pass")
            self.assertEqual(len(res["frankenSuiteCensus"]["f2ProjectsInAllowlist"]), 10)
            self.assertEqual(res["frankenSuiteCensus"]["pythonBridgeCratesFound"], [])
            self.assertEqual(res["negativeControls"]["fired"], 6)
            self.assertEqual(res["negativeControls"]["total"], 6)

            for fname in f2.BUNDLE_FILES:
                self.assertTrue((bdir / fname).is_file())

            self.assertTrue(f2.verify_bundle(bdir)["ok"])
            future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10)
            self.assertFalse(f2.verify_bundle(bdir, now_utc=future)["ok"])

            cpath = bdir / "franken_suite_census.json"
            doc = json.loads(cpath.read_text(encoding="utf-8"))
            doc["importRecordCount"] = 999
            cpath.write_text(json.dumps(doc), encoding="utf-8")
            self.assertFalse(f2.verify_bundle(bdir)["ok"])

    def test_unauthorized_and_stale_generation_fail_closed(self) -> None:
        self.assertEqual(f2.verify_dep_class_f2(REPO_ROOT, authority="")["state"], "unauthorized")
        self.assertEqual(
            f2.verify_dep_class_f2(REPO_ROOT, authority="u", generation=1, expected_generation=2)["state"],
            "stale_generation",
        )

    def test_renamed_target_and_workspace_unadmitted_franken_dep_fails_closed(self) -> None:
        import shutil

        with tempfile.TemporaryDirectory(prefix="dep-class-f2-alias-") as td:
            root = Path(td)
            (root / "architecture").mkdir()
            (root / "docs").mkdir()
            for rel in (
                "architecture/dependency_constitution.json",
                "architecture/dependency_allowlist.toml",
                "architecture/dependencies.json",
                "architecture/franken_imports.json",
                "DEPENDENCY_CONSTITUTION.md",
                "docs/DEPENDENCY_CONSTITUTION.md",
            ):
                shutil.copy2(REPO_ROOT / rel, root / rel)
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/fss-app"]\n'
                '[workspace.dependencies]\n'
                'my_ws_db = { package = "fsqlite-core", version = "0.1" }\n',
                encoding="utf-8",
            )
            (root / "crates/fss-app").mkdir(parents=True)
            (root / "crates/fss-app/Cargo.toml").write_text(
                '[package]\nname = "fss-app"\nversion = "0.0.1"\n'
                '[target.\'cfg(unix)\'.dependencies]\n'
                'my_alias = { package = "fgdb-core", version = "0.1" }\n',
                encoding="utf-8",
            )
            findings: list[dict] = []
            f2.audit_franken_suite_governance(root, findings, metadata={"packages": []})
            unadmitted = [
                f for f in findings if f["code"] == "ERR-DEP-F2-UNADMITTED-DIRECT-CRATE-001"
            ]
            details = "\n".join(f["detail"] for f in unadmitted)
            self.assertIn("fsqlite-core", details)
            self.assertIn("fgdb-core", details)


if __name__ == "__main__":
    unittest.main()
