#!/usr/bin/env python3
"""tests/test_rel_inv_003_sibling_closure.py — Conformance tests for
REL-INV-003 (`fss-x4a.29.16.3`): exact sibling closure.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import rel_inv_checker  # noqa: E402


class TestRelInv003SiblingClosure(unittest.TestCase):
    def test_live_repo_rel_inv_003_conformance_passes_all_scenarios(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-003-") as td:
            work = Path(td)
            res = rel_inv_checker.check_rel_inv_003(REPO_ROOT, work)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["verdict"], "passed")
            self.assertEqual(res["invariantId"], "REL-INV-003")
            self.assertGreaterEqual(res["scenarioCount"], 5)
            self.assertEqual(res["scenariosPassed"], res["scenarioCount"])
            self.assertTrue(str(res["liveSiblingClosureDigest"]).startswith("sha256:"))
            self.assertTrue(Path(res["receiptPath"]).is_file())
            self.assertTrue(res["proofDigest"].startswith("sha256:"))

    def test_drift_disabling_sibling_closure_or_offline_lock_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-003-drift-") as td:
            base = Path(td)
            fake_repo = base / "fake-repo"
            (fake_repo / "architecture").mkdir(parents=True)
            (fake_repo / "LOCAL_QUALIFICATION_AND_RELEASE.md").write_text(
                "# Missing REL-INV-003\n", encoding="utf-8"
            )
            (fake_repo / "architecture" / "local_qualification.toml").write_text(
                "exact_sibling_revision_closure = false\nlocked_resolution = false\noffline_after_provisioning = false\n",
                encoding="utf-8",
            )
            res = rel_inv_checker.check_rel_inv_003(fake_repo, base / "work")
            self.assertFalse(res["ok"])
            self.assertEqual(res["verdict"], "failed")
            self.assertGreaterEqual(len(res["findings"]), 4)

    def test_cli_entrypoint_emits_valid_json_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-003-cli-") as td:
            work = Path(td)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "rel_inv_checker.py"),
                    "check-rel-inv-003",
                    "--work-dir",
                    str(work),
                ],
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            doc = json.loads(proc.stdout)
            self.assertTrue(doc["ok"], doc)
            self.assertEqual(doc["invariantId"], "REL-INV-003")
            self.assertEqual(doc["scenariosPassed"], doc["scenarioCount"])


if __name__ == "__main__":
    unittest.main()
