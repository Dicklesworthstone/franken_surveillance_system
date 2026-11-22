#!/usr/bin/env python3
"""tests/test_rel_inv_006_partial_matrix.py — Conformance tests for
REL-INV-006 (`fss-x4a.29.16.6`): partial matrices are never blessed.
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


class TestRelInv006PartialMatrix(unittest.TestCase):
    def test_live_repo_rel_inv_006_conformance_passes_all_scenarios(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-006-") as td:
            work = Path(td)
            res = rel_inv_checker.check_rel_inv_006(REPO_ROOT, work)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["verdict"], "passed")
            self.assertEqual(res["invariantId"], "REL-INV-006")
            self.assertGreaterEqual(res["scenarioCount"], 7)
            self.assertEqual(res["scenariosPassed"], res["scenarioCount"])
            self.assertTrue(Path(res["receiptPath"]).is_file())
            self.assertTrue(res["proofDigest"].startswith("sha256:"))

    def test_drift_enabling_partial_matrix_publish_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-006-drift-") as td:
            base = Path(td)
            fake_repo = base / "fake-repo"
            (fake_repo / "architecture").mkdir(parents=True)
            (fake_repo / "LOCAL_QUALIFICATION_AND_RELEASE.md").write_text(
                "# Missing REL-INV-006\n", encoding="utf-8"
            )
            (fake_repo / "architecture" / "local_qualification.toml").write_text(
                "partial_target_matrix_may_publish = true\n",
                encoding="utf-8",
            )
            res = rel_inv_checker.check_rel_inv_006(fake_repo, base / "work")
            self.assertFalse(res["ok"])
            self.assertEqual(res["verdict"], "failed")
            self.assertGreaterEqual(len(res["findings"]), 2)

    def test_cli_entrypoint_emits_valid_json_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-006-cli-") as td:
            work = Path(td)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "rel_inv_checker.py"),
                    "check-rel-inv-006",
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
            self.assertEqual(doc["invariantId"], "REL-INV-006")
            self.assertEqual(doc["scenariosPassed"], doc["scenarioCount"])


if __name__ == "__main__":
    unittest.main()
