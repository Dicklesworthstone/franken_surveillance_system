#!/usr/bin/env python3
"""tests/test_rel_inv_001_one_contract.py — Conformance tests for
REL-INV-001 (`fss-x4a.29.16.1`): one qualification contract.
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


class TestRelInv001OneContract(unittest.TestCase):
    def test_live_repo_rel_inv_001_conformance_passes_all_scenarios(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-001-") as td:
            work = Path(td)
            res = rel_inv_checker.check_rel_inv_001(REPO_ROOT, work)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["verdict"], "passed")
            self.assertEqual(res["invariantId"], "REL-INV-001")
            self.assertGreaterEqual(res["scenarioCount"], 7)
            self.assertEqual(res["scenariosPassed"], res["scenarioCount"])
            self.assertTrue(Path(res["receiptPath"]).is_file())
            self.assertTrue(res["proofDigest"].startswith("sha256:"))
            # Supplementary workflow drift (if present in non-core workflows) must be
            # preserved honestly as visible negative evidence, never hidden.
            self.assertIsInstance(res["supplementaryWorkflowDrift"], list)

    def test_weaker_inline_workflow_or_wrong_entrypoint_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-001-drift-") as td:
            base = Path(td)
            fake_repo = base / "fake-repo"
            (fake_repo / "architecture").mkdir(parents=True)
            (fake_repo / ".github" / "workflows").mkdir(parents=True)
            (fake_repo / "LOCAL_QUALIFICATION_AND_RELEASE.md").write_text(
                "# Missing REL-INV-001\n", encoding="utf-8"
            )
            (fake_repo / "architecture" / "local_qualification.toml").write_text(
                'repository_entrypoint = "scripts/weaker.sh"\nworkflow_yaml_role = "release_authority"\n',
                encoding="utf-8",
            )
            (fake_repo / ".github" / "workflows" / "ci.yml").write_text(
                "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          cargo test --no-fail-fast\n",
                encoding="utf-8",
            )
            (fake_repo / ".github" / "workflows" / "release.yml").write_text(
                "jobs:\n  rel:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh release create\n",
                encoding="utf-8",
            )
            res = rel_inv_checker.check_rel_inv_001(fake_repo, base / "work")
            self.assertFalse(res["ok"])
            self.assertEqual(res["verdict"], "failed")
            self.assertGreaterEqual(len(res["findings"]), 5)

    def test_cli_entrypoint_emits_valid_json_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-001-cli-") as td:
            work = Path(td)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "rel_inv_checker.py"),
                    "check-rel-inv-001",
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
            self.assertEqual(doc["invariantId"], "REL-INV-001")
            self.assertEqual(doc["scenariosPassed"], doc["scenarioCount"])


if __name__ == "__main__":
    unittest.main()
