#!/usr/bin/env python3
"""tests/test_rel_inv_002_clean_source.py — Conformance tests for
REL-INV-002 (`fss-x4a.29.16.2`): clean source identity.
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


class TestRelInv002CleanSource(unittest.TestCase):
    def test_pinned_source_agrees_with_qualifier_and_refuses_parent_checkout(self) -> None:
        script = (REPO_ROOT / "scripts/qualify.sh").read_text(encoding="utf-8")
        source = script[script.index("qualification_source() {"):script.index("unbound_source=")]

        def qualify(repo: Path) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["bash", "-c", source + 'ROOT="$PWD"; qualification_source'],
                cwd=repo, capture_output=True, text=True, timeout=10,
            )

        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            rel_inv_checker.check_rel_inv_002(REPO_ROOT, work)
            repo = work / "synth-repo"
            self.assertNotEqual(qualify(repo).returncode, 0)
            # Only remove the two negative fixtures inside this private test directory.
            (repo / "scratch_untracked.tmp").unlink()
            (repo / "developer_secret.local").unlink()
            clean = rel_inv_checker.evaluate_clean_source_snapshot(repo)
            self.assertTrue(clean["ok"], clean)
            self.assertEqual(qualify(repo).stdout.strip(),
                             f"git:{clean['sourceCommit']} git-tree:{clean['sourceTree']}")
            export = repo / "nested"
            export.mkdir()
            self.assertNotEqual(qualify(export).returncode, 0)
            self.assertFalse(rel_inv_checker.evaluate_clean_source_snapshot(export)["ok"])
            (repo / "README.md").write_text("dirty\n", encoding="utf-8")
            self.assertNotEqual(qualify(repo).returncode, 0)
            self.assertFalse(rel_inv_checker.evaluate_clean_source_snapshot(repo)["ok"])

    def test_live_repo_rel_inv_002_conformance_passes_all_scenarios(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-002-") as td:
            work = Path(td)
            res = rel_inv_checker.check_rel_inv_002(REPO_ROOT, work)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["verdict"], "passed")
            self.assertEqual(res["invariantId"], "REL-INV-002")
            self.assertGreaterEqual(res["scenarioCount"], 8)
            self.assertEqual(res["scenariosPassed"], res["scenarioCount"])
            self.assertTrue(Path(res["receiptPath"]).is_file())
            self.assertTrue(res["proofDigest"].startswith("sha256:"))

    def test_drift_disabling_clean_snapshot_requirement_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-002-drift-") as td:
            base = Path(td)
            fake_repo = base / "fake-repo"
            (fake_repo / "architecture").mkdir(parents=True)
            (fake_repo / "LOCAL_QUALIFICATION_AND_RELEASE.md").write_text(
                "# Missing REL-INV-002\n", encoding="utf-8"
            )
            (fake_repo / "architecture" / "local_qualification.toml").write_text(
                "clean_snapshot_required = false\n",
                encoding="utf-8",
            )
            res = rel_inv_checker.check_rel_inv_002(fake_repo, base / "work")
            self.assertFalse(res["ok"])
            self.assertEqual(res["verdict"], "failed")
            self.assertGreaterEqual(len(res["findings"]), 4)

    def test_cli_entrypoint_emits_valid_json_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-002-cli-") as td:
            work = Path(td)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "rel_inv_checker.py"),
                    "check-rel-inv-002",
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
            self.assertEqual(doc["invariantId"], "REL-INV-002")
            self.assertEqual(doc["scenariosPassed"], doc["scenarioCount"])


if __name__ == "__main__":
    unittest.main()
