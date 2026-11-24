#!/usr/bin/env python3
"""tests/test_rel_inv_009_claims_from_receipts.py — Conformance tests for REL-INV-009
(`fss-x4a.29.16.9`): claims come from receipts.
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


class TestRelInv009ClaimsFromReceipts(unittest.TestCase):
    def test_live_repo_rel_inv_009_conformance_passes_all_scenarios(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-009-") as td:
            work = Path(td)
            res = rel_inv_checker.check_rel_inv_009(REPO_ROOT, work)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["verdict"], "passed")
            self.assertEqual(res["invariantId"], "REL-INV-009")
            self.assertEqual(res["beadId"], "fss-x4a.29.16.9")
            self.assertEqual(res["scenarioCount"], 12)
            self.assertEqual(res["scenariosPassed"], 12)
            self.assertTrue(Path(res["receiptPath"]).is_file())
            self.assertTrue(res["proofDigest"].startswith("sha256:"))
            self.assertTrue(str(res["readmeSha256"]).startswith("sha256:"))

    def test_readme_badge_auditor_rejects_workflow_and_unbacked_readiness_badges(self) -> None:
        good = (
            "![Status](https://img.shields.io/badge/status-unqualified%20reference%20implementation-yellow)\n"
            "See IMPLEMENTATION_STATUS.md and `fss capabilities --json`.\n"
        )
        self.assertTrue(rel_inv_checker.audit_readme_badges_and_claims(good)["ok"])

        bad_wf = (
            "![CI](https://github.com/org/fss/actions/workflows/ci.yml/badge.svg)\n"
            "See IMPLEMENTATION_STATUS.md and `fss capabilities --json`.\n"
        )
        wf_res = rel_inv_checker.audit_readme_badges_and_claims(bad_wf)
        self.assertFalse(wf_res["ok"])
        self.assertTrue(wf_res["workflowBadgesFound"])

        bad_shields_wf = (
            "![Build](https://img.shields.io/github/actions/workflow/status/org/fss/release.yml)\n"
            "See IMPLEMENTATION_STATUS.md and `fss capabilities --json`.\n"
        )
        sw_res = rel_inv_checker.audit_readme_badges_and_claims(bad_shields_wf)
        self.assertFalse(sw_res["ok"])
        self.assertTrue(sw_res["workflowBadgesFound"])

        bad_prod = (
            "![Status](https://img.shields.io/badge/status-production%20ready-brightgreen)\n"
            "See IMPLEMENTATION_STATUS.md and `fss capabilities --json`.\n"
        )
        prod_res = rel_inv_checker.audit_readme_badges_and_claims(bad_prod)
        self.assertFalse(prod_res["ok"])
        self.assertTrue(prod_res["unbackedReadinessBadgesFound"])

    def test_drift_in_normative_doc_readme_or_local_qualification_toml_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-009-drift-") as td:
            base = Path(td)
            fake_repo = base / "fake-repo"
            (fake_repo / "architecture").mkdir(parents=True)
            (fake_repo / "LOCAL_QUALIFICATION_AND_RELEASE.md").write_text(
                "# Weakened doc without REL-INV-009\n", encoding="utf-8"
            )
            (fake_repo / "README.md").write_text(
                "![CI](https://github.com/org/fss/actions/workflows/ci.yml/badge.svg)\n",
                encoding="utf-8",
            )
            (fake_repo / "architecture" / "local_qualification.toml").write_text(
                'authority = "github_hosted_ci"\ngithub_hosted_required = true\n',
                encoding="utf-8",
            )
            res = rel_inv_checker.check_rel_inv_009(fake_repo, base / "work")
            self.assertFalse(res["ok"])
            self.assertEqual(res["verdict"], "failed")
            self.assertGreaterEqual(len(res["findings"]), 5)

    def test_cli_entrypoint_emits_valid_json_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-009-cli-") as td:
            work = Path(td)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "rel_inv_checker.py"),
                    "check-rel-inv-009",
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
            self.assertEqual(doc["invariantId"], "REL-INV-009")
            self.assertEqual(doc["beadId"], "fss-x4a.29.16.9")
            self.assertEqual(doc["scenariosPassed"], doc["scenarioCount"])
            self.assertTrue((work / "rel_inv_009_proof.json").is_file())


if __name__ == "__main__":
    unittest.main()
