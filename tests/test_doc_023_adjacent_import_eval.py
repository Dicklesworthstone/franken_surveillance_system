#!/usr/bin/env python3
"""Unit, missing-sibling, tamper, cancellation, and authority tests for DOC-023
(`scripts/doc_023_adjacent_import_eval.py`, bead `fss-x4a.5.23`)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import doc_023_adjacent_import_eval as eval_mod  # noqa: E402


class TestDoc023AdjacentImportEval(unittest.TestCase):
    def test_live_evaluation_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-doc023-") as td:
            base = Path(td)
            jsonl = base / "doc023.jsonl"
            report_path = base / "report.json"

            # 1. Cancellation fails cleanly.
            with self.assertRaises(RuntimeError):
                eval_mod.evaluate_all(
                    repo_root=REPO_ROOT,
                    projects_root=REPO_ROOT.parent,
                    run_id="unit-cancel",
                    cancelled=True,
                )

            # 2. Full evaluation over live /data/projects sibling checkouts (model-only unit pass).
            report = eval_mod.evaluate_all(
                repo_root=REPO_ROOT,
                projects_root=REPO_ROOT.parent,
                run_id="unit-23",
                jsonl_path=jsonl,
                verify_rust=False,
            )
            self.assertEqual(report["status"], "model_only")
            self.assertFalse(report["grantsEffectAuthority"])
            self.assertFalse(report["productionSubstitutionPresent"])
            self.assertEqual(set(report["evaluatedDomains"]), {"audio", "ocr", "simulation", "diagram"})
            for item in report["evaluations"]:
                self.assertTrue(item["productionAbsenceVerified"])
                self.assertEqual(item["productionDirectImport"], "reject")
                self.assertGreaterEqual(len(item["constitutionalBlockers"]), 1)

            report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
            ver = eval_mod.verify_report(report_path)
            self.assertTrue(ver["ok"], ver)
            self.assertEqual(ver["evaluatedCount"], 4)

            # 3. Missing sibling directory degrades honestly to knowledgeState="not_observable".
            empty_projects = base / "empty-siblings"
            empty_projects.mkdir()
            absent_report = eval_mod.evaluate_all(
                repo_root=REPO_ROOT,
                projects_root=empty_projects,
                run_id="unit-absent",
                verify_rust=False,
            )
            for item in absent_report["evaluations"]:
                self.assertFalse(item["liveInspection"]["checkoutPresent"])
                self.assertEqual(item["liveInspection"]["knowledgeState"], "not_observable")

            # 4. Tamper, version, and authority escalation fail closed.
            doc = json.loads(report_path.read_text(encoding="utf-8"))
            doc["productionSubstitutionPresent"] = True
            report_path.write_text(json.dumps(doc), encoding="utf-8")
            self.assertEqual(eval_mod.verify_report(report_path)["state"], "production_substitution_forbidden")

            doc["productionSubstitutionPresent"] = False
            doc["version"] = 99
            report_path.write_text(json.dumps(doc), encoding="utf-8")
            self.assertEqual(eval_mod.verify_report(report_path)["state"], "unsupported_version")

            doc["version"] = 1
            doc["grantsEffectAuthority"] = True
            report_path.write_text(json.dumps(doc), encoding="utf-8")
            self.assertEqual(eval_mod.verify_report(report_path)["state"], "authority_violation")

            # 5. JSONL validation (4 evaluated domains).
            lines = jsonl.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 4)
            for raw in lines:
                rec = json.loads(raw)
                self.assertEqual(rec["bead_id"], "fss-x4a.5.23")
                self.assertEqual(rec["outcome"], "pass")


if __name__ == "__main__":
    unittest.main()
