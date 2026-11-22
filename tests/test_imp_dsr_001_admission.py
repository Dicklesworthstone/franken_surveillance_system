#!/usr/bin/env python3
"""tests/test_imp_dsr_001_admission.py — Admission, differential oracle, fault,
and lifecycle tests for `IMP-DSR-001` / `INT-DSR-001` (`fss-x4a.27.36`).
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

import dsr_admission_gate  # noqa: E402


class TestImpDsr001Admission(unittest.TestCase):
    def test_live_repo_int_dsr_001_gate_passes_all_scenarios(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-imp-dsr-001-") as td:
            work = Path(td)
            res = dsr_admission_gate.run_int_dsr_001(REPO_ROOT, work)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["verdict"], "passed")
            self.assertEqual(res["importId"], "IMP-DSR-001")
            self.assertEqual(res["gateId"], "INT-DSR-001")
            self.assertGreaterEqual(res["scenarioCount"], 9)
            self.assertEqual(res["scenariosPassed"], res["scenarioCount"])
            self.assertTrue(res["productionAbsence"]["productionAbsenceProven"])
            self.assertTrue(Path(res["receiptPath"]).is_file())
            self.assertTrue(res["proofDigest"].startswith("sha256:"))

    def test_absent_upstream_dsr_dir_is_typed_unavailable_never_fabricated(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-imp-dsr-001-absent-") as td:
            work = Path(td)
            res = dsr_admission_gate.verify_upstream_dsr_pin(work / "does-not-exist")
            self.assertEqual(res["state"], "unavailable")
            self.assertFalse(res["verified"])

    def test_registry_field_drift_or_production_leak_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-imp-dsr-001-drift-") as td:
            base = Path(td)
            fake_repo = base / "fake-repo"
            (fake_repo / "architecture").mkdir(parents=True)
            (fake_repo / "architecture" / "franken_imports.json").write_text(
                json.dumps({"imports": [{"id": "IMP-DSR-001", "project": "wrong_sibling", "gate": "INT-WRONG"}]}),
                encoding="utf-8",
            )
            (fake_repo / "Cargo.toml").write_text(
                '[dependencies]\ndoodlestein_self_releaser = "0.1"\n',
                encoding="utf-8",
            )
            reg = dsr_admission_gate.verify_registry_row(fake_repo, dsr_admission_gate.EXPECTED_IMP_DSR_001)
            self.assertFalse(reg["ok"])
            self.assertEqual(reg["errorCode"], "registry_field_drift")
            prod = dsr_admission_gate.verify_production_absence(fake_repo)
            self.assertFalse(prod["ok"])
            self.assertIn("Cargo.toml", prod["leaks"])

    def test_cli_entrypoint_emits_valid_json_proof(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-imp-dsr-001-cli-") as td:
            work = Path(td)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "dsr_admission_gate.py"),
                    "check-imp-dsr-001",
                    "--work-dir",
                    str(work),
                ],
                capture_output=True,
                text=True,
                check=True,
                timeout=120,
            )
            doc = json.loads(proc.stdout)
            self.assertTrue(doc["ok"], doc)
            self.assertEqual(doc["importId"], "IMP-DSR-001")
            self.assertEqual(doc["gateId"], "INT-DSR-001")
            self.assertEqual(doc["scenariosPassed"], doc["scenarioCount"])


if __name__ == "__main__":
    unittest.main()
