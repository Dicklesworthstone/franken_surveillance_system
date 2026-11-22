#!/usr/bin/env python3
"""tests/test_imp_dsr_custody_001_admission.py — Admission, differential oracle,
fault, and lifecycle tests for `IMP-DSR-CUSTODY-001` / `INT-DSR-003` (`fss-x4a.27.37`).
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


class TestImpDsrCustody001Admission(unittest.TestCase):
    def test_live_repo_int_dsr_003_gate_passes_all_scenarios(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-imp-dsr-custody-001-") as td:
            work = Path(td)
            res = dsr_admission_gate.run_int_dsr_003(REPO_ROOT, work)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["verdict"], "passed")
            self.assertEqual(res["importId"], "IMP-DSR-CUSTODY-001")
            self.assertEqual(res["gateId"], "INT-DSR-003")
            self.assertGreaterEqual(res["scenarioCount"], 9)
            self.assertEqual(res["scenariosPassed"], res["scenarioCount"])
            self.assertTrue(res["productionAbsence"]["productionAbsenceProven"])
            self.assertTrue(Path(res["receiptPath"]).is_file())
            self.assertTrue(res["proofDigest"].startswith("sha256:"))

    def test_custody_registry_drift_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-imp-dsr-custody-drift-") as td:
            base = Path(td)
            fake_repo = base / "fake-repo"
            (fake_repo / "architecture").mkdir(parents=True)
            (fake_repo / "architecture" / "franken_imports.json").write_text(
                json.dumps({"imports": [{"id": "IMP-DSR-CUSTODY-001", "project": "doodlestein_self_releaser", "gate": "INT-WRONG"}]}),
                encoding="utf-8",
            )
            reg = dsr_admission_gate.verify_registry_row(fake_repo, dsr_admission_gate.EXPECTED_IMP_DSR_CUSTODY_001)
            self.assertFalse(reg["ok"])
            self.assertEqual(reg["errorCode"], "registry_field_drift")

    def test_cli_entrypoint_emits_valid_json_proof(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-imp-dsr-custody-cli-") as td:
            work = Path(td)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "dsr_admission_gate.py"),
                    "check-imp-dsr-custody-001",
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
            self.assertEqual(doc["importId"], "IMP-DSR-CUSTODY-001")
            self.assertEqual(doc["gateId"], "INT-DSR-003")
            self.assertEqual(doc["scenariosPassed"], doc["scenarioCount"])


if __name__ == "__main__":
    unittest.main()
