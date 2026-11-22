#!/usr/bin/env python3
"""Unit, differential, and fault-matrix tests for IMP-AS-REGION-001 (fss-x4a.27.4)."""

from __future__ import annotations

import datetime as dt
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

import asupersync_region_admission as reg_gate  # noqa: E402


class TestImpAsRegion001Admission(unittest.TestCase):
    def test_nominal_admission_and_standalone_verification(self) -> None:
        now = dt.datetime(2026, 11, 22, 5, 0, 0, tzinfo=dt.timezone.utc)
        with tempfile.TemporaryDirectory(prefix="imp-as-region-nom-") as td:
            bdir = Path(td) / "bundle"
            res = reg_gate.run_imp_as_region_admission(REPO_ROOT, bdir, seed=20260831, now_utc=now)
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["state"], "admitted_candidate")
            self.assertEqual(res["importId"], "IMP-AS-REGION-001")
            self.assertEqual(res["owner"], "fss-runtime")
            self.assertTrue(res["authorityBoundary"]["foreignBlockingExcludedInProduction"])
            self.assertTrue(res["differentialSuite"]["scenarios"]["region_ownership_and_foreign_blocking_boundary"]["budgetFullyRefunded"])

            ver = reg_gate.verify_bundle(bdir, now_utc=now + dt.timedelta(hours=1))
            self.assertTrue(ver["ok"], ver)

            # Expiry & tamper checks.
            self.assertFalse(reg_gate.verify_bundle(bdir, now_utc=now + dt.timedelta(hours=200))["ok"])
            rpath = bdir / "imp_as_region_001_receipt.json"
            doc = json.loads(rpath.read_text(encoding="utf-8"))
            doc["seed"] = 777
            rpath.write_text(json.dumps(doc), encoding="utf-8")
            self.assertFalse(reg_gate.verify_bundle(bdir, now_utc=now + dt.timedelta(hours=1))["ok"])

    def test_fault_matrix_all_modes_fail_closed_and_leave_inactive(self) -> None:
        now = dt.datetime(2026, 11, 22, 5, 0, 0, tzinfo=dt.timezone.utc)
        for fm in sorted(reg_gate.VALID_FAULT_MODES - {"none"}):
            with self.subTest(fault_mode=fm):
                with tempfile.TemporaryDirectory(prefix=f"imp-as-region-{fm}-") as td:
                    bdir = Path(td) / "bundle"
                    res = reg_gate.run_imp_as_region_admission(REPO_ROOT, bdir, fault_mode=fm, now_utc=now)
                    self.assertFalse(res["ok"], f"fault {fm} unexpectedly passed")
                    self.assertEqual(res["activationLifecycle"]["finalState"], "inactive")
                    self.assertFalse(reg_gate.verify_bundle(bdir, now_utc=now)["ok"])

    def test_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="imp-as-region-cli-") as td:
            bdir = Path(td) / "bundle"
            p1 = subprocess.run(
                [sys.executable, str(REPO_ROOT / "scripts" / "asupersync_region_admission.py"), "run", "--bundle-dir", str(bdir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr + p1.stdout)
            self.assertTrue(json.loads(p1.stdout)["ok"])
            p2 = subprocess.run(
                [sys.executable, str(REPO_ROOT / "scripts" / "asupersync_region_admission.py"), "verify-bundle", "--bundle-dir", str(bdir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr + p2.stdout)
            self.assertTrue(json.loads(p2.stdout)["ok"])


if __name__ == "__main__":
    unittest.main()
