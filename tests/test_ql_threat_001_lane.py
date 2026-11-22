#!/usr/bin/env python3
"""tests/test_ql_threat_001_lane.py — Reusable `QL-THREAT-001` (sealed corpus)
unit, AUPRC, fixed-alert-budget recall, calibration, miss-ledger, fault-matrix,
expiry, tamper, and standalone verification tests (`fss-x4a.29.9`).
"""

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

import ql_threat_lane  # noqa: E402


class TestQlThreat001Lane(unittest.TestCase):
    def test_nominal_threat_evaluation_and_standalone_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-ql-threat-nom-") as td:
            bdir = Path(td) / "bundle"
            fixed_now = dt.datetime(2026, 8, 31, 12, 0, 0, tzinfo=dt.timezone.utc)
            res = ql_threat_lane.run_threat_lane(
                REPO_ROOT, bdir, seed=20260831, expiry_hours=24, now_utc=fixed_now
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["laneId"], "QL-THREAT-001")
            self.assertEqual(res["scope"], "sealed corpus")
            self.assertEqual(res["directCommand"], "scripts/qualify.sh --lane threat")

            metrics = json.loads((bdir / res["childArtifacts"]["event_auprc_and_calibration"]["relativePath"]).read_text(encoding="utf-8"))
            misses = json.loads((bdir / res["childArtifacts"]["threat_miss_ledger"]["relativePath"]).read_text(encoding="utf-8"))
            self.assertGreaterEqual(metrics["auprc"], 0.85)
            self.assertGreaterEqual(metrics["fixedAlertBudgetRecall"], 0.80)
            self.assertLessEqual(metrics["ece"], 0.15)
            # Single-cam occluded threat is retained honestly in miss ledger!
            self.assertEqual(misses["recordedMissedThreatCount"], misses["expectedMissedThreatCount"])

            self.assertTrue(ql_threat_lane.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=1))["ok"])
            self.assertFalse(ql_threat_lane.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=25))["ok"])

            rel = res["childArtifacts"]["threat_miss_ledger"]["relativePath"]
            (bdir / rel).write_text('{"tampered":true}\n', encoding="utf-8")
            self.assertFalse(ql_threat_lane.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=1))["ok"])

    def test_fault_matrix_never_promotes_non_pass_and_resumes(self) -> None:
        expected = {
            "dirty_closure": "failed_dirty_closure",
            "toolchain_drift": "failed_toolchain_drift",
            "expired_prerequisite": "failed_expired_prerequisite",
            "auprc_regression": "failed_auprc_regression",
            "calibration_drift": "failed_calibration_drift",
            "corroboration_shortcut": "failed_corroboration_shortcut",
            "dropped_miss_ledger": "failed_miss_ledger_incomplete",
            "capacity_pressure": "quarantined_out_of_space",
            "cancel": "cancelled",
            "corrupt_receipt": "failed_corrupt_receipt",
            "unsupported_tuple": "unsupported_tuple",
            "missing_corpus": "unavailable_corpus",
        }
        with tempfile.TemporaryDirectory(prefix="test-ql-threat-faults-") as td:
            base = Path(td)
            for mode, want_state in expected.items():
                bdir = base / f"bundle-{mode}"
                res = ql_threat_lane.run_threat_lane(REPO_ROOT, bdir, fault_mode=mode)
                self.assertFalse(res["ok"], f"{mode} must fail closed")
                self.assertEqual(res["state"], want_state, res)
                self.assertFalse(ql_threat_lane.verify_bundle(bdir)["ok"])

            resumed = base / "bundle-resumed"
            self.assertTrue(ql_threat_lane.run_threat_lane(REPO_ROOT, resumed, fault_mode="none")["ok"])
            self.assertTrue(ql_threat_lane.verify_bundle(resumed)["ok"])

    def test_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-ql-threat-cli-") as td:
            bdir = Path(td) / "cli"
            p1 = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "ql_threat_lane.py"), "run", "--bundle-dir", str(bdir)],
                capture_output=True, text=True, check=True, timeout=120,
            )
            self.assertTrue(json.loads(p1.stdout)["ok"])
            p2 = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "ql_threat_lane.py"), "verify-bundle", "--bundle-dir", str(bdir)],
                capture_output=True, text=True, check=True, timeout=30,
            )
            self.assertEqual(json.loads(p2.stdout)["state"], "verified")


if __name__ == "__main__":
    unittest.main()
