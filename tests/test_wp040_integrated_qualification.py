#!/usr/bin/env python3
"""Unit, tamper, expiry, and fault-mode tests for WP-040 integrated qualification (WPQ-040)."""

from __future__ import annotations

import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import wp040_integrated_qualification as wp040  # noqa: E402


class Wp040IntegratedQualificationTests(unittest.TestCase):
    FIXED_NOW = dt.datetime(2026, 11, 23, 14, 0, 0, tzinfo=dt.timezone.utc)

    def test_clean_run_and_verify_bundle_succeeds_with_all_6_children_and_4_modules(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wp040-ok-") as td:
            bdir = Path(td)
            res = wp040.run_wp040_qualification(
                REPO_ROOT, bdir, seed=20260831, expiry_hours=24, now_utc=self.FIXED_NOW
            )
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["state"], "passed")
            self.assertEqual(res["refId"], "WPQ-040")
            self.assertEqual(res["targetGate"], "GATE-020")
            self.assertEqual(res["qualificationFamilies"], ["TEST-UVC-001", "QL-ADAPTER-001"])

            contracts = json.loads(
                (bdir / res["childArtifacts"]["wp040_contracts_and_governance"]["relativePath"]).read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(contracts["childContractsCount"], 6)
            self.assertEqual(contracts["productionModulesCount"], 4)
            self.assertTrue(contracts["gateResults"]["architecture_registry_consistency"]["ok"])
            self.assertTrue(contracts["gateResults"]["device_adapter_checker"]["ok"])
            self.assertTrue(contracts["gateResults"]["lab_oracle_absence"]["ok"])

            vert = json.loads(
                (bdir / res["childArtifacts"]["wp040_vertical_uvc_oracle"]["relativePath"]).read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(vert["audioArtifactBytes"], 0)
            self.assertEqual(vert["uacEndpointsOpened"], 0)
            self.assertEqual(vert["leakedLeases"], [])
            self.assertEqual(vert["orphanTasks"], [])
            self.assertEqual(vert["unplugGapWitness"]["knowledgeState"], "not_observable")
            self.assertFalse(vert["unplugGapWitness"]["certifiesAbsence"])

            ver = wp040.verify_bundle(bdir, now_utc=self.FIXED_NOW + dt.timedelta(hours=1))
            self.assertTrue(ver["ok"], ver.get("findings"))
            self.assertEqual(ver["state"], "verified")

            # Expired verification MUST fail closed!
            ver_exp = wp040.verify_bundle(bdir, now_utc=self.FIXED_NOW + dt.timedelta(hours=25))
            self.assertFalse(ver_exp["ok"])
            self.assertTrue(any("expired" in f for f in ver_exp["findings"]))

    def test_tampered_root_or_child_fails_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wp040-tamper-") as td:
            bdir = Path(td)
            res = wp040.run_wp040_qualification(
                REPO_ROOT, bdir, seed=20260831, now_utc=self.FIXED_NOW
            )
            self.assertTrue(res["ok"])

            # Tamper child artifact bytes -> verify_bundle MUST refuse!
            child_rel = res["childArtifacts"]["wp040_vertical_uvc_oracle"]["relativePath"]
            (bdir / child_rel).write_text("{\"tampered\":true}\n", encoding="utf-8")
            ver = wp040.verify_bundle(bdir, now_utc=self.FIXED_NOW)
            self.assertFalse(ver["ok"])
            self.assertTrue(any("sha256 mismatch" in f for f in ver["findings"]))

    def test_all_fault_modes_fail_closed_and_refuse_verification(self) -> None:
        for mode in sorted(wp040.VALID_FAULT_MODES - {"none"}):
            with self.subTest(fault_mode=mode):
                with tempfile.TemporaryDirectory(prefix=f"wp040-{mode}-") as td:
                    bdir = Path(td)
                    res = wp040.run_wp040_qualification(
                        REPO_ROOT,
                        bdir,
                        seed=20260831,
                        fault_mode=mode,
                        now_utc=self.FIXED_NOW,
                    )
                    self.assertFalse(res["ok"], f"fault mode {mode} unexpectedly passed")
                    self.assertEqual(res["verdict"], "failed")
                    ver = wp040.verify_bundle(bdir, now_utc=self.FIXED_NOW)
                    self.assertFalse(ver["ok"])


if __name__ == "__main__":
    unittest.main()
