#!/usr/bin/env python3
"""Unit, vertical composition, fault-matrix, tamper, and expiry tests for WPQ-060 (fss-x4a.12.25)."""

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

import wp060_integrated_qualification as wp060  # noqa: E402


class TestWp060IntegratedQualification(unittest.TestCase):
    def test_nominal_pass_24_children_and_standalone_verify(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wp060-nom-") as td:
            bundle = Path(td)
            res = wp060.run_wp060_qualification(REPO_ROOT, bundle, seed=20260831)
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["state"], "passed")
            self.assertEqual(res["workPackage"], "WP-060")
            self.assertEqual(res["targetGate"], "GATE-040")
            self.assertEqual(
                res["qualificationFamilies"],
                ["QL-MEDIA-001", "TEST-MEDIA-MALFORMED-001", "GATE-040"],
            )
            self.assertEqual(
                res["governingInvariants"],
                ["INV-003", "INV-010", "INV-032", "INV-040", "INV-041", "INV-043", "INV-049"],
            )

            contracts_doc = json.loads(
                (bundle / "artifacts" / "wp060_contracts_and_governance.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(contracts_doc["childContractsCount"], 24)
            self.assertEqual(contracts_doc["crateRootsCount"], 8)
            self.assertEqual(contracts_doc["productionModulesCount"], 19)
            self.assertTrue(contracts_doc["ok"])

            ver = wp060.verify_bundle(bundle)
            self.assertTrue(ver["ok"], ver.get("findings"))
            self.assertEqual(ver["state"], "verified")

            # Expiry fails closed.
            future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10)
            exp = wp060.verify_bundle(bundle, now_utc=future)
            self.assertFalse(exp["ok"])
            self.assertIn("WP-060 receipt expired", exp["findings"])

            # Child artifact tamper fails closed.
            child_path = bundle / "artifacts" / "wp060_vertical_media_oracle.json"
            tampered = json.loads(child_path.read_text(encoding="utf-8"))
            tampered["seed"] = 999999
            child_path.write_text(json.dumps(tampered), encoding="utf-8")
            ver_t = wp060.verify_bundle(bundle)
            self.assertFalse(ver_t["ok"])
            self.assertTrue(any("sha256 mismatch" in f for f in ver_t["findings"]))

    def test_all_12_fault_modes_fail_closed(self) -> None:
        fault_modes = sorted(m for m in wp060.VALID_FAULT_MODES if m != "none")
        self.assertEqual(len(fault_modes), 12)
        for mode in fault_modes:
            with self.subTest(fault_mode=mode), tempfile.TemporaryDirectory(
                prefix=f"wp060-{mode}-"
            ) as td:
                bundle = Path(td)
                res = wp060.run_wp060_qualification(
                    REPO_ROOT, bundle, seed=20260831, fault_mode=mode
                )
                self.assertFalse(res["ok"], f"fault {mode} unexpectedly passed")
                self.assertEqual(res["verdict"], "failed")
                self.assertGreater(len(res["findings"]), 0)
                ver = wp060.verify_bundle(bundle)
                self.assertFalse(ver["ok"], f"verifier accepted fault {mode} bundle")


if __name__ == "__main__":
    unittest.main()
