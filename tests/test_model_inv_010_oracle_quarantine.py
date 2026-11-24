#!/usr/bin/env python3
"""Unit, mirror-integrity, live absence, 12-mode fault, tamper, and expiry tests for MODEL-INV-010."""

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

import model_inv_010_oracle_quarantine as inv010  # noqa: E402


class TestModelInv010OracleQuarantine(unittest.TestCase):
    def test_nominal_pass_mirrors_live_absence_and_verify(self) -> None:
        with tempfile.TemporaryDirectory(prefix="model-inv-010-nom-") as td:
            bundle = Path(td)
            res = inv010.run_model_inv_010_qualification(REPO_ROOT, bundle, seed=20260831)
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["state"], "passed")
            self.assertEqual(res["refId"], "MODEL-INV-010")
            self.assertEqual(res["authoritativeMirrorSha256"], inv010.EXPECTED_MIRROR_SHA256)

            closure_doc = json.loads(
                (bundle / "artifacts" / "model_inv_010_mirrors_and_closure.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertTrue(closure_doc["ok"])
            self.assertEqual(len(closure_doc["mirrors"]), 2)
            self.assertTrue(all(m["matchesPinnedSha256"] for m in closure_doc["mirrors"].values()))
            self.assertEqual(len(closure_doc["rustQuarantineContracts"]), 5)
            self.assertTrue(closure_doc["liveGates"]["foreign_model_runtime_absence"]["ok"])
            self.assertTrue(closure_doc["liveGates"]["lab_oracle_absence"]["ok"])
            self.assertTrue(closure_doc["liveGates"]["architecture_registry_consistency"]["ok"])

            ver = inv010.verify_bundle(bundle)
            self.assertTrue(ver["ok"], ver.get("findings"))
            self.assertEqual(ver["state"], "verified")

            # Expiry fails closed.
            future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10)
            exp = inv010.verify_bundle(bundle, now_utc=future)
            self.assertFalse(exp["ok"])
            self.assertIn("MODEL-INV-010 receipt expired", exp["findings"])

            # Child artifact tamper fails closed.
            child_path = bundle / "artifacts" / "model_inv_010_quarantine_boundary.json"
            tampered = json.loads(child_path.read_text(encoding="utf-8"))
            tampered["seed"] = 123456
            child_path.write_text(json.dumps(tampered), encoding="utf-8")
            ver_t = inv010.verify_bundle(bundle)
            self.assertFalse(ver_t["ok"])
            self.assertTrue(any("sha256 mismatch" in f for f in ver_t["findings"]))

    def test_all_12_adversarial_fault_modes_fail_closed(self) -> None:
        fault_modes = sorted(m for m in inv010.VALID_FAULT_MODES if m != "none")
        self.assertEqual(len(fault_modes), 12)
        for mode in fault_modes:
            with self.subTest(fault_mode=mode), tempfile.TemporaryDirectory(
                prefix=f"model-inv-010-{mode}-"
            ) as td:
                bundle = Path(td)
                res = inv010.run_model_inv_010_qualification(
                    REPO_ROOT, bundle, seed=20260831, fault_mode=mode
                )
                self.assertFalse(res["ok"], f"fault {mode} unexpectedly passed")
                self.assertEqual(res["verdict"], "failed")
                self.assertGreater(len(res["findings"]), 0)
                ver = inv010.verify_bundle(bundle)
                self.assertFalse(ver["ok"], f"verifier accepted fault {mode} bundle")


if __name__ == "__main__":
    unittest.main()
