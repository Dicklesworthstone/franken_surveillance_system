#!/usr/bin/env python3
"""tests/test_wp000_integrated_qualification.py — Unit, fault-matrix, expiry,
tamper, and standalone bundle verification tests for WP-000 (`fss-x4a.6.13`).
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

import wp000_integrated_qualification as wp0  # noqa: E402


class TestWp000IntegratedQualification(unittest.TestCase):
    def test_nominal_wp000_proof_bundle_and_standalone_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-wp0-nom-") as td:
            bdir = Path(td) / "bundle"
            fixed_now = dt.datetime(2026, 8, 31, 12, 0, 0, tzinfo=dt.timezone.utc)
            res = wp0.run_wp000_qualification(REPO_ROOT, bdir, seed=20260831, expiry_hours=24, now_utc=fixed_now)
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["workPackage"], "WP-000")
            self.assertEqual(res["targetGate"], "GATE-000")
            self.assertEqual(len(res["childArtifacts"]), 4)
            self.assertEqual(res["operationCost"]["networkBytes"], 0)

            self.assertTrue(wp0.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=1))["ok"])
            self.assertFalse(wp0.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=25))["ok"])

            rel = res["childArtifacts"]["wp000_vertical_bootstrap_oracle"]["relativePath"]
            (bdir / rel).write_text('{"tampered":true}\n', encoding="utf-8")
            self.assertFalse(wp0.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=1))["ok"])

            # Path traversal in a re-signed receipt must fail closed.
            rpath = bdir / "wp000_proof_receipt.json"
            doc = json.loads(rpath.read_text(encoding="utf-8"))
            doc["eventsLog"]["relativePath"] = "../../etc/hosts"
            body = {k: v for k, v in doc.items() if k != "bundleDigest"}
            doc["bundleDigest"] = wp0.sha256_bytes(wp0.canonical_json_bytes(body))
            rpath.write_text(json.dumps(doc), encoding="utf-8")
            trav = wp0.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=1))
            self.assertFalse(trav["ok"])
            self.assertTrue(any("out-of-bundle" in f for f in trav["findings"]), trav["findings"])

    def test_fault_matrix_never_promotes_non_pass_and_resumes(self) -> None:
        expected = {
            "dirty_closure": "failed_dirty_closure",
            "stale_child_receipt": "failed_stale_child_receipt",
            "cancellation_drain_leak": "failed_cancellation_drain_leak",
            "duplicate_non_idempotent": "failed_duplicate_non_idempotent",
            "unclassified_unknown": "failed_unclassified_unknown",
            "resource_pressure": "quarantined_resource_pressure",
            "cancel": "cancelled",
            "corrupt_receipt": "failed_corrupt_receipt",
        }
        with tempfile.TemporaryDirectory(prefix="test-wp0-faults-") as td:
            base = Path(td)
            for mode, want_state in expected.items():
                bdir = base / f"bundle-{mode}"
                res = wp0.run_wp000_qualification(REPO_ROOT, bdir, fault_mode=mode)
                self.assertFalse(res["ok"], f"{mode} must fail closed")
                self.assertEqual(res["state"], want_state, res)
                self.assertFalse(wp0.verify_bundle(bdir)["ok"])

            resumed = base / "bundle-resumed"
            self.assertTrue(wp0.run_wp000_qualification(REPO_ROOT, resumed, fault_mode="none")["ok"])
            self.assertTrue(wp0.verify_bundle(resumed)["ok"])

    def test_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-wp0-cli-") as td:
            bdir = Path(td) / "cli"
            p1 = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "wp000_integrated_qualification.py"), "run", "--bundle-dir", str(bdir)],
                capture_output=True, text=True, check=True, timeout=300,
            )
            self.assertTrue(json.loads(p1.stdout)["ok"])
            p2 = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "wp000_integrated_qualification.py"), "verify-bundle", "--bundle-dir", str(bdir)],
                capture_output=True, text=True, check=True, timeout=30,
            )
            self.assertEqual(json.loads(p2.stdout)["state"], "verified")


if __name__ == "__main__":
    unittest.main()
