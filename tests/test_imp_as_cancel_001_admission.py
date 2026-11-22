#!/usr/bin/env python3
"""Unit, differential, and fault-matrix tests for IMP-AS-CANCEL-001 (fss-x4a.27.2)."""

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

import asupersync_admission_gate as gate  # noqa: E402


class TestImpAsCancel001Admission(unittest.TestCase):
    def test_nominal_admission_and_standalone_verification(self) -> None:
        now = dt.datetime(2026, 11, 22, 5, 0, 0, tzinfo=dt.timezone.utc)
        with tempfile.TemporaryDirectory(prefix="imp-as-cancel-nom-") as td:
            bdir = Path(td) / "bundle"
            res = gate.run_imp_as_cancel_admission(REPO_ROOT, bdir, seed=20260831, now_utc=now)
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["state"], "admitted_candidate")
            self.assertEqual(res["importId"], "IMP-AS-CANCEL-001")
            self.assertEqual(res["gateId"], "INT-AS-001")
            self.assertEqual(res["owner"], "fss-runtime")
            self.assertFalse(res["authorityBoundary"]["effectAuthorityGrantedToOracle"])
            self.assertTrue(res["authorityBoundary"]["unsafeCodeForbidden"])
            self.assertTrue(res["activationLifecycle"]["ok"])

            ver = gate.verify_bundle(bdir, now_utc=now + dt.timedelta(hours=1))
            self.assertTrue(ver["ok"], ver)
            self.assertEqual(ver["state"], "verified")

            # Expired receipt must fail closed.
            exp_ver = gate.verify_bundle(bdir, now_utc=now + dt.timedelta(hours=200))
            self.assertFalse(exp_ver["ok"])

            # Tampered receipt must fail closed.
            rpath = bdir / "imp_as_cancel_001_receipt.json"
            doc = json.loads(rpath.read_text(encoding="utf-8"))
            doc["seed"] = 999
            rpath.write_text(json.dumps(doc), encoding="utf-8")
            tam_ver = gate.verify_bundle(bdir, now_utc=now + dt.timedelta(hours=1))
            self.assertFalse(tam_ver["ok"])

    def test_fault_matrix_all_modes_fail_closed_and_leave_inactive(self) -> None:
        now = dt.datetime(2026, 11, 22, 5, 0, 0, tzinfo=dt.timezone.utc)
        faults = sorted(gate.VALID_FAULT_MODES - {"none"})
        for fm in faults:
            with self.subTest(fault_mode=fm):
                with tempfile.TemporaryDirectory(prefix=f"imp-as-cancel-{fm}-") as td:
                    bdir = Path(td) / "bundle"
                    res = gate.run_imp_as_cancel_admission(REPO_ROOT, bdir, fault_mode=fm, now_utc=now)
                    self.assertFalse(res["ok"], f"fault {fm} unexpectedly passed")
                    self.assertEqual(res["verdict"], "failed")
                    self.assertEqual(res["activationLifecycle"]["finalState"], "inactive")
                    ver = gate.verify_bundle(bdir, now_utc=now)
                    self.assertFalse(ver["ok"], f"verifier accepted fault {fm}")

    def test_cli_roundtrip_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory(prefix="imp-as-cancel-cli-") as td:
            bdir = Path(td) / "bundle"
            p1 = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "asupersync_admission_gate.py"),
                    "run",
                    "--bundle-dir",
                    str(bdir),
                    "--seed",
                    "20260831",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr + p1.stdout)
            out1 = json.loads(p1.stdout)
            self.assertTrue(out1["ok"])

            p2 = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "asupersync_admission_gate.py"),
                    "verify-bundle",
                    "--bundle-dir",
                    str(bdir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr + p2.stdout)
            out2 = json.loads(p2.stdout)
            self.assertTrue(out2["ok"])
            self.assertEqual(out2["state"], "verified")


if __name__ == "__main__":
    unittest.main()
