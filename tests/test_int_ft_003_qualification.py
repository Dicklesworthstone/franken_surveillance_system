#!/usr/bin/env python3
"""Unit, composition, and fault-matrix tests for INT-FT-003 (fss-x4a.27.56.18)."""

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

import int_ft_003_qualification as gate  # noqa: E402


class TestIntFt003Qualification(unittest.TestCase):
    def test_nominal_gate_and_recursive_standalone_verification(self) -> None:
        now = dt.datetime(2026, 11, 22, 5, 0, 0, tzinfo=dt.timezone.utc)
        with tempfile.TemporaryDirectory(prefix="int-ft-003-nom-") as td:
            bdir = Path(td) / "bundle"
            res = gate.run_int_ft_003_qualification(REPO_ROOT, bdir, seed=20260831, now_utc=now)
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["state"], "passed")
            self.assertEqual(res["gateId"], "INT-FT-003")
            self.assertTrue(res["compositionReport"]["aaInstrumentationExact"])
            self.assertTrue(res["compositionReport"]["thermalFallbackPreservesSafetyFloor"])

            ver = gate.verify_bundle(bdir, now_utc=now + dt.timedelta(hours=1))
            self.assertTrue(ver["ok"], ver)
            self.assertFalse(gate.verify_bundle(bdir, now_utc=now + dt.timedelta(hours=200))["ok"])

            # Tamper embedded child receipt -> recursive verifier MUST reject!
            child_r = bdir / "children" / "imp_ftorch_kernel_001" / "imp_ftorch_kernel_001_receipt.json"
            cdoc = json.loads(child_r.read_text(encoding="utf-8"))
            cdoc["seed"] = 999
            child_r.write_text(json.dumps(cdoc), encoding="utf-8")
            self.assertFalse(gate.verify_bundle(bdir, now_utc=now + dt.timedelta(hours=1))["ok"])

    def test_child_bundle_substitution_and_path_traversal_rejected(self) -> None:
        now = dt.datetime(2026, 11, 22, 5, 0, 0, tzinfo=dt.timezone.utc)
        with tempfile.TemporaryDirectory(prefix="int-ft-003-subst-") as td:
            bdir = Path(td) / "bundle"
            res = gate.run_int_ft_003_qualification(REPO_ROOT, bdir, seed=20260831, now_utc=now)
            self.assertTrue(res["ok"])

            # Swap in a separately valid IMP-FTORCH-KERNEL-001 bundle generated with a different seed!
            import frankentorch_kernel_admission as kgate
            kgate.run_imp_ftorch_kernel_admission(REPO_ROOT, bdir / "children" / "imp_ftorch_kernel_001", seed=424242, now_utc=now)
            subst_ver = gate.verify_bundle(bdir, now_utc=now + dt.timedelta(hours=1))
            self.assertFalse(subst_ver["ok"])
            self.assertTrue(any("substitution mismatch" in f for f in subst_ver["findings"]), subst_ver["findings"])

            # Path traversal attempt in a re-signed receipt must fail closed.
            rpath = bdir / "int_ft_003_root_receipt.json"
            doc = json.loads(rpath.read_text(encoding="utf-8"))
            doc["consumedMembers"]["IMP-FTORCH-KERNEL-001"]["bundleRelDir"] = "../../../tmp"
            body = {k: v for k, v in doc.items() if k != "bundleDigest"}
            doc["bundleDigest"] = gate.ft_base.sha256_bytes(gate.ft_base.canonical_json_bytes(body))
            rpath.write_text(json.dumps(doc), encoding="utf-8")
            trav_ver = gate.verify_bundle(bdir, now_utc=now + dt.timedelta(hours=1))
            self.assertFalse(trav_ver["ok"])
            self.assertTrue(any("escapes bundle directory" in f for f in trav_ver["findings"]), trav_ver["findings"])

    def test_fault_matrix_all_modes_fail_closed(self) -> None:
        now = dt.datetime(2026, 11, 22, 5, 0, 0, tzinfo=dt.timezone.utc)
        for fm in sorted(gate.VALID_FAULT_MODES - {"none"}):
            with self.subTest(fault_mode=fm):
                with tempfile.TemporaryDirectory(prefix=f"int-ft-003-{fm}-") as td:
                    bdir = Path(td) / "bundle"
                    res = gate.run_int_ft_003_qualification(REPO_ROOT, bdir, fault_mode=fm, now_utc=now)
                    self.assertFalse(res["ok"], f"fault {fm} unexpectedly passed")
                    self.assertEqual(res["activationLifecycle"]["finalState"], "inactive")
                    self.assertFalse(gate.verify_bundle(bdir, now_utc=now)["ok"])

    def test_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="int-ft-003-cli-") as td:
            bdir = Path(td) / "bundle"
            p1 = subprocess.run(
                [sys.executable, str(REPO_ROOT / "scripts" / "int_ft_003_qualification.py"), "run", "--bundle-dir", str(bdir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr + p1.stdout)
            self.assertTrue(json.loads(p1.stdout)["ok"])
            p2 = subprocess.run(
                [sys.executable, str(REPO_ROOT / "scripts" / "int_ft_003_qualification.py"), "verify-bundle", "--bundle-dir", str(bdir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr + p2.stdout)
            self.assertTrue(json.loads(p2.stdout)["ok"])


if __name__ == "__main__":
    unittest.main()
