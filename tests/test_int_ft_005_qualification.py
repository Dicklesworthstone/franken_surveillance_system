#!/usr/bin/env python3
"""Unit, tamper, expiry, and fault-mode tests for INT-FT-005 accelerator qualification."""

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

import int_ft_005_qualification as ift5  # noqa: E402


class IntFt005QualificationTests(unittest.TestCase):
    FIXED_NOW = dt.datetime(2026, 11, 22, 23, 55, 0, tzinfo=dt.timezone.utc)

    def test_clean_run_verify_and_expiry_checks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="int-ft-005-ok-") as td:
            bdir = Path(td)
            res = ift5.run_int_ft_005_qualification(
                REPO_ROOT, bdir, seed=20260831, expiry_hours=24, now_utc=self.FIXED_NOW
            )
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["state"], "passed")
            self.assertEqual(res["refId"], "INT-FT-005")

            contracts = json.loads(
                (bdir / res["childArtifacts"]["int_ft_005_contracts_and_purity"]["relativePath"]).read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(contracts["verifiedFilesCount"], 5)
            self.assertTrue(contracts["specMirrorParity"])

            ver = ift5.verify_bundle(bdir, now_utc=self.FIXED_NOW + dt.timedelta(hours=1))
            self.assertTrue(ver["ok"], ver.get("findings"))
            self.assertEqual(ver["state"], "verified")

            ver_exp = ift5.verify_bundle(bdir, now_utc=self.FIXED_NOW + dt.timedelta(hours=25))
            self.assertFalse(ver_exp["ok"])
            self.assertTrue(any("expired" in f for f in ver_exp["findings"]))

    def test_tampered_child_artifact_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="int-ft-005-tamper-") as td:
            bdir = Path(td)
            res = ift5.run_int_ft_005_qualification(
                REPO_ROOT, bdir, seed=20260831, now_utc=self.FIXED_NOW
            )
            self.assertTrue(res["ok"])
            child_rel = res["childArtifacts"]["int_ft_005_tuple_and_fault_oracle"]["relativePath"]
            (bdir / child_rel).write_text("{\"tampered\":true}\n", encoding="utf-8")
            ver = ift5.verify_bundle(bdir, now_utc=self.FIXED_NOW)
            self.assertFalse(ver["ok"])
            self.assertTrue(any("sha256 mismatch" in f for f in ver["findings"]))

    def test_all_fault_modes_fail_closed(self) -> None:
        for mode in sorted(ift5.VALID_FAULT_MODES - {"none"}):
            with self.subTest(fault_mode=mode):
                with tempfile.TemporaryDirectory(prefix=f"int-ft-005-{mode}-") as td:
                    bdir = Path(td)
                    res = ift5.run_int_ft_005_qualification(
                        REPO_ROOT,
                        bdir,
                        seed=20260831,
                        fault_mode=mode,
                        now_utc=self.FIXED_NOW,
                    )
                    self.assertFalse(res["ok"], f"fault mode {mode} unexpectedly passed")
                    ver = ift5.verify_bundle(bdir, now_utc=self.FIXED_NOW)
                    self.assertFalse(ver["ok"])


if __name__ == "__main__":
    unittest.main()
