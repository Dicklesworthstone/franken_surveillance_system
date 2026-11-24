#!/usr/bin/env python3
"""Unit, tamper, expiry, and fault-mode tests for WP-020 integrated qualification (WPQ-020)."""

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

import wp020_integrated_qualification as wp020  # noqa: E402


class Wp020IntegratedQualificationTests(unittest.TestCase):
    FIXED_NOW = dt.datetime(2026, 11, 22, 23, 45, 0, tzinfo=dt.timezone.utc)

    def test_clean_run_verify_and_expiry_checks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wp020-ok-") as td:
            bdir = Path(td)
            res = wp020.run_wp020_qualification(
                REPO_ROOT, bdir, seed=20260831, expiry_hours=24, now_utc=self.FIXED_NOW
            )
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["state"], "passed")
            self.assertEqual(res["refId"], "WPQ-020")

            contracts = json.loads(
                (bdir / res["childArtifacts"]["wp020_contracts_and_formal_specs"]["relativePath"]).read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(contracts["runtimeTestsCount"], 14)
            self.assertEqual(contracts["productionModulesCount"], 13)
            self.assertEqual(contracts["formalSpecsCount"], 7)
            self.assertTrue(contracts["tokioAbsentInRuntime"])

            ver = wp020.verify_bundle(bdir, now_utc=self.FIXED_NOW + dt.timedelta(hours=1))
            self.assertTrue(ver["ok"], ver.get("findings"))
            self.assertEqual(ver["state"], "verified")

            ver_exp = wp020.verify_bundle(bdir, now_utc=self.FIXED_NOW + dt.timedelta(hours=25))
            self.assertFalse(ver_exp["ok"])
            self.assertTrue(any("expired" in f for f in ver_exp["findings"]))

    def test_tampered_child_artifact_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wp020-tamper-") as td:
            bdir = Path(td)
            res = wp020.run_wp020_qualification(
                REPO_ROOT, bdir, seed=20260831, now_utc=self.FIXED_NOW
            )
            self.assertTrue(res["ok"])
            child_rel = res["childArtifacts"]["wp020_vertical_runtime_oracle"]["relativePath"]
            (bdir / child_rel).write_text("{\"tampered\":true}\n", encoding="utf-8")
            ver = wp020.verify_bundle(bdir, now_utc=self.FIXED_NOW)
            self.assertFalse(ver["ok"])
            self.assertTrue(any("sha256 mismatch" in f for f in ver["findings"]))

    def test_all_fault_modes_fail_closed(self) -> None:
        for mode in sorted(wp020.VALID_FAULT_MODES - {"none"}):
            with self.subTest(fault_mode=mode):
                with tempfile.TemporaryDirectory(prefix=f"wp020-{mode}-") as td:
                    bdir = Path(td)
                    res = wp020.run_wp020_qualification(
                        REPO_ROOT,
                        bdir,
                        seed=20260831,
                        fault_mode=mode,
                        now_utc=self.FIXED_NOW,
                    )
                    self.assertFalse(res["ok"], f"fault mode {mode} unexpectedly passed")
                    ver = wp020.verify_bundle(bdir, now_utc=self.FIXED_NOW)
                    self.assertFalse(ver["ok"])


if __name__ == "__main__":
    unittest.main()
