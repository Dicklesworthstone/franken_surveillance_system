#!/usr/bin/env python3
"""Unit, tamper, expiry, and fault-mode tests for GOAL-016 safe extensibility."""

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

import goal016_safe_extensibility_qualification as g16  # noqa: E402


class Goal016SafeExtensibilityTests(unittest.TestCase):
    FIXED_NOW = dt.datetime(2026, 11, 23, 0, 40, 0, tzinfo=dt.timezone.utc)

    def test_clean_run_verify_and_expiry_checks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="goal016-ok-") as td:
            bdir = Path(td)
            res = g16.run_goal016_qualification(
                REPO_ROOT, bdir, seed=20260831, expiry_hours=24, now_utc=self.FIXED_NOW
            )
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["state"], "passed")
            self.assertEqual(res["refId"], "GOAL-016")

            seams = json.loads(
                (bdir / res["childArtifacts"]["goal016_six_protocol_seams"]["relativePath"]).read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(seams["seamsVerifiedCount"], 6)
            self.assertTrue(seams["goalWordingRetained"])

            ver = g16.verify_bundle(bdir, now_utc=self.FIXED_NOW + dt.timedelta(hours=1))
            self.assertTrue(ver["ok"], ver.get("findings"))
            self.assertEqual(ver["state"], "verified")

            ver_exp = g16.verify_bundle(bdir, now_utc=self.FIXED_NOW + dt.timedelta(hours=25))
            self.assertFalse(ver_exp["ok"])
            self.assertTrue(any("expired" in f for f in ver_exp["findings"]))

    def test_tampered_child_artifact_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="goal016-tamper-") as td:
            bdir = Path(td)
            res = g16.run_goal016_qualification(
                REPO_ROOT, bdir, seed=20260831, now_utc=self.FIXED_NOW
            )
            self.assertTrue(res["ok"])
            child_rel = res["childArtifacts"]["goal016_trust_root_isolation_oracle"]["relativePath"]
            (bdir / child_rel).write_text("{\"tampered\":true}\n", encoding="utf-8")
            ver = g16.verify_bundle(bdir, now_utc=self.FIXED_NOW)
            self.assertFalse(ver["ok"])
            self.assertTrue(any("sha256 mismatch" in f for f in ver["findings"]))

    def test_all_fault_modes_fail_closed(self) -> None:
        for mode in sorted(g16.VALID_FAULT_MODES - {"none"}):
            with self.subTest(fault_mode=mode):
                with tempfile.TemporaryDirectory(prefix=f"goal016-{mode}-") as td:
                    bdir = Path(td)
                    res = g16.run_goal016_qualification(
                        REPO_ROOT,
                        bdir,
                        seed=20260831,
                        fault_mode=mode,
                        now_utc=self.FIXED_NOW,
                    )
                    self.assertFalse(res["ok"], f"fault mode {mode} unexpectedly passed")
                    ver = g16.verify_bundle(bdir, now_utc=self.FIXED_NOW)
                    self.assertFalse(ver["ok"])


if __name__ == "__main__":
    unittest.main()
