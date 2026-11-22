#!/usr/bin/env python3
"""tests/test_ql_lab_001_lane.py — Reusable `QL-LAB-001` (deterministic_lab)
unit, virtual-time replay, DPOR exploration, obligation-leak, fault-matrix,
expiry, tamper, and standalone verification tests (`fss-x4a.29.3`).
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

import ql_lab_lane  # noqa: E402


class TestQlLab001Lane(unittest.TestCase):
    def test_nominal_deterministic_lab_and_standalone_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-ql-lab-nom-") as td:
            b1 = Path(td) / "b1"
            b2 = Path(td) / "b2"
            fixed_now = dt.datetime(2026, 8, 31, 12, 0, 0, tzinfo=dt.timezone.utc)
            r1 = ql_lab_lane.run_lab_lane(REPO_ROOT, b1, seed=20260831, schedules=16, expiry_hours=24, now_utc=fixed_now)
            r2 = ql_lab_lane.run_lab_lane(REPO_ROOT, b2, seed=20260831, schedules=16, expiry_hours=24, now_utc=fixed_now)
            self.assertTrue(r1["ok"], r1)
            self.assertTrue(r2["ok"], r2)
            self.assertEqual(r1["laneId"], "QL-LAB-001")
            self.assertEqual(r1["scope"], "linux-x86_64")
            self.assertEqual(r1["directCommand"], "scripts/qualify.sh --lane lab")
            self.assertEqual(
                r1["childArtifacts"]["virtual_time_replay_oracle"]["proofDigest"],
                r2["childArtifacts"]["virtual_time_replay_oracle"]["proofDigest"],
            )
            self.assertEqual(
                r1["childArtifacts"]["dpor_schedule_exploration_oracle"]["proofDigest"],
                r2["childArtifacts"]["dpor_schedule_exploration_oracle"]["proofDigest"],
            )

            self.assertTrue(ql_lab_lane.verify_bundle(b1, now_utc=fixed_now + dt.timedelta(hours=1))["ok"])
            self.assertFalse(ql_lab_lane.verify_bundle(b1, now_utc=fixed_now + dt.timedelta(hours=25))["ok"])

            rel = r1["childArtifacts"]["cancellation_and_obligation_oracle"]["relativePath"]
            (b1 / rel).write_text('{"tampered":true}\n', encoding="utf-8")
            self.assertFalse(ql_lab_lane.verify_bundle(b1, now_utc=fixed_now + dt.timedelta(hours=1))["ok"])

    def test_fault_matrix_never_promotes_non_pass_and_resumes(self) -> None:
        expected = {
            "dirty_closure": "failed_dirty_closure",
            "toolchain_drift": "failed_toolchain_drift",
            "expired_prerequisite": "failed_expired_prerequisite",
            "nondeterministic_trace": "failed_nondeterministic_trace",
            "obligation_leak": "failed_obligation_leak",
            "orphan_task": "failed_orphan_task",
            "capacity_pressure": "quarantined_out_of_space",
            "cancel": "cancelled",
            "corrupt_receipt": "failed_corrupt_receipt",
            "unsupported_tuple": "unsupported_tuple",
            "unavailable_host": "unavailable_host",
        }
        with tempfile.TemporaryDirectory(prefix="test-ql-lab-faults-") as td:
            base = Path(td)
            for mode, want_state in expected.items():
                bdir = base / f"bundle-{mode}"
                res = ql_lab_lane.run_lab_lane(REPO_ROOT, bdir, fault_mode=mode)
                self.assertFalse(res["ok"], f"{mode} must fail closed")
                self.assertEqual(res["state"], want_state, res)
                self.assertFalse(ql_lab_lane.verify_bundle(bdir)["ok"])

            resumed = base / "bundle-resumed"
            self.assertTrue(ql_lab_lane.run_lab_lane(REPO_ROOT, resumed, fault_mode="none")["ok"])
            self.assertTrue(ql_lab_lane.verify_bundle(resumed)["ok"])

    def test_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-ql-lab-cli-") as td:
            bdir = Path(td) / "cli"
            p1 = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "ql_lab_lane.py"), "run", "--bundle-dir", str(bdir)],
                capture_output=True, text=True, check=True, timeout=120,
            )
            self.assertTrue(json.loads(p1.stdout)["ok"])
            p2 = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "ql_lab_lane.py"), "verify-bundle", "--bundle-dir", str(bdir)],
                capture_output=True, text=True, check=True, timeout=30,
            )
            self.assertEqual(json.loads(p2.stdout)["state"], "verified")


if __name__ == "__main__":
    unittest.main()
