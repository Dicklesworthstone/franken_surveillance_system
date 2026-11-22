#!/usr/bin/env python3
"""tests/test_ql_windows_001_lane.py — Reusable `QL-WINDOWS-001` (windows-x86_64)
native_release lane unit, honest non-Windows host refusal, harness self-test,
fault-matrix, expiry, tamper, and standalone verification tests (`fss-x4a.29.14`).
"""

from __future__ import annotations

import datetime as dt
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ql_native_lane  # noqa: E402


class TestQlWindows001Lane(unittest.TestCase):
    def test_live_mode_fails_closed_on_non_windows_x86_64_host(self) -> None:
        if ql_native_lane.detect_host_triple() == "x86_64-pc-windows-msvc":
            return
        with tempfile.TemporaryDirectory(prefix="test-ql-win-live-refuse-") as td:
            bdir = Path(td) / "live-on-non-windows"
            res = ql_native_lane.run_native_lane(
                REPO_ROOT,
                bdir,
                lane_id="QL-WINDOWS-001",
                target="x86_64-pc-windows-msvc",
                execution_mode="live_native",
            )
            self.assertFalse(res["ok"], "live windows-x86_64 lane must fail closed on non-windows host")
            self.assertEqual(res["state"], "unavailable_native_host")
            self.assertFalse(res["identity"]["liveNativeHostProven"])
            self.assertFalse(ql_native_lane.verify_bundle(bdir, lane_id="QL-WINDOWS-001")["ok"])

    def test_reusable_harness_self_test_and_live_gate_separation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-ql-win-self-") as td:
            bdir = Path(td) / "bundle"
            fixed_now = dt.datetime(2026, 8, 31, 12, 0, 0, tzinfo=dt.timezone.utc)
            res = ql_native_lane.run_native_lane(
                REPO_ROOT,
                bdir,
                lane_id="QL-WINDOWS-001",
                host_id="windows-x86_64-harness-sim",
                target="x86_64-pc-windows-msvc",
                execution_mode="harness_self_test",
                simulated_host_triple="x86_64-pc-windows-msvc",
                seed=20260831,
                expiry_hours=24,
                now_utc=fixed_now,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["laneId"], "QL-WINDOWS-001")
            self.assertEqual(res["scope"], "windows-x86_64")
            self.assertEqual(res["dsrCommand"], "dsr build --target windows/amd64")
            self.assertEqual(
                res["requiredEvidence"],
                "Clean snapshot native build, tests, package, SBOM, signatures, smoke, and receipt",
            )
            # Harness self-test NEVER claims liveNativeHostProven=True!
            self.assertFalse(res["identity"]["liveNativeHostProven"])

            # Standalone harness verification passes, while release-gate require_live_native_host=True MUST refuse it!
            self.assertTrue(
                ql_native_lane.verify_bundle(bdir, lane_id="QL-WINDOWS-001", require_live_native_host=False, now_utc=fixed_now + dt.timedelta(hours=1))["ok"]
            )
            strict_ver = ql_native_lane.verify_bundle(
                bdir, lane_id="QL-WINDOWS-001", require_live_native_host=True, now_utc=fixed_now + dt.timedelta(hours=1)
            )
            self.assertFalse(strict_ver["ok"])
            self.assertTrue(any("liveNativeHostProven" in f for f in strict_ver["findings"]))

            # Expiry & tamper fail closed.
            self.assertFalse(
                ql_native_lane.verify_bundle(bdir, lane_id="QL-WINDOWS-001", now_utc=fixed_now + dt.timedelta(hours=25))["ok"]
            )
            eq_rel = res["childArtifacts"]["direct_vs_dsr_native_equivalence"]["relativePath"]
            (bdir / eq_rel).write_text('{"tampered":true}\n', encoding="utf-8")
            self.assertFalse(
                ql_native_lane.verify_bundle(bdir, lane_id="QL-WINDOWS-001", now_utc=fixed_now + dt.timedelta(hours=1))["ok"]
            )

    def test_fault_matrix_and_shell_entrypoint(self) -> None:
        expected_states = {
            "dirty_closure": "failed_dirty_closure",
            "toolchain_drift": "failed_toolchain_drift",
            "expired_prerequisite": "failed_expired_prerequisite",
            "partial_matrix": "failed_partial_matrix",
            "cross_compile_attempt": "failed_cross_compile_refused",
            "unavailable_native_host": "unavailable_native_host",
            "capacity_pressure": "quarantined_out_of_space",
            "cancel": "cancelled",
            "corrupt_receipt": "failed_corrupt_receipt",
        }
        with tempfile.TemporaryDirectory(prefix="test-ql-win-faults-") as td:
            base = Path(td)
            wrong = ql_native_lane.run_native_lane(
                REPO_ROOT, base / "wrong-target", lane_id="QL-WINDOWS-001", target="x86_64-unknown-linux-gnu"
            )
            self.assertFalse(wrong["ok"])
            self.assertEqual(wrong["state"], "unsupported_tuple")

            for mode, want_state in expected_states.items():
                bdir = base / f"fault-{mode}"
                res = ql_native_lane.run_native_lane(
                    REPO_ROOT,
                    bdir,
                    lane_id="QL-WINDOWS-001",
                    execution_mode="harness_self_test",
                    simulated_host_triple="x86_64-pc-windows-msvc",
                    fault_mode=mode,
                )
                self.assertFalse(res["ok"])
                self.assertEqual(res["state"], want_state)
                self.assertFalse(ql_native_lane.verify_bundle(bdir, lane_id="QL-WINDOWS-001")["ok"])

        env = dict(os.environ)
        env["FSS_NATIVE_EXECUTION_MODE"] = "harness_self_test"
        proc = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "lanes" / "windows_native.sh")],
            capture_output=True,
            text=True,
            check=True,
            env=env,
            timeout=120,
        )
        self.assertIn("QL-WINDOWS-001 verified", proc.stdout)


if __name__ == "__main__":
    unittest.main()
