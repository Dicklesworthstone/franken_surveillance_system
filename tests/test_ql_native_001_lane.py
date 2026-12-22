#!/usr/bin/env python3
"""tests/test_ql_native_001_lane.py — Unit, native-host enforcement,
cross-compile refusal, fault-matrix, expiry, tamper, and standalone bundle
verification tests for `QL-NATIVE-001` (`fss-x4a.29.20`).
"""

from __future__ import annotations

import datetime as dt
import json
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


class TestQlNative001Lane(unittest.TestCase):
    def test_rehearsal_cannot_pass_live_verification(self) -> None:
        host_triple = ql_native_lane.detect_host_triple()
        with tempfile.TemporaryDirectory(prefix="test-ql-native-nom-") as td:
            bundle = Path(td) / "bundle"
            fixed_now = dt.datetime(2026, 8, 31, 12, 0, 0, tzinfo=dt.timezone.utc)
            res = ql_native_lane.run_native_lane(
                REPO_ROOT,
                bundle,
                lane_id="QL-NATIVE-001",
                host_id="linux-native-01",
                target=host_triple,
                execution_mode="harness_self_test",
                seed=20260831,
                expiry_hours=24,
                now_utc=fixed_now,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["laneId"], "QL-NATIVE-001")
            self.assertEqual(res["state"], "passed")
            self.assertFalse(res["identity"]["liveNativeHostProven"])
            self.assertEqual(len(res["childArtifacts"]), 7)
            self.assertIn("rel_inv_005", res["childArtifacts"])
            self.assertFalse(ql_native_lane.verify_bundle(
                bundle, require_live_native_host=True, now_utc=fixed_now,
            )["ok"])
            ver = ql_native_lane.verify_bundle(
                bundle,
                lane_id="QL-NATIVE-001",
                require_live_native_host=False,
                now_utc=fixed_now + dt.timedelta(hours=1),
            )
            self.assertTrue(ver["ok"], ver)
            self.assertEqual(ver["state"], "verified")

            # Expiry fails closed.
            exp_ver = ql_native_lane.verify_bundle(
                bundle,
                lane_id="QL-NATIVE-001",
                now_utc=fixed_now + dt.timedelta(hours=25),
            )
            self.assertFalse(exp_ver["ok"])
            self.assertTrue(any("expired" in f for f in exp_ver["findings"]))

            # Tampering a child artifact fails closed.
            eq_rel = res["childArtifacts"]["direct_vs_dsr_native_equivalence"]["relativePath"]
            (bundle / eq_rel).write_text('{"tampered":true}\n', encoding="utf-8")
            tamper_ver = ql_native_lane.verify_bundle(
                bundle,
                lane_id="QL-NATIVE-001",
                now_utc=fixed_now + dt.timedelta(hours=1),
            )
            self.assertFalse(tamper_ver["ok"])
            self.assertTrue(any("sha256 mismatch" in f for f in tamper_ver["findings"]))

    def test_cross_platform_target_on_non_matching_host_fails_closed(self) -> None:
        host_triple = ql_native_lane.detect_host_triple()
        foreign_target = "aarch64-apple-darwin" if host_triple != "aarch64-apple-darwin" else "x86_64-pc-windows-msvc"
        with tempfile.TemporaryDirectory(prefix="test-ql-native-cross-") as td:
            bdir = Path(td) / "cross"
            res = ql_native_lane.run_native_lane(
                REPO_ROOT,
                bdir,
                lane_id="QL-NATIVE-001",
                target=foreign_target,
                execution_mode="live_native",
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["state"], "unavailable_native_host")
            self.assertFalse(res["identity"]["liveNativeHostProven"])
            self.assertFalse(ql_native_lane.verify_bundle(bdir, lane_id="QL-NATIVE-001")["ok"])

    def test_fault_matrix_never_promotes_non_pass_and_resumes_cleanly(self) -> None:
        host_triple = ql_native_lane.detect_host_triple()
        expected_states = {
            "dirty_closure": "failed_dirty_closure",
            "capacity_pressure": "quarantined_out_of_space",
            "cancel": "cancelled",
            "corrupt_receipt": "failed_corrupt_receipt",
            "cross_compile_attempt": "failed_cross_compile_refused",
            "unavailable_native_host": "unavailable_native_host",
            "partial_matrix": "failed_partial_matrix",
            "toolchain_drift": "failed_toolchain_drift",
            "expired_prerequisite": "failed_expired_prerequisite",
            "unsupported_tuple": "unsupported_tuple",
        }
        with tempfile.TemporaryDirectory(prefix="test-ql-native-faults-") as td:
            base = Path(td)
            for mode, want_state in expected_states.items():
                bdir = base / f"bundle-{mode}"
                res = ql_native_lane.run_native_lane(
                    REPO_ROOT,
                    bdir,
                    lane_id="QL-NATIVE-001",
                    target=host_triple,
                    execution_mode="harness_self_test",
                    fault_mode=mode,
                )
                self.assertFalse(res["ok"], f"{mode} must fail closed")
                self.assertEqual(res["state"], want_state, res)
                ver = ql_native_lane.verify_bundle(bdir, lane_id="QL-NATIVE-001")
                self.assertFalse(ver["ok"], f"standalone verifier must reject non-pass {mode}")

            resumed = base / "bundle-resumed"
            ok_res = ql_native_lane.run_native_lane(
                REPO_ROOT,
                resumed,
                lane_id="QL-NATIVE-001",
                target=host_triple,
                execution_mode="harness_self_test",
                fault_mode="none",
            )
            self.assertTrue(ok_res["ok"], ok_res)
            self.assertTrue(ql_native_lane.verify_bundle(resumed)["ok"])
            self.assertFalse(ql_native_lane.verify_bundle(resumed, require_live_native_host=True)["ok"])

    def test_lane_shell_entrypoint_and_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-ql-native-cli-") as td:
            bdir = Path(td) / "cli-bundle"
            p_run = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "ql_native_lane.py"), "run", "--lane-id", "QL-NATIVE-001",
                 "--execution-mode", "harness_self_test", "--simulated-host-triple", "x86_64-unknown-linux-gnu",
                 "--bundle-dir", str(bdir)],
                capture_output=True,
                text=True,
                check=True,
                timeout=120,
            )
            doc = json.loads(p_run.stdout)
            self.assertTrue(doc["ok"], doc)
            p_ver = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "ql_native_lane.py"), "verify-bundle", "--lane-id", "QL-NATIVE-001", "--bundle-dir", str(bdir), "--require-live-native-host"],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            vdoc = json.loads(p_ver.stdout)
            self.assertEqual(p_ver.returncode, 1)
            self.assertFalse(vdoc["ok"], vdoc)
            self.assertEqual(vdoc["state"], "verification_failed")

            p_sh = subprocess.run(
                ["bash", str(SCRIPTS_DIR / "lanes" / "native.sh")],
                env={**os.environ, "FSS_NATIVE_EXECUTION_MODE": "harness_self_test",
                     "FSS_NATIVE_BUNDLE_DIR": str(Path(td) / "direct")},
                capture_output=True,
                text=True,
                check=True,
                timeout=120,
            )
            self.assertIn("QL-NATIVE-001 verified", p_sh.stdout)


if __name__ == "__main__":
    unittest.main()
