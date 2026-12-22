#!/usr/bin/env python3
"""tests/test_ql_perf_001_lane.py — Unit, same-binary A/A/B, no-free-wins,
fault-matrix, expiry, tamper, and standalone bundle verification tests for
`QL-PERF-001` (`fss-x4a.29.19`).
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

import ql_perf_lane  # noqa: E402


class TestQlPerf001Lane(unittest.TestCase):
    def test_nominal_same_binary_aab_and_standalone_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-ql-perf-nom-") as td:
            bundle = Path(td) / "bundle"
            fixed_now = dt.datetime(2026, 8, 31, 12, 0, 0, tzinfo=dt.timezone.utc)
            res = ql_perf_lane.run_perf_lane(
                REPO_ROOT,
                bundle,
                host_id="linux-perf-01",
                target="x86_64-unknown-linux-gnu",
                seed=20260831,
                samples=15,
                expiry_hours=24,
                now_utc=fixed_now,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["laneId"], "QL-PERF-001")
            self.assertEqual(res["state"], "passed")
            self.assertEqual(len(res["childArtifacts"]), 3)

            aab_doc = json.loads((bundle / res["childArtifacts"]["same_binary_aab"]["relativePath"]).read_text(encoding="utf-8"))
            self.assertTrue(aab_doc["semanticDigestsMatch"])
            self.assertEqual(aab_doc["referenceDigest"], aab_doc["candidateDigest"])
            for arm in ("A1", "A2", "B"):
                self.assertEqual(aab_doc["distributions"][arm]["sampleCount"], 15)
                self.assertGreaterEqual(aab_doc["distributions"][arm]["p99Ns"], aab_doc["distributions"][arm]["p50Ns"])

            # Standalone verification succeeds within expiry window.
            ver = ql_perf_lane.verify_bundle(bundle, now_utc=fixed_now + dt.timedelta(hours=1))
            self.assertTrue(ver["ok"], ver)
            self.assertEqual(ver["state"], "verified")

            # Expiry fails closed.
            exp_ver = ql_perf_lane.verify_bundle(bundle, now_utc=fixed_now + dt.timedelta(hours=25))
            self.assertFalse(exp_ver["ok"])
            self.assertTrue(any("expired" in f for f in exp_ver["findings"]))

            # Tampering workload manifest fails closed.
            wm_rel = res["childArtifacts"]["workload_manifest"]["relativePath"]
            (bundle / wm_rel).write_text('{"tampered":true}\n', encoding="utf-8")
            tamper_ver = ql_perf_lane.verify_bundle(bundle, now_utc=fixed_now + dt.timedelta(hours=1))
            self.assertFalse(tamper_ver["ok"])
            self.assertTrue(any("sha256 mismatch" in f for f in tamper_ver["findings"]))

    def test_fault_matrix_never_promotes_non_pass_or_free_win_and_resumes(self) -> None:
        expected_states = {
            "dirty_closure": "failed_dirty_closure",
            "capacity_pressure": "quarantined_out_of_space",
            "cancel": "cancelled",
            "corrupt_receipt": "failed_corrupt_receipt",
            "semantic_digest_mismatch": "failed_semantic_digest_mismatch",
            "noise_floor_exceeded": "failed_performance_noise",
            "thermal_drift": "failed_thermal_drift",
            "regression_threshold_breached": "failed_regression_threshold",
            "unsupported_tuple": "unsupported_tuple",
            "missing_oracle": "unavailable_oracle",
        }
        with tempfile.TemporaryDirectory(prefix="test-ql-perf-faults-") as td:
            base = Path(td)
            for mode, want_state in expected_states.items():
                bdir = base / f"bundle-{mode}"
                res = ql_perf_lane.run_perf_lane(REPO_ROOT, bdir, samples=9, fault_mode=mode)
                self.assertFalse(res["ok"], f"{mode} must fail closed")
                self.assertEqual(res["state"], want_state, res)
                ver = ql_perf_lane.verify_bundle(bdir)
                self.assertFalse(ver["ok"], f"standalone verifier must reject non-pass {mode}")

            # Clean resume into a fresh bundle directory succeeds after fault.
            resumed = base / "bundle-resumed"
            ok_res = ql_perf_lane.run_perf_lane(REPO_ROOT, resumed, samples=11, fault_mode="none")
            self.assertTrue(ok_res["ok"], ok_res)
            self.assertTrue(ql_perf_lane.verify_bundle(resumed)["ok"])

    def test_lane_shell_entrypoint_and_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-ql-perf-cli-") as td:
            bdir = Path(td) / "cli-bundle"
            p_run = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "ql_perf_lane.py"), "run", "--bundle-dir", str(bdir), "--samples", "11"],
                capture_output=True,
                text=True,
                check=True,
                timeout=120,
            )
            doc = json.loads(p_run.stdout)
            self.assertTrue(doc["ok"], doc)
            p_ver = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "ql_perf_lane.py"), "verify-bundle", "--bundle-dir", str(bdir)],
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            vdoc = json.loads(p_ver.stdout)
            self.assertTrue(vdoc["ok"], vdoc)
            self.assertEqual(vdoc["state"], "verified")

            sh_env = dict(os.environ)
            sh_env["FSS_PERF_BUNDLE_DIR"] = str(Path(td) / "sh-bundle")
            p_sh = subprocess.run(
                ["bash", str(SCRIPTS_DIR / "lanes" / "perf.sh")],
                capture_output=True,
                text=True,
                check=True,
                timeout=120,
                env=sh_env,
            )
            self.assertIn("QL-PERF-001 verified", p_sh.stdout)


if __name__ == "__main__":
    unittest.main()
