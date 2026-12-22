#!/usr/bin/env python3
"""tests/test_ql_reference_001_lane.py — Unit, single-threaded determinism,
golden-trace, fault-matrix, expiry, tamper, and standalone bundle verification
tests for `QL-REFERENCE-001` (`fss-x4a.29.17`).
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

import ql_reference_lane  # noqa: E402


class TestQlReference001Lane(unittest.TestCase):
    def test_nominal_deterministic_oracles_and_standalone_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-ql-ref-nom-") as td:
            b1 = Path(td) / "bundle1"
            b2 = Path(td) / "bundle2"
            fixed_now = dt.datetime(2026, 8, 31, 12, 0, 0, tzinfo=dt.timezone.utc)
            res1 = ql_reference_lane.run_reference_lane(
                REPO_ROOT,
                b1,
                host_id="linux-ref-01",
                target="x86_64-unknown-linux-gnu",
                seed=20260831,
                expiry_hours=24,
                now_utc=fixed_now,
            )
            res2 = ql_reference_lane.run_reference_lane(
                REPO_ROOT,
                b2,
                host_id="linux-ref-01",
                target="x86_64-unknown-linux-gnu",
                seed=20260831,
                expiry_hours=24,
                now_utc=fixed_now,
            )
            self.assertTrue(res1["ok"], res1)
            self.assertTrue(res2["ok"], res2)
            self.assertEqual(res1["laneId"], "QL-REFERENCE-001")
            self.assertEqual(res1["state"], "passed")
            self.assertEqual(len(res1["childArtifacts"]), 4)
            # Same seed + same repo produces identical golden-trace proofDigest!
            self.assertEqual(
                res1["childArtifacts"]["event_golden_trace_oracle"]["proofDigest"],
                res2["childArtifacts"]["event_golden_trace_oracle"]["proofDigest"],
            )

            # Standalone verification succeeds within expiry window.
            ver = ql_reference_lane.verify_bundle(b1, now_utc=fixed_now + dt.timedelta(hours=1))
            self.assertTrue(ver["ok"], ver)
            self.assertEqual(ver["state"], "verified")

            # Expiry fails closed.
            exp_ver = ql_reference_lane.verify_bundle(b1, now_utc=fixed_now + dt.timedelta(hours=25))
            self.assertFalse(exp_ver["ok"])
            self.assertTrue(any("expired" in f for f in exp_ver["findings"]))

            # Tampering graph oracle artifact fails closed.
            g_rel = res1["childArtifacts"]["graph_oracle"]["relativePath"]
            (b1 / g_rel).write_text('{"tampered":true}\n', encoding="utf-8")
            tamper_ver = ql_reference_lane.verify_bundle(b1, now_utc=fixed_now + dt.timedelta(hours=1))
            self.assertFalse(tamper_ver["ok"])
            self.assertTrue(any("sha256 mismatch" in f for f in tamper_ver["findings"]))

    def test_fault_matrix_never_promotes_non_pass_and_resumes_cleanly(self) -> None:
        expected_states = {
            "dirty_closure": "failed_dirty_closure",
            "capacity_pressure": "quarantined_out_of_space",
            "cancel": "cancelled",
            "corrupt_receipt": "failed_corrupt_receipt",
            "golden_trace_drift": "failed_golden_trace_drift",
            "nondeterministic_replay": "failed_nondeterministic_replay",
            "ledger_order_violation": "failed_ledger_order_violation",
            "unsupported_tuple": "unsupported_tuple",
            "missing_oracle": "unavailable_oracle",
        }
        with tempfile.TemporaryDirectory(prefix="test-ql-ref-faults-") as td:
            base = Path(td)
            for mode, want_state in expected_states.items():
                bdir = base / f"bundle-{mode}"
                res = ql_reference_lane.run_reference_lane(REPO_ROOT, bdir, fault_mode=mode)
                self.assertFalse(res["ok"], f"{mode} must fail closed")
                self.assertEqual(res["state"], want_state, res)
                ver = ql_reference_lane.verify_bundle(bdir)
                self.assertFalse(ver["ok"], f"standalone verifier must reject non-pass {mode}")

            resumed = base / "bundle-resumed"
            ok_res = ql_reference_lane.run_reference_lane(REPO_ROOT, resumed, fault_mode="none")
            self.assertTrue(ok_res["ok"], ok_res)
            self.assertTrue(ql_reference_lane.verify_bundle(resumed)["ok"])

    def test_lane_shell_entrypoint_and_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-ql-ref-cli-") as td:
            bdir = Path(td) / "cli-bundle"
            p_run = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "ql_reference_lane.py"), "run", "--bundle-dir", str(bdir)],
                capture_output=True,
                text=True,
                check=True,
                timeout=120,
            )
            doc = json.loads(p_run.stdout)
            self.assertTrue(doc["ok"], doc)
            p_ver = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "ql_reference_lane.py"), "verify-bundle", "--bundle-dir", str(bdir)],
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            vdoc = json.loads(p_ver.stdout)
            self.assertTrue(vdoc["ok"], vdoc)
            self.assertEqual(vdoc["state"], "verified")

            sh_env = dict(os.environ)
            sh_env["FSS_REFERENCE_BUNDLE_DIR"] = str(Path(td) / "sh-bundle")
            p_sh = subprocess.run(
                ["bash", str(SCRIPTS_DIR / "lanes" / "reference.sh")],
                capture_output=True,
                text=True,
                check=True,
                timeout=120,
                env=sh_env,
            )
            self.assertIn("QL-REFERENCE-001 verified", p_sh.stdout)


if __name__ == "__main__":
    unittest.main()
