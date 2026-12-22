#!/usr/bin/env python3
"""tests/test_ql_security_001_lane.py — Unit, fault-matrix, expiry, tamper,
secret-leak, and standalone bundle verification tests for `QL-SECURITY-001`
(`fss-x4a.29.18`).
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

import ql_security_lane  # noqa: E402


class TestQlSecurity001Lane(unittest.TestCase):
    def test_nominal_lane_run_and_standalone_bundle_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-ql-sec-nom-") as td:
            bundle = Path(td) / "bundle"
            fixed_now = dt.datetime(2026, 8, 31, 12, 0, 0, tzinfo=dt.timezone.utc)
            res = ql_security_lane.run_security_lane(
                REPO_ROOT,
                bundle,
                host_id="linux-security-01",
                target="x86_64-unknown-linux-gnu",
                privacy_profile="residential-strict",
                seed=20260831,
                expiry_hours=24,
                now_utc=fixed_now,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["laneId"], "QL-SECURITY-001")
            self.assertEqual(res["state"], "passed")
            self.assertEqual(len(res["childArtifacts"]), 6)
            self.assertTrue(Path(res["receiptPath"]).is_file())
            self.assertTrue((bundle / "security_lane_events.jsonl").is_file())

            # Standalone verification succeeds within expiry window.
            ver = ql_security_lane.verify_bundle(bundle, now_utc=fixed_now + dt.timedelta(hours=1))
            self.assertTrue(ver["ok"], ver)
            self.assertEqual(ver["state"], "verified")

            # Standalone verification fails closed AFTER expiry window.
            exp_ver = ql_security_lane.verify_bundle(bundle, now_utc=fixed_now + dt.timedelta(hours=25))
            self.assertFalse(exp_ver["ok"])
            self.assertTrue(any("expired" in f for f in exp_ver["findings"]))

            # Tampering a child artifact fails standalone verification closed.
            child_rel = res["childArtifacts"]["mask_before_publication"]["relativePath"]
            (bundle / child_rel).write_text('{"tampered":true}\n', encoding="utf-8")
            tamper_ver = ql_security_lane.verify_bundle(bundle, now_utc=fixed_now + dt.timedelta(hours=1))
            self.assertFalse(tamper_ver["ok"])
            self.assertTrue(any("sha256 mismatch" in f for f in tamper_ver["findings"]))

    def test_fault_matrix_never_converts_non_pass_into_pass_and_resumes_cleanly(self) -> None:
        expected_states = {
            "dirty_closure": "failed_dirty_closure",
            "capacity_pressure": "quarantined_out_of_space",
            "cancel": "cancelled",
            "corrupt_receipt": "failed_corrupt_receipt",
            "capability_escalation": "failed_capability_escalation",
            "secret_leak": "failed_secret_leak",
            "mask_bypass": "failed_mask_bypass",
            "retention_violation": "failed_retention_violation",
            "unsupported_tuple": "unsupported_tuple",
            "missing_oracle": "unavailable_oracle",
        }
        with tempfile.TemporaryDirectory(prefix="test-ql-sec-faults-") as td:
            base = Path(td)
            for mode, want_state in expected_states.items():
                bdir = base / f"bundle-{mode}"
                res = ql_security_lane.run_security_lane(REPO_ROOT, bdir, fault_mode=mode)
                self.assertFalse(res["ok"], f"{mode} must fail closed")
                self.assertEqual(res["state"], want_state, res)
                # Ensure even the secret_leak fault never persists a raw secret token into the receipt!
                raw_receipt = Path(res["receiptPath"]).read_text(encoding="utf-8")
                self.assertEqual(ql_security_lane.scan_text_for_secrets(raw_receipt), [])
                ver = ql_security_lane.verify_bundle(bdir)
                self.assertFalse(ver["ok"], f"standalone verifier must reject non-pass {mode} bundle")

            # Clean resume into a fresh bundle directory succeeds after fault.
            resumed = base / "bundle-resumed"
            ok_res = ql_security_lane.run_security_lane(REPO_ROOT, resumed, fault_mode="none")
            self.assertTrue(ok_res["ok"], ok_res)
            self.assertTrue(ql_security_lane.verify_bundle(resumed)["ok"])

    def test_standalone_verifier_catches_injected_secret_in_event_log(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-ql-sec-leak-") as td:
            bdir = Path(td) / "bundle"
            res = ql_security_lane.run_security_lane(REPO_ROOT, bdir, fault_mode="none")
            self.assertTrue(res["ok"], res)
            ev_path = bdir / "security_lane_events.jsonl"
            ev_path.write_text(
                ev_path.read_text(encoding="utf-8") + '{"leaked":"ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"}\n',
                encoding="utf-8",
            )
            ver = ql_security_lane.verify_bundle(bdir)
            self.assertFalse(ver["ok"])
            self.assertTrue(any("secret tokens present in events log" in f for f in ver["findings"]))

    def test_lane_shell_entrypoint_and_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-ql-sec-cli-") as td:
            bdir = Path(td) / "cli-bundle"
            p_run = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "ql_security_lane.py"), "run", "--bundle-dir", str(bdir)],
                capture_output=True,
                text=True,
                check=True,
                timeout=120,
            )
            doc = json.loads(p_run.stdout)
            self.assertTrue(doc["ok"], doc)
            p_ver = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "ql_security_lane.py"), "verify-bundle", "--bundle-dir", str(bdir)],
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            vdoc = json.loads(p_ver.stdout)
            self.assertTrue(vdoc["ok"], vdoc)
            self.assertEqual(vdoc["state"], "verified")

            sh_env = dict(os.environ)
            sh_env["FSS_SECURITY_BUNDLE_DIR"] = str(Path(td) / "sh-bundle")
            p_sh = subprocess.run(
                ["bash", str(SCRIPTS_DIR / "lanes" / "security.sh")],
                capture_output=True,
                text=True,
                check=True,
                timeout=120,
                env=sh_env,
            )
            self.assertIn("QL-SECURITY-001 verified", p_sh.stdout)


if __name__ == "__main__":
    unittest.main()
