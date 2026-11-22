#!/usr/bin/env python3
"""tests/test_ql_agent_001_lane.py — Reusable `QL-AGENT-001`
(agent_cognitive_control for sealed task and handoff corpus) unit,
WorldEnvelope retention, epistemic fidelity, handoff, learning-accretion,
fault-matrix, expiry, tamper, and standalone verification tests (`fss-x4a.29.10`).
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

import ql_agent_lane  # noqa: E402


class TestQlAgent001Lane(unittest.TestCase):
    def test_nominal_agent_cognitive_control_and_standalone_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-ql-agent-nom-") as td:
            bdir = Path(td) / "bundle"
            fixed_now = dt.datetime(2026, 8, 31, 12, 0, 0, tzinfo=dt.timezone.utc)
            res = ql_agent_lane.run_agent_lane(
                REPO_ROOT, bdir, seed=20260831, expiry_hours=24, now_utc=fixed_now
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["laneId"], "QL-AGENT-001")
            self.assertEqual(res["scope"], "sealed task and handoff corpus")
            self.assertEqual(res["directCommand"], "scripts/qualify.sh --lane agent")
            self.assertEqual(len(res["childArtifacts"]), 3)

            self.assertTrue(ql_agent_lane.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=1))["ok"])
            self.assertFalse(ql_agent_lane.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=25))["ok"])

            rel = res["childArtifacts"]["world_envelope_and_epistemic_fidelity"]["relativePath"]
            (bdir / rel).write_text('{"tampered":true}\n', encoding="utf-8")
            self.assertFalse(ql_agent_lane.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=1))["ok"])

    def test_fault_matrix_never_promotes_non_pass_and_resumes(self) -> None:
        expected = {
            "dirty_closure": "failed_dirty_closure",
            "toolchain_drift": "failed_toolchain_drift",
            "expired_prerequisite": "failed_expired_prerequisite",
            "dropped_high_loss_world": "failed_dropped_high_loss_world",
            "flattened_epistemic_state": "failed_flattened_epistemic_state",
            "silent_policy_mutation": "failed_silent_policy_mutation",
            "stale_handoff_anchor": "failed_stale_handoff_anchor",
            "unclosed_obligation": "failed_unclosed_obligation",
            "capacity_pressure": "quarantined_out_of_space",
            "cancel": "cancelled",
            "corrupt_receipt": "failed_corrupt_receipt",
            "unsupported_tuple": "unsupported_tuple",
            "missing_corpus": "unavailable_corpus",
        }
        with tempfile.TemporaryDirectory(prefix="test-ql-agent-faults-") as td:
            base = Path(td)
            for mode, want_state in expected.items():
                bdir = base / f"bundle-{mode}"
                res = ql_agent_lane.run_agent_lane(REPO_ROOT, bdir, fault_mode=mode)
                self.assertFalse(res["ok"], f"{mode} must fail closed")
                self.assertEqual(res["state"], want_state, res)
                self.assertFalse(ql_agent_lane.verify_bundle(bdir)["ok"])

            resumed = base / "bundle-resumed"
            self.assertTrue(ql_agent_lane.run_agent_lane(REPO_ROOT, resumed, fault_mode="none")["ok"])
            self.assertTrue(ql_agent_lane.verify_bundle(resumed)["ok"])

    def test_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-ql-agent-cli-") as td:
            bdir = Path(td) / "cli"
            p1 = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "ql_agent_lane.py"), "run", "--bundle-dir", str(bdir)],
                capture_output=True, text=True, check=True, timeout=120,
            )
            self.assertTrue(json.loads(p1.stdout)["ok"])
            p2 = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "ql_agent_lane.py"), "verify-bundle", "--bundle-dir", str(bdir)],
                capture_output=True, text=True, check=True, timeout=30,
            )
            self.assertEqual(json.loads(p2.stdout)["state"], "verified")


if __name__ == "__main__":
    unittest.main()
