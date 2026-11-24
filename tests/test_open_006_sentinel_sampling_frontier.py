#!/usr/bin/env python3
"""Unit, recall-energy frontier, phase-reset evasion, cross-process determinism, and bundle-integrity
tests for OPEN-006 (`fss-x4a.4.6`)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import open_006_sentinel_sampling_frontier_experiment as o06  # noqa: E402


class Open006SentinelSamplingFrontierTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_separates_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o06.main(["run", "--authority", "test-open-006", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o06.main(["run", "--authority", "test-open-006", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o06.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_ZERO_OR_COARSE_SENTINEL_SUFFICIENT"], "falsified")
            self.assertEqual(disps["H2_FIXED_PHASE_SENTINEL_KNEE_PARETO_OPTIMAL"], "supported_within_dwell_floor")
            self.assertEqual(disps["H0_NULL_NYQUIST_DWELL_FLOOR"], "confirmed_sampling_geometry_ceiling")

            frontier = json.loads((b1 / "recall_energy_frontier.json").read_text(encoding="utf-8"))
            by_id = {p["pointId"]: p for p in frontier["allPoints"]}
            knee = frontier["recommendedKnee"]
            self.assertIsNotNone(knee)
            self.assertEqual(knee["phasePolicy"], "fixed_phase_ordinal_plus_interval")
            self.assertGreaterEqual(knee["aggregateCatchRate"], 0.95)
            self.assertGreaterEqual(knee["worstObservableStratumCatchRate"], 0.90)
            self.assertLessEqual(knee["marginalCost"]["marginalEnergyUsdPerCamMonth"], 0.25)

            # Fixed-phase sentinel decisively beats motion-reset timer on MotionPhaseSynchronizedAdversary
            fixed_2s = by_id["fixed_phase_ordinal_plus_interval:2s"]
            reset_2s = by_id["motion_reset_timer:2s"]
            self.assertGreater(
                fixed_2s["perStratum"]["MotionPhaseSynchronizedAdversary"]["catchRate"],
                0.95,
            )
            self.assertEqual(
                reset_2s["perStratum"]["MotionPhaseSynchronizedAdversary"]["catchRate"],
                0.0,
            )

    def test_refuses_phase_reset_policy_unauthorized_latest_and_tamper(self) -> None:
        code_unauth, rep_unauth = o06.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-006-UNAUTHORIZED-001")

        code_latest, rep_latest = o06.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-006",
            generation="fss-open-006:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-006-FLOATING-LATEST-001")

        code_reset, rep_reset = o06.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-006",
            inject_phase_reset_policy=True,
        )
        self.assertNotEqual(code_reset, 0)
        self.assertEqual(rep_reset["errorCode"], "ERR-OPEN-006-PHASE-RESET-VULNERABLE-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o06.main(["run", "--authority", "test-open-006", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "recall_energy_frontier.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o06.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_006_sentinel_sampling_frontier_experiment.py")
        outs: list[str] = []
        for hseed in ("19", "777773"):
            env = dict(os.environ)
            env["PYTHONHASHSEED"] = hseed
            res = subprocess.run(
                [sys.executable, script, "run", "--authority", "hashseed-test", "--surface", "cli"],
                check=True,
                capture_output=True,
                text=True,
                env=env,
            )
            outs.append(res.stdout.strip())
        self.assertEqual(outs[0], outs[1])


if __name__ == "__main__":
    unittest.main()
