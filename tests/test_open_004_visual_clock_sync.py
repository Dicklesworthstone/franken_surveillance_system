#!/usr/bin/env python3
"""Unit, interval-soundness, midpoint-collapse refusal, cross-process determinism, and
bundle-integrity tests for OPEN-004 (`fss-x4a.4.4`)."""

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

import open_004_visual_clock_sync_experiment as o04  # noqa: E402


class Open004VisualClockSyncTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_separates_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o04.main(["run", "--authority", "test-open-004", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o04.main(["run", "--authority", "test-open-004", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o04.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_MIDPOINT_CONSTANT_OFFSET_SYNC_RELIABLE"], "falsified")
            self.assertEqual(
                disps["H2_INTERVAL_BOUNDED_AFFINE_DRIFT_SHUTTER_SYNC_RELIABLE"],
                "supported_within_fixture_model",
            )
            self.assertEqual(
                disps["H0_NULL_STATIC_DARK_NO_SHARED_CUE_UNOBSERVABLE"],
                "confirmed_visual_cue_observability_boundary",
            )

            mat = json.loads((b1 / "visual_clock_sync_matrix.json").read_text(encoding="utf-8"))
            by_e = {e["estimatorId"]: e for e in mat["estimators"]}
            c2 = by_e["C2_INTERVAL_BOUNDED_AFFINE_DRIFT_WITH_SHUTTER_UNCERTAINTY"]
            self.assertEqual(c2["observableTruthContainmentRate"], 1.0)
            self.assertEqual(c2["observableFalseExclusions"], 0)
            self.assertEqual(c2["noCueBoundaryAbstentionRate"], 1.0)
            self.assertGreater(by_e["C1_NAIVE_MIDPOINT_CONSTANT_OFFSET"]["observableFalseExclusions"], 500)

    def test_refuses_midpoint_collapse_unauthorized_latest_and_tamper(self) -> None:
        code_unauth, rep_unauth = o04.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-004-UNAUTHORIZED-001")

        code_latest, rep_latest = o04.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-004",
            generation="fss-open-004:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-004-FLOATING-LATEST-001")

        code_mid, rep_mid = o04.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-004",
            inject_midpoint_collapse=True,
        )
        self.assertNotEqual(code_mid, 0)
        self.assertEqual(rep_mid["errorCode"], "ERR-OPEN-004-MIDPOINT-INTERVAL-COLLAPSE-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o04.main(["run", "--authority", "test-open-004", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "visual_clock_sync_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o04.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_004_visual_clock_sync_experiment.py")
        outs: list[str] = []
        for hseed in ("79", "666671"):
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
