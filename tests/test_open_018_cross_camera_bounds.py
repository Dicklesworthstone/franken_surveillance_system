#!/usr/bin/env python3
"""Unit, exact-integer interval soundness, cross-process determinism, and bundle-integrity tests
for OPEN-018 (`fss-x4a.4.18`)."""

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

import open_018_cross_camera_bounds_experiment as o18  # noqa: E402


class Open018CrossCameraBoundsTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_proves_interval_soundness(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o18.main(["run", "--authority", "test-open-018", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o18.main(["run", "--authority", "test-open-018", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o18.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_MIDPOINT_OR_HARD_APPEARANCE_PRUNING_SOUND"], "falsified")
            self.assertEqual(
                disps["H2_INTERVAL_TIME_GEOMETRY_GATES_SOUND_AND_PRUNE_SEARCH"],
                "supported_with_exact_integer_soundness",
            )
            self.assertEqual(
                disps["H0_NULL_APPEARANCE_AND_UNCALIBRATED_NO_FORMAL_BOUND"],
                "confirmed_formal_scope_boundary",
            )

            mat = json.loads((b1 / "association_bounds_matrix.json").read_text(encoding="utf-8"))
            by_g = {g["gateId"]: g for g in mat["gates"]}
            self.assertGreater(by_g["B1_NAIVE_MIDPOINT_GATE"]["realizableFalsePruned"], 50)
            self.assertGreater(by_g["B2_HARD_APPEARANCE_PRUNING"]["appearanceShiftFalsePruned"], 100)
            self.assertEqual(by_g["G_SOUND_INTERVAL_GATES"]["totalFalsePrunings"], 0)
            self.assertEqual(by_g["G_SOUND_INTERVAL_GATES"]["impossibleEdgePruneRate"], 1.0)
            self.assertEqual(by_g["G_SOUND_INTERVAL_GATES"]["indeterminateEdgesPreservedRate"], 1.0)

    def test_refuses_unsound_prune_unauthorized_latest_and_tamper(self) -> None:
        code_unauth, rep_unauth = o18.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-018-UNAUTHORIZED-001")

        code_latest, rep_latest = o18.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-018",
            generation="fss-open-018:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-018-FLOATING-LATEST-001")

        code_unsound, rep_unsound = o18.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-018",
            inject_unsound_prune=True,
        )
        self.assertNotEqual(code_unsound, 0)
        self.assertEqual(rep_unsound["errorCode"], "ERR-OPEN-018-UNSOUND-FALSE-PRUNE-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o18.main(["run", "--authority", "test-open-018", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "association_bounds_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o18.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_018_cross_camera_bounds_experiment.py")
        outs: list[str] = []
        for hseed in ("43", "222227"):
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
