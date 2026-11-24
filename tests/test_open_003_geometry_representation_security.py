#!/usr/bin/env python3
"""Unit, security-reasoning geometry benchmark, visual-proxy refusal, cross-process determinism,
and bundle-integrity tests for OPEN-003 (`fss-x4a.4.3`)."""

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

import open_003_geometry_representation_security_experiment as o03  # noqa: E402


class Open003GeometryRepresentationSecurityTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_separates_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o03.main(["run", "--authority", "test-open-003", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o03.main(["run", "--authority", "test-open-003", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o03.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_SINGLE_REPRESENTATION_OR_RADIANCE_FIELD_DOMINATES"], "falsified")
            self.assertEqual(
                disps["H2_HYBRID_SEMANTIC_MESH_LANDMARKS_OCCUPANCY_DOMINATES_SECURITY"],
                "supported_within_security_task_benchmark",
            )
            self.assertEqual(
                disps["H0_NULL_STATIC_TWIN_CANNOT_CERTIFY_TRANSIENT_OCCLUDERS"],
                "confirmed_static_twin_epistemic_boundary",
            )

            mat = json.loads((b1 / "geometry_representation_matrix.json").read_text(encoding="utf-8"))
            by_r = {r["representationId"]: r for r in mat["representations"]}
            g6 = by_r["G6_HYBRID_SEMANTIC_MESH_SPARSE_LANDMARKS_OCCUPANCY"]
            self.assertGreaterEqual(g6["coreSecurityReasoningMeanAcc"], 0.95)
            self.assertLessEqual(g6["cpuQueryMs"], 2.5)
            self.assertFalse(g6["requiresGpu"])
            self.assertTrue(g6["pureRustDeterministic"])
            self.assertEqual(by_r["G5_TYPED_SEMANTIC_TRIANGLE_MESH"]["dynamicOccluderBoundaryAcc"], 0.0)

    def test_refuses_visual_proxy_selection_unauthorized_latest_and_tamper(self) -> None:
        code_unauth, rep_unauth = o03.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-003-UNAUTHORIZED-001")

        code_latest, rep_latest = o03.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-003",
            generation="fss-open-003:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-003-FLOATING-LATEST-001")

        code_psnr, rep_psnr = o03.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-003",
            inject_visual_psnr_only_selection=True,
        )
        self.assertNotEqual(code_psnr, 0)
        self.assertEqual(rep_psnr["errorCode"], "ERR-OPEN-003-VISUAL-APPEARANCE-PROXY-BIAS-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o03.main(["run", "--authority", "test-open-003", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "geometry_representation_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o03.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_003_geometry_representation_security_experiment.py")
        outs: list[str] = []
        for hseed in ("83", "777781"):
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
