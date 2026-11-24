#!/usr/bin/env python3
"""Unit, known-rig auto-registration accuracy, degenerate-admission refusal, cross-process
determinism, and bundle-integrity tests for OPEN-002 (`fss-x4a.4.2`)."""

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

import open_002_camera_autoregistration_route_experiment as o02  # noqa: E402


class Open002CameraAutoregistrationRouteTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_separates_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o02.main(["run", "--authority", "test-open-002", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o02.main(["run", "--authority", "test-open-002", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o02.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_UNANCHORED_HANDHELD_OR_DRONE_ROUTE_ALONE_SUFFICES"], "falsified")
            self.assertEqual(
                disps["H2_HYBRID_ROUTE_PLUS_MINIMAL_SCALE_ANCHOR_AND_HOLDOUT_DOMINATES"],
                "supported_within_known_rig_model",
            )
            self.assertEqual(
                disps["H0_NULL_PURE_ROTATION_OR_FEATURELESS_ROUTE_UNOBSERVABLE"],
                "confirmed_geometric_observability_boundary",
            )

            mat = json.loads((b1 / "autoregistration_route_matrix.json").read_text(encoding="utf-8"))
            by_p = {p["pipelineId"]: p for p in mat["pipelines"]}
            a2 = by_p["A2_HYBRID_ROUTE_PLUS_SCALE_ANCHOR_AND_HOLDOUT_GATE"]
            self.assertGreaterEqual(a2["wellPosedAutoSuccessRate"], 0.90)
            self.assertEqual(a2["silentCorruptAdmissions"], 0)
            self.assertEqual(a2["degenerateBoundaryRefusalRate"], 1.0)
            self.assertGreater(by_p["A0_UNCONSTRAINED_MONOCULAR_SFM_ONLY"]["silentCorruptAdmissions"], 800)

    def test_refuses_degenerate_admission_unauthorized_latest_and_tamper(self) -> None:
        code_unauth, rep_unauth = o02.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-002-UNAUTHORIZED-001")

        code_latest, rep_latest = o02.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-002",
            generation="fss-open-002:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-002-FLOATING-LATEST-001")

        code_deg, rep_deg = o02.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-002",
            inject_unvalidated_degenerate_admission=True,
        )
        self.assertNotEqual(code_deg, 0)
        self.assertEqual(rep_deg["errorCode"], "ERR-OPEN-002-DEGENERATE-POSE-ADMITTED-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o02.main(["run", "--authority", "test-open-002", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "autoregistration_route_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o02.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_002_camera_autoregistration_route_experiment.py")
        outs: list[str] = []
        for hseed in ("89", "888887"):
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
