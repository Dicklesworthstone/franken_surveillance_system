#!/usr/bin/env python3
"""Unit, sensor-ablation storm-suppression, monotonic-interval, cross-process determinism, and
bundle-integrity tests for OPEN-013 (`fss-x4a.4.13`)."""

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

import open_013_sensor_loss_confidence_experiment as o13  # noqa: E402


class Open013SensorLossConfidenceTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_separates_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o13.main(["run", "--authority", "test-open-013", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o13.main(["run", "--authority", "test-open-013", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o13.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_NAIVE_PER_SENSOR_OR_SILENT_DROP_SUFFICIENT"], "falsified")
            self.assertEqual(
                disps["H2_CALIBRATED_SELECTIVE_COALESCED_DOMINATES"],
                "supported_within_ablation_model",
            )
            self.assertEqual(
                disps["H0_NULL_UNOBSERVABLE_TOTAL_LOSS_IRREDUCIBLE"],
                "confirmed_total_loss_epistemic_ceiling",
            )

            mat = json.loads((b1 / "sensor_ablation_matrix.json").read_text(encoding="utf-8"))
            by_pol = {p["policy"]: p for p in mat["policies"]}
            a1 = by_pol["A1_NAIVE_PER_SENSOR_FAIL_ALERT"]
            a2 = by_pol["A2_NAIVE_SILENT_DROP_AS_BENIGN"]
            a3 = by_pol["A3_CALIBRATED_SELECTIVE_COALESCED_POLICY"]

            self.assertGreater(a1["benignAlertsPerBenignEpisode"], 3.0)
            self.assertGreater(a2["silentFalseAbsenceCount"], 200)
            self.assertEqual(a3["silentFalseAbsenceCount"], 0)
            self.assertGreaterEqual(a3["threatAndTamperRecall"], 0.95)
            self.assertLessEqual(a3["observableEpisodesEce"], 0.05)
            self.assertGreaterEqual(mat["stormReductionPctVsA1"], 75.0)
            w = a3["meanIntervalWidthByOnlineSensors"]
            self.assertEqual(w["0"], 1.0)
            self.assertGreater(w["0"], w["1"])
            self.assertGreater(w["1"], w["2"])
            self.assertGreater(w["2"], w["3"])

    def test_refuses_silent_absence_unauthorized_latest_and_tamper(self) -> None:
        code_unauth, rep_unauth = o13.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-013-UNAUTHORIZED-001")

        code_latest, rep_latest = o13.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-013",
            generation="fss-open-013:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-013-FLOATING-LATEST-001")

        code_abs, rep_abs = o13.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-013",
            inject_silent_absence=True,
        )
        self.assertNotEqual(code_abs, 0)
        self.assertEqual(rep_abs["errorCode"], "ERR-OPEN-013-SILENT-FALSE-ABSENCE-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o13.main(["run", "--authority", "test-open-013", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "sensor_ablation_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o13.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_013_sensor_loss_confidence_experiment.py")
        outs: list[str] = []
        for hseed in ("31", "555559"):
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
