#!/usr/bin/env python3
"""Unit, Pareto-dominance, split-hygiene, adversarial negative-control, and bundle-integrity
tests for OPEN-001 (`fss-x4a.4.1`)."""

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

import open_001_cascade_pareto_experiment as o01  # noqa: E402


class Open001CascadeParetoTests(unittest.TestCase):
    def test_wilson_bounds_and_split_hygiene_fail_closed(self) -> None:
        lo, hi = o01.wilson_bounds_95(95, 100)
        self.assertGreater(lo, 0.88)
        self.assertLess(lo, 0.90)
        self.assertGreater(hi, 0.97)

        dev_clean, sealed_clean = o01.build_sealed_dev_corpus(inject_split_leakage=False)
        self.assertEqual(o01.check_split_hygiene(dev_clean, sealed_clean), [])

        dev_leak, sealed_leak = o01.build_sealed_dev_corpus(inject_split_leakage=True)
        errs = o01.check_split_hygiene(dev_leak, sealed_leak)
        self.assertGreaterEqual(len(errs), 3)

    def test_live_pareto_experiment_is_bit_identical_and_separates_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o01.main(["run", "--authority", "test-open-001", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o01.main(["run", "--authority", "test-open-001", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o01.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_MOTION_ONLY_GATING_PRESERVES_RECALL"], "falsified")
            self.assertEqual(
                disps["H2_PROGRESSIVE_SENTINEL_TEMPORAL_CASCADE_PARETO_OPTIMAL"],
                "supported_within_sealed_dev_scope",
            )
            self.assertEqual(
                disps["H0_NULL_UNSUPPORTED_REAL_WORLD_GENERALIZATION"],
                "confirmed_constitutional_ceiling",
            )

            pareto = json.loads((b1 / "pareto_sweep_matrix.json").read_text(encoding="utf-8"))
            self.assertEqual(pareto["candidateCount"], 36)
            self.assertGreaterEqual(len(pareto["paretoFrontierIds"]), 1)

            b0 = pareto["baselines"]["continuousFullRes30fps"]
            b1_row = pareto["baselines"]["motionOnlyNoSentinel"]
            win_edge = pareto["winners"]["cheapestEdgeGpuLocalOnly"]
            win_cpu = pareto["winners"]["cheapestCpuTieredCascade"]

            # B0 violates hardware budgets; B1 fails covert-threat worst-slice recall
            self.assertFalse(b0["qualificationChecks"]["meetsEdgeGpuBudget"])
            self.assertFalse(b0["qualificationChecks"]["meetsCpuTieredBudget"])
            self.assertFalse(b1_row["qualificationChecks"]["meetsRecallRequirement"])
            self.assertEqual(b1_row["quality"]["worstObservableSliceId"], "TinyDistantCrawlingCovertThreat")
            self.assertLess(b1_row["quality"]["worstObservableSliceRecall"], 0.70)

            # Winners preserve both recall floors, false-alert floor, and hardware budgets!
            self.assertIsNotNone(win_edge)
            self.assertIsNotNone(win_cpu)
            self.assertTrue(win_edge["qualificationChecks"]["qualifiesAllPrimaryRequirements"])
            self.assertTrue(win_cpu["qualificationChecks"]["meetsCpuTieredBudget"])
            self.assertTrue(win_cpu["qualificationChecks"]["meetsRecallRequirement"])
            self.assertGreater(win_edge["parameters"]["sentinelFps"], 0.0)
            self.assertNotEqual(win_edge["parameters"]["temporalStage"], "none")
            self.assertEqual(win_edge["quality"]["notObservableDegradedClips"], 80)
            self.assertFalse(win_edge["quality"]["notObservableCountedAsAbsence"])

    def test_refuses_unauthorized_floating_latest_split_leakage_and_tampered_bundle(self) -> None:
        code_unauth, rep_unauth = o01.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-001-UNAUTHORIZED-001")

        code_latest, rep_latest = o01.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-001",
            model_generation="fss-open-001:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-001-FLOATING-LATEST-001")

        code_leak, rep_leak = o01.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-001",
            inject_split_leakage=True,
        )
        self.assertNotEqual(code_leak, 0)
        self.assertEqual(rep_leak["errorCode"], "ERR-OPEN-001-SPLIT-LEAKAGE-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o01.main(["run", "--authority", "test-open-001", "--bundle-dir", str(bdir)]),
                0,
            )
            # Tamper with child artifact after root-last publication
            p = bdir / "pareto_sweep_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o01.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")
            self.assertTrue(any("pareto_sweep_matrix.json" in e for e in vdoc["errors"]))

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_001_cascade_pareto_experiment.py")
        outputs: list[str] = []
        for hseed in ("1", "424242"):
            env = dict(os.environ)
            env["PYTHONHASHSEED"] = hseed
            res = subprocess.run(
                [sys.executable, script, "run", "--authority", "hashseed-test", "--surface", "cli"],
                check=True,
                capture_output=True,
                text=True,
                env=env,
            )
            outputs.append(res.stdout.strip())
        self.assertEqual(outputs[0], outputs[1])


if __name__ == "__main__":
    unittest.main()
