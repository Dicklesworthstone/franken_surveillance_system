#!/usr/bin/env python3
"""Unit, calibration-dominance, single-domain-guard, cross-process determinism, and bundle-integrity
tests for OPEN-005 (`fss-x4a.4.5`)."""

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

import open_005_correlated_belief_fusion_experiment as o05  # noqa: E402


class Open005CorrelatedBeliefFusionTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_separates_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o05.main(["run", "--authority", "test-open-005", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o05.main(["run", "--authority", "test-open-005", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o05.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_NAIVE_BAYES_LOGIT_SUFFICIENT"], "falsified")
            self.assertEqual(
                disps["H2_DEPENDENCY_GRAPH_DOMINATES_NAIVE_AND_GLOBAL_TEMP"],
                "supported_within_declared_domain_graph",
            )
            self.assertEqual(
                disps["H0_NULL_UNMODELED_HIDDEN_COMMON_CAUSE"],
                "confirmed_unmodeled_coupling_ceiling",
            )

            mat = json.loads((b1 / "fusion_calibration_matrix.json").read_text(encoding="utf-8"))
            by_eng = {e["engine"]: e for e in mat["engines"]}
            f1 = by_eng["F1_NAIVE_INDEPENDENT_LOGIT"]
            f2 = by_eng["F2_GLOBAL_TEMPERATURE_SCALED_LOGIT"]
            f3 = by_eng["F3_DEPENDENCY_AWARE_EVIDENCE_GRAPH"]

            self.assertGreater(f1["modeledStrataMetrics"]["ece"], 0.10)
            self.assertGreater(f1["singleDomainFalseCorroborations"], 100)
            self.assertLessEqual(f3["modeledStrataMetrics"]["ece"], 0.05)
            self.assertLess(f3["modeledStrataMetrics"]["brier"], f1["modeledStrataMetrics"]["brier"])
            self.assertLess(f3["modeledStrataMetrics"]["brier"], f2["modeledStrataMetrics"]["brier"])
            self.assertEqual(f3["singleDomainFalseCorroborations"], 0)
            self.assertEqual(f3["contradictionPreservationRate"], 1.0)
            # Honest H0 boundary: unmodeled hidden common cause degrades ECE
            self.assertGreater(f3["hiddenCommonCauseEce"], f3["modeledStrataMetrics"]["ece"] + 0.03)

    def test_refuses_single_domain_corroboration_unauthorized_latest_and_tamper(self) -> None:
        code_unauth, rep_unauth = o05.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-005-UNAUTHORIZED-001")

        code_latest, rep_latest = o05.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-005",
            generation="fss-open-005:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-005-FLOATING-LATEST-001")

        code_corrob, rep_corrob = o05.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-005",
            inject_single_domain_corroboration=True,
        )
        self.assertNotEqual(code_corrob, 0)
        self.assertEqual(rep_corrob["errorCode"], "ERR-OPEN-005-SINGLE-DOMAIN-CORROBORATION-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o05.main(["run", "--authority", "test-open-005", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "fusion_calibration_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o05.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_005_correlated_belief_fusion_experiment.py")
        outs: list[str] = []
        for hseed in ("13", "888887"):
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
