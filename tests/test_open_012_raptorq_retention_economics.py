#!/usr/bin/env python3
"""Unit, exact-binomial durability, retention-cost dominance, cross-process determinism, and
bundle-integrity tests for OPEN-012 (`fss-x4a.4.12`)."""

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

import open_012_raptorq_retention_economics_experiment as o12  # noqa: E402


class Open012RaptorqRetentionEconomicsTests(unittest.TestCase):
    def test_exact_binomial_tail_and_live_experiment_dominance(self) -> None:
        # Exact sanity check: P(Bin(4, 0.5) > 2) = (4 + 1)/16 = 0.3125
        self.assertAlmostEqual(o12.exact_binom_tail_gt(4, 2, 0.5), 0.3125, places=10)

        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o12.main(["run", "--authority", "test-open-012", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o12.main(["run", "--authority", "test-open-012", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o12.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_UNPROTECTED_OR_FULL_3X_MIRROR_OPTIMAL"], "falsified")
            self.assertEqual(
                disps["H2_RAPTORQ_1_25X_DOMINATES_DURABILITY_COST_FRONTIER"],
                "supported_within_independent_domain_model",
            )
            self.assertEqual(
                disps["H0_NULL_SINGLE_PROVIDER_CORRELATED_EXTINCTION"],
                "confirmed_single_domain_extinction_ceiling",
            )

            mat = json.loads((b1 / "raptorq_economics_matrix.json").read_text(encoding="utf-8"))
            self.assertGreaterEqual(mat["savingsVs2x1yPct"], 30.0)
            self.assertGreaterEqual(mat["savingsVs3x1yPct"], 50.0)
            self.assertGreaterEqual(mat["savingsVs3x7yPct"], 55.0)

    def test_refuses_single_domain_overclaim_unauthorized_latest_and_tamper(self) -> None:
        code_unauth, rep_unauth = o12.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-012-UNAUTHORIZED-001")

        code_latest, rep_latest = o12.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-012",
            generation="fss-open-012:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-012-FLOATING-LATEST-001")

        code_oc, rep_oc = o12.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-012",
            inject_single_domain_extinction_claim=True,
        )
        self.assertNotEqual(code_oc, 0)
        self.assertEqual(rep_oc["errorCode"], "ERR-OPEN-012-SINGLE-DOMAIN-OVERCLAIM-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o12.main(["run", "--authority", "test-open-012", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "raptorq_economics_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o12.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_012_raptorq_retention_economics_experiment.py")
        outs: list[str] = []
        for hseed in ("37", "444443"):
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
