#!/usr/bin/env python3
"""Unit, contradiction-retention, structural lower-bound, negative-control, and bundle-integrity
tests for OPEN-017 (`fss-x4a.4.17`)."""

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

import open_017_compact_explanation_experiment as o17  # noqa: E402


class Open017CompactExplanationTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_separates_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o17.main(["run", "--authority", "test-open-017", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o17.main(["run", "--authority", "test-open-017", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o17.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_NAIVE_TOP_K_TRUNCATION_SUFFICIENT"], "falsified")
            self.assertEqual(
                disps["H2_CRITICAL_PINNED_HANDLE_COMPRESSION_PRESERVES_CONTRADICTIONS"],
                "supported_within_critical_core_bound",
            )
            self.assertEqual(
                disps["H0_NULL_UNBOUNDED_COMPRESSION_IMPOSSIBLE"],
                "confirmed_structural_lower_bound",
            )

            matrix = json.loads((b1 / "token_budget_benchmark_matrix.json").read_text(encoding="utf-8"))
            by_key = {(r["strategy"], r["budgetTokens"]): r for r in matrix["budgetStrategyMatrix"]}

            # Naive truncation drops contradictions silently at 800 tokens
            s1_800 = by_key[("S1_NAIVE_TOP_K_TRUNCATION", 800)]
            self.assertGreater(s1_800["silentOmissionScenarios"], 400)
            self.assertLess(s1_800["contradictionRetentionRate"], 0.10)

            # Critical-pinned handle compression has ZERO silent omissions at EVERY budget
            for r in matrix["budgetStrategyMatrix"]:
                if r["strategy"] == "S2_CRITICAL_PINNED_HANDLE_COMPRESSION":
                    self.assertEqual(r["silentOmissionScenarios"], 0)
                    self.assertEqual(r["contradictionRetentionRate"], 1.0)
                    self.assertEqual(r["safetyWarningRetentionRate"], 1.0)

            s2_800 = by_key[("S2_CRITICAL_PINNED_HANDLE_COMPRESSION", 800)]
            self.assertEqual(s2_800["decisionCorrectnessRate"], 1.0)
            self.assertGreaterEqual(s2_800["tokenReductionPctVsS0"], 80.0)

            # Ultra-tight 300-token pulse budget honestly spills storm scenarios via explicit continuations
            s2_300 = by_key[("S2_CRITICAL_PINNED_HANDLE_COMPRESSION", 300)]
            self.assertGreater(s2_300["explicitContinuationScenarios"], 0)
            self.assertEqual(s2_300["silentOmissionScenarios"], 0)

    def test_refuses_silent_drop_unauthorized_latest_and_tampered_bundle(self) -> None:
        code_unauth, rep_unauth = o17.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-017-UNAUTHORIZED-001")

        code_latest, rep_latest = o17.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-017",
            generation="fss-open-017:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-017-FLOATING-LATEST-001")

        code_drop, rep_drop = o17.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-017",
            inject_silent_drop=True,
        )
        self.assertNotEqual(code_drop, 0)
        self.assertEqual(rep_drop["errorCode"], "ERR-OPEN-017-SILENT-OMISSION-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o17.main(["run", "--authority", "test-open-017", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "token_budget_benchmark_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o17.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_017_compact_explanation_experiment.py")
        outs: list[str] = []
        for hseed in ("7", "999991"):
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
