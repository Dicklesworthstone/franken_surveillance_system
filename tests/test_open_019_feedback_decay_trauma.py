#!/usr/bin/env python3
"""Unit, longitudinal trauma-inversion, non-silent-mutation, cross-process determinism, and
bundle-integrity tests for OPEN-019 (`fss-x4a.4.19`)."""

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

import open_019_feedback_decay_trauma_experiment as o19  # noqa: E402


class Open019FeedbackDecayTraumaTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_separates_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o19.main(["run", "--authority", "test-open-019", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o19.main(["run", "--authority", "test-open-019", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o19.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_STATIC_OR_SYMMETRIC_FEEDBACK_SAFE"], "falsified")
            self.assertEqual(
                disps["H2_EIDETIC_DECAY_AND_TRAUMA_INVERSION_DOMINATES"],
                "supported_within_longitudinal_model",
            )
            self.assertEqual(
                disps["H0_NULL_UNOBSERVED_SILENT_MISS_NO_FEEDBACK_SIGNAL"],
                "confirmed_feedback_observability_boundary",
            )

            mat = json.loads((b1 / "longitudinal_feedback_matrix.json").read_text(encoding="utf-8"))
            by_m = {m["modelId"]: m for m in mat["models"]}
            self.assertEqual(
                by_m["L2_EIDETIC_DECAY_AND_TRAUMA_GUARD"]["byArchetype"]["HarmfulOverbroadRuleWithVerifiedMiss"][
                    "postFirstHarmRepeatMisses"
                ],
                0,
            )
            self.assertGreater(
                by_m["L1_SYMMETRIC_AVERAGE_DECAY"]["byArchetype"]["HarmfulOverbroadRuleWithVerifiedMiss"][
                    "postFirstHarmRepeatMisses"
                ],
                50,
            )
            self.assertEqual(by_m["L2_EIDETIC_DECAY_AND_TRAUMA_GUARD"]["silentPolicyMutations"], 0)

    def test_refuses_silent_policy_mutation_unauthorized_latest_and_tamper(self) -> None:
        code_unauth, rep_unauth = o19.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-019-UNAUTHORIZED-001")

        code_latest, rep_latest = o19.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-019",
            generation="fss-open-019:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-019-FLOATING-LATEST-001")

        code_mut, rep_mut = o19.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-019",
            inject_silent_policy_mutation=True,
        )
        self.assertNotEqual(code_mut, 0)
        self.assertEqual(rep_mut["errorCode"], "ERR-OPEN-019-SILENT-POLICY-MUTATION-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o19.main(["run", "--authority", "test-open-019", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "longitudinal_feedback_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o19.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_019_feedback_decay_trauma_experiment.py")
        outs: list[str] = []
        for hseed in ("47", "111119"):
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
