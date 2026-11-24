#!/usr/bin/env python3
"""Unit, guided-onboarding usability, unconfirmed-mask refusal, cross-process determinism, and
bundle-integrity tests for OPEN-016 (`fss-x4a.4.16`)."""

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

import open_016_minimal_onboarding_masks_anchors_experiment as o16  # noqa: E402


class Open016MinimalOnboardingMasksAnchorsTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_separates_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o16.main(["run", "--authority", "test-open-016", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o16.main(["run", "--authority", "test-open-016", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o16.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_ZERO_CLICK_AUTO_OR_RAW_MANUAL_CAD_SUFFICES"], "falsified")
            self.assertEqual(
                disps["H2_GUIDED_AI_PROPOSAL_PLUS_2_ANCHOR_CONFIRM_AND_PRIVACY_PREVIEW_MINIMIZES_BURDEN_SAFELY"],
                "supported_within_usability_model",
            )
            self.assertEqual(
                disps["H0_NULL_ZERO_CLICK_CANNOT_INFER_LEGAL_BOUNDARY_OR_EASEMENT_INTENT"],
                "confirmed_irreducible_operator_authority_floor",
            )

            mat = json.loads((b1 / "onboarding_usability_matrix.json").read_text(encoding="utf-8"))
            by_p = {p["protocolId"]: p for p in mat["protocols"]}
            u3 = by_p["U3_GUIDED_AI_PROPOSAL_PLUS_2_ANCHOR_CONFIRM_AND_PRIVACY_PREVIEW"]
            self.assertEqual(u3["privacyMaskLeakCount"], 0)
            self.assertEqual(u3["unconfirmedMaskActivations"], 0)
            self.assertGreaterEqual(u3["completionRate"], 0.96)
            self.assertGreaterEqual(mat["timeReductionU3VsU1"], 0.70)

    def test_refuses_unconfirmed_mask_unauthorized_latest_and_tamper(self) -> None:
        code_unauth, rep_unauth = o16.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-016-UNAUTHORIZED-001")

        code_latest, rep_latest = o16.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-016",
            generation="fss-open-016:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-016-FLOATING-LATEST-001")

        code_mask, rep_mask = o16.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-016",
            inject_unconfirmed_mask_activation=True,
        )
        self.assertNotEqual(code_mask, 0)
        self.assertEqual(rep_mask["errorCode"], "ERR-OPEN-016-UNCONFIRMED-PRIVACY-MASK-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o16.main(["run", "--authority", "test-open-016", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "onboarding_usability_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o16.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_016_minimal_onboarding_masks_anchors_experiment.py")
        outs: list[str] = []
        for hseed in ("97", "999983"):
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
