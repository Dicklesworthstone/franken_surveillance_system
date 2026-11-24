#!/usr/bin/env python3
"""Unit, privacy-preserving suppression evaluation, biometric-leak refusal, cross-process
determinism, and bundle-integrity tests for OPEN-007 (`fss-x4a.4.7`)."""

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

import open_007_anonymous_familiarity_privacy_experiment as o07  # noqa: E402


class Open007AnonymousFamiliarityPrivacyTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_separates_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o07.main(["run", "--authority", "test-open-007", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o07.main(["run", "--authority", "test-open-007", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o07.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_FACE_GALLERY_OR_SINGLE_DEVICE_BEACON_DOMINATES"], "falsified")
            self.assertEqual(
                disps["H2_ANONYMOUS_MULTI_FACTOR_CONTINUITY_OUTPERFORMS_FACE_RECOGNITION"],
                "supported_within_privacy_corpus",
            )
            self.assertEqual(
                disps["H0_NULL_ZERO_SIGNAL_UNENROLLED_RESIDENT_MUST_ABSTAIN"],
                "confirmed_abstention_boundary",
            )

            mat = json.loads((b1 / "familiarity_privacy_matrix.json").read_text(encoding="utf-8"))
            by_p = {p["policyId"]: p for p in mat["policies"]}
            p3 = by_p["P3_ANONYMOUS_MULTI_FACTOR_CONTINUITY_BUNDLE"]
            p1 = by_p["P1_FACE_RECOGNITION_GALLERY"]
            self.assertEqual(p3["threatsFalselySuppressed"], 0)
            self.assertEqual(p3["biometricTemplatesStored"], 0)
            self.assertEqual(p3["privacyExposureAxis"], 0.0)
            self.assertGreater(p3["observableRoutineSuppressionRate"], p1["observableRoutineSuppressionRate"] + 0.40)

    def test_refuses_biometric_leak_unauthorized_latest_and_tamper(self) -> None:
        code_unauth, rep_unauth = o07.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-007-UNAUTHORIZED-001")

        code_latest, rep_latest = o07.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-007",
            generation="fss-open-007:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-007-FLOATING-LATEST-001")

        code_bio, rep_bio = o07.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-007",
            inject_biometric_template_leak=True,
        )
        self.assertNotEqual(code_bio, 0)
        self.assertEqual(rep_bio["errorCode"], "ERR-OPEN-007-BIOMETRIC-PRIVACY-VIOLATION-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o07.main(["run", "--authority", "test-open-007", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "familiarity_privacy_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o07.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_007_anonymous_familiarity_privacy_experiment.py")
        outs: list[str] = []
        for hseed in ("67", "444457"):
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
