#!/usr/bin/env python3
"""Unit, device-matrix evaluation, shared-camera-corroboration refusal, cross-process
determinism, and bundle-integrity tests for OPEN-009 (`fss-x4a.4.9`)."""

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

import open_009_onvif_profile_m_analytics_experiment as o09  # noqa: E402


class Open009OnvifProfileMAnalyticsTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_separates_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o09.main(["run", "--authority", "test-open-009", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o09.main(["run", "--authority", "test-open-009", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o09.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_TRUST_ONVIF_M_REPLACES_RAW_INFERENCE"], "falsified")
            self.assertEqual(
                disps["H2_ONVIF_M_HINT_WITH_RAW_VERIFY_AND_SENTINEL_DOMINATES"],
                "supported_within_device_matrix",
            )
            self.assertEqual(
                disps["H0_NULL_SHARED_FAILURE_DOMAIN_AND_NON_PROFILE_M_BOUNDARY"],
                "confirmed_vendor_observability_boundary",
            )

            mat = json.loads((b1 / "onvif_device_matrix.json").read_text(encoding="utf-8"))
            by_a = {a["architectureId"]: a for a in mat["architectures"]}
            self.assertGreaterEqual(mat["savingsM2VsM0"]["energySavingsFraction"], 0.60)
            self.assertEqual(by_a["M2_ONVIF_M_HINT_PLUS_RAW_VERIFY_AND_SENTINEL"]["unverifiedVendorTruthPromotions"], 0)
            self.assertEqual(by_a["M2_ONVIF_M_HINT_PLUS_RAW_VERIFY_AND_SENTINEL"]["sameCameraFalseCorroborations"], 0)
            self.assertGreater(by_a["M2_ONVIF_M_HINT_PLUS_RAW_VERIFY_AND_SENTINEL"]["disagreementsLogged"], 0)
            self.assertEqual(
                by_a["M1_TRUST_ONVIF_M_AS_TRUTH"]["byTier"]["NonProfileMOrDroppedMetadataBoundary"]["recall"],
                0.0,
            )

    def test_refuses_same_camera_corroboration_unauthorized_latest_and_tamper(self) -> None:
        code_unauth, rep_unauth = o09.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-009-UNAUTHORIZED-001")

        code_latest, rep_latest = o09.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-009",
            generation="fss-open-009:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-009-FLOATING-LATEST-001")

        code_cor, rep_cor = o09.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-009",
            inject_vendor_corroboration_bug=True,
        )
        self.assertNotEqual(code_cor, 0)
        self.assertEqual(rep_cor["errorCode"], "ERR-OPEN-009-SHARED-CAMERA-CORROBORATION-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o09.main(["run", "--authority", "test-open-009", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "onvif_device_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o09.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_009_onvif_profile_m_analytics_experiment.py")
        outs: list[str] = []
        for hseed in ("61", "333349"):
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
