#!/usr/bin/env python3
"""Unit, dated SDK/tuple matrix, NEG-001 flight/screen-capture refusal, cross-process
determinism, and bundle-integrity tests for OPEN-014 (`fss-x4a.4.14`)."""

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

import open_014_dji_flip_capture_matrix_experiment as o14  # noqa: E402


class Open014DjiFlipCaptureMatrixTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_separates_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o14.main(["run", "--authority", "test-open-014", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o14.main(["run", "--authority", "test-open-014", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o14.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_OFFICIAL_MOBILE_SDK_OR_SCREEN_CAPTURE_IS_NATIVE_PRODUCTION_PATH"], "falsified")
            self.assertEqual(
                disps["H2_ORDERED_MANUAL_FILE_IMPORT_AND_FLIGHT_ISOLATION_IS_SUPPORTABLE_V1_PATH"],
                "supported_manual_import_contract_only",
            )
            self.assertEqual(
                disps["H0_NULL_EXPLICIT_UNSUPPORTED_LIVE_SDK_AND_NO_LOCAL_HARDWARE_CERTIFICATION"],
                "confirmed_explicit_unsupported_and_hardware_boundary",
            )

            mat = json.loads((b1 / "dji_flip_capture_matrix.json").read_text(encoding="utf-8"))
            by_p = {p["pathId"]: p for p in mat["capturePaths"]}
            self.assertEqual(by_p["Path4_OfficialDjiMobileSdkV5DirectStream"]["supportStatus"], "explicitly_unsupported_neg_001")
            self.assertEqual(by_p["Path3_OwnerLiveViewCaptureBridgeOrScreenScrape"]["supportStatus"], "prohibited_as_native_integration")
            self.assertTrue(all(mat["adapterContractChecks"].values()))

    def test_refuses_flight_escalation_screen_capture_unauthorized_latest_and_tamper(self) -> None:
        code_unauth, rep_unauth = o14.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-014-UNAUTHORIZED-001")

        code_latest, rep_latest = o14.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-014",
            generation="fss-open-014:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-014-FLOATING-LATEST-001")

        code_fl, rep_fl = o14.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-014",
            inject_flight_authority_escalation=True,
        )
        self.assertNotEqual(code_fl, 0)
        self.assertEqual(rep_fl["errorCode"], "ERR-OPEN-014-FLIGHT-CONTROL-VIOLATION-001")

        code_sc, rep_sc = o14.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-014",
            inject_screen_capture_native_claim=True,
        )
        self.assertNotEqual(code_sc, 0)
        self.assertEqual(rep_sc["errorCode"], "ERR-OPEN-014-PROHIBITED-SCREEN-CAPTURE-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o14.main(["run", "--authority", "test-open-014", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "dji_flip_capture_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o14.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_014_dji_flip_capture_matrix_experiment.py")
        outs: list[str] = []
        for hseed in ("101", "1010101"):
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
