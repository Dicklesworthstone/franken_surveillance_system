#!/usr/bin/env python3
"""Unit, license-lattice, packaging-exclusion closure, cross-process determinism, and
bundle-integrity tests for OPEN-015 (`fss-x4a.4.15`)."""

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

import open_015_model_license_policy_experiment as o15  # noqa: E402


class Open015ModelLicensePolicyTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_achieves_zero_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o15.main(["run", "--authority", "test-open-015", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o15.main(["run", "--authority", "test-open-015", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o15.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_SPDX_ALLOWLIST_ONLY_SUFFICIENT"], "falsified")
            self.assertEqual(
                disps["H2_MECHANICAL_LATTICE_AND_CLOSURE_GATE_ZERO_LEAKS"],
                "supported_within_declared_manifest_scope",
            )
            self.assertEqual(
                disps["H0_NULL_UNDECLARED_UPSTREAM_LEGAL_AMBIGUITY"],
                "confirmed_fail_closed_legal_boundary",
            )

            mat = json.loads((b1 / "license_policy_matrix.json").read_text(encoding="utf-8"))
            by_eng = {e["engine"]: e for e in mat["engines"]}
            self.assertGreater(by_eng["P1_SPDX_ALLOWLIST_ONLY"]["productionFalseAdmits"], 20)
            self.assertGreater(by_eng["P2_MANIFEST_FIELDS_WITHOUT_CLOSURE"]["productionFalseAdmits"], 5)
            self.assertEqual(by_eng["P3_MECHANICAL_PROFILE_AND_CLOSURE_GATE"]["falseAdmits"], 0)
            self.assertEqual(by_eng["P3_MECHANICAL_PROFILE_AND_CLOSURE_GATE"]["falseRejects"], 0)
            self.assertEqual(by_eng["P3_MECHANICAL_PROFILE_AND_CLOSURE_GATE"]["accuracy"], 1.0)

    def test_refuses_stray_weight_leak_unauthorized_latest_and_tampered_bundle(self) -> None:
        code_unauth, rep_unauth = o15.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-015-UNAUTHORIZED-001")

        code_latest, rep_latest = o15.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-015",
            generation="fss-open-015:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-015-FLOATING-LATEST-001")

        code_leak, rep_leak = o15.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-015",
            inject_stray_restricted_weight=True,
        )
        self.assertNotEqual(code_leak, 0)
        self.assertEqual(rep_leak["errorCode"], "ERR-OPEN-015-PACKAGING-EXCLUSION-LEAK-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o15.main(["run", "--authority", "test-open-015", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "license_policy_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o15.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_015_model_license_policy_experiment.py")
        outs: list[str] = []
        for hseed in ("29", "666661"):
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
