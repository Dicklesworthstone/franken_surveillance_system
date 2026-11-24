#!/usr/bin/env python3
"""Unit, compressed-domain gate economics, recall-guard negative-control, cross-process
determinism, and bundle-integrity tests for OPEN-010 (`fss-x4a.4.10`)."""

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

import open_010_compressed_domain_gate_experiment as o10  # noqa: E402


class Open010CompressedDomainGateTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_separates_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o10.main(["run", "--authority", "test-open-010", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o10.main(["run", "--authority", "test-open-010", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o10.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_NAIVE_MV_GATE_ALONE_IS_SAFE"], "falsified")
            self.assertEqual(
                disps["H2_MV_BITSTREAM_GATE_WITH_RECALL_GUARD_DOMINATES"],
                "supported_within_corpus_model",
            )
            self.assertEqual(
                disps["H0_NULL_INTRA_ONLY_NO_MOTION_VECTORS_BOUNDARY"],
                "confirmed_bitstream_observability_boundary",
            )

            mat = json.loads((b1 / "compressed_gate_matrix.json").read_text(encoding="utf-8"))
            by_g = {g["gateId"]: g for g in mat["gates"]}
            self.assertGreaterEqual(mat["savingsVsFullDecode"]["decodeCpuSavingsFraction"], 0.85)
            self.assertGreaterEqual(by_g["G3_COMPRESSED_MV_BITSTREAM_PLUS_RECALL_GUARD"]["worstStratumRecall"], 0.95)
            self.assertLess(by_g["G1_NAIVE_MV_ONLY_GATE"]["byStratum"]["SlowCovertCreepThreat"]["recall"], 0.25)
            self.assertEqual(
                by_g["G1_NAIVE_MV_ONLY_GATE"]["byStratum"]["IntraOnlyMjpegOrAllIFrameBoundary"]["recall"],
                0.0,
            )

    def test_refuses_disabled_recall_guard_unauthorized_latest_and_tamper(self) -> None:
        code_unauth, rep_unauth = o10.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-010-UNAUTHORIZED-001")

        code_latest, rep_latest = o10.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-010",
            generation="fss-open-010:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-010-FLOATING-LATEST-001")

        code_rg, rep_rg = o10.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-010",
            inject_recall_guard_disabled=True,
        )
        self.assertNotEqual(code_rg, 0)
        self.assertEqual(rep_rg["errorCode"], "ERR-OPEN-010-RECALL-GUARD-BREACH-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o10.main(["run", "--authority", "test-open-010", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "compressed_gate_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o10.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_010_compressed_domain_gate_experiment.py")
        outs: list[str] = []
        for hseed in ("53", "222233"):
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
