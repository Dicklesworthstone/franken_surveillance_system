#!/usr/bin/env python3
"""Unit, provider-cost optimization, cross-process determinism, and bundle-integrity tests for
OPEN-011 (`fss-x4a.4.11`)."""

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

import open_011_archive_chunk_size_experiment as o11  # noqa: E402


class Open011ArchiveChunkSizeTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_separates_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o11.main(["run", "--authority", "test-open-011", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o11.main(["run", "--authority", "test-open-011", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o11.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_EXTREME_TINY_OR_GIANT_CHUNKS_OPTIMAL"], "falsified")
            self.assertEqual(
                disps["H2_MEDIUM_CHUNK_BAND_1_TO_8_MIB_MINIMIZES_TOTAL_COST"],
                "supported_across_declared_provider_tariffs",
            )

            mat = json.loads((b1 / "chunk_cost_matrix.json").read_text(encoding="utf-8"))
            self.assertGreaterEqual(mat["bestUnifiedChunkKib"], 1024)
            self.assertLessEqual(mat["bestUnifiedChunkKib"], 8192)
            self.assertGreaterEqual(mat["savingsVs64KibPct"], 40.0)
            self.assertGreaterEqual(mat["savingsVs256MibPct"], 40.0)

    def test_refuses_invalid_chunk_size_unauthorized_latest_and_tamper(self) -> None:
        code_unauth, rep_unauth = o11.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-011-UNAUTHORIZED-001")

        code_latest, rep_latest = o11.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-011",
            generation="fss-open-011:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-011-FLOATING-LATEST-001")

        code_zero, rep_zero = o11.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-011",
            reject_zero_chunk_size=0,
        )
        self.assertNotEqual(code_zero, 0)
        self.assertEqual(rep_zero["errorCode"], "ERR-OPEN-011-INVALID-CHUNK-SIZE-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o11.main(["run", "--authority", "test-open-011", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "chunk_cost_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o11.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_011_archive_chunk_size_experiment.py")
        outs: list[str] = []
        for hseed in ("41", "333331"):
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
