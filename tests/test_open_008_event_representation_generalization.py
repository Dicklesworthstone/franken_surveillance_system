#!/usr/bin/env python3
"""Unit, leave-one-property-out generalization, cross-property-leakage refusal, cross-process
determinism, and bundle-integrity tests for OPEN-008 (`fss-x4a.4.8`)."""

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

import open_008_event_representation_generalization_experiment as o08  # noqa: E402


class Open008EventRepresentationGeneralizationTests(unittest.TestCase):
    def test_live_experiment_is_bit_identical_and_separates_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o08.main(["run", "--authority", "test-open-008", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o08.main(["run", "--authority", "test-open-008", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            self.assertFalse(m1["authorizesDeploymentPromotion"])

            ok, vdoc = o08.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(vdoc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_PIXEL_COORDS_FLAT_CLASSES_OR_OPAQUE_EMBEDDINGS_SUFFICE"], "falsified")
            self.assertEqual(
                disps["H2_TYPED_ACTION_ZONE_GRAPH_PLUS_TEMPORAL_ENCODER_DOMINATES"],
                "supported_within_property_heldout_model",
            )
            self.assertEqual(
                disps["H0_NULL_UNMAPPED_ZONE_ONTOLOGY_REQUIRES_ABSTENTION"],
                "confirmed_zone_ontology_boundary",
            )

            mat = json.loads((b1 / "event_representation_matrix.json").read_text(encoding="utf-8"))
            by_r = {r["representationId"]: r for r in mat["representations"]}
            r3 = by_r["R3_TYPED_ACTION_ZONE_GRAPH_PLUS_TEMPORAL_ENCODER"]
            self.assertGreaterEqual(r3["meanLeaveOnePropertyOutF1"], 0.94)
            self.assertGreaterEqual(r3["customRuleZeroShotF1"], 0.94)
            self.assertEqual(r3["unmappedZoneAbstentionRate"], 1.0)
            self.assertEqual(r3["crossPropertyRuleLeaks"], 0)

    def test_refuses_cross_property_leak_unauthorized_latest_and_tamper(self) -> None:
        code_unauth, rep_unauth = o08.run_experiment(repo_root=REPO_ROOT, authority="")
        self.assertNotEqual(code_unauth, 0)
        self.assertEqual(rep_unauth["errorCode"], "ERR-OPEN-008-UNAUTHORIZED-001")

        code_latest, rep_latest = o08.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-008",
            generation="fss-open-008:latest",
        )
        self.assertNotEqual(code_latest, 0)
        self.assertEqual(rep_latest["errorCode"], "ERR-OPEN-008-FLOATING-LATEST-001")

        code_leak, rep_leak = o08.run_experiment(
            repo_root=REPO_ROOT,
            authority="test-open-008",
            inject_cross_property_leakage=True,
        )
        self.assertNotEqual(code_leak, 0)
        self.assertEqual(rep_leak["errorCode"], "ERR-OPEN-008-CROSS-PROPERTY-LEAK-001")

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            self.assertEqual(
                o08.main(["run", "--authority", "test-open-008", "--bundle-dir", str(bdir)]),
                0,
            )
            p = bdir / "event_representation_matrix.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, vdoc = o08.verify_bundle(bdir)
            self.assertFalse(ok)
            self.assertEqual(vdoc["verdict"], "fail")

    def test_cross_process_pythonhashseed_bit_identical(self) -> None:
        script = str(REPO_ROOT / "scripts/open_008_event_representation_generalization_experiment.py")
        outs: list[str] = []
        for hseed in ("73", "555563"):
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
