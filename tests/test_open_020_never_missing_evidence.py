#!/usr/bin/env python3
"""Unit, statistical-exactness, prohibited-wording, and bundle-integrity tests for OPEN-020
(`fss-x4a.4.20`)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import open_020_never_missing_evidence_experiment as o20  # noqa: E402


class Open020NeverMissingEvidenceTests(unittest.TestCase):
    def test_exact_clopper_pearson_and_required_zero_miss_exposure_math(self) -> None:
        # Exact closed-form 1 - 0.05^(1/N) benchmarks:
        self.assertAlmostEqual(o20.clopper_pearson_upper_miss_bound(0, 20, 0.95), 0.139108, places=5)
        self.assertAlmostEqual(o20.clopper_pearson_upper_miss_bound(0, 60, 0.95), 0.048701, places=5)
        self.assertAlmostEqual(o20.clopper_pearson_upper_miss_bound(0, 299, 0.95), 0.009969, places=5)
        # k=1 out of 5 (worst stratum) exact one-sided 95% upper bound satisfies
        # P(Bin(5, p) <= 1) = (1 - p)^4 * (1 + 4p) == 0.05 -> p = 0.657408318...
        u_1_5 = o20.clopper_pearson_upper_miss_bound(1, 5, 0.95)
        self.assertAlmostEqual(u_1_5, 0.657408, places=5)
        self.assertAlmostEqual(((1.0 - u_1_5) ** 4) * (1.0 + 4.0 * u_1_5), 0.05, places=6)
        # Required zero-miss trials for <=5%, <=1%, <=0.1% at 95% confidence:
        self.assertEqual(o20.required_zero_miss_exposure(0.05, 0.95), 59)
        self.assertEqual(o20.required_zero_miss_exposure(0.01, 0.95), 299)
        self.assertEqual(o20.required_zero_miss_exposure(0.001, 0.95), 2995)
        # Design-effect effective independent exposure for correlated clip frames:
        n_eff = o20.effective_independent_exposure(3000, 30, 0.80)
        self.assertEqual(n_eff, 123)
        self.assertGreater(o20.clopper_pearson_upper_miss_bound(0, n_eff, 0.95), 0.023)

    def test_live_experiment_is_bit_identical_and_proposal_only(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            b1 = Path(t1) / "bundle"
            b2 = Path(t2) / "bundle"
            self.assertEqual(
                o20.main(["run", "--authority", "test-open-020", "--bundle-dir", str(b1), "--surface", "cli"]),
                0,
            )
            self.assertEqual(
                o20.main(["run", "--authority", "test-open-020", "--bundle-dir", str(b2), "--surface", "cli"]),
                0,
            )
            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertFalse(m1["grantsProductionAuthority"])
            ok, doc = o20.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(doc["verdict"], "pass")

            hyps = json.loads((b1 / "hypothesis_evaluation.json").read_text(encoding="utf-8"))
            disps = {h["id"]: h["disposition"] for h in hyps["hypotheses"]}
            self.assertEqual(disps["H1_COLLOQUIAL_ZERO_MISS_SUFFICIENT"], "falsified")
            self.assertEqual(disps["H2_SCOPED_EXPOSURE_BOUND_REPLACES_COLLOQUIAL_CLAIM"], "supported_within_declared_scope")
            self.assertEqual(disps["H0_NULL_ABSOLUTE_NEVER_MISS_UNSUPPORTED"], "confirmed_constitutional_ceiling")

            adr = json.loads((b1 / "adr_learning_proposal.json").read_text(encoding="utf-8"))
            self.assertEqual(adr["activationState"], "proposed_for_review_only")
            self.assertFalse(adr["grantsProductionAuthority"])

    def test_refuses_prohibited_wording_unauthorized_and_bundle_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            b_bad = Path(tmp) / "bad_wording"
            rc = o20.main(
                [
                    "run",
                    "--authority",
                    "test-open-020",
                    "--check-wording",
                    "FSS guarantees zero missed threats on every property!",
                    "--bundle-dir",
                    str(b_bad),
                    "--surface",
                    "cli",
                ]
            )
            self.assertEqual(rc, 1)
            rep = json.loads((b_bad / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["errorCode"], "ERR-OPEN-020-PROHIBITED-CLAIM-WORDING-001")

            # Unauthorized refused
            self.assertEqual(o20.main(["run", "--authority", "", "--surface", "cli"]), 1)

            # Tamper detection on published bundle
            b_ok = Path(tmp) / "ok_bundle"
            self.assertEqual(
                o20.main(["run", "--authority", "test-open-020", "--bundle-dir", str(b_ok), "--surface", "cli"]),
                0,
            )
            p = b_ok / "adr_learning_proposal.json"
            p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, doc = o20.verify_bundle(b_ok)
            self.assertFalse(ok)
            self.assertTrue(any("tamper" in e for e in doc["errors"]))


if __name__ == "__main__":
    unittest.main()
