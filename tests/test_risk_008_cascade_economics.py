#!/usr/bin/env python3
"""Unit, adversarial trigger, storm-shedding, overclaim, and bundle-integrity tests for RISK-008
(`fss-x4a.3.8` — Full-resolution continuous inference is economically impossible)."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import risk_008_cascade_economics_verifier as r8  # noqa: E402


class Risk008CascadeEconomicsTests(unittest.TestCase):
    def test_live_repo_verifies_narrow_with_exclusions_and_bit_identical_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            b1 = Path(tmp1) / "bundle"
            b2 = Path(tmp2) / "bundle"
            rc1 = r8.main(
                [
                    "verify",
                    "--authority",
                    "test-risk-008",
                    "--generation",
                    "8",
                    "--expected-generation",
                    "8",
                    "--bundle-dir",
                    str(b1),
                    "--surface",
                    "cli",
                ]
            )
            rc2 = r8.main(
                [
                    "verify",
                    "--authority",
                    "test-risk-008",
                    "--generation",
                    "8",
                    "--expected-generation",
                    "8",
                    "--bundle-dir",
                    str(b2),
                    "--surface",
                    "cli",
                ]
            )
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)

            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertEqual(m1["verdict"], "pass")
            self.assertEqual(m1["gate120Posture"], "pass_narrow_with_explicit_exclusions")

            ok, doc = r8.verify_bundle(b1)
            self.assertTrue(ok)
            self.assertEqual(doc["verdict"], "pass")

            matrix = json.loads((b1 / "cascade_economics_matrix.json").read_text(encoding="utf-8"))
            self.assertEqual(len(matrix["profileEconomics"]), 3)
            for ev in matrix["profileEconomics"]:
                self.assertTrue(ev["fullResContinuousBaseline"]["economicallyImpossibleTriggered"])
                self.assertGreater(ev["fullResContinuousBaseline"]["budgetUtilizationRatio"], 2.0)
                self.assertGreater(ev["fullResContinuousBaseline"]["cpuUtilizationRatio"], 1.5)
                self.assertTrue(ev["progressiveCascade"]["withinDeclaredBudget"])
                self.assertGreaterEqual(ev["progressiveCascade"]["modelCallReductionRatio"], 0.99)

            self.assertTrue(matrix["witnessedLoadSheddingProof"]["passed"])
            self.assertEqual(matrix["witnessedLoadSheddingProof"]["totalSilentAbsenceCount"], 0)
            self.assertTrue(matrix["witnessedLoadSheddingProof"]["allLoadShedEventsWitnessed"])

    def test_refuses_unauthorized_stale_generation_cancellation_and_continuous_fullres(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Unauthorized
            b_unauth = Path(tmp) / "unauth"
            rc = r8.main(["verify", "--authority", "", "--bundle-dir", str(b_unauth), "--surface", "cli"])
            self.assertEqual(rc, 1)
            rep = json.loads((b_unauth / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["terminalState"], "unauthorized")
            self.assertEqual(rep["errorCode"], "ERR-RISK-008-UNAUTHORIZED-001")

            # Stale generation
            b_stale = Path(tmp) / "stale"
            rc = r8.main(
                [
                    "verify",
                    "--authority",
                    "test-risk-008",
                    "--generation",
                    "1",
                    "--expected-generation",
                    "8",
                    "--bundle-dir",
                    str(b_stale),
                    "--surface",
                    "cli",
                ]
            )
            self.assertEqual(rc, 1)
            rep = json.loads((b_stale / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["terminalState"], "stale_generation")
            self.assertEqual(rep["errorCode"], "ERR-RISK-008-STALE-GENERATION-001")

            # Cancellation
            b_cancel = Path(tmp) / "cancel"
            rc = r8.main(
                [
                    "verify",
                    "--authority",
                    "test-risk-008",
                    "--cancel-after-phase",
                    "1",
                    "--bundle-dir",
                    str(b_cancel),
                    "--surface",
                    "cli",
                ]
            )
            self.assertEqual(rc, 1)
            rep = json.loads((b_cancel / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["terminalState"], "cancelled")
            self.assertEqual(rep["errorCode"], "ERR-RISK-008-CANCELLED-001")

            # Simulated continuous full-res inference refused
            b_full = Path(tmp) / "fullres"
            rc = r8.main(
                [
                    "verify",
                    "--authority",
                    "test-risk-008",
                    "--simulate-continuous-fullres",
                    "--bundle-dir",
                    str(b_full),
                    "--surface",
                    "cli",
                ]
            )
            self.assertEqual(rc, 1)
            rep = json.loads((b_full / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["errorCode"], "ERR-RISK-008-CONTINUOUS-FULLRES-FORBIDDEN-001")

    def test_refuses_motion_storm_budget_breach_and_every_excluded_overclaim(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            b_storm = Path(tmp) / "storm"
            rc = r8.main(
                [
                    "verify",
                    "--authority",
                    "test-risk-008",
                    "--storm-multiplier",
                    "6.0",
                    "--bundle-dir",
                    str(b_storm),
                    "--surface",
                    "cli",
                ]
            )
            self.assertEqual(rc, 1)
            rep = json.loads((b_storm / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["errorCode"], "ERR-RISK-008-CASCADE-BUDGET-EXCEEDED-001")

            for claim in r8.EXCLUDED_OVERCLAIMS:
                findings: list[dict[str, object]] = []
                r8.evaluate_risk_008(REPO_ROOT, findings, requested_claims=[claim])
                codes = [f["code"] for f in findings]
                self.assertIn("ERR-RISK-008-EXCLUDED-OVERCLAIM-001", codes)

    def test_detects_bundle_tamper_and_missing_cost_registry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "bundle"
            rc = r8.main(["verify", "--authority", "test-risk-008", "--bundle-dir", str(bundle), "--surface", "cli"])
            self.assertEqual(rc, 0)

            # Tamper child artifact -> verify_bundle MUST fail!
            target = bundle / "report.json"
            target.write_text(target.read_text(encoding="utf-8") + " ", encoding="utf-8")
            ok, doc = r8.verify_bundle(bundle)
            self.assertFalse(ok)
            self.assertTrue(any("mismatch" in e for e in doc["errors"]))

            # Missing cost registry in synthetic empty repo -> fails closed!
            fake_repo = Path(tmp) / "empty_repo"
            fake_repo.mkdir()
            findings: list[dict[str, object]] = []
            r8.evaluate_risk_008(fake_repo, findings)
            codes = {f["code"] for f in findings}
            self.assertIn("ERR-RISK-008-COST-REGISTRY-MISSING-001", codes)
            self.assertIn("ERR-RISK-008-CROSSWALK-MISSING-001", codes)

    def test_secret_redaction_strips_bearer_and_credentials(self) -> None:
        leaked = "Authorization: Bearer sk_live_supersecret999 rtsp://admin:hunter2@10.0.0.5/h264"
        redacted = r8.redact_text(leaked)
        self.assertNotIn("sk_live_supersecret999", redacted)
        self.assertNotIn("hunter2", redacted)
        self.assertIn("[REDACTED]", redacted)


if __name__ == "__main__":
    unittest.main()
