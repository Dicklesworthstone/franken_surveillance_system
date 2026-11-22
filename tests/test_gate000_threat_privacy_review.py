#!/usr/bin/env python3
"""tests/test_gate000_threat_privacy_review.py — Unit, adversarial abuse-case,
matrix-rejection, operation-cost, and standalone verification tests for
`fss-x4a.1.26` (`GATE000-THREAT-PRIVACY-REVIEW-001`).
"""

from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import gate000_threat_privacy_review as tpr  # noqa: E402


class TestGate000ThreatPrivacyReview(unittest.TestCase):
    def test_live_matrix_passes_and_verifies_standalone(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-g0-tpr-") as td:
            bdir = Path(td) / "bundle"
            fixed_now = dt.datetime(2026, 8, 31, 12, 0, 0, tzinfo=dt.timezone.utc)
            res = tpr.run_threat_privacy_review_proof(REPO_ROOT, bdir, seed=20260831, expiry_hours=24, now_utc=fixed_now)
            self.assertTrue(res["ok"], res.get("reviewSummary", {}).get("findings"))
            self.assertEqual(res["reviewSummary"]["threatCount"], 16)
            self.assertEqual(res["reviewSummary"]["abuseScenariosVerified"], 10)
            self.assertEqual(res["operationCost"]["networkBytes"], 0)
            self.assertGreater(res["operationCost"]["ioBytesRead"], 0)

            self.assertTrue(tpr.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=1))["ok"])
            self.assertFalse(tpr.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=25))["ok"])
            (bdir / "gate000_threat_privacy_events.jsonl").write_text("tampered\n", encoding="utf-8")
            self.assertFalse(tpr.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=1))["ok"])

    def test_matrix_validator_rejects_every_prohibited_shortcut(self) -> None:
        bad_rows = [
            {
                "threatId": "THR-BAD-001",
                "domain": "unowned_ambient_secret_overclaim",
                "title": "Bad row combining multiple violations",
                "stableContracts": ["INV-999"],
                "riskIds": ["RISK-999"],
                "capabilityRefs": [],
                "ownerBead": "",
                "expectedFailureState": "none",
                "proofLane": "QL-SECURITY-001",
                "rollbackPolicy": "",
                "negativeTestId": "",
                "declarationStatus": "fully_qualified_live",
                "residualRisk": "",
                "secretLeak": "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
                "decisionGate": "GATE-120",
            }
        ]
        val = tpr.validate_threat_matrix(REPO_ROOT, bad_rows)
        self.assertFalse(val["ok"])
        codes = {f["code"] for f in val["findings"]}
        for expected in (
            "ERR-G0-THREAT-SECRET-IN-FIXTURE-001",
            "ERR-G0-THREAT-UNOWNED-001",
            "ERR-G0-THREAT-NO-NEGATIVE-TEST-001",
            "ERR-G0-THREAT-NO-ROLLBACK-001",
            "ERR-G0-THREAT-NO-RESIDUAL-RISK-001",
            "ERR-G0-THREAT-UNBACKED-CLAIM-001",
            "ERR-G0-THREAT-UNKNOWN-INV-001",
            "ERR-G0-THREAT-UNKNOWN-RISK-001",
            "ERR-G0-THREAT-AMBIENT-AUTHORITY-001",
            "ERR-G0-THREAT-ABUSE-GAP-001",
        ):
            self.assertIn(expected, codes, f"missing {expected} in {codes}")

    def test_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-g0-tpr-cli-") as td:
            bdir = Path(td) / "cli"
            p1 = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "gate000_threat_privacy_review.py"), "run", "--bundle-dir", str(bdir)],
                capture_output=True, text=True, check=True, timeout=30,
            )
            self.assertTrue(json.loads(p1.stdout)["ok"])
            p2 = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "gate000_threat_privacy_review.py"), "verify-bundle", "--bundle-dir", str(bdir)],
                capture_output=True, text=True, check=True, timeout=30,
            )
            self.assertEqual(json.loads(p2.stdout)["state"], "verified")


if __name__ == "__main__":
    unittest.main()
