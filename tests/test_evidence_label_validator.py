#!/usr/bin/env python3
"""tests/test_evidence_label_validator.py — Unit, boundary, expiry,
contradiction, forbidden-shortcut, tombstone/replay, multi-surface projection,
and standalone verification tests for `fss-x4a.1.29` (SOURCE-EVIDENCE-LABELS-001).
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

import evidence_label_validator as elv  # noqa: E402


class TestEvidenceLabelValidator(unittest.TestCase):
    def test_rejects_every_malformed_or_overclaimed_label_class(self) -> None:
        now = dt.datetime(2026, 9, 15, 12, 0, 0, tzinfo=dt.timezone.utc)
        cases = [
            ("FACT without source", {"id": "S1", "label": "FACT", "scope": "x", "asOfDate": "2026-08-31"}, "ERR-EVIDENCE-FACT-NO-SOURCE-001"),
            ("FACT without asOfDate", {"id": "S2", "label": "FACT", "scope": "x", "checkedSource": "README.md"}, "ERR-EVIDENCE-FACT-NO-ASOF-001"),
            ("FACT from vendor claim", {"id": "S3", "label": "FACT", "scope": "x", "checkedSource": "brochure", "asOfDate": "2026-08-31", "evidenceBasis": "vendor_statement"}, "ERR-EVIDENCE-FACT-INADMISSIBLE-BASIS-001"),
            ("FACT expired while active", {"id": "S4", "label": "FACT", "scope": "x", "checkedSource": "proof.json", "asOfDate": "2026-08-31", "evidenceBasis": "retained_proof_bundle", "expiresAtUtc": "2026-09-01T00:00:00Z"}, "ERR-EVIDENCE-FACT-EXPIRED-001"),
            ("DESIGN presented as achieved", {"id": "S5", "label": "DESIGN", "scope": "x", "presentedAsAchieved": True}, "ERR-EVIDENCE-DESIGN-OVERCLAIM-001"),
            ("HYPOTHESIS missing falsifier", {"id": "S6", "label": "HYPOTHESIS", "scope": "x", "validationPath": "exp.sh"}, "ERR-EVIDENCE-HYPOTHESIS-NO-VALIDATION-001"),
            ("TARGET presented as achieved", {"id": "S7", "label": "TARGET", "scope": "x", "acceptanceCriterion": "<10ms", "presentedAsAchieved": True}, "ERR-EVIDENCE-TARGET-OVERCLAIM-001"),
            ("OPEN missing owner/gate", {"id": "S8", "label": "OPEN", "scope": "x", "owner": "alice"}, "ERR-EVIDENCE-OPEN-NO-OWNER-OR-GATE-001"),
            ("Unlabeled prose claiming shipped", {"id": "S9", "label": None, "scope": "x", "claimsCurrentImplementation": True}, "ERR-EVIDENCE-UNLABELED-CLAIM-001"),
            ("FACT impossible calendar date", {"id": "S10", "label": "FACT", "scope": "x", "checkedSource": "proof.json", "asOfDate": "2026-02-31"}, "ERR-EVIDENCE-FACT-NO-ASOF-001"),
            ("FACT timezone-naive expiresAtUtc", {"id": "S11", "label": "FACT", "scope": "x", "checkedSource": "proof.json", "asOfDate": "2026-08-31", "expiresAtUtc": "2026-09-01T00:00:00"}, "ERR-EVIDENCE-INVALID-EXPIRY-001"),
        ]
        for desc, stmt, expected_code in cases:
            errs = elv.validate_statement(stmt, now_utc=now)
            codes = {e["code"] for e in errs}
            self.assertIn(expected_code, codes, f"{desc}: got {errs}")

        # Non-dict statement, naive now_utc, missing/empty id, self-supersession, and corrupt/non-dict bundle fail closed.
        self.assertEqual(elv.validate_statement([], now_utc=now)[0]["code"], "ERR-EVIDENCE-INVALID-STATEMENT-001")  # type: ignore[arg-type]
        naive_now = dt.datetime(2026, 9, 15, 12, 0, 0)
        exp_errs = elv.validate_statement(
            {"id": "S-NAIVE-NOW", "label": "FACT", "scope": "x", "checkedSource": "proof.json", "asOfDate": "2026-08-31", "expiresAtUtc": "2026-09-01T00:00:00Z"},
            now_utc=naive_now,
        )
        self.assertIn("ERR-EVIDENCE-FACT-EXPIRED-001", {e["code"] for e in exp_errs})
        ledger = elv.EvidenceLabelLedger(now_utc=now)
        ok_noid, errs_noid = ledger.register({"label": "DESIGN", "scope": "x"})
        self.assertFalse(ok_noid)
        self.assertEqual(errs_noid[0]["code"], "ERR-EVIDENCE-MISSING-ID-001")
        ok_reg, _ = ledger.register({"id": "D1", "label": "DESIGN", "scope": "x"})
        self.assertTrue(ok_reg)
        ok_self, errs_self = ledger.supersede_tombstone("D1", successor_id="D1", reason="loop")
        self.assertFalse(ok_self)
        self.assertEqual(errs_self[0]["code"], "ERR-EVIDENCE-SUPERSEDE-SELF-001")

        with tempfile.TemporaryDirectory(prefix="test-elv-corrupt-") as td:
            bdir = Path(td)
            (bdir / "evidence_label_receipt.json").write_text("[]\n", encoding="utf-8")
            v_arr = elv.verify_bundle(bdir)
            self.assertFalse(v_arr["ok"])
            self.assertEqual(v_arr["state"], "corrupt_receipt")
            bad_doc = {"schema": "wrong.schema", "ok": True, "state": "passed", "experimentProof": [], "eventsLog": []}
            bad_doc["bundleDigest"] = elv.sha256_bytes(elv.canonical_json_bytes(bad_doc))
            (bdir / "evidence_label_receipt.json").write_text(json.dumps(bad_doc), encoding="utf-8")
            v_bad = elv.verify_bundle(bdir)
            self.assertFalse(v_bad["ok"])
            self.assertTrue(any("unexpected receipt schema" in f for f in v_bad["findings"]), v_bad)

    def test_e2e_scoped_promotion_demotion_tombstone_and_standalone_verify(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-elv-e2e-") as td:
            bdir = Path(td) / "bundle"
            res = elv.run_evidence_label_e2e(bdir, seed=20260831)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["surfacesVerified"], ["json", "cli", "mcp", "human"])
            self.assertTrue(elv.verify_bundle(bdir)["ok"])

            # Tampering experiment proof fails standalone verifier closed.
            (bdir / "experiment_proof_linux_simd.json").write_text('{"tampered":true}\n', encoding="utf-8")
            self.assertFalse(elv.verify_bundle(bdir)["ok"])

    def test_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-elv-cli-") as td:
            bdir = Path(td) / "cli"
            p1 = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "evidence_label_validator.py"), "e2e", "--bundle-dir", str(bdir)],
                capture_output=True, text=True, check=True, timeout=30,
            )
            self.assertTrue(json.loads(p1.stdout)["ok"])
            p2 = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "evidence_label_validator.py"), "verify-bundle", "--bundle-dir", str(bdir)],
                capture_output=True, text=True, check=True, timeout=30,
            )
            self.assertEqual(json.loads(p2.stdout)["state"], "verified")


if __name__ == "__main__":
    unittest.main()
