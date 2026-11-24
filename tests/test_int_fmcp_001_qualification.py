#!/usr/bin/env python3
"""Unit, membership, composition, partial-member, fault, tamper, and expiry tests for INT-FMCP-001."""

from __future__ import annotations

import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import int_fmcp_001_qualification as gate  # noqa: E402


class TestIntFmcp001Qualification(unittest.TestCase):
    def test_nominal_pass_and_root_last_bundle_verify(self) -> None:
        with tempfile.TemporaryDirectory(prefix="int_fmcp_001_nom_") as tmp:
            bundle = Path(tmp)
            res = gate.run_qualification(out_dir=bundle, seed=20260831)
            self.assertEqual(res["verdict"], "pass", res.get("findings"))
            self.assertTrue(res["publishedPassRoot"])
            self.assertEqual(
                res["expectedMembers"],
                ["IMP-FMCP-BOUNDARY-001", "IMP-FMCP-REQUEST-001"],
            )
            self.assertEqual(res["expectedOwners"], ["fss-mcp"])
            self.assertFalse(res["claimBoundary"]["grantsEffectAuthority"])

            ver = gate.verify_bundle(
                bundle, expected_fence_digest=res["fence"]["fenceDigest"]
            )
            self.assertTrue(ver["ok"], ver["errors"])

            # Expiry fails closed.
            future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=2)
            expired = gate.verify_bundle(bundle, now_utc=future)
            self.assertFalse(expired["ok"])
            self.assertIn("proof bundle expired", expired["errors"])

            # Fence drift fails closed.
            drifted = gate.verify_bundle(bundle, expected_fence_digest="sha256:" + "1" * 64)
            self.assertFalse(drifted["ok"])
            self.assertIn("fenceDigest mismatch", drifted["errors"])

            # Child tamper fails closed.
            child_path = bundle / "artifacts" / "membership.json"
            raw = json.loads(child_path.read_text(encoding="utf-8"))
            raw["memberCount"] = 999
            child_path.write_text(json.dumps(raw), encoding="utf-8")
            tampered = gate.verify_bundle(bundle)
            self.assertFalse(tampered["ok"])
            self.assertTrue(any("tamper" in e for e in tampered["errors"]))

    def test_unavailable_sibling_returns_typed_unavailable(self) -> None:
        res = gate.run_qualification(fault_mode="sibling_unavailable", seed=20260831)
        self.assertEqual(res["verdict"], "unavailable")
        self.assertFalse(res["publishedPassRoot"])

    def test_cooperative_cancel_publishes_no_pass_root(self) -> None:
        res = gate.run_qualification(fault_mode="cancel", seed=20260831)
        self.assertEqual(res["verdict"], "cancelled")
        self.assertFalse(res["publishedPassRoot"])
        self.assertFalse(res["rootLastPublished"])

    def test_all_adversarial_and_partial_member_fault_modes_fail_closed(self) -> None:
        fail_modes = (
            "dirty_closure",
            "missing_member_row",
            "duplicate_member_row",
            "wrong_member_owner",
            "partial_member_failure",
            "member_fence_drift",
            "sibling_commit_drift",
            "production_unsafe_or_tokio_leak",
            "cross_member_escape_or_detached_bypass",
            "resource_pressure",
        )
        for mode in fail_modes:
            with self.subTest(fault_mode=mode):
                res = gate.run_qualification(fault_mode=mode, seed=20260831)
                self.assertEqual(res["verdict"], "fail")
                self.assertFalse(res["publishedPassRoot"])
                self.assertGreater(len(res["findings"]), 0)

    def test_corrupt_receipt_detected_by_verifier(self) -> None:
        with tempfile.TemporaryDirectory(prefix="int_fmcp_001_corrupt_") as tmp:
            bundle = Path(tmp)
            gate.run_qualification(out_dir=bundle, fault_mode="corrupt_receipt", seed=20260831)
            ver = gate.verify_bundle(bundle)
            self.assertFalse(ver["ok"])
            self.assertIn("receiptDigest tamper detected", ver["errors"])


if __name__ == "__main__":
    unittest.main()
