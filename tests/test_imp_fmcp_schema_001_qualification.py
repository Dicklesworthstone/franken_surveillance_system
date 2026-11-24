#!/usr/bin/env python3
"""Unit, tamper, expiry, unavailable-sibling, and fault-mode tests for IMP-FMCP-SCHEMA-001."""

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

import imp_fmcp_schema_001_qualification as fmcp  # noqa: E402


class ImpFmcpSchema001Tests(unittest.TestCase):
    FIXED_NOW = dt.datetime(2026, 11, 23, 5, 20, 0, tzinfo=dt.timezone.utc)

    def test_clean_run_verify_and_expiry_checks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="imp-fmcp-ok-") as td:
            bdir = Path(td)
            res = fmcp.run_imp_fmcp_schema_001_qualification(
                REPO_ROOT, bdir, seed=20260831, expiry_hours=24, now_utc=self.FIXED_NOW
            )
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["state"], "passed")
            self.assertEqual(res["importId"], "IMP-FMCP-SCHEMA-001")
            self.assertEqual(res["gateId"], "INT-FMCP-002")

            surface = json.loads(
                (bdir / res["childArtifacts"]["imp_fmcp_schema_001_registry_and_surface"]["relativePath"]).read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(surface["registeredOperationCount"], 14)
            self.assertTrue(surface["productionAbsenceProven"])
            self.assertEqual(surface["escapeHatchHits"], [])

            ver = fmcp.verify_bundle(bdir, now_utc=self.FIXED_NOW + dt.timedelta(hours=1))
            self.assertTrue(ver["ok"], ver.get("findings"))
            self.assertEqual(ver["state"], "verified")

            ver_exp = fmcp.verify_bundle(bdir, now_utc=self.FIXED_NOW + dt.timedelta(hours=25))
            self.assertFalse(ver_exp["ok"])
            self.assertTrue(any("expired" in f for f in ver_exp["findings"]))

    def test_absent_sibling_is_typed_unavailable_never_fabricated(self) -> None:
        with tempfile.TemporaryDirectory(prefix="imp-fmcp-absent-") as td:
            bdir = Path(td)
            pin = fmcp.verify_upstream_fastmcp_pin(bdir / "missing-sibling")
            self.assertFalse(pin["ok"])
            self.assertEqual(pin["state"], "unavailable")

            res = fmcp.run_imp_fmcp_schema_001_qualification(
                REPO_ROOT,
                bdir,
                sibling_dir=bdir / "missing-sibling",
                seed=20260831,
                now_utc=self.FIXED_NOW,
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["upstreamFastmcpPin"]["state"], "unavailable")

    def test_tampered_child_artifact_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="imp-fmcp-tamper-") as td:
            bdir = Path(td)
            res = fmcp.run_imp_fmcp_schema_001_qualification(
                REPO_ROOT, bdir, seed=20260831, now_utc=self.FIXED_NOW
            )
            self.assertTrue(res["ok"], res.get("findings"))
            child_rel = res["childArtifacts"]["imp_fmcp_schema_001_parity_and_boundary_oracle"]["relativePath"]
            (bdir / child_rel).write_text('{"tampered":true}\n', encoding="utf-8")
            ver = fmcp.verify_bundle(bdir, now_utc=self.FIXED_NOW)
            self.assertFalse(ver["ok"])
            self.assertTrue(any("sha256 mismatch" in f for f in ver["findings"]))

    def test_all_fault_modes_fail_closed(self) -> None:
        for mode in sorted(fmcp.VALID_FAULT_MODES - {"none"}):
            with self.subTest(fault_mode=mode):
                with tempfile.TemporaryDirectory(prefix=f"imp-fmcp-{mode}-") as td:
                    bdir = Path(td)
                    res = fmcp.run_imp_fmcp_schema_001_qualification(
                        REPO_ROOT,
                        bdir,
                        seed=20260831,
                        fault_mode=mode,
                        now_utc=self.FIXED_NOW,
                    )
                    self.assertFalse(res["ok"], f"fault mode {mode} unexpectedly passed")
                    ver = fmcp.verify_bundle(bdir, now_utc=self.FIXED_NOW)
                    self.assertFalse(ver["ok"])


if __name__ == "__main__":
    unittest.main()
