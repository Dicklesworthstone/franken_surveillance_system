#!/usr/bin/env python3
"""Unit, tamper, expiry, unavailable-sibling, and fault-mode tests for IMP-FMCP-BOUNDARY-001."""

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

import imp_fmcp_boundary_001_qualification as fmcp_bnd  # noqa: E402


class ImpFmcpBoundary001Tests(unittest.TestCase):
    FIXED_NOW = dt.datetime(2026, 11, 23, 15, 45, 0, tzinfo=dt.timezone.utc)

    def test_clean_run_verify_and_expiry_checks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="imp-fmcp-bnd-ok-") as td:
            bdir = Path(td)
            res = fmcp_bnd.run_imp_fmcp_boundary_001_qualification(
                REPO_ROOT, bdir, seed=20260831, expiry_hours=24, now_utc=self.FIXED_NOW
            )
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["state"], "passed")
            self.assertEqual(res["importId"], "IMP-FMCP-BOUNDARY-001")
            self.assertEqual(res["gateId"], "INT-FMCP-001")
            self.assertEqual(res["owner"], "fss-mcp")

            surface = json.loads(
                (bdir / res["childArtifacts"]["imp_fmcp_boundary_001_registry_and_surface"]["relativePath"]).read_text(
                    encoding="utf-8"
                )
            )
            self.assertTrue(surface["productionAbsenceProven"])
            self.assertEqual(surface["registeredOperationCount"], 14)
            self.assertEqual(surface["modulesVerifiedCount"], 7)
            self.assertEqual(surface["contractSuitesCount"], 3)

            oracle = json.loads(
                (
                    bdir
                    / res["childArtifacts"]["imp_fmcp_boundary_001_framing_and_boundary_oracle"]["relativePath"]
                ).read_text(encoding="utf-8")
            )
            self.assertTrue(all(oracle["blockedEscapeClasses"].values()))
            self.assertFalse(oracle["framingPolicy"]["transportGrantsAuthority"])
            self.assertTrue(
                oracle["transportCancelMatrix"]["remote_streamable_http"]["explicitlyDisabledOrDegraded"]
            )

            ver = fmcp_bnd.verify_bundle(bdir, now_utc=self.FIXED_NOW + dt.timedelta(hours=1))
            self.assertTrue(ver["ok"], ver.get("findings"))
            self.assertEqual(ver["state"], "verified")

            ver_exp = fmcp_bnd.verify_bundle(bdir, now_utc=self.FIXED_NOW + dt.timedelta(hours=25))
            self.assertFalse(ver_exp["ok"])
            self.assertTrue(any("expired" in f for f in ver_exp["findings"]))

    def test_absent_sibling_is_typed_unavailable_never_fabricated(self) -> None:
        with tempfile.TemporaryDirectory(prefix="imp-fmcp-bnd-absent-") as td:
            bdir = Path(td)
            pin = fmcp_bnd.verify_upstream_fastmcp_pin(bdir / "missing-sibling")
            self.assertFalse(pin["ok"])
            self.assertEqual(pin["state"], "unavailable")

            res = fmcp_bnd.run_imp_fmcp_boundary_001_qualification(
                REPO_ROOT,
                bdir,
                sibling_dir=bdir / "missing-sibling",
                seed=20260831,
                now_utc=self.FIXED_NOW,
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["upstreamFastmcpPin"]["state"], "unavailable")

    def test_tampered_child_artifact_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="imp-fmcp-bnd-tamper-") as td:
            bdir = Path(td)
            res = fmcp_bnd.run_imp_fmcp_boundary_001_qualification(
                REPO_ROOT, bdir, seed=20260831, now_utc=self.FIXED_NOW
            )
            self.assertTrue(res["ok"], res.get("findings"))
            child_rel = res["childArtifacts"]["imp_fmcp_boundary_001_framing_and_boundary_oracle"][
                "relativePath"
            ]
            (bdir / child_rel).write_text('{"tampered":true}\n', encoding="utf-8")
            ver = fmcp_bnd.verify_bundle(bdir, now_utc=self.FIXED_NOW)
            self.assertFalse(ver["ok"])
            self.assertTrue(any("sha256 mismatch" in f for f in ver["findings"]))

    def test_all_fault_modes_fail_closed(self) -> None:
        for mode in sorted(fmcp_bnd.VALID_FAULT_MODES - {"none"}):
            with self.subTest(fault_mode=mode):
                with tempfile.TemporaryDirectory(prefix=f"imp-fmcp-bnd-{mode}-") as td:
                    bdir = Path(td)
                    res = fmcp_bnd.run_imp_fmcp_boundary_001_qualification(
                        REPO_ROOT,
                        bdir,
                        seed=20260831,
                        fault_mode=mode,
                        now_utc=self.FIXED_NOW,
                    )
                    self.assertFalse(res["ok"], f"fault mode {mode} unexpectedly passed")
                    ver = fmcp_bnd.verify_bundle(bdir, now_utc=self.FIXED_NOW)
                    self.assertFalse(ver["ok"])


if __name__ == "__main__":
    unittest.main()
