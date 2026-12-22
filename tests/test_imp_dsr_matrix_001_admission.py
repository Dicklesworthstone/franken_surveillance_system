#!/usr/bin/env python3
"""Unit, differential, failure-boundary, and substitute-prohibition tests for
IMP-DSR-MATRIX-001 (`scripts/imp_dsr_matrix_001_gate.py`, bead `fss-x4a.27.38`)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import imp_dsr_matrix_001_gate as gate  # noqa: E402


class TestImpDsrMatrix001Admission(unittest.TestCase):
    def test_registry_pin_and_production_absence(self) -> None:
        reg = gate.verify_registry_and_production_absence(REPO_ROOT)
        self.assertEqual(reg["importId"], "IMP-DSR-MATRIX-001")
        self.assertEqual(reg["gate"], "INT-DSR-002")
        self.assertTrue(reg["productionAbsenceVerified"])

    def test_cross_compilation_substitute_prohibition(self) -> None:
        ok = gate.enforce_native_host_match(
            host_target="x86_64-unknown-linux-gnu",
            requested_target="x86_64-unknown-linux-gnu",
        )
        self.assertTrue(ok["admitted"])
        bad = gate.enforce_native_host_match(
            host_target="x86_64-unknown-linux-gnu",
            requested_target="aarch64-apple-darwin",
        )
        self.assertFalse(bad["admitted"])
        self.assertEqual(bad["reason"], "cross_compilation_forbidden_as_native_qualification")

    def test_profile_failure_boundary_isolation(self) -> None:
        res = gate.evaluate_profile_failure_boundary(
            profiles={
                "linux_only": ["x86_64-unknown-linux-gnu"],
                "cross_os": ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"],
            },
            completed_targets={"x86_64-unknown-linux-gnu": "sha256:abc"},
            failed_or_unavailable={"x86_64-pc-windows-msvc": "host_offline"},
        )
        self.assertTrue(res["profiles"]["linux_only"]["ready"])
        self.assertFalse(res["profiles"]["cross_os"]["ready"])
        self.assertFalse(res["aggregateReleaseRootEligible"])
        self.assertTrue(res["partialReleaseRootWithheld"])

    def test_end_to_end_differential_suite_and_jsonl(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-imp-dsr-matrix-") as td:
            jsonl = Path(td) / "matrix.jsonl"
            proof = gate.run_differential_and_fault_suite(REPO_ROOT, jsonl, "unit-2738", verify_rust=False)
            self.assertEqual(proof["status"], "model_only")
            self.assertFalse(proof["grantsEffectAuthority"])
            lines = jsonl.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 3)
            for raw in lines:
                rec = json.loads(raw)
                self.assertEqual(rec["bead_id"], "fss-x4a.27.38")
                self.assertEqual(rec["outcome"], "pass")


if __name__ == "__main__":
    unittest.main()
