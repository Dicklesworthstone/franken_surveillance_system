#!/usr/bin/env python3
"""tests/test_gate000_architecture_constitution_gate.py — Unit, fault-matrix,
source-fence, expiry, tamper, and recursive standalone verification tests for
top-level gate `GATE-000` (`fss-x4a.2.1`).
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

import gate000_architecture_constitution_gate as gate0  # noqa: E402


class TestGate000ArchitectureConstitutionGate(unittest.TestCase):
    def test_nominal_gate000_root_and_recursive_standalone_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-gate000-nom-") as td:
            bdir = Path(td) / "gate000"
            fixed_now = dt.datetime(2026, 8, 31, 12, 0, 0, tzinfo=dt.timezone.utc)
            res = gate0.run_gate000(REPO_ROOT, bdir, seed=20260831, expiry_hours=24, now_utc=fixed_now)
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["gateId"], "GATE-000")
            self.assertEqual(res["adrAndGovernanceAudit"]["adrCount"], 11)
            self.assertTrue(res["adrAndGovernanceAudit"]["neg001DjiPreserved"])

            # Recursive standalone verification validates GATE-000 + WP-000 + declaration + threat/privacy + evidence_labels!
            ver = gate0.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=1))
            self.assertTrue(ver["ok"], ver)
            self.assertEqual(ver["state"], "verified")

            # Expiry fails closed.
            self.assertFalse(gate0.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=25))["ok"])

            # Tampering deeply nested threat/privacy events inside WP-000 fails recursive GATE-000 verification!
            nested_ev = bdir / "children" / "wp000" / "artifacts" / "gate000_threat_privacy" / "gate000_threat_privacy_events.jsonl"
            nested_ev.write_text("tampered-deeply-nested\n", encoding="utf-8")
            tamper_ver = gate0.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=1))
            self.assertFalse(tamper_ver["ok"])
            self.assertTrue(any("nested threat/privacy" in f for f in tamper_ver["findings"]))

    def test_child_bundle_substitution_and_path_traversal_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-gate000-subst-") as td:
            fixed_now = dt.datetime(2026, 8, 31, 12, 0, 0, tzinfo=dt.timezone.utc)
            bdir = Path(td) / "gate000-a"
            res = gate0.run_gate000(REPO_ROOT, bdir, seed=20260831, expiry_hours=24, now_utc=fixed_now)
            self.assertTrue(res["ok"])

            # Plant a SEPARATELY VALID child evidence_labels bundle generated with a different seed!
            # Before our fresh-eyes fix, verify_bundle did not bind child sha256/bundleDigest and would pass.
            import evidence_label_validator as elv
            elv.run_evidence_label_e2e(bdir / "children" / "evidence_labels", seed=999999, now_utc=fixed_now)
            subst_ver = gate0.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=1))
            self.assertFalse(subst_ver["ok"])
            self.assertTrue(any("substitution mismatch" in f for f in subst_ver["findings"]), subst_ver["findings"])

            # Path traversal attempt in a re-signed receipt must fail closed.
            rpath = bdir / "gate000_root_receipt.json"
            doc = json.loads(rpath.read_text(encoding="utf-8"))
            doc["eventsLog"]["relativePath"] = "../../etc/hosts"
            body = {k: v for k, v in doc.items() if k != "bundleDigest"}
            doc["bundleDigest"] = gate0.sha256_bytes(gate0.canonical_json_bytes(body))
            rpath.write_text(json.dumps(doc), encoding="utf-8")
            trav_ver = gate0.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=1))
            self.assertFalse(trav_ver["ok"])
            self.assertTrue(any("out-of-bundle" in f for f in trav_ver["findings"]), trav_ver["findings"])

    def test_fault_matrix_never_blesses_non_pass_gate_root_and_resumes(self) -> None:
        expected = {
            "dirty_closure": "failed_dirty_closure",
            "missing_wp000_receipt": "failed_missing_prerequisite",
            "expired_wp000_receipt": "failed_expired_prerequisite",
            "source_fence_mismatch": "failed_source_fence_mismatch",
            "hosted_ci_substitution": "failed_hosted_ci_substitution_refused",
            "overclaimed_readiness": "failed_overclaimed_readiness",
            "cancel": "cancelled",
            "corrupt_root": "failed_corrupt_root",
        }
        with tempfile.TemporaryDirectory(prefix="test-gate000-faults-") as td:
            base = Path(td)
            for mode, want_state in expected.items():
                bdir = base / f"gate-{mode}"
                res = gate0.run_gate000(REPO_ROOT, bdir, fault_mode=mode)
                self.assertFalse(res["ok"], f"{mode} must fail closed")
                self.assertEqual(res["state"], want_state, res)
                self.assertFalse(gate0.verify_bundle(bdir)["ok"])

            resumed = base / "gate-resumed"
            self.assertTrue(gate0.run_gate000(REPO_ROOT, resumed, fault_mode="none")["ok"])
            self.assertTrue(gate0.verify_bundle(resumed)["ok"])

    def test_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-gate000-cli-") as td:
            bdir = Path(td) / "cli"
            p1 = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "gate000_architecture_constitution_gate.py"), "run", "--bundle-dir", str(bdir)],
                capture_output=True, text=True, check=True, timeout=300,
            )
            self.assertTrue(json.loads(p1.stdout)["ok"])
            p2 = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "gate000_architecture_constitution_gate.py"), "verify-bundle", "--bundle-dir", str(bdir)],
                capture_output=True, text=True, check=True, timeout=30,
            )
            self.assertEqual(json.loads(p2.stdout)["state"], "verified")


if __name__ == "__main__":
    unittest.main()
