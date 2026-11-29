#!/usr/bin/env python3
"""tests/test_int_dsr_001_qualification.py — Full aggregate integration gate
qualification tests for `INT-DSR-001` (`fss-x4a.27.56.3`), verifying exact
member set `[IMP-DSR-001]` at one immutable source/sibling/toolchain fence,
root-last aggregate publication, partial/stale/incompatible/cancel fail-closed
withholding, and secret-free structured receipts.
"""

from __future__ import annotations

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

import dsr_admission_gate  # noqa: E402


class TestIntDsr001Qualification(unittest.TestCase):
    def test_complete_int_dsr_001_qualification_publishes_root_last(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-int-dsr-001-qual-") as td:
            work = Path(td)
            res = dsr_admission_gate.qualify_integration_gate(
                REPO_ROOT,
                work,
                gate_id="INT-DSR-001",
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["verdict"], "passed")
            self.assertEqual(res["gateId"], "INT-DSR-001")
            self.assertEqual(res["exactMemberSet"], ["IMP-DSR-001"])
            self.assertEqual(res["publicationState"], "root_published_last")
            self.assertTrue(Path(res["aggregateRootPath"]).is_file())
            self.assertTrue(res["rootPublishedAfterAllMembers"])
            self.assertGreaterEqual(res["scenarioCount"], 7)
            self.assertEqual(res["scenariosPassed"], res["scenarioCount"])

    def test_cancellation_or_stale_fence_withholds_aggregate_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-int-dsr-001-cancel-") as td:
            work = Path(td)
            res_cancel = dsr_admission_gate.qualify_integration_gate(
                REPO_ROOT,
                work / "cancel",
                gate_id="INT-DSR-001",
                cancel_before_root=True,
            )
            self.assertFalse(res_cancel["ok"])
            self.assertEqual(res_cancel["publicationState"], "withheld_cancelled")
            self.assertFalse((work / "cancel" / "INT_DSR_001_GATE_ROOT.json").exists())

            res_stale = dsr_admission_gate.qualify_integration_gate(
                REPO_ROOT,
                work / "stale",
                gate_id="INT-DSR-001",
                inject_stale_member_fence=True,
            )
            self.assertFalse(res_stale["ok"])
            self.assertEqual(res_stale["publicationState"], "withheld_fence_mismatch")
            self.assertFalse((work / "stale" / "INT_DSR_001_GATE_ROOT.json").exists())

    def test_cli_entrypoint_emits_valid_aggregate_qualification_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-int-dsr-001-qual-cli-") as td:
            work = Path(td)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "dsr_admission_gate.py"),
                    "qualify-int-dsr-001",
                    "--work-dir",
                    str(work),
                ],
                capture_output=True,
                text=True,
                check=True,
                timeout=180,
            )
            doc = json.loads(proc.stdout)
            self.assertTrue(doc["ok"], doc)
            self.assertEqual(doc["gateId"], "INT-DSR-001")
            self.assertEqual(doc["publicationState"], "root_published_last")
            self.assertTrue(Path(doc["aggregateRootPath"]).is_file())

    def test_journal_cross_import_splice_bad_fence_corrupt_registry_and_missing_cargo_fail_closed(self) -> None:
        basis = dsr_admission_gate.sha256_bytes(b"basis:test")
        # Cross-import journal entry spliced into IMP-DSR-001 replay MUST fail closed.
        other_ledger = dsr_admission_gate.ImportAdmissionLedger("IMP-OTHER-999", basis)
        auth = dsr_admission_gate.AdmissionAuthority("op:1", "import:admit", 1)
        other_ledger.prepare_activation(
            "op:1", "gen:1", {"importId": "IMP-OTHER-999", "ok": True, "proofDigest": basis}, auth
        )
        # Re-chain head so prevDigest matches IMP-DSR-001 genesis while importId stays foreign.
        foreign_entry = dict(other_ledger.journal[0])
        foreign_entry["prevDigest"] = dsr_admission_gate.ImportAdmissionLedger("IMP-DSR-001", basis).head_digest
        body = {k: foreign_entry[k] for k in ("seq", "prevDigest", "importId", "eventType", "payload")}
        foreign_entry["entryDigest"] = dsr_admission_gate.sha256_bytes(dsr_admission_gate.canonical_json_bytes(body))
        with self.assertRaises(dsr_admission_gate.AdmissionError) as ctx:
            dsr_admission_gate.ImportAdmissionLedger.replay_journal("IMP-DSR-001", basis, [foreign_entry])
        self.assertEqual(ctx.exception.code, "journal_corrupt")

        # Non-dict journal entry, bool seq (True == 1), & negative/bool lease_fence MUST fail closed.
        with self.assertRaises(dsr_admission_gate.AdmissionError):
            dsr_admission_gate.ImportAdmissionLedger.replay_journal("IMP-DSR-001", basis, [["not-dict"]])  # type: ignore[list-item]
        bool_seq_entry = dict(other_ledger.journal[0])
        bool_seq_entry["importId"] = "IMP-DSR-001"
        bool_seq_entry["prevDigest"] = dsr_admission_gate.ImportAdmissionLedger("IMP-DSR-001", basis).head_digest
        bool_seq_entry["seq"] = True
        bool_body = {k: bool_seq_entry[k] for k in ("seq", "prevDigest", "importId", "eventType", "payload")}
        bool_seq_entry["entryDigest"] = dsr_admission_gate.sha256_bytes(dsr_admission_gate.canonical_json_bytes(bool_body))
        with self.assertRaises(dsr_admission_gate.AdmissionError) as ctx_b:
            dsr_admission_gate.ImportAdmissionLedger.replay_journal("IMP-DSR-001", basis, [bool_seq_entry])
        self.assertEqual(ctx_b.exception.code, "journal_corrupt")
        ledger = dsr_admission_gate.ImportAdmissionLedger("IMP-DSR-001", basis)
        for bad_fence in (-1, True):
            with self.assertRaises(dsr_admission_gate.AdmissionError) as ctx_f:
                ledger.prepare_activation(
                    "op:bad-fence",
                    "gen:1",
                    {"importId": "IMP-DSR-001", "ok": True, "proofDigest": basis},
                    dsr_admission_gate.AdmissionAuthority("op:1", "import:admit", bad_fence),  # type: ignore[arg-type]
                )
            self.assertEqual(ctx_f.exception.code, "invalid_lease_fence")

        # Corrupt non-dict franken_imports.json & empty dir missing Cargo.toml/Cargo.lock MUST fail closed.
        with tempfile.TemporaryDirectory(prefix="test-dsr-failclosed-") as td:
            empty = Path(td)
            (empty / "architecture").mkdir()
            (empty / "architecture" / "franken_imports.json").write_text("[]\n", encoding="utf-8")
            reg = dsr_admission_gate.verify_registry_row(empty, dsr_admission_gate.EXPECTED_IMP_DSR_001)
            self.assertFalse(reg["ok"])
            self.assertEqual(reg["errorCode"], "corrupt_franken_imports")
            prod = dsr_admission_gate.verify_production_absence(empty)
            self.assertFalse(prod["ok"])
            self.assertEqual(sorted(prod["missing"]), ["Cargo.lock", "Cargo.toml"])

            # Symlinked crates/ directory MUST fail closed instead of silently skipping crate audits.
            (empty / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (empty / "Cargo.lock").write_text("version = 4\n", encoding="utf-8")
            real_crates = Path(td) / "real_crates"
            real_crates.mkdir()
            (empty / "crates").symlink_to(real_crates)
            prod_sym = dsr_admission_gate.verify_production_absence(empty)
            self.assertFalse(prod_sym["ok"])
            self.assertIn("crates", prod_sym["missing"])

            # Symlinked crate subdirectory MUST also fail closed even when Cargo.toml inside it is regular.
            (empty / "crates").unlink()
            (empty / "crates").mkdir()
            ext_crate = Path(td) / "ext_crate"
            ext_crate.mkdir()
            (ext_crate / "Cargo.toml").write_text("[package]\nname = \"ext\"\n", encoding="utf-8")
            (empty / "crates" / "ext_crate").symlink_to(ext_crate)
            prod_sub_sym = dsr_admission_gate.verify_production_absence(empty)
            self.assertFalse(prod_sub_sym["ok"])
            self.assertIn("crates/ext_crate", prod_sub_sym["missing"])


if __name__ == "__main__":
    unittest.main()
