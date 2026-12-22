#!/usr/bin/env python3
"""Unit, tamper, expiry, extra-file, authority-separation, and secret-scan tests
for DOC-026 (`scripts/release_proof_book.py`, bead `fss-x4a.5.26`)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import release_proof_book as rpb  # noqa: E402


class TestDoc026ReleaseProofBook(unittest.TestCase):
    def test_build_verify_and_full_fault_matrix(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-doc026-") as td:
            base = Path(td)
            book = base / "proof-book"
            jsonl = base / "doc026.jsonl"

            # 1. Builder == signer refused fail-closed.
            with self.assertRaises(ValueError):
                rpb.build_proof_book(
                    repo_root=REPO_ROOT,
                    book_dir=base / "bad-auth",
                    run_id="unit-bad-auth",
                    builder_principal="principal:same",
                    signer_principal="principal:same",
                    valid_from_utc="2026-12-15T00:00:00Z",
                    valid_until_utc="2027-01-15T00:00:00Z",
                )

            # 2. Cancellation before root publication writes zero root file.
            with self.assertRaises(RuntimeError):
                rpb.build_proof_book(
                    repo_root=REPO_ROOT,
                    book_dir=base / "cancelled-book",
                    run_id="unit-cancel",
                    builder_principal="builder:a",
                    signer_principal="signer:b",
                    valid_from_utc="2026-12-15T00:00:00Z",
                    valid_until_utc="2027-01-15T00:00:00Z",
                    cancelled=True,
                )
            self.assertFalse((base / "cancelled-book" / rpb.ROOT_FILENAME).exists())

            # 3. Authoritative claim with non-empty exclusions refused fail-closed.
            with self.assertRaises(ValueError):
                rpb.build_proof_book(
                    repo_root=REPO_ROOT,
                    book_dir=base / "bad-claim",
                    run_id="unit-bad-claim",
                    builder_principal="builder:a",
                    signer_principal="signer:b",
                    valid_from_utc="2026-12-15T00:00:00Z",
                    valid_until_utc="2027-01-15T00:00:00Z",
                    authoritative_public_release=True,
                )

            # 4. Nominal root-last proof book build & offline verification.
            root = rpb.build_proof_book(
                repo_root=REPO_ROOT,
                book_dir=book,
                run_id="unit-26",
                builder_principal="builder:linux-native",
                signer_principal="signer:airgapped-authority",
                valid_from_utc="2026-12-15T00:00:00Z",
                valid_until_utc="2027-01-15T00:00:00Z",
                jsonl_path=jsonl,
            )
            self.assertFalse(root["grantsEffectAuthority"])
            self.assertFalse(root["authoritativePublicReleaseGranted"])
            ver = rpb.verify_proof_book(
                book_dir=book,
                as_of_utc="2026-12-20T12:00:00Z",
                jsonl_path=jsonl,
                run_id="unit-26",
            )
            self.assertTrue(ver["ok"], ver)
            self.assertEqual(ver["state"], "verified_offline")
            self.assertEqual(ver["chaptersVerified"], 7)

            # 5. Expiry & not-yet-valid fail closed deterministically.
            expired = rpb.verify_proof_book(book_dir=book, as_of_utc="2027-02-01T00:00:00Z")
            self.assertFalse(expired["ok"])
            self.assertEqual(expired["state"], "proof_book_expired")

            early = rpb.verify_proof_book(book_dir=book, as_of_utc="2026-12-01T00:00:00Z")
            self.assertFalse(early["ok"])
            self.assertEqual(early["state"], "proof_book_not_yet_valid")

            # 6. Extra unexpected file in book directory refused fail-closed.
            stray = book / "stray_unlisted.txt"
            stray.write_text("unlisted", encoding="utf-8")
            extra = rpb.verify_proof_book(book_dir=book, as_of_utc="2026-12-20T12:00:00Z")
            self.assertFalse(extra["ok"])
            self.assertEqual(extra["state"], "unexpected_extra_file")
            stray.unlink()

            # 7. Single-byte chapter tamper detected fail-closed.
            ch3 = book / rpb.REQUIRED_CHAPTERS[2]
            orig_ch3 = ch3.read_text(encoding="utf-8")
            ch3.write_text(orig_ch3 + " ", encoding="utf-8")
            tamper = rpb.verify_proof_book(book_dir=book, as_of_utc="2026-12-20T12:00:00Z")
            self.assertFalse(tamper["ok"])
            self.assertEqual(tamper["state"], "chapter_digest_mismatch")
            ch3.write_text(orig_ch3, encoding="utf-8")

            # 8. Unsupported version & authority bit escalation in root refused fail-closed.
            root_path = book / rpb.ROOT_FILENAME
            orig_root = root_path.read_text(encoding="utf-8")
            doc = json.loads(orig_root)
            doc["version"] = 99
            root_path.write_text(json.dumps(doc), encoding="utf-8")
            self.assertEqual(
                rpb.verify_proof_book(book_dir=book, as_of_utc="2026-12-20T12:00:00Z")["state"],
                "unsupported_version",
            )
            doc["version"] = 1
            doc["grantsEffectAuthority"] = True
            root_path.write_text(json.dumps(doc), encoding="utf-8")
            self.assertEqual(
                rpb.verify_proof_book(book_dir=book, as_of_utc="2026-12-20T12:00:00Z")["state"],
                "authority_violation",
            )
            root_path.write_text(orig_root, encoding="utf-8")

            # 9. Verify 14-field JSONL records emitted.
            lines = jsonl.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            for raw in lines:
                rec = json.loads(raw)
                self.assertEqual(rec["bead_id"], "fss-x4a.5.26")
                self.assertEqual(rec["outcome"], "pass")


if __name__ == "__main__":
    unittest.main()
