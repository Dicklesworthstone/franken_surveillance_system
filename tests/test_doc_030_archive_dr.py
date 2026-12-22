"""Deterministic unit, parity-recovery, site-loss, legal-hold, and fault tests for DOC-030."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import archive_dr_rehearsal as adr  # noqa: E402


class TestDoc030ArchiveDr(unittest.TestCase):
    def test_corrupt_object_checksum_and_legal_hold_unheld_deletion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tp = pathlib.Path(tmp)
            p1 = adr.ProviderStore("primary", tp / "p1")
            p2 = adr.ProviderStore("secondary", tp / "p2")
            orch = adr.ArchiveDrOrchestrator(primary=p1, secondary=p2)
            now_s = 1_800_000_000
            chunks = {"c1": b"alpha-0001", "c2": b"bravo-0002"}
            pub = orch.publish_root_last(bundle_id="b1", chunks=chunks, now_epoch_s=now_s)
            self.assertEqual(pub["publicationState"], "retrievable")
            manifest = pub["manifest"]
            d1 = manifest["chunks"][0]["digest"]
            d2 = manifest["chunks"][1]["digest"]

            # Corrupt primary copy of c1; restore fails over cleanly to secondary!
            hex1 = d1.split(":", 1)[1]
            (tp / "p1" / f"{hex1}.obj").write_bytes(b"CORRUPTED!")
            res = orch.restore_to_new_host(manifest=manifest, target_host_dir=tp / "r1", now_epoch_s=now_s)
            self.assertEqual(res["status"], "restored")
            self.assertEqual(res["rpoSeconds"], 0)

            # Legal hold blocks d1, while unheld d2 deletes cleanly!
            orch.place_legal_hold("hold-1", [d1])
            self.assertEqual(orch.attempt_delete([d1])["errorCode"], "ERR-LEGAL-HOLD-ACTIVE-001")
            del_ok = orch.attempt_delete([d2])
            self.assertEqual(del_ok["status"], "deleted")
            self.assertEqual(del_ok["deletedCopies"], 2)

            # Unsupported future manifest version refused fail-closed.
            bad_v, err = orch.validate_manifest_bytes(adr.canonical_json_bytes({"schemaVersion": 99}))
            self.assertFalse(bad_v)
            self.assertEqual(err, "ERR-MANIFEST-UNSUPPORTED-VERSION-001")

    def test_end_to_end_doc_030_rehearsal(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            report, records = adr.run_doc_030_rehearsal(REPO_ROOT, pathlib.Path(out))
            self.assertTrue(report["allPassed"])
            self.assertEqual(len(records), 10)
            self.assertEqual(report["coldRestoreMetrics"]["rpoSeconds"], 0)
            self.assertGreater(report["residualLossProof"]["residualLossFraction"], 0.0)


if __name__ == "__main__":
    unittest.main()
