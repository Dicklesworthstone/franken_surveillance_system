"""Deterministic unit, cycle, drift, crash-resume, key-rotation & non-resurrection tests for DOC-046."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import doc_046_erasure_proof as d46  # noqa: E402


class TestDoc046ErasureProof(unittest.TestCase):
    def test_cancel_duplicate_replay_and_legal_hold_refusals(self) -> None:
        eng = d46.FullDeletionClosureEngine(retention_generation=2)
        eng.add_node(d46.ReachNode("n1", "source", d46.sha256_prefixed(b"d1"), "k1", True, False, "synced", [], []))
        eng.add_node(d46.ReachNode("n2", "archive", d46.sha256_prefixed(b"d2"), "k2", True, False, "synced", ["hold:legal"], []))

        # Cancelled prepare/execute leave state intact.
        self.assertEqual(
            eng.prepare_plan(plan_id="c1", root_ids=["n1"], destroy_keys=["k1"], claim_crypto_erasure=True, cancelled=True)["errorCode"],
            "ERR-CANCELLED-DRAINED-001",
        )
        # Legal hold refuses prepare.
        self.assertEqual(
            eng.prepare_plan(plan_id="h1", root_ids=["n2"], destroy_keys=["k2"], claim_crypto_erasure=True)["errorCode"],
            "ERR-LEGAL-HOLD-ACTIVE-001",
        )
        # Execute + duplicate idempotent replay.
        p = eng.prepare_plan(plan_id="p1", root_ids=["n1"], destroy_keys=["k1"], claim_crypto_erasure=True)
        dig = p["plan"]["planDigest"]
        self.assertEqual(
            eng.execute_plan(plan_id="p1", expected_plan_digest=dig, cancelled=True)["errorCode"],
            "ERR-CANCELLED-DRAINED-001",
        )
        r1 = eng.execute_plan(plan_id="p1", expected_plan_digest=dig)
        self.assertEqual(r1["status"], "executed")
        r2 = eng.execute_plan(plan_id="p1", expected_plan_digest=dig)
        self.assertEqual(r2["status"], "idempotent_replay")
        self.assertEqual(r2["receipt"]["closureRootDigest"], r1["receipt"]["closureRootDigest"])

    def test_end_to_end_doc_046_runner(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            report, records = d46.run_doc_046_qualification(REPO_ROOT, pathlib.Path(out), verify_rust=False)
            self.assertTrue(report["allPassed"])
            self.assertEqual(report["status"], "model_only")
            self.assertEqual(len(records), 6)
            self.assertEqual(report["backupNonResurrection"]["resurrectedCount"], 0)


if __name__ == "__main__":
    unittest.main()
