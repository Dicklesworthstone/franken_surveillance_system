"""Deterministic unit, shared-key, plaintext-residual, hold, cancel, and commit tests for DOC-012."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import graph_complete_erasure_transparency as gcet  # noqa: E402


class TestDoc012GraphErasure(unittest.TestCase):
    def test_stale_epoch_cancel_dual_custody_and_idempotent_commit(self) -> None:
        g = gcet.SemanticErasureGraph(policy_epoch=5)
        g.add_node(gcet.ArtifactNode("n1", "source", "s1", "k1", True, False, None, "synced", [], []))

        # Stale epoch and cancel fail closed.
        self.assertEqual(
            g.prepare_deletion_plan(plan_id="p0", root_ids=["n1"], claim_cryptographic_erasure=True, policy_epoch=1)["errorCode"],
            "ERR-STALE-POLICY-EPOCH-001",
        )
        self.assertEqual(
            g.prepare_deletion_plan(plan_id="p0", root_ids=["n1"], claim_cryptographic_erasure=True, cancelled=True)["errorCode"],
            "ERR-CANCELLED-DRAINED-001",
        )

        prep = g.prepare_deletion_plan(
            plan_id="p1", root_ids=["n1"], claim_cryptographic_erasure=True, target_key_ids_to_destroy=["k1"]
        )
        self.assertEqual(prep["status"], "prepared")
        dig = prep["plan"]["planDigest"]

        # Missing dual custody or stale plan digest fail closed.
        self.assertEqual(
            g.commit_deletion_plan(plan_id="p1", expected_plan_digest=dig, dual_custody_approval_digest=None)["errorCode"],
            "ERR-DUAL-CUSTODY-APPROVAL-REQUIRED-001",
        )
        self.assertEqual(
            g.commit_deletion_plan(
                plan_id="p1", expected_plan_digest=gcet.sha256_prefixed(b"wrong"),
                dual_custody_approval_digest=gcet.sha256_prefixed(b"auth"),
            )["errorCode"],
            "ERR-STALE-PLAN-DIGEST-001",
        )

        # Clean commit + exact idempotent replay!
        c1 = g.commit_deletion_plan(plan_id="p1", expected_plan_digest=dig, dual_custody_approval_digest=gcet.sha256_prefixed(b"auth"))
        self.assertEqual(c1["status"], "committed")
        c2 = g.commit_deletion_plan(plan_id="p1", expected_plan_digest=dig, dual_custody_approval_digest=gcet.sha256_prefixed(b"auth"))
        self.assertEqual(c2["status"], "idempotent_replay")
        self.assertEqual(c2["committedRoot"], c1["committedRoot"])

    def test_end_to_end_doc_012_runner(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            report, records = gcet.run_doc_012_qualification(REPO_ROOT, pathlib.Path(out))
            self.assertTrue(report["allPassed"])
            self.assertEqual(len(records), 8)
            self.assertEqual(len(report["nodeClassesCovered"]), 9)


if __name__ == "__main__":
    unittest.main()
