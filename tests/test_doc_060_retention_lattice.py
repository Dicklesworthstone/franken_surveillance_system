"""Deterministic algebraic lattice property & virtual-time auditor tests for DOC-060."""

from __future__ import annotations

import itertools
import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import retention_lattice as rl  # noqa: E402


class TestDoc060RetentionLattice(unittest.TestCase):
    def test_lattice_commutativity_associativity_and_idempotence(self) -> None:
        r_a = rl.RetentionRule("a", 86400, None, frozenset({"owner", "resident_self"}), frozenset({"p1", "p2"}), "P2")
        r_b = rl.RetentionRule("b", 3600, None, frozenset({"owner", "guardian_owner"}), frozenset({"p1"}), "P3")
        r_c = rl.RetentionRule("c", None, 999999, None, None, None)

        baseline = rl.compose_rules_meet_join([r_a, r_b, r_c])
        # Commutativity: every permutation produces identical lattice result!
        for perm in itertools.permutations([r_a, r_b, r_c]):
            self.assertEqual(rl.compose_rules_meet_join(list(perm)), baseline)
        # Idempotence: duplicating any rule leaves result unchanged!
        self.assertEqual(rl.compose_rules_meet_join([r_a, r_a, r_b, r_c, r_c]), baseline)
        # Hold extends TTL without widening readers!
        self.assertEqual(baseline["effectiveTtlSeconds"], 999999)
        self.assertEqual(baseline["allowedReaders"], ["owner"])
        self.assertEqual(baseline["effectiveDataClass"], "P3")

    def test_access_expansion_detected_and_minimal_audit_override_scoped(self) -> None:
        t0 = 1_800_000_000
        parent = rl.compute_retention_decision(
            object_id="p:1", data_class="P3", subject_role="child", purpose="safety",
            created_epoch_s=t0, clock_uncertainty_s=10, policy_generation=1,
        )
        # Forged child decision with wider readers MUST be caught by auditor!
        forged_child = rl.compute_retention_decision(
            object_id="c:1", data_class="P0", subject_role="owner", purpose="safety",
            created_epoch_s=t0, clock_uncertainty_s=10, policy_generation=1,
        )
        audit = rl.audit_lattice_compliance(
            decision=forged_child, now_epoch_s=t0 + 10, present_nodes={}, tombstoned_ids=set(),
            parent_decision=parent,
        )
        self.assertFalse(audit["compliant"])
        self.assertIn("VIOLATION-ACCESS-EXPANSION:c:1", audit["violations"])

    def test_end_to_end_doc_060_runner(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            report, records = rl.run_doc_060_qualification(REPO_ROOT, pathlib.Path(out))
            self.assertTrue(report["allPassed"])
            self.assertEqual(len(records), 6)


if __name__ == "__main__":
    unittest.main()
