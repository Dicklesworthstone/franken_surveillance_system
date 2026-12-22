"""Deterministic canonical-ordering, redaction, migration & divergence tests for DOC-042."""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import decision_fingerprint_normative as dfn  # noqa: E402


class TestDoc042DecisionFingerprint(unittest.TestCase):
    def test_order_invariance_redaction_and_unsupported_schema_refusal(self) -> None:
        base = dfn.golden_fixture_inputs()
        permuted = json.loads(json.dumps(base))
        permuted["assumptionsAndEpistemicDebt"] = list(reversed(permuted["assumptionsAndEpistemicDebt"]))
        permuted["evidenceAndCoverageAnchors"]["evidenceHandles"] = list(
            reversed(permuted["evidenceAndCoverageAnchors"]["evidenceHandles"])
        )

        r1 = dfn.compute_decision_fingerprint(base, transport="cli")
        r2 = dfn.compute_decision_fingerprint(permuted, transport="mcp")
        self.assertEqual(r1["decisionFingerprint"], r2["decisionFingerprint"])

        # Unsupported future schema version raises fail-closed ValueError.
        with self.assertRaises(ValueError):
            dfn.compute_decision_fingerprint(base, schema_version=99)

        # Redaction preserves exact fingerprint while hiding sensitive coordinate value!
        r_red = dfn.compute_decision_fingerprint(
            base, transport="report", redacted_fields=["authorityCapabilityPrivacyRoot"]
        )
        self.assertEqual(r_red["decisionFingerprint"], r1["decisionFingerprint"])
        self.assertNotIn(base["authorityCapabilityPrivacyRoot"], json.dumps(r_red["projectedCoordinates"]))

    def test_anchor_and_frontier_shift_explanation(self) -> None:
        base = dfn.golden_fixture_inputs()
        golden = dfn.compute_decision_fingerprint(base)
        shifted = json.loads(json.dumps(base))
        shifted["evidenceAndCoverageAnchors"]["anchorDigest"] = dfn.sha256_prefixed(b"anchor:seq99")
        shifted["affordanceFrontierDigest"] = dfn.sha256_prefixed(b"frontier:new")
        exp = dfn.replay_and_explain_divergence(
            golden,
            shifted,
            available_evidence_handles={"fss://ev/h1", "fss://ev/h2"},
            active_policy_digest=base["policyAndThresholdsDigest"],
        )
        self.assertFalse(exp["matched"])
        self.assertEqual(exp["divergenceClass"], "ANCHOR_OR_COVERAGE_DRIFT")
        self.assertEqual(exp["differingFields"], ["evidenceAndCoverageAnchors", "affordanceFrontierDigest"])
        self.assertTrue(exp["frontierOrPlanChanged"])

    def test_end_to_end_doc_042_runner(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            report, records = dfn.run_doc_042_qualification(REPO_ROOT, pathlib.Path(out), verify_rust=False)
            self.assertTrue(report["allPassed"])
            self.assertEqual(report["status"], "model_only")
            self.assertEqual(report["sensitivityVerifiedCount"], 16)
            self.assertEqual(len(records), 5)


if __name__ == "__main__":
    unittest.main()
