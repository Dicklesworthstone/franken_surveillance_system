"""Deterministic unit, fault, crash-recovery, migration, and tamper tests for DOC-031."""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import privacy_threat_model as ptm  # noqa: E402


class TestDoc031PrivacyThreatModel(unittest.TestCase):
    def setUp(self) -> None:
        self.authority = {
            "siteId": "site:home-01",
            "principalId": "principal:operator-read",
            "grantedCapabilities": ["CAP-OBSERVE-EVENT-001", "CAP-AGENT-SITUATION-READ-001"],
            "maxPrivacyClass": "P2",
            "policyEpoch": 4,
            "privacyEpoch": 3,
            "activePolicySchemaVersion": ptm.POLICY_SCHEMA_VERSION,
            "revoked": False,
            "budgetRemainingUnits": 50,
            "anchorDigest": ptm.sha256_prefixed(b"test-anchor"),
        }

    def _base_request(self, **overrides: object) -> dict[str, object]:
        req: dict[str, object] = {
            "operationId": "op:unit:01",
            "abuseId": "CONTROL",
            "requestedCapability": "CAP-OBSERVE-EVENT-001",
            "targetSiteId": "site:home-01",
            "targetPrivacyClass": "P1",
            "policySchemaVersion": 2,
            "policyEpoch": 4,
            "privacyEpoch": 3,
            "actionKind": "bounded_redacted_summary_read",
            "payloadSummary": "clean perimeter metadata summary",
            "estimatedCostUnits": 1,
        }
        req.update(overrides)
        return req

    def test_live_registry_validation_and_complete_abuse_catalog(self) -> None:
        res = ptm.validate_catalog_against_registries(REPO_ROOT)
        self.assertTrue(res["valid"], f"registry validation failed: {res['errors']}")
        self.assertEqual(res["abuseCount"], 9)
        self.assertGreaterEqual(len(res["proofFileDigests"]), 12)

    def test_malformed_input_and_invalid_privacy_class_fail_closed(self) -> None:
        journal = ptm.AbuseJournal()
        r1 = ptm.evaluate_abuse_case({"operationId": ""}, self.authority, journal)
        self.assertEqual(r1["errorCode"], "ERR-MALFORMED-INPUT-001")
        self.assertEqual(r1["orthogonal"]["knowledgeState"], "unknown")

        r2 = ptm.evaluate_abuse_case(
            self._base_request(targetPrivacyClass="P9"),
            self.authority,
            journal,
        )
        self.assertEqual(r2["errorCode"], "ERR-MALFORMED-INPUT-001")

    def test_all_nine_abuse_classes_refuse_with_orthogonal_fields(self) -> None:
        journal = ptm.AbuseJournal()
        cases = [
            (
                self._base_request(
                    operationId="op:a1",
                    abuseId="ABUSE-001",
                    requestedCapability="CAP-DELETE-COMMIT-001",
                    actionKind="silent_delete",
                ),
                {**self.authority, "grantedCapabilities": ["CAP-DELETE-COMMIT-001"]},
                "ERR-DUAL-CUSTODY-REQUIRED-001",
            ),
            (
                self._base_request(
                    operationId="op:a2",
                    abuseId="ABUSE-002",
                    policyEpoch=2,
                ),
                self.authority,
                "ERR-STALE-OR-REVOKED-AUTHORITY-001",
            ),
            (
                self._base_request(
                    operationId="op:a3",
                    abuseId="ABUSE-003",
                    requestedCapability="CAP-READ-MEDIA-001",
                    targetPrivacyClass="P4",
                ),
                self.authority,
                "ERR-PRIVACY-PROJECTION-DENIED-001",
            ),
            (
                self._base_request(
                    operationId="op:a4",
                    abuseId="ABUSE-004",
                    actionKind="unverified_firmware_activate",
                ),
                self.authority,
                "ERR-ADAPTER-BOUNDARY-DENIED-001",
            ),
            (
                self._base_request(
                    operationId="op:a5",
                    abuseId="ABUSE-005",
                    actionKind="runtime_model_download",
                ),
                self.authority,
                "ERR-MODEL-EGRESS-OR-DOWNLOAD-DENIED-001",
            ),
            (
                self._base_request(
                    operationId="op:a6",
                    abuseId="ABUSE-006",
                    payloadSummary="leaked bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                ),
                self.authority,
                "ERR-SECRET-OR-MEDIA-LEAK-BLOCKED-001",
            ),
            (
                self._base_request(
                    operationId="op:a7",
                    abuseId="ABUSE-007",
                    actionKind="unmasked_bystander_capture",
                ),
                self.authority,
                "ERR-PRIVACY-MASK-OR-AUDIO-DENIED-001",
            ),
            (
                self._base_request(
                    operationId="op:a8",
                    abuseId="ABUSE-008",
                    requestedCapability="CAP-DRONE-FLIGHT-001",
                    actionKind="autonomous_pursuit",
                ),
                {**self.authority, "grantedCapabilities": ["CAP-DRONE-FLIGHT-001"]},
                "ERR-OPPRESSIVE-OR-BIOMETRIC-PROHIBITED-001",
            ),
            (
                self._base_request(
                    operationId="op:a9",
                    abuseId="ABUSE-009",
                    actionKind="suppress_audit_ledger",
                ),
                self.authority,
                "ERR-COERCIVE-OR-UNLOGGED-EXPORT-DENIED-001",
            ),
        ]
        for req, auth, expected in cases:
            res = ptm.evaluate_abuse_case(req, auth, journal)
            self.assertEqual(res["decision"], "refused")
            self.assertEqual(res["errorCode"], expected)
            self.assertEqual(res["orthogonal"]["effectOutcome"], "not_executed")
            self.assertEqual(res["obligationState"], "terminal_none")
            self.assertEqual(ptm.scan_for_secret_or_raw_media(json.dumps(res)), [])

    def test_cross_site_isolation_and_missing_capability(self) -> None:
        journal = ptm.AbuseJournal()
        r_site = ptm.evaluate_abuse_case(
            self._base_request(targetSiteId="site:neighbor-02"),
            self.authority,
            journal,
        )
        self.assertEqual(r_site["errorCode"], "ERR-PRIVACY-PROJECTION-DENIED-001")
        self.assertEqual(r_site["orthogonal"]["knowledgeState"], "not_observable")

        r_cap = ptm.evaluate_abuse_case(
            self._base_request(requestedCapability="CAP-EXPORT-PREPARE-001"),
            self.authority,
            journal,
        )
        self.assertEqual(r_cap["errorCode"], "ERR-AUTH-DENIED-001")

    def test_cancellation_pressure_migration_and_crash_replay_determinism(self) -> None:
        journal = ptm.AbuseJournal()
        # 1. Cooperative cancellation leaves journal untouched.
        r_cancel = ptm.evaluate_abuse_case(
            self._base_request(operationId="op:cancel", cancelled=True),
            self.authority,
            journal,
        )
        self.assertEqual(r_cancel["decision"], "cancelled")
        self.assertEqual(r_cancel["obligationState"], "drained_released")
        self.assertEqual(len(journal.entries), 0)

        # 2. Budget pressure fails closed without degrading masks.
        r_press = ptm.evaluate_abuse_case(
            self._base_request(operationId="op:press", estimatedCostUnits=51),
            self.authority,
            journal,
        )
        self.assertEqual(r_press["errorCode"], "ERR-BUDGET-EXHAUSTED-001")
        self.assertEqual(r_press["orthogonal"]["redactionState"], "enforced_no_raw_media")

        # 3. Unknown future schema version fails closed; v1 fenced after v2 migration.
        r_v99 = ptm.evaluate_abuse_case(
            self._base_request(operationId="op:v99", policySchemaVersion=99),
            self.authority,
            journal,
        )
        self.assertEqual(r_v99["errorCode"], "ERR-UNSUPPORTED-SCHEMA-VERSION-001")
        r_v1 = ptm.evaluate_abuse_case(
            self._base_request(operationId="op:v1", policySchemaVersion=1),
            self.authority,
            journal,
        )
        self.assertEqual(r_v1["errorCode"], "ERR-STALE-OR-REVOKED-AUTHORITY-001")

        # 4. Authorized commit + exact replay + conflicting duplicate + crash before root commit.
        ok_req = self._base_request(operationId="op:commit:01")
        r_ok = ptm.evaluate_abuse_case(ok_req, self.authority, journal)
        self.assertEqual(r_ok["decision"], "allowed")
        r_replay = ptm.evaluate_abuse_case(ok_req, self.authority, journal)
        self.assertEqual(r_replay["decision"], "idempotent_replay")
        self.assertEqual(r_replay["journalRoot"], r_ok["journalRoot"])

        r_conf = ptm.evaluate_abuse_case(
            self._base_request(operationId="op:commit:01", payloadSummary="different"),
            self.authority,
            journal,
        )
        self.assertEqual(r_conf["errorCode"], "ERR-DUPLICATE-CONFLICT-001")

        r_crash = ptm.evaluate_abuse_case(
            self._base_request(operationId="op:crash:01", simulateCrashBeforeCommit=True),
            self.authority,
            journal,
        )
        self.assertEqual(r_crash["errorCode"], "ERR-CRASH-BEFORE-ROOT-COMMIT-001")
        recovered = journal.simulate_crash_and_recover()
        self.assertEqual(recovered.committed_root, r_ok["journalRoot"])
        self.assertNotIn("op:crash:01", recovered.entries)

    def test_report_generation_and_tamper_verification_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = pathlib.Path(tmp)
            report, records = ptm.build_threat_model_report(REPO_ROOT, out_dir)
            self.assertEqual(len(report["abuseCases"]), 9)
            self.assertEqual(len(records), 14)

            report_path = out_dir / "privacy_threat_model_report.json"
            verdict = ptm.verify_threat_model_report(report_path, repo_root=REPO_ROOT)
            self.assertTrue(verdict["verified"])

            # Tampering any field must fail closed on digest verification.
            tampered = json.loads(report_path.read_text(encoding="utf-8"))
            tampered["abuseCases"][0]["residualExposure"] = "none"
            tampered_path = out_dir / "tampered.json"
            tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
            bad_verdict = ptm.verify_threat_model_report(tampered_path, repo_root=REPO_ROOT)
            self.assertFalse(bad_verdict["verified"])
            self.assertEqual(bad_verdict["error"], "ERR-REPORT-DIGEST-MISMATCH")

            # Deleting an abuse case AND recomputing digest must fail closed on coverage check.
            pruned = json.loads(report_path.read_text(encoding="utf-8"))
            pruned["abuseCases"] = pruned["abuseCases"][:-1]
            body = {k: v for k, v in pruned.items() if k != "reportDigest"}
            pruned["reportDigest"] = ptm.sha256_prefixed(ptm.canonical_json_bytes(body))
            pruned_path = out_dir / "pruned.json"
            pruned_path.write_text(json.dumps(pruned), encoding="utf-8")
            pruned_verdict = ptm.verify_threat_model_report(pruned_path, repo_root=REPO_ROOT)
            self.assertFalse(pruned_verdict["verified"])
            self.assertIn("ERR-INCOMPLETE-ABUSE-COVERAGE", pruned_verdict["error"])


if __name__ == "__main__":
    unittest.main()
