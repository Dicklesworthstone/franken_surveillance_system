"""Deterministic unit, propagation, hold, migration, and crash-recovery tests for DOC-008."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import privacy_data_classes as pdc  # noqa: E402


class TestDoc008PrivacyDataClasses(unittest.TestCase):
    def test_bounds_duplicate_conflict_stale_epoch_and_encryption_rules(self) -> None:
        store = pdc.PrivacyCatalogStore(policy_epoch=3, privacy_epoch=2)
        auth = {"principal": "owner:01", "revoked": False, "budgetRemainingUnits": 20}
        now = 1_800_000_000

        # Stale epoch fails closed.
        r_stale = store.register_object(
            {
                "policySchemaVersion": 2, "policyEpoch": 1, "privacyEpoch": 2,
                "objectId": "obj:1", "dataClass": "P0", "purpose": "health",
                "ownerPrincipal": "owner:01", "consentBasis": "owner_operational",
                "storageLocations": ["local-wal:1"],
            },
            auth, now_epoch_s=now,
        )
        self.assertEqual(r_stale["errorCode"], "ERR-STALE-OR-REVOKED-AUTHORITY-001")

        # Unencrypted storage refused for P2.
        r_unenc = store.register_object(
            {
                "policySchemaVersion": 2, "policyEpoch": 3, "privacyEpoch": 2,
                "objectId": "obj:p2", "dataClass": "P2", "purpose": "security",
                "ownerPrincipal": "owner:01", "consentBasis": "owner_operational",
                "storageLocations": ["unencrypted:/tmp/raw"],
            },
            auth, now_epoch_s=now,
        )
        self.assertEqual(r_unenc["errorCode"], "ERR-ENCRYPTED-LOCAL-STORAGE-REQUIRED-001")

        # Valid registration + exact replay + conflicting duplicate refusal.
        valid_spec = {
            "policySchemaVersion": 2, "policyEpoch": 3, "privacyEpoch": 2,
            "objectId": "obj:p2", "dataClass": "P2", "purpose": "security",
            "ownerPrincipal": "owner:01", "consentBasis": "resident_informed_consent",
            "storageLocations": ["encrypted-local:spool/p2"],
        }
        r1 = store.register_object(valid_spec, auth, now_epoch_s=now)
        self.assertEqual(r1["status"], "registered")
        r2 = store.register_object(valid_spec, auth, now_epoch_s=now)
        self.assertEqual(r2["status"], "idempotent_replay")
        r3 = store.register_object({**valid_spec, "purpose": "mutated"}, auth, now_epoch_s=now)
        self.assertEqual(r3["errorCode"], "ERR-DUPLICATE-OBJECT-CONFLICT-001")

        # Held parent cannot be downgraded even with a redaction receipt!
        r_held = store.register_object(
            {
                "policySchemaVersion": 2, "policyEpoch": 3, "privacyEpoch": 2,
                "objectId": "obj:p4", "dataClass": "P4", "purpose": "incident",
                "ownerPrincipal": "owner:01", "consentBasis": "legal_hold_obligation",
                "storageLocations": ["encrypted-local:spool/p4"],
                "legalHolds": ["hold:01"],
            },
            auth, now_epoch_s=now,
        )
        self.assertEqual(r_held["status"], "registered")
        r_down = store.register_object(
            {
                "policySchemaVersion": 2, "policyEpoch": 3, "privacyEpoch": 2,
                "objectId": "obj:p4:child", "dataClass": "P1", "purpose": "summary",
                "ownerPrincipal": "owner:01", "consentBasis": "owner_operational",
                "storageLocations": ["encrypted-local:spool/c"],
                "derivedFromObjectIds": ["obj:p4"],
                "verifiedRedactionReceiptDigest": pdc.sha256_prefixed(b"redact"),
            },
            auth, now_epoch_s=now,
        )
        self.assertEqual(r_down["errorCode"], "ERR-HELD-DERIVATIVE-DOWNGRADE-DENIED-001")

    def test_end_to_end_doc_008_runner(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            report, records = pdc.run_doc_008_qualification(REPO_ROOT, pathlib.Path(out), verify_rust=False)
            self.assertTrue(report["allPassed"])
            self.assertEqual(report["status"], "model_only")
            self.assertEqual(len(records), 10)


if __name__ == "__main__":
    unittest.main()
