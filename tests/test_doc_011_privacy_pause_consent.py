"""Deterministic unit, pause-bounds, disclosure, revocation, and crash-recovery tests for DOC-011."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import privacy_pause_consent_controls as ppcc  # noqa: E402


class TestDoc011PrivacyPauseConsent(unittest.TestCase):
    def test_idempotency_conflict_cancellation_pressure_and_schema_bounds(self) -> None:
        eng = ppcc.PrivacyControlsEngine(site_id="site:u1")
        now = 1_800_000_000
        eng.register_sensor({"sensorId": "cam:1", "zoneKind": "perimeter", "captureEnabled": True})
        eng.upsert_consent_profile(
            principal_id="resident:1", role="resident", scope_zones=["perimeter"], disclosure_acknowledged=True
        )

        # Unsupported consent schema refused.
        r_bad_s = eng.upsert_consent_profile(
            principal_id="guest:1", role="guest", scope_zones=["perimeter"], disclosure_acknowledged=True, schema_version=99
        )
        self.assertEqual(r_bad_s["errorCode"], "ERR-UNSUPPORTED-CONSENT-SCHEMA-001")

        # Cancelled pause mutates nothing.
        r_can = eng.request_privacy_pause(
            pause_id="p:can", sensor_id="cam:1", requester_id="resident:1",
            start_epoch_s=now, duration_seconds=600, cancelled=True,
        )
        self.assertEqual(r_can["errorCode"], "ERR-CANCELLED-DRAINED-001")
        self.assertEqual(len(eng.active_pauses), 0)

        # Budget exhaustion fails closed.
        r_bud = eng.request_privacy_pause(
            pause_id="p:bud", sensor_id="cam:1", requester_id="resident:1",
            start_epoch_s=now, duration_seconds=600, budget_remaining=0,
        )
        self.assertEqual(r_bud["errorCode"], "ERR-BUDGET-EXHAUSTED-001")

        # Idempotent replay vs conflicting duplicate pauseId.
        r1 = eng.request_privacy_pause(
            pause_id="p:1", sensor_id="cam:1", requester_id="resident:1",
            start_epoch_s=now, duration_seconds=600,
        )
        self.assertEqual(r1["status"], "paused")
        r2 = eng.request_privacy_pause(
            pause_id="p:1", sensor_id="cam:1", requester_id="resident:1",
            start_epoch_s=now, duration_seconds=600,
        )
        self.assertEqual(r2["status"], "idempotent_replay")
        r3 = eng.request_privacy_pause(
            pause_id="p:1", sensor_id="cam:1", requester_id="resident:1",
            start_epoch_s=now, duration_seconds=900,
        )
        self.assertEqual(r3["errorCode"], "ERR-DUPLICATE-PAUSE-CONFLICT-001")

    def test_end_to_end_doc_011_runner(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            report, records = ppcc.run_doc_011_qualification(REPO_ROOT, pathlib.Path(out))
            self.assertTrue(report["allPassed"])
            self.assertEqual(len(records), 9)


if __name__ == "__main__":
    unittest.main()
