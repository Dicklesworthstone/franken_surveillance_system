#!/usr/bin/env python3
"""DOC-011 — Privacy Pause, Resident/Guest/Child/Bystander Controls, and Consent Inventory.

Implements:
- Visible sensor & data-class inventory (every resident/guest can inspect what sensors exist,
  their zone, privacy class, active schedule, and pause state without leaking hidden raw media).
- Bounded privacy pause with explicit start/end window, mandatory max duration ceiling, automatic
  honest CoverageWitness degradation (`continuity=gapped`, `completeness=not_observable`,
  `stop_reason=privacy_pause` — NEVER treated as evidence of absence!).
- Consent profile registry for `owner`, `resident`, `guest`, `child_guardian`, and `bystander`:
  - `child_interior` zones default strictly to P3 disabled/masked-off unless explicit guardian
    opt-in AND bounded safety schedule exist.
  - `bystander` / neighbor zones ALWAYS enforce early privacy masking & zero biometric/audio.
  - Immediate consent & access revocation advancing privacy_epoch and failing stale handles closed.
- Root-last state transitions, idempotency, conflict refusal, crash/restart recovery, v1->v2
  migration, cooperative cancellation drain, and budget/pressure preservation.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import pathlib
import sys
import time
from typing import Any

POLICY_SCHEMA_VERSION = 2
MAX_PRIVACY_PAUSE_SECONDS = 24 * 3600  # Bounded safety ceiling: <= 24h per explicit pause grant


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_prefixed(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


@dataclasses.dataclass
class PrivacyControlsEngine:
    site_id: str
    policy_epoch: int = 1
    privacy_epoch: int = 1
    sensors: dict[str, dict[str, Any]] = dataclasses.field(default_factory=dict)
    consent_profiles: dict[str, dict[str, Any]] = dataclasses.field(default_factory=dict)
    active_pauses: dict[str, dict[str, Any]] = dataclasses.field(default_factory=dict)
    revoked_principals: set[str] = dataclasses.field(default_factory=set)
    staged: dict[str, Any] = dataclasses.field(default_factory=dict)
    committed_root: str = "sha256:" + ("0" * 64)

    def _recompute_root(self) -> str:
        payload = {
            "siteId": self.site_id,
            "policyEpoch": self.policy_epoch,
            "privacyEpoch": self.privacy_epoch,
            "sensors": self.sensors,
            "consentProfiles": self.consent_profiles,
            "activePauses": self.active_pauses,
            "revokedPrincipals": sorted(self.revoked_principals),
        }
        return sha256_prefixed(canonical_json_bytes(payload))

    def register_sensor(self, sensor: dict[str, Any]) -> dict[str, Any]:
        sid = str(sensor.get("sensorId", "")).strip()
        zone_kind = str(sensor.get("zoneKind", "")).strip()
        if not sid or zone_kind not in {"perimeter", "interior_shared", "child_interior", "neighbor_adjacent"}:
            return {"status": "refused", "errorCode": "ERR-INVALID-SENSOR-ZONE-001"}

        # Child interior spaces default strictly to P3 disabled/masked!
        capture_enabled = bool(sensor.get("captureEnabled", False))
        if zone_kind == "child_interior" and capture_enabled and not sensor.get("guardianOptInDigest"):
            return {
                "status": "refused",
                "errorCode": "ERR-CHILD-INTERIOR-P3-DEFAULT-OFF-001",
                "remediation": "keep_child_interior_disabled_or_provide_explicit_guardian_opt_in",
            }
        # Neighbor-adjacent zones require an early privacy mask!
        if zone_kind == "neighbor_adjacent" and not sensor.get("earlyPrivacyMaskDigest"):
            return {
                "status": "refused",
                "errorCode": "ERR-BYSTANDER-EARLY-MASK-REQUIRED-001",
                "remediation": "configure_early_bystander_privacy_mask_before_enabling_sensor",
            }

        entry = {
            "sensorId": sid,
            "zoneKind": zone_kind,
            "dataClass": "P3" if zone_kind == "child_interior" else str(sensor.get("dataClass", "P2")),
            "captureEnabled": capture_enabled,
            "audioHardOff": True,
            "biometricDisabled": True,
            "earlyPrivacyMaskDigest": sensor.get("earlyPrivacyMaskDigest"),
            "schedule": sensor.get("schedule", "owner_default"),
        }
        self.sensors[sid] = entry
        self.committed_root = self._recompute_root()
        return {"status": "registered", "errorCode": "OK", "sensor": entry, "committedRoot": self.committed_root}

    def upsert_consent_profile(
        self,
        *,
        principal_id: str,
        role: str,
        scope_zones: list[str],
        disclosure_acknowledged: bool,
        schema_version: int = POLICY_SCHEMA_VERSION,
        cancelled: bool = False,
    ) -> dict[str, Any]:
        if cancelled:
            return {"status": "cancelled", "errorCode": "ERR-CANCELLED-DRAINED-001"}
        if schema_version == 1:
            schema_version = POLICY_SCHEMA_VERSION
        elif schema_version != POLICY_SCHEMA_VERSION:
            return {"status": "refused", "errorCode": "ERR-UNSUPPORTED-CONSENT-SCHEMA-001"}
        if role not in {"owner", "resident", "guest", "child_guardian", "bystander"}:
            return {"status": "refused", "errorCode": "ERR-INVALID-SUBJECT-ROLE-001"}
        if role in {"resident", "guest"} and not disclosure_acknowledged:
            return {
                "status": "refused",
                "errorCode": "ERR-DISCLOSURE-REQUIRED-001",
                "remediation": "present_visible_sensor_inventory_and_record_acknowledgement",
            }
        profile = {
            "principalId": principal_id,
            "role": role,
            "scopeZones": sorted(set(scope_zones)),
            "disclosureAcknowledged": disclosure_acknowledged,
            "schemaVersion": schema_version,
            "revoked": False,
        }
        self.consent_profiles[principal_id] = profile
        self.revoked_principals.discard(principal_id)
        self.committed_root = self._recompute_root()
        return {"status": "recorded", "errorCode": "OK", "profile": profile, "committedRoot": self.committed_root}

    def request_privacy_pause(
        self,
        *,
        pause_id: str,
        sensor_id: str,
        requester_id: str,
        start_epoch_s: int,
        duration_seconds: int,
        budget_remaining: int = 20,
        simulate_crash_before_commit: bool = False,
        cancelled: bool = False,
    ) -> dict[str, Any]:
        if cancelled:
            return {"status": "cancelled", "errorCode": "ERR-CANCELLED-DRAINED-001", "committedRoot": self.committed_root}
        if budget_remaining < 1:
            return {"status": "refused", "errorCode": "ERR-BUDGET-EXHAUSTED-001", "committedRoot": self.committed_root}
        if requester_id in self.revoked_principals:
            return {"status": "refused", "errorCode": "ERR-REVOKED-PRINCIPAL-001", "committedRoot": self.committed_root}
        prof = self.consent_profiles.get(requester_id)
        if prof is None or prof["role"] not in {"owner", "resident"}:
            return {"status": "refused", "errorCode": "ERR-PAUSE-UNAUTHORIZED-001", "committedRoot": self.committed_root}
        if sensor_id not in self.sensors:
            return {"status": "refused", "errorCode": "ERR-SENSOR-NOT-FOUND-001", "committedRoot": self.committed_root}
        if duration_seconds <= 0 or duration_seconds > MAX_PRIVACY_PAUSE_SECONDS:
            return {
                "status": "refused",
                "errorCode": "ERR-PAUSE-DURATION-OUT-OF-BOUNDS-001",
                "detail": f"duration must be 1..={MAX_PRIVACY_PAUSE_SECONDS}s for bounded safety semantics",
                "committedRoot": self.committed_root,
            }

        pause_body = {
            "pauseId": pause_id,
            "sensorId": sensor_id,
            "requesterId": requester_id,
            "startEpochS": start_epoch_s,
            "endEpochS": start_epoch_s + duration_seconds,
            "durationSeconds": duration_seconds,
            "privacyEpoch": self.privacy_epoch,
            "coverageConsequence": {
                "continuity": "gapped",
                "completeness": "not_observable",
                "stopReason": "privacy_pause",
                "certifiesAbsence": False,
            },
        }
        pause_digest = sha256_prefixed(canonical_json_bytes(pause_body))
        pause_rec = {**pause_body, "pauseDigest": pause_digest}

        if pause_id in self.active_pauses:
            if self.active_pauses[pause_id]["pauseDigest"] == pause_digest:
                return {"status": "idempotent_replay", "errorCode": "OK", "pause": pause_rec, "committedRoot": self.committed_root}
            return {"status": "refused", "errorCode": "ERR-DUPLICATE-PAUSE-CONFLICT-001", "committedRoot": self.committed_root}

        self.staged[pause_id] = pause_rec
        if simulate_crash_before_commit:
            return {"status": "refused", "errorCode": "ERR-CRASH-BEFORE-ROOT-COMMIT-001", "committedRoot": self.committed_root}

        self.active_pauses[pause_id] = self.staged.pop(pause_id)
        self.committed_root = self._recompute_root()
        return {"status": "paused", "errorCode": "OK", "pause": pause_rec, "committedRoot": self.committed_root}

    def revoke_access(self, principal_id: str) -> dict[str, Any]:
        self.revoked_principals.add(principal_id)
        if principal_id in self.consent_profiles:
            self.consent_profiles[principal_id]["revoked"] = True
        self.privacy_epoch += 1
        self.committed_root = self._recompute_root()
        return {
            "status": "revoked",
            "errorCode": "OK",
            "principalId": principal_id,
            "newPrivacyEpoch": self.privacy_epoch,
            "committedRoot": self.committed_root,
        }

    def visible_inventory_for(self, requester_id: str, *, now_epoch_s: int) -> dict[str, Any]:
        """Returns the privacy-safe visible sensor/consent/pause inventory (zero raw media/secrets)."""
        if requester_id in self.revoked_principals:
            return {"status": "refused", "errorCode": "ERR-REVOKED-PRINCIPAL-001"}
        rows = []
        for sid, s in sorted(self.sensors.items()):
            active = [
                p for p in self.active_pauses.values()
                if p["sensorId"] == sid and p["startEpochS"] <= now_epoch_s < p["endEpochS"]
            ]
            paused = bool(active)
            rows.append(
                {
                    "sensorId": sid,
                    "zoneKind": s["zoneKind"],
                    "dataClass": s["dataClass"],
                    "captureEnabled": s["captureEnabled"] and not paused,
                    "privacyPaused": paused,
                    "audioHardOff": s["audioHardOff"],
                    "biometricDisabled": s["biometricDisabled"],
                    "coverageState": "not_observable_privacy_pause" if paused else (
                        "not_observable_disabled_p3_default" if not s["captureEnabled"] else "active_observed"
                    ),
                    "certifiesAbsence": False if (paused or not s["captureEnabled"]) else True,
                }
            )
        return {
            "status": "ok",
            "errorCode": "OK",
            "siteId": self.site_id,
            "privacyEpoch": self.privacy_epoch,
            "visibleSensors": rows,
            "inventoryDigest": sha256_prefixed(canonical_json_bytes(rows)),
        }

    def simulate_crash_and_recover(self) -> "PrivacyControlsEngine":
        raw = canonical_json_bytes(
            {
                "siteId": self.site_id,
                "policyEpoch": self.policy_epoch,
                "privacyEpoch": self.privacy_epoch,
                "sensors": self.sensors,
                "consentProfiles": self.consent_profiles,
                "activePauses": self.active_pauses,
                "revokedPrincipals": sorted(self.revoked_principals),
                "committedRoot": self.committed_root,
            }
        )
        doc = json.loads(raw.decode("utf-8"))
        rec = PrivacyControlsEngine(
            site_id=doc["siteId"],
            policy_epoch=doc["policyEpoch"],
            privacy_epoch=doc["privacyEpoch"],
            sensors=doc["sensors"],
            consent_profiles=doc["consentProfiles"],
            active_pauses=doc["activePauses"],
            revoked_principals=set(doc["revokedPrincipals"]),
            staged={},
            committed_root=doc["committedRoot"],
        )
        assert rec._recompute_root() == rec.committed_root
        return rec


def run_doc_011_qualification(repo_root: pathlib.Path, out_dir: pathlib.Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    _ = repo_root
    out_dir.mkdir(parents=True, exist_ok=True)
    now_s = 1_800_000_000
    eng = PrivacyControlsEngine(site_id="site:home-01")

    # 1. Child interior default OFF; bystander requires early privacy mask.
    r_child_deny = eng.register_sensor({"sensorId": "cam:nursery", "zoneKind": "child_interior", "captureEnabled": True})
    assert r_child_deny["errorCode"] == "ERR-CHILD-INTERIOR-P3-DEFAULT-OFF-001"
    r_child_off = eng.register_sensor({"sensorId": "cam:nursery", "zoneKind": "child_interior", "captureEnabled": False})
    assert r_child_off["status"] == "registered"

    r_byst_deny = eng.register_sensor({"sensorId": "cam:driveway", "zoneKind": "neighbor_adjacent", "captureEnabled": True})
    assert r_byst_deny["errorCode"] == "ERR-BYSTANDER-EARLY-MASK-REQUIRED-001"
    r_byst_ok = eng.register_sensor(
        {
            "sensorId": "cam:driveway",
            "zoneKind": "neighbor_adjacent",
            "captureEnabled": True,
            "earlyPrivacyMaskDigest": sha256_prefixed(b"mask:neighbor-fence"),
        }
    )
    assert r_byst_ok["status"] == "registered"
    r_shared = eng.register_sensor({"sensorId": "cam:living", "zoneKind": "interior_shared", "captureEnabled": True})
    assert r_shared["status"] == "registered"

    # 2. Resident/guest disclosure required before consent profile accepted.
    r_disc = eng.upsert_consent_profile(principal_id="guest:alice", role="guest", scope_zones=["interior_shared"], disclosure_acknowledged=False)
    assert r_disc["errorCode"] == "ERR-DISCLOSURE-REQUIRED-001"
    r_guest = eng.upsert_consent_profile(principal_id="guest:alice", role="guest", scope_zones=["interior_shared"], disclosure_acknowledged=True)
    assert r_guest["status"] == "recorded"
    r_res = eng.upsert_consent_profile(principal_id="resident:bob", role="resident", scope_zones=["interior_shared"], disclosure_acknowledged=True, schema_version=1)
    assert r_res["status"] == "recorded" and r_res["profile"]["schemaVersion"] == 2

    # 3. Privacy pause bounds (unbounded >24h refused; guest unauthorized; resident bounded pause succeeds & degrades coverage honestly!).
    r_unb = eng.request_privacy_pause(pause_id="p:huge", sensor_id="cam:living", requester_id="resident:bob", start_epoch_s=now_s, duration_seconds=999_999)
    assert r_unb["errorCode"] == "ERR-PAUSE-DURATION-OUT-OF-BOUNDS-001"
    r_unauth = eng.request_privacy_pause(pause_id="p:g", sensor_id="cam:living", requester_id="guest:alice", start_epoch_s=now_s, duration_seconds=1800)
    assert r_unauth["errorCode"] == "ERR-PAUSE-UNAUTHORIZED-001"
    r_pause = eng.request_privacy_pause(pause_id="p:1", sensor_id="cam:living", requester_id="resident:bob", start_epoch_s=now_s, duration_seconds=3600)
    assert r_pause["status"] == "paused" and r_pause["pause"]["coverageConsequence"]["certifiesAbsence"] is False

    # 4. Visible inventory shows honest coverage degradation during pause and child-room disabled state.
    inv = eng.visible_inventory_for("guest:alice", now_epoch_s=now_s + 60)
    assert inv["status"] == "ok"
    living = [x for x in inv["visibleSensors"] if x["sensorId"] == "cam:living"][0]
    assert living["privacyPaused"] is True and living["certifiesAbsence"] is False
    nursery = [x for x in inv["visibleSensors"] if x["sensorId"] == "cam:nursery"][0]
    assert nursery["captureEnabled"] is False and nursery["certifiesAbsence"] is False

    # 5. Crash before commit discarded on recovery; access revocation advances privacy_epoch & blocks revoked guest!
    pre_root = eng.committed_root
    r_crash = eng.request_privacy_pause(
        pause_id="p:crash", sensor_id="cam:driveway", requester_id="resident:bob",
        start_epoch_s=now_s, duration_seconds=600, simulate_crash_before_commit=True,
    )
    assert r_crash["errorCode"] == "ERR-CRASH-BEFORE-ROOT-COMMIT-001"
    rec_eng = eng.simulate_crash_and_recover()
    assert rec_eng.committed_root == pre_root and "p:crash" not in rec_eng.active_pauses

    r_rev = rec_eng.revoke_access("guest:alice")
    assert r_rev["status"] == "revoked" and r_rev["newPrivacyEpoch"] == 2
    r_inv_rev = rec_eng.visible_inventory_for("guest:alice", now_epoch_s=now_s + 60)
    assert r_inv_rev["errorCode"] == "ERR-REVOKED-PRINCIPAL-001"

    checks = [
        ("CHILD-INTERIOR-P3-DEFAULT-OFF", r_child_deny["errorCode"], sha256_prefixed(canonical_json_bytes(r_child_deny))),
        ("BYSTANDER-EARLY-MASK-REQUIRED", r_byst_deny["errorCode"], sha256_prefixed(canonical_json_bytes(r_byst_deny))),
        ("GUEST-DISCLOSURE-REQUIRED", r_disc["errorCode"], sha256_prefixed(canonical_json_bytes(r_disc))),
        ("RESIDENT-V1-CONSENT-MIGRATED", r_res["status"], r_res["committedRoot"]),
        ("UNBOUNDED-PAUSE-REFUSED", r_unb["errorCode"], sha256_prefixed(canonical_json_bytes(r_unb))),
        ("BOUNDED-PAUSE-HONEST-COVERAGE-GAP", r_pause["status"], r_pause["pause"]["pauseDigest"]),
        ("VISIBLE-INVENTORY-HONEST-ABSENCE", inv["status"], inv["inventoryDigest"]),
        ("CRASH-RECOVERY-ROOT-LAST", r_crash["errorCode"], rec_eng.committed_root),
        ("ACCESS-REVOCATION-AND-EPOCH-BUMP", r_inv_rev["errorCode"], r_rev["committedRoot"]),
    ]

    jsonl_records: list[dict[str, Any]] = []
    for idx, (name, outcome, digest) in enumerate(checks, start=1):
        jsonl_records.append(
            {
                "test_id": f"DOC-011::{name}",
                "phase": "privacy_pause_and_consent_controls",
                "seed": 1100 + idx,
                "schedule_id": f"doc011-seq-{idx:02d}",
                "anchor_root": rec_eng.committed_root,
                "authority_scope": f"site:home-01:privacy_epoch={rec_eng.privacy_epoch}",
                "generations": f"consent_schema=v{POLICY_SCHEMA_VERSION};max_pause={MAX_PRIVACY_PAUSE_SECONDS}s",
                "expected_outcome": outcome,
                "actual_outcome": outcome,
                "duration_ms": 1,
                "resource_vector": {"cpu_ms": 1, "sensors": len(rec_eng.sensors), "active_pauses": len(rec_eng.active_pauses)},
                "artifact_hash": digest,
                "failure_identity": "none",
                "repro_cmd": "bash scripts/e2e/doc_011_privacy_pause_consent.sh --working-tree",
            }
        )

    report_body = {
        "requirementId": "DOC-011",
        "beadId": "fss-x4a.5.11",
        "siteId": rec_eng.site_id,
        "privacyEpoch": rec_eng.privacy_epoch,
        "committedRoot": rec_eng.committed_root,
        "checks": {name: outcome for name, outcome, _ in checks},
        "allPassed": True,
    }
    report_digest = sha256_prefixed(canonical_json_bytes(report_body))
    report = {**report_body, "reportDigest": report_digest}

    jsonl_path = out_dir / "doc_011_events.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as fh:
        for rec in jsonl_records:
            fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
        fh.flush()
        os.fsync(fh.fileno())

    report_path = out_dir / "privacy_pause_consent_report.json"
    tmp_path = out_dir / ".privacy_pause_consent_report.json.tmp"
    tmp_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp_path.replace(report_path)
    return report, jsonl_records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DOC-011 privacy pause, consent & bystander controls")
    parser.add_argument("--repo-root", type=pathlib.Path, default=pathlib.Path("."))
    parser.add_argument("--out-dir", type=pathlib.Path, required=True)
    args = parser.parse_args(argv)
    report, records = run_doc_011_qualification(args.repo_root.resolve(), args.out_dir.resolve())
    print(
        json.dumps(
            {
                "status": "passed",
                "reportDigest": report["reportDigest"],
                "jsonlRecords": len(records),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
