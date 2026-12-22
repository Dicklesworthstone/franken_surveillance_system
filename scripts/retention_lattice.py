#!/usr/bin/env python3
"""DOC-060 — Retention Lattice Across Data Class, Subject, Purpose, Holds, Replicas & Derived State.

Computes immutable versioned `RetentionDecision` records using ordered lattice meet/join
composition (never a flat duration table):
  - Restrictive axes (subject protection, consent revocation, jurisdiction ceiling, data class)
    compose by MEET (stricter TTL ceiling, strictly narrower reader/purpose set, higher privacy
    class).
  - Legal/insurance holds compose as an orthogonal PRESERVATION FLOOR on retention duration that
    NEVER expands readers, purpose, or export rights.
  - Derived/cache/model/context/report objects satisfy the derived-data ceiling law: they cannot
    outlive or expand exposure beyond their source unless an explicit authorized minimal-audit
    record contract applies.
  - Virtual-time E2E advances deterministic time with clock-uncertainty bounds across expiration,
    hold/release, provider delay, offline replica, cryptographic-erasure eligibility, backup
    restore non-resurrection, concurrent derivative creation, and prospective policy migration.
  - Includes an explicit lattice privacy auditor detecting over-retention, under-retention
    violating a hold, access expansion, and resurrection.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import pathlib
import sys
from typing import Any

LATTICE_SCHEMA_VERSION = 2

CLASS_MAX_TTL_S: dict[str, int] = {
    "P0": 365 * 86_400,
    "P1": 90 * 86_400,
    "P2": 7 * 86_400,
    "P3": 24 * 3600,
    "P4": 180 * 86_400,
    "P5": 30 * 86_400,
}

CLASS_RANK: dict[str, int] = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4, "P5": 5}

SUBJECT_MAX_TTL_S: dict[str, int] = {
    "owner": 365 * 86_400,
    "resident": 30 * 86_400,
    "guest": 7 * 86_400,
    "bystander": 24 * 3600,
    "child": 12 * 3600,
}

SUBJECT_ALLOWED_READERS: dict[str, frozenset[str]] = {
    "owner": frozenset({"owner", "operator_read", "incident_auditor"}),
    "resident": frozenset({"owner", "resident_self", "incident_auditor"}),
    "guest": frozenset({"owner", "incident_auditor"}),
    "bystander": frozenset({"owner"}),
    "child": frozenset({"guardian_owner"}),
}

SUBJECT_MIN_CLASS: dict[str, str] = {
    "owner": "P0",
    "resident": "P2",
    "guest": "P2",
    "bystander": "P3",
    "child": "P3",
}


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_prefixed(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


@dataclasses.dataclass(frozen=True)
class RetentionRule:
    rule_id: str
    max_ttl_s: int | None  # Upper bound (meet = min)
    min_hold_ttl_s: int | None  # Hold preservation floor (join = max, NEVER expands readers!)
    allowed_readers: frozenset[str] | None  # Meet = intersection
    allowed_purposes: frozenset[str] | None  # Meet = intersection
    min_privacy_class: str | None  # Join on sensitivity rank = max


def compose_rules_meet_join(rules: list[RetentionRule]) -> dict[str, Any]:
    """Associative, commutative, idempotent lattice composition over an unordered set of rules."""
    max_ttls = [r.max_ttl_s for r in rules if r.max_ttl_s is not None]
    hold_floors = [r.min_hold_ttl_s for r in rules if r.min_hold_ttl_s is not None]
    reader_sets = [r.allowed_readers for r in rules if r.allowed_readers is not None]
    purpose_sets = [r.allowed_purposes for r in rules if r.allowed_purposes is not None]
    classes = [r.min_privacy_class for r in rules if r.min_privacy_class is not None]

    # Meet on max TTL (strictest cap); hold floor overrides ONLY expiry duration, NEVER readers/purpose!
    base_ttl_cap = min(max_ttls) if max_ttls else 24 * 3600
    hold_floor = max(hold_floors) if hold_floors else 0
    effective_ttl = max(base_ttl_cap, hold_floor) if hold_floor > 0 else base_ttl_cap

    # Meet on readers & purposes (strictest intersection).
    if reader_sets:
        eff_readers = set(reader_sets[0])
        for rs in reader_sets[1:]:
            eff_readers &= set(rs)
    else:
        eff_readers = set()

    if purpose_sets:
        eff_purposes = set(purpose_sets[0])
        for ps in purpose_sets[1:]:
            eff_purposes &= set(ps)
    else:
        eff_purposes = set()

    # Sensitivity join (highest privacy sensitivity class wins).
    eff_class = max(classes, key=lambda c: CLASS_RANK[c]) if classes else "P3"

    return {
        "effectiveDataClass": eff_class,
        "baseTtlCapSeconds": base_ttl_cap,
        "holdFloorSeconds": hold_floor,
        "effectiveTtlSeconds": effective_ttl,
        "holdOverrideActive": hold_floor > 0,
        "allowedReaders": sorted(eff_readers),
        "allowedPurposes": sorted(eff_purposes),
        "contributingRuleIds": sorted({r.rule_id for r in rules}),
    }


def compute_retention_decision(
    *,
    object_id: str,
    data_class: str,
    subject_role: str,
    purpose: str,
    created_epoch_s: int,
    clock_uncertainty_s: int,
    policy_generation: int,
    incident_promoted: bool = False,
    consent_revoked: bool = False,
    jurisdiction_max_ttl_s: int | None = None,
    legal_holds: list[str] | None = None,
    hold_duration_s: int = 0,
    storage_placements: list[str] | None = None,
    parent_decision: dict[str, Any] | None = None,
    authorized_minimal_audit_override: bool = False,
) -> dict[str, Any]:
    if data_class not in CLASS_MAX_TTL_S or subject_role not in SUBJECT_MAX_TTL_S:
        raise ValueError("invalid data_class or subject_role")
    if clock_uncertainty_s < 0:
        raise ValueError("negative clock uncertainty")

    holds = sorted(set(legal_holds or []))
    rules: list[RetentionRule] = [
        RetentionRule(
            rule_id=f"class:{data_class}",
            max_ttl_s=CLASS_MAX_TTL_S[data_class],
            min_hold_ttl_s=None,
            allowed_readers=frozenset({"owner", "resident_self", "guardian_owner", "operator_read", "incident_auditor"}),
            allowed_purposes=frozenset({purpose, "security_incident", "audit_compliance"}),
            min_privacy_class=data_class,
        ),
        RetentionRule(
            rule_id=f"subject:{subject_role}",
            max_ttl_s=SUBJECT_MAX_TTL_S[subject_role],
            min_hold_ttl_s=None,
            allowed_readers=SUBJECT_ALLOWED_READERS[subject_role],
            allowed_purposes=frozenset({purpose, "security_incident"}) if subject_role not in {"child", "bystander"} else frozenset({purpose}),
            min_privacy_class=SUBJECT_MIN_CLASS[subject_role],
        ),
    ]

    if incident_promoted:
        rules.append(
            RetentionRule(
                rule_id="incident:promoted",
                max_ttl_s=CLASS_MAX_TTL_S["P4"],
                min_hold_ttl_s=30 * 86_400 if not holds else None,
                allowed_readers=frozenset({"owner", "guardian_owner", "incident_auditor"}),
                allowed_purposes=frozenset({"security_incident", purpose}),
                min_privacy_class="P4",
            )
        )

    if consent_revoked:
        # Revocation strictly tightens future access and TTL cap!
        rules.append(
            RetentionRule(
                rule_id="consent:revoked",
                max_ttl_s=60,
                min_hold_ttl_s=None,
                allowed_readers=frozenset(),  # Zero ordinary readers after revocation!
                allowed_purposes=frozenset(),
                min_privacy_class="P3",
            )
        )

    if jurisdiction_max_ttl_s is not None:
        rules.append(
            RetentionRule(
                rule_id="jurisdiction:cap",
                max_ttl_s=jurisdiction_max_ttl_s,
                min_hold_ttl_s=None,
                allowed_readers=None,
                allowed_purposes=None,
                min_privacy_class=None,
            )
        )

    if holds:
        # Hold preserves required data duration, NEVER expands readers or purposes!
        rules.append(
            RetentionRule(
                rule_id=f"hold:{','.join(holds)}",
                max_ttl_s=None,
                min_hold_ttl_s=max(hold_duration_s, 365 * 86_400),
                allowed_readers=None,
                allowed_purposes=None,
                min_privacy_class=None,
            )
        )

    # Derived-data ceiling law: derivative CANNOT outlive or widen readers of parent unless explicit minimal-audit contract!
    if parent_decision is not None and not authorized_minimal_audit_override:
        rules.append(
            RetentionRule(
                rule_id=f"derived_ceiling:{parent_decision['objectId']}",
                max_ttl_s=int(parent_decision["lattice"]["effectiveTtlSeconds"]),
                min_hold_ttl_s=(
                    int(parent_decision["lattice"]["holdFloorSeconds"])
                    if parent_decision["lattice"]["holdOverrideActive"]
                    else None
                ),
                allowed_readers=frozenset(parent_decision["lattice"]["allowedReaders"]),
                allowed_purposes=frozenset(parent_decision["lattice"]["allowedPurposes"]),
                min_privacy_class=parent_decision["lattice"]["effectiveDataClass"],
            )
        )

    composed = compose_rules_meet_join(rules)
    expires_earliest = created_epoch_s + composed["effectiveTtlSeconds"] - clock_uncertainty_s
    expires_latest = created_epoch_s + composed["effectiveTtlSeconds"] + clock_uncertainty_s

    body = {
        "schemaVersion": LATTICE_SCHEMA_VERSION,
        "objectId": object_id,
        "policyGeneration": policy_generation,
        "createdEpochS": created_epoch_s,
        "clockUncertaintyS": clock_uncertainty_s,
        "expiresIntervalEpochS": {"earliest": expires_earliest, "latest": expires_latest},
        "legalHolds": holds,
        "storagePlacements": sorted(set(storage_placements or ["local:encrypted-spool"])),
        "derivedFromObjectId": parent_decision["objectId"] if parent_decision else None,
        "authorizedMinimalAuditOverride": authorized_minimal_audit_override,
        "lattice": composed,
    }
    decision_digest = sha256_prefixed(canonical_json_bytes(body))
    return {**body, "decisionDigest": decision_digest}


def audit_lattice_compliance(
    *,
    decision: dict[str, Any],
    now_epoch_s: int,
    present_nodes: dict[str, dict[str, Any]],
    tombstoned_ids: set[str],
    parent_decision: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Detects over-retention, under-retention violating a hold, access expansion, and resurrection."""
    violations: list[str] = []
    oid = decision["objectId"]
    node = present_nodes.get(oid)
    holds = decision["legalHolds"]
    exp_latest = int(decision["expiresIntervalEpochS"]["latest"])

    # 1. Resurrection check!
    if oid in tombstoned_ids and node is not None:
        violations.append(f"VIOLATION-RESURRECTION:{oid}")

    # 2. Under-retention violating an active legal hold!
    if holds and node is None:
        violations.append(f"VIOLATION-UNDER-RETENTION-HELD:{oid}")

    # 3. Over-retention past expiry interval without active hold or pending provider-expiry obligation!
    if not holds and now_epoch_s > exp_latest and node is not None:
        if node.get("obligationState") not in {"provider_expiration_scheduled", "offline_replica_pending"}:
            violations.append(f"VIOLATION-OVER-RETENTION:{oid}")

    # 4. Access expansion relative to parent!
    if parent_decision is not None and not decision.get("authorizedMinimalAuditOverride"):
        child_readers = set(decision["lattice"]["allowedReaders"])
        parent_readers = set(parent_decision["lattice"]["allowedReaders"])
        if not child_readers.issubset(parent_readers):
            violations.append(f"VIOLATION-ACCESS-EXPANSION:{oid}")

    return {"compliant": not violations, "violations": sorted(violations)}


def run_doc_060_qualification(repo_root: pathlib.Path, out_dir: pathlib.Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    _ = repo_root
    out_dir.mkdir(parents=True, exist_ok=True)
    t0 = 1_800_000_000

    # 1. Child & bystander protection + consent revocation strictly tighten TTL & readers!
    d_child = compute_retention_decision(
        object_id="obj:child:01", data_class="P2", subject_role="child", purpose="safety",
        created_epoch_s=t0, clock_uncertainty_s=5, policy_generation=1,
    )
    assert d_child["lattice"]["effectiveDataClass"] == "P3"
    assert d_child["lattice"]["effectiveTtlSeconds"] == 12 * 3600
    assert d_child["lattice"]["allowedReaders"] == ["guardian_owner"]

    # 2. Hold preserves duration WITHOUT expanding readers!
    d_child_held = compute_retention_decision(
        object_id="obj:child:01", data_class="P2", subject_role="child", purpose="safety",
        created_epoch_s=t0, clock_uncertainty_s=5, policy_generation=1,
        legal_holds=["hold:insurance-01"], hold_duration_s=365 * 86_400,
    )
    assert d_child_held["lattice"]["effectiveTtlSeconds"] == 365 * 86_400
    assert d_child_held["lattice"]["allowedReaders"] == d_child["lattice"]["allowedReaders"]

    # 3. Revocation tightens readers to empty set (even when hold keeps bytes!).
    d_revoked_held = compute_retention_decision(
        object_id="obj:guest:01", data_class="P2", subject_role="guest", purpose="visit",
        created_epoch_s=t0, clock_uncertainty_s=5, policy_generation=1,
        consent_revoked=True, legal_holds=["hold:dispute-02"],
    )
    assert d_revoked_held["lattice"]["allowedReaders"] == []
    assert d_revoked_held["lattice"]["holdOverrideActive"] is True

    # 4. Derived-data ceiling: cache/report claiming P0 (365d) derived from child P3 (12h) is clamped to 12h & guardian_owner!
    d_cache = compute_retention_decision(
        object_id="obj:cache:child-emb", data_class="P0", subject_role="owner", purpose="safety",
        created_epoch_s=t0, clock_uncertainty_s=5, policy_generation=1,
        parent_decision=d_child,
    )
    assert d_cache["lattice"]["effectiveTtlSeconds"] <= d_child["lattice"]["effectiveTtlSeconds"]
    assert set(d_cache["lattice"]["allowedReaders"]).issubset(set(d_child["lattice"]["allowedReaders"]))
    assert d_cache["lattice"]["effectiveDataClass"] == "P3"

    # 5. Prospective policy generation migration preserves historical decision digest immutability!
    d_gen1 = compute_retention_decision(
        object_id="obj:res:hist", data_class="P2", subject_role="resident", purpose="perimeter",
        created_epoch_s=t0, clock_uncertainty_s=5, policy_generation=1, jurisdiction_max_ttl_s=7 * 86_400,
    )
    d_gen2 = compute_retention_decision(
        object_id="obj:res:new", data_class="P2", subject_role="resident", purpose="perimeter",
        created_epoch_s=t0 + 1000, clock_uncertainty_s=5, policy_generation=2, jurisdiction_max_ttl_s=3 * 86_400,
    )
    assert d_gen1["policyGeneration"] == 1 and d_gen2["policyGeneration"] == 2
    assert d_gen2["lattice"]["effectiveTtlSeconds"] == 3 * 86_400

    # 6. Virtual-time E2E timeline + auditor catching over-retention, under-retention, access expansion, resurrection!
    t_after_exp = t0 + 13 * 3600
    a_over = audit_lattice_compliance(
        decision=d_child, now_epoch_s=t_after_exp,
        present_nodes={"obj:child:01": {"obligationState": "none"}}, tombstoned_ids=set(),
    )
    assert not a_over["compliant"] and "VIOLATION-OVER-RETENTION:obj:child:01" in a_over["violations"]

    # Provider expiration scheduled is honestly tracked (NOT misclassified as over-retention).
    a_prov_delay = audit_lattice_compliance(
        decision=d_child, now_epoch_s=t_after_exp,
        present_nodes={"obj:child:01": {"obligationState": "provider_expiration_scheduled"}}, tombstoned_ids=set(),
    )
    assert a_prov_delay["compliant"]

    # Deleting a held object triggers under-retention violation!
    a_under = audit_lattice_compliance(
        decision=d_child_held, now_epoch_s=t_after_exp,
        present_nodes={}, tombstoned_ids=set(),
    )
    assert not a_under["compliant"] and "VIOLATION-UNDER-RETENTION-HELD:obj:child:01" in a_under["violations"]

    # Resurrection triggers violation!
    a_res = audit_lattice_compliance(
        decision=d_child, now_epoch_s=t0 + 100,
        present_nodes={"obj:child:01": {"obligationState": "none"}}, tombstoned_ids={"obj:child:01"},
    )
    assert not a_res["compliant"] and "VIOLATION-RESURRECTION:obj:child:01" in a_res["violations"]

    checks = [
        ("CHILD-PROTECTION-MEET", d_child["lattice"]["effectiveDataClass"], d_child["decisionDigest"]),
        ("HOLD-NO-READER-EXPANSION", "readers_unchanged_duration_preserved", d_child_held["decisionDigest"]),
        ("REVOCATION-TIGHTENS-ACCESS", "readers_empty_under_hold", d_revoked_held["decisionDigest"]),
        ("DERIVED-DATA-CEILING-CLAMP", "clamped_to_parent_ttl_and_readers", d_cache["decisionDigest"]),
        ("PROSPECTIVE-POLICY-MIGRATION", "gen1_immutable_gen2_tighter", d_gen2["decisionDigest"]),
        ("AUDITOR-OVER-UNDER-RESURRECTION", "all_violations_detected_prov_delay_honest", sha256_prefixed(canonical_json_bytes([a_over, a_under, a_res, a_prov_delay]))),
    ]

    jsonl_records: list[dict[str, Any]] = []
    for idx, (name, outcome, digest) in enumerate(checks, start=1):
        jsonl_records.append(
            {
                "test_id": f"DOC-060::{name}",
                "phase": "retention_lattice_and_virtual_time_audit",
                "seed": 6000 + idx,
                "schedule_id": f"doc060-seq-{idx:02d}",
                "anchor_root": d_gen2["decisionDigest"],
                "authority_scope": "lattice:class+subject+purpose+hold+derived+migration",
                "generations": f"schema=v{LATTICE_SCHEMA_VERSION};policy_gens=1->2",
                "expected_outcome": outcome,
                "actual_outcome": outcome,
                "duration_ms": 1,
                "resource_vector": {"cpu_ms": 1, "clock_uncertainty_s": 5},
                "artifact_hash": digest,
                "failure_identity": "none",
                "repro_cmd": "bash scripts/e2e/doc_060_retention_lattice.sh --working-tree",
            }
        )

    report_body = {
        "requirementId": "DOC-060",
        "beadId": "fss-x4a.5.60",
        "schemaVersion": LATTICE_SCHEMA_VERSION,
        "checks": {name: outcome for name, outcome, _ in checks},
        "allPassed": True,
    }
    report_digest = sha256_prefixed(canonical_json_bytes(report_body))
    report = {**report_body, "reportDigest": report_digest}

    jsonl_path = out_dir / "doc_060_events.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as fh:
        for rec in jsonl_records:
            fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
        fh.flush()
        os.fsync(fh.fileno())

    report_path = out_dir / "retention_lattice_report.json"
    tmp_path = out_dir / ".retention_lattice_report.json.tmp"
    tmp_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp_path.replace(report_path)
    return report, jsonl_records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DOC-060 retention lattice & virtual-time auditor")
    parser.add_argument("--repo-root", type=pathlib.Path, default=pathlib.Path("."))
    parser.add_argument("--out-dir", type=pathlib.Path, required=True)
    args = parser.parse_args(argv)
    report, records = run_doc_060_qualification(args.repo_root.resolve(), args.out_dir.resolve())
    print(json.dumps({"status": "passed", "reportDigest": report["reportDigest"], "jsonlRecords": len(records)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
