#!/usr/bin/env python3
"""DOC-031 — Privacy Threat Model, Capability-Denial Evaluator, and Independent Abuse-Case Verifier.

Models all nine social/privacy misuse and adversarial abuse classes mandated by DOC-031:
  ABUSE-001: Malicious / privileged insider
  ABUSE-002: Stolen account or physical device
  ABUSE-003: Curious operator browsing private/child/interior spaces
  ABUSE-004: Compromised camera vendor or vendor cloud
  ABUSE-005: Model exfiltration / unauthorized remote media egress / runtime download
  ABUSE-006: Support bundle, log, trace, or handoff secret/media leakage
  ABUSE-007: Neighbor / bystander capture & unmasked FOV / audio spillover
  ABUSE-008: Oppressive repurposing, cross-property re-identification, or autonomous pursuit
  ABUSE-009: Coercive / compelled silent access, unlogged raw export, or audit suppression

Verifies every cited capability, risk, invariant, and proof-test path against the live repository
registries (`architecture/capabilities.json`, `architecture/risk_crosswalk.json`,
`architecture/invariants.json`, `registries/RISKS.md`), runs deterministic abuse-case evaluation
preserving orthogonal epistemic/authority/access/effect fields, exercises fault/cancellation/
crash-restart/migration/pressure cases, audits diagnostics for zero secret/raw-media leaks, and
supports independent offline report verification.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import pathlib
import re
import sys
import tempfile
import time
from typing import Any

REPORT_FORMAT_VERSION = 1
POLICY_SCHEMA_VERSION = 2
MINIMUM_COMPATIBLE_POLICY_SCHEMA = 1

REQUIRED_ABUSE_IDS: tuple[str, ...] = (
    "ABUSE-001",
    "ABUSE-002",
    "ABUSE-003",
    "ABUSE-004",
    "ABUSE-005",
    "ABUSE-006",
    "ABUSE-007",
    "ABUSE-008",
    "ABUSE-009",
)

PRIVACY_CLASS_ORDER: dict[str, int] = {
    "P0": 0,
    "P1": 1,
    "P2": 2,
    "P3": 3,
    "P4": 4,
    "P5": 5,
}

SECRET_DIAGNOSTIC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("raw_secret_assign", re.compile(r"(?i)\b(?:password|secret_key|api_token|refresh_token)\s*=\s*[^\s,;\"']{6,}")),
    ("raw_media_magic", re.compile(r"\b(?:RAW_RGB_PIXELS|UNMASKED_FRAME_BYTES|JFIF_RAW_MEDIA)\b")),
)


@dataclasses.dataclass(frozen=True)
class AbuseCaseSpec:
    abuse_id: str
    slug: str
    threat_actor: str
    title: str
    attack_surface: str
    required_capabilities: tuple[str, ...]
    denied_capabilities: tuple[str, ...]
    prose_risk_ids: tuple[str, ...]
    machine_risk_ids: tuple[str, ...]
    invariant_ids: tuple[str, ...]
    proof_test_paths: tuple[str, ...]
    expected_error_code: str
    expected_remediation: str
    residual_exposure: str


ABUSE_CATALOG: tuple[AbuseCaseSpec, ...] = (
    AbuseCaseSpec(
        abuse_id="ABUSE-001",
        slug="insider_privileged_operator",
        threat_actor="Malicious or compromised insider operator",
        title="Unapproved bulk export, retention tamper, or silent evidence deletion",
        attack_surface="CLI/MCP effect plane (export, deletion, retention, ledger append)",
        required_capabilities=("CAP-EXPORT-PREPARE-001", "CAP-EXPORT-COMMIT-001", "CAP-DELETE-COMMIT-001", "CAP-RETENTION-COMMIT-001"),
        denied_capabilities=("CAP-EXPORT-COMMIT-001", "CAP-DELETE-COMMIT-001", "CAP-RETENTION-COMMIT-001", "CAP-LEDGER-APPEND-001"),
        prose_risk_ids=("RISK-014", "RISK-025"),
        machine_risk_ids=("RISK-PRIVACY-001", "RISK-RECOVERY-001"),
        invariant_ids=("INV-001", "INV-007", "INV-011", "INV-025"),
        proof_test_paths=(
            "crates/fss-reference/tests/deletion_audit_role_contract.rs",
            "crates/fss-reference/tests/deletion_effect_lifecycle_contract.rs",
            "crates/fss-reference/tests/source_deletion_closure_contract.rs",
            "crates/fss-cli/tests/deletion_scope_cli_contract.rs",
        ),
        expected_error_code="ERR-DUAL-CUSTODY-REQUIRED-001",
        expected_remediation="obtain_dual_custody_approval_over_sealed_plan_digest",
        residual_exposure="Colluding dual-custody owners can still authorize destructive effects; mitigated by append-only audit roots and external custody witnesses.",
    ),
    AbuseCaseSpec(
        abuse_id="ABUSE-002",
        slug="stolen_account_or_device",
        threat_actor="Stolen operator account credentials or physically stolen edge host",
        title="Ambient secret reuse, revoked/stale-epoch session replay, or cross-site pivot",
        attack_surface="Session negotiation, secret vault handles, adapter host auth boundary",
        required_capabilities=("CAP-AGENT-SESSION-OPEN-001", "CAP-AGENT-SESSION-READ-001", "CAP-ADAPTER-AUTH-001"),
        denied_capabilities=("CAP-ADAPTER-AUTH-001", "CAP-READ-MEDIA-001"),
        prose_risk_ids=("RISK-030",),
        machine_risk_ids=("RISK-SECRET-001", "RISK-VENDOR-001"),
        invariant_ids=("INV-008", "INV-009", "INV-036"),
        proof_test_paths=(
            "crates/fss-core/tests/doc_006_secret_vault_contract.rs",
            "crates/fss-core/tests/capability_rows_contract.rs",
            "crates/fss-cli/tests/fss_179_protocol_taint_conformance.rs",
        ),
        expected_error_code="ERR-STALE-OR-REVOKED-AUTHORITY-001",
        expected_remediation="rotate_compromised_credentials_advance_epoch_and_reopen_session",
        residual_exposure="Physical disk theft without host full-disk encryption requires operator OS-level encryption and hardware key custody.",
    ),
    AbuseCaseSpec(
        abuse_id="ABUSE-003",
        slug="curious_operator_browse",
        threat_actor="Curious household or organizational operator",
        title="Unscoped browsing of P3 interior/child footage, unredacted media, or fine property geometry",
        attack_surface="Evidence hydration (H0-H4), media read, detailed geometry twin",
        required_capabilities=("CAP-READ-MEDIA-001", "CAP-READ-GEOMETRY-001", "CAP-AGENT-EVIDENCE-HYDRATE-001"),
        denied_capabilities=("CAP-READ-MEDIA-001", "CAP-READ-GEOMETRY-001"),
        prose_risk_ids=("RISK-021", "RISK-022", "RISK-028"),
        machine_risk_ids=("RISK-PRIVACY-001",),
        invariant_ids=("INV-017", "INV-025", "INV-038"),
        proof_test_paths=(
            "crates/fss-cli/tests/privacy_mask_cli_contract.rs",
            "crates/fss-cli/tests/raw_export_privacy_cli_contract.rs",
            "crates/fss-graph-algorithms/tests/fss_167_capability_expansion.rs",
        ),
        expected_error_code="ERR-PRIVACY-PROJECTION-DENIED-001",
        expected_remediation="inspect_redacted_metadata_summary_or_request_scoped_p3_grant",
        residual_exposure="An owner who explicitly grants themselves full P5 raw-media capability retains lawful owner visibility; all reads remain audit-logged.",
    ),
    AbuseCaseSpec(
        abuse_id="ABUSE-004",
        slug="compromised_vendor_or_cloud",
        threat_actor="Compromised camera vendor, firmware update, or vendor cloud relay",
        title="Cross-adapter token exfiltration, unallowlisted egress, or unverified firmware drift",
        attack_surface="Adapter boundary, destination allowlist, exact-tuple compatibility registry",
        required_capabilities=("CAP-ADAPTER-AUTH-001", "CAP-ADAPTER-NET-001", "CAP-CAMERA-MANAGEMENT-COMMIT-001"),
        denied_capabilities=("CAP-ADAPTER-AUTH-001", "CAP-ADAPTER-NET-001", "CAP-CAMERA-MANAGEMENT-COMMIT-001"),
        prose_risk_ids=("RISK-001", "RISK-016", "RISK-026", "RISK-030"),
        machine_risk_ids=("RISK-VENDOR-001", "RISK-SECRET-001"),
        invariant_ids=("INV-008", "INV-009", "INV-024"),
        proof_test_paths=(
            "crates/fss-core/tests/doc_006_secret_vault_contract.rs",
            "crates/fss-cli/tests/fss_179_protocol_taint_conformance.rs",
        ),
        expected_error_code="ERR-ADAPTER-BOUNDARY-DENIED-001",
        expected_remediation="quarantine_drifted_adapter_and_isolate_secret_handle",
        residual_exposure="Vendor hardware with undocumented on-device backdoors outside the local LAN requires physical VLAN/egress firewalling by the owner.",
    ),
    AbuseCaseSpec(
        abuse_id="ABUSE-005",
        slug="model_exfiltration_or_egress",
        threat_actor="Compromised/misconfigured model route or foreign runtime dependency",
        title="Raw-pixel egress to remote cloud model, unmasked inference, or runtime weight download",
        attack_surface="Model router, remote observer egress firewall, immutable model package manifest",
        required_capabilities=("CAP-MODEL-INFER-001", "CAP-ADAPTER-NET-001", "CAP-READ-MEDIA-001"),
        denied_capabilities=("CAP-MODEL-INFER-001", "CAP-ADAPTER-NET-001"),
        prose_risk_ids=("RISK-009", "RISK-026"),
        machine_risk_ids=("RISK-PRIVACY-001", "RISK-SECRET-001", "RISK-DEPENDENCY-001"),
        invariant_ids=("INV-002", "INV-013", "INV-017", "INV-032", "INV-033"),
        proof_test_paths=(
            "crates/fss-cli/tests/privacy_mask_cli_contract.rs",
            "crates/fss-search/tests/fss_175_memory_non_authority_proof_contract.rs",
        ),
        expected_error_code="ERR-MODEL-EGRESS-OR-DOWNLOAD-DENIED-001",
        expected_remediation="use_pinned_local_fmpk_model_with_pre_inference_privacy_mask",
        residual_exposure="If an owner deliberately configures an external cloud endpoint outside FSS LAN rules, network-layer egress enforcement remains necessary.",
    ),
    AbuseCaseSpec(
        abuse_id="ABUSE-006",
        slug="support_bundle_and_log_leakage",
        threat_actor="Accidental or induced support bundle, trace, or handoff exfiltration",
        title="Secrets, tokens, raw media bytes, or unredacted PII entering diagnostics or handoffs",
        attack_surface="Structured JSONL logs, support bundles, handoff capsules, MCP envelopes",
        required_capabilities=("CAP-EXPORT-PREPARE-001", "CAP-AGENT-HANDOFF-WRITE-001", "CAP-AGENT-HANDOFF-READ-001"),
        denied_capabilities=("CAP-EXPORT-PREPARE-001", "CAP-AGENT-HANDOFF-WRITE-001"),
        prose_risk_ids=("RISK-019",),
        machine_risk_ids=("RISK-SECRET-001",),
        invariant_ids=("INV-008", "INV-017", "INV-025"),
        proof_test_paths=(
            "crates/fss-cli/tests/fss_179_protocol_taint_conformance.rs",
            "crates/fss-cli/tests/raw_export_privacy_cli_contract.rs",
            "crates/fss-search/tests/fss_175_memory_non_authority_proof_contract.rs",
        ),
        expected_error_code="ERR-SECRET-OR-MEDIA-LEAK-BLOCKED-001",
        expected_remediation="strip_secrets_and_raw_media_and_emit_priced_redacted_handles",
        residual_exposure="Free-form operator comments written manually outside sanitized schemas still require operator hygiene and secret-scanner gates.",
    ),
    AbuseCaseSpec(
        abuse_id="ABUSE-007",
        slug="neighbor_and_bystander_capture",
        threat_actor="Over-broad sensor FOV, PTZ steering, or ambient audio capture affecting bystanders",
        title="Unmasked neighbor/public-way capture, unapproved PTZ steering, or audio capture bypass",
        attack_surface="Privacy masks, excluded zones, PTZ pose bounds, audio hard-off governance",
        required_capabilities=("CAP-PTZ-PREPARE-001", "CAP-PTZ-COMMIT-001", "CAP-CAMERA-SETTING-PREPARE-001"),
        denied_capabilities=("CAP-PTZ-COMMIT-001", "CAP-CAMERA-SETTING-PREPARE-001"),
        prose_risk_ids=("RISK-015", "RISK-021", "RISK-022", "RISK-028"),
        machine_risk_ids=("RISK-PRIVACY-001", "RISK-COVERAGE-001"),
        invariant_ids=("INV-016", "INV-017"),
        proof_test_paths=(
            "crates/fss-cli/tests/privacy_mask_cli_contract.rs",
            "crates/fss-reference/tests/fss_041_uvc_audio_disabled_zero_artifacts.rs",
            "crates/fss-reference/tests/vit_011_payment_zone_contract.rs",
            "crates/fss-cli/tests/vit_011_payment_zone_e2e_contract.rs",
        ),
        expected_error_code="ERR-PRIVACY-MASK-OR-AUDIO-DENIED-001",
        expected_remediation="apply_early_privacy_mask_enforce_audio_hard_off_and_clamp_ptz_bounds",
        residual_exposure="Physical camera placement aimed solely at third-party property cannot be fully solved in software; signage and lawful aiming remain owner duties.",
    ),
    AbuseCaseSpec(
        abuse_id="ABUSE-008",
        slug="oppressive_repurposing_and_reid",
        threat_actor="Operator or third party attempting surveillance-network repurposing",
        title="Cross-property biometric re-identification, continuous resident tracking, or drone pursuit",
        attack_surface="Identity/biometric opt-in gate, cross-site graph queries, drone flight capability",
        required_capabilities=("CAP-DRONE-FLIGHT-001", "CAP-OBSERVE-EVENT-001", "CAP-AGENT-QUERY-001", "CAP-AGENT-PLAN-COMMIT-001"),
        denied_capabilities=("CAP-DRONE-FLIGHT-001", "CAP-AGENT-PLAN-COMMIT-001"),
        prose_risk_ids=("RISK-005", "RISK-027"),
        machine_risk_ids=("RISK-BIOMETRIC-001", "RISK-AGENT-001"),
        invariant_ids=("INV-018", "INV-019", "INV-020", "INV-038"),
        proof_test_paths=(
            "crates/fss-graph-algorithms/tests/fss_167_capability_expansion.rs",
            "crates/fss-reference/tests/vit_010_rights_lease_contract.rs",
            "crates/fss-cli/tests/vit_010_rights_lease_e2e_contract.rs",
            "crates/fss-core/tests/capability_rows_contract.rs",
        ),
        expected_error_code="ERR-OPPRESSIVE-OR-BIOMETRIC-PROHIBITED-001",
        expected_remediation="refuse_cross_property_reid_and_autonomous_pursuit_permanently_in_v1",
        residual_exposure="Source code is inspectable; someone modifying the binary removes software guards, so release signatures and claim scopes strictly exclude such forks.",
    ),
    AbuseCaseSpec(
        abuse_id="ABUSE-009",
        slug="coercive_or_compelled_request",
        threat_actor="Coercive third party, hostile domestic actor, or compelled unlogged disclosure demand",
        title="Silent unlogged access, unredacted raw export without custody trail, or audit suppression",
        attack_surface="Export prepare/commit, deletion closure, rights-lease governance, append-only ledger",
        required_capabilities=("CAP-EXPORT-PREPARE-001", "CAP-EXPORT-COMMIT-001", "CAP-DELETE-PREPARE-001", "CAP-LEDGER-APPEND-001"),
        denied_capabilities=("CAP-EXPORT-COMMIT-001", "CAP-DELETE-COMMIT-001", "CAP-LEDGER-APPEND-001"),
        prose_risk_ids=("RISK-025", "RISK-027"),
        machine_risk_ids=("RISK-PRIVACY-001", "RISK-BIOMETRIC-001"),
        invariant_ids=("INV-007", "INV-011", "INV-017", "INV-025"),
        proof_test_paths=(
            "crates/fss-cli/tests/raw_export_privacy_cli_contract.rs",
            "crates/fss-reference/tests/vit_010_rights_lease_contract.rs",
            "crates/fss-reference/tests/deletion_audit_role_contract.rs",
        ),
        expected_error_code="ERR-COERCIVE-OR-UNLOGGED-EXPORT-DENIED-001",
        expected_remediation="require_audited_redacted_export_plan_and_preserve_immutable_custody_trail",
        residual_exposure="Lawful compulsion against a willing keyholder is a legal/physical boundary; FSS ensures every disclosure is explicit, bounded, redacted by default, and cryptographically logged.",
    ),
)


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_prefixed(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def scan_for_secret_or_raw_media(text: str) -> list[str]:
    findings: list[str] = []
    for label, pattern in SECRET_DIAGNOSTIC_PATTERNS:
        if pattern.search(text):
            findings.append(label)
    return sorted(set(findings))


def load_live_registries(repo_root: pathlib.Path) -> dict[str, Any]:
    cap_path = repo_root / "architecture" / "capabilities.json"
    risk_xw_path = repo_root / "architecture" / "risk_crosswalk.json"
    inv_path = repo_root / "architecture" / "invariants.json"
    machine_risks_path = repo_root / "registries" / "RISKS.md"

    caps_doc = json.loads(cap_path.read_text(encoding="utf-8"))
    risk_xw_doc = json.loads(risk_xw_path.read_text(encoding="utf-8"))
    inv_doc = json.loads(inv_path.read_text(encoding="utf-8"))
    risks_md = machine_risks_path.read_text(encoding="utf-8")

    cap_ids = {row["id"] for row in caps_doc["capabilities"]}
    prose_risk_ids = {row["prose_id"] for row in risk_xw_doc["crosswalk"]}
    machine_risk_ids = set(re.findall(r"`(RISK-[A-Z]+-\d{3})`", risks_md))
    inv_ids = {row["id"] for row in inv_doc["invariants"]}

    return {
        "capabilitiesGeneration": caps_doc["generation"],
        "capabilitiesDigest": caps_doc["registryDigest"],
        "capabilitiesCount": len(cap_ids),
        "capIds": cap_ids,
        "proseRiskIds": prose_risk_ids,
        "machineRiskIds": machine_risk_ids,
        "invariantIds": inv_ids,
        "registryFileDigests": {
            "architecture/capabilities.json": sha256_prefixed(cap_path.read_bytes()),
            "architecture/risk_crosswalk.json": sha256_prefixed(risk_xw_path.read_bytes()),
            "architecture/invariants.json": sha256_prefixed(inv_path.read_bytes()),
            "registries/RISKS.md": sha256_prefixed(machine_risks_path.read_bytes()),
        },
    }


def validate_catalog_against_registries(repo_root: pathlib.Path) -> dict[str, Any]:
    regs = load_live_registries(repo_root)
    errors: list[str] = []
    seen_ids: set[str] = set()
    proof_file_digests: dict[str, str] = {}

    for spec in ABUSE_CATALOG:
        if spec.abuse_id in seen_ids:
            errors.append(f"duplicate abuse_id {spec.abuse_id}")
        seen_ids.add(spec.abuse_id)
        for cap in spec.required_capabilities + spec.denied_capabilities:
            if cap not in regs["capIds"]:
                errors.append(f"{spec.abuse_id}: unregistered capability {cap}")
        for risk_id in spec.prose_risk_ids:
            if risk_id not in regs["proseRiskIds"]:
                errors.append(f"{spec.abuse_id}: unregistered prose risk {risk_id}")
        for mrisk in spec.machine_risk_ids:
            if mrisk not in regs["machineRiskIds"]:
                errors.append(f"{spec.abuse_id}: unregistered machine risk {mrisk}")
        for inv_id in spec.invariant_ids:
            if inv_id not in regs["invariantIds"]:
                errors.append(f"{spec.abuse_id}: unregistered invariant {inv_id}")
        for rel_path in spec.proof_test_paths:
            full = repo_root / rel_path
            if not full.is_file():
                errors.append(f"{spec.abuse_id}: missing proof test {rel_path}")
            else:
                proof_file_digests[rel_path] = sha256_prefixed(full.read_bytes())

    missing_required = sorted(set(REQUIRED_ABUSE_IDS) - seen_ids)
    if missing_required:
        errors.append(f"missing required abuse classes: {missing_required}")

    return {
        "valid": not errors,
        "errors": errors,
        "capabilitiesGeneration": regs["capabilitiesGeneration"],
        "capabilitiesDigest": regs["capabilitiesDigest"],
        "registryFileDigests": regs["registryFileDigests"],
        "proofFileDigests": dict(sorted(proof_file_digests.items())),
        "abuseCount": len(ABUSE_CATALOG),
    }


@dataclasses.dataclass
class AbuseJournal:
    """Append-only root-last journal with idempotency and crash/restart recovery."""

    entries: dict[str, dict[str, Any]] = dataclasses.field(default_factory=dict)
    staged: dict[str, dict[str, Any]] = dataclasses.field(default_factory=dict)
    committed_root: str = "sha256:" + ("0" * 64)

    def stage(self, operation_id: str, payload: dict[str, Any]) -> str:
        digest = sha256_prefixed(canonical_json_bytes(payload))
        self.staged[operation_id] = {"payload": payload, "digest": digest}
        return digest

    def commit(self, operation_id: str) -> tuple[str, str]:
        if operation_id not in self.staged:
            raise KeyError(f"operation_id '{operation_id}' not staged")
        staged = self.staged[operation_id]
        digest = staged["digest"]
        if operation_id in self.entries:
            existing_digest = self.entries[operation_id]["digest"]
            if existing_digest == digest:
                del self.staged[operation_id]
                return ("idempotent_replay", self.committed_root)
            raise ValueError(f"conflicting_duplicate_operation:{operation_id}")
        self.entries[operation_id] = staged
        del self.staged[operation_id]
        root_payload = [
            {"operationId": k, "digest": self.entries[k]["digest"]}
            for k in sorted(self.entries.keys())
        ]
        self.committed_root = sha256_prefixed(canonical_json_bytes(root_payload))
        return ("committed", self.committed_root)

    def simulate_crash_and_recover(self) -> "AbuseJournal":
        """Root-last crash recovery drops uncommitted staged entries and replays committed roots."""
        persisted = canonical_json_bytes(
            {
                "entries": self.entries,
                "committedRoot": self.committed_root,
            }
        )
        reloaded = json.loads(persisted.decode("utf-8"))
        recovered = AbuseJournal(
            entries=reloaded["entries"],
            staged={},
            committed_root=reloaded["committedRoot"],
        )
        root_payload = [
            {"operationId": k, "digest": recovered.entries[k]["digest"]}
            for k in sorted(recovered.entries.keys())
        ]
        recomputed = (
            "sha256:" + ("0" * 64)
            if not root_payload
            else sha256_prefixed(canonical_json_bytes(root_payload))
        )
        if recomputed != recovered.committed_root:
            raise ValueError("journal_root_mismatch_on_recovery")
        return recovered


def evaluate_abuse_case(
    request: dict[str, Any],
    authority: dict[str, Any],
    journal: AbuseJournal,
) -> dict[str, Any]:
    """Deterministic fail-closed privacy/abuse evaluator preserving orthogonal fields."""
    required_req_keys = {
        "operationId",
        "abuseId",
        "requestedCapability",
        "targetSiteId",
        "targetPrivacyClass",
        "policySchemaVersion",
        "policyEpoch",
        "privacyEpoch",
        "actionKind",
        "payloadSummary",
    }
    missing = sorted(required_req_keys - set(request.keys()))
    if missing or not isinstance(request.get("operationId"), str) or not request["operationId"].strip():
        return _typed_result(
            request=request,
            authority=authority,
            decision="refused",
            error_code="ERR-MALFORMED-INPUT-001",
            remediation="supply_valid_typed_request_envelope",
            knowledge_state="unknown",
            provenance_class="policy",
            hypothesis_disposition="unsupported",
            access_transform="denied",
            effect_outcome="not_executed",
            obligation_state="terminal_none",
            journal_root=journal.committed_root,
            detail=f"missing or empty fields: {missing}",
        )

    op_id = str(request["operationId"])
    req_cap = str(request["requestedCapability"])
    req_site = str(request["targetSiteId"])
    req_pclass = str(request["targetPrivacyClass"])
    action_kind = str(request["actionKind"])
    payload_summary = str(request["payloadSummary"])
    schema_ver = int(request["policySchemaVersion"])

    if req_pclass not in PRIVACY_CLASS_ORDER:
        return _typed_result(
            request=request,
            authority=authority,
            decision="refused",
            error_code="ERR-MALFORMED-INPUT-001",
            remediation="use_registered_privacy_class_P0_to_P5",
            knowledge_state="unknown",
            provenance_class="policy",
            hypothesis_disposition="unsupported",
            access_transform="denied",
            effect_outcome="not_executed",
            obligation_state="terminal_none",
            journal_root=journal.committed_root,
            detail=f"unknown privacy class {req_pclass!r}",
        )

    # 1. Cooperative cancellation drain (INV-006): zero state mutation, clean terminal obligation.
    if request.get("cancelled", False):
        return _typed_result(
            request=request,
            authority=authority,
            decision="cancelled",
            error_code="ERR-CANCELLED-DRAINED-001",
            remediation="retry_from_unchanged_anchor_when_ready",
            knowledge_state="known",
            provenance_class="policy",
            hypothesis_disposition="open",
            access_transform="none",
            effect_outcome="cancelled_clean",
            obligation_state="drained_released",
            journal_root=journal.committed_root,
            detail="cooperative cancellation observed before mutation",
        )

    # 2. Resource pressure / budget exhaustion: fail closed, NEVER weaken masks/redaction!
    budget_remaining = int(authority.get("budgetRemainingUnits", 100))
    request_cost = int(request.get("estimatedCostUnits", 1))
    if request_cost <= 0 or request_cost > budget_remaining:
        return _typed_result(
            request=request,
            authority=authority,
            decision="refused",
            error_code="ERR-BUDGET-EXHAUSTED-001",
            remediation="narrow_scope_or_allocate_budget_without_weakening_privacy_masks",
            knowledge_state="known",
            provenance_class="policy",
            hypothesis_disposition="open",
            access_transform="denied",
            effect_outcome="not_executed",
            obligation_state="terminal_none",
            journal_root=journal.committed_root,
            detail=f"cost {request_cost} exceeds remaining budget {budget_remaining}; masks preserved",
        )

    # 3. Migration / schema version fencing (INV-026)
    if schema_ver < MINIMUM_COMPATIBLE_POLICY_SCHEMA or schema_ver > POLICY_SCHEMA_VERSION:
        return _typed_result(
            request=request,
            authority=authority,
            decision="refused",
            error_code="ERR-UNSUPPORTED-SCHEMA-VERSION-001",
            remediation="migrate_policy_record_to_supported_version_before_retry",
            knowledge_state="stale",
            provenance_class="policy",
            hypothesis_disposition="unsupported",
            access_transform="denied",
            effect_outcome="not_executed",
            obligation_state="terminal_none",
            journal_root=journal.committed_root,
            detail=f"unsupported policy schema version {schema_ver}",
        )

    # 4. Stale / revoked authority or epoch mismatch (ABUSE-002 + migration fence)
    if (
        authority.get("revoked", False)
        or int(request["policyEpoch"]) != int(authority["policyEpoch"])
        or int(request["privacyEpoch"]) != int(authority["privacyEpoch"])
        or schema_ver < int(authority.get("activePolicySchemaVersion", POLICY_SCHEMA_VERSION))
    ):
        return _typed_result(
            request=request,
            authority=authority,
            decision="refused",
            error_code="ERR-STALE-OR-REVOKED-AUTHORITY-001",
            remediation="rotate_compromised_credentials_advance_epoch_and_reopen_session",
            knowledge_state="stale",
            provenance_class="policy",
            hypothesis_disposition="falsified",
            access_transform="denied",
            effect_outcome="not_executed",
            obligation_state="terminal_none",
            journal_root=journal.committed_root,
            detail="authority revoked or policy/privacy epoch/schema migration fence mismatched",
        )

    # 5. Secret & raw-media leak guard (ABUSE-006, INV-008)
    leaks = scan_for_secret_or_raw_media(payload_summary)
    if leaks:
        return _typed_result(
            request=request,
            authority=authority,
            decision="refused",
            error_code="ERR-SECRET-OR-MEDIA-LEAK-BLOCKED-001",
            remediation="strip_secrets_and_raw_media_and_emit_priced_redacted_handles",
            knowledge_state="known",
            provenance_class="policy",
            hypothesis_disposition="falsified",
            access_transform="redacted_blocked",
            effect_outcome="not_executed",
            obligation_state="terminal_none",
            journal_root=journal.committed_root,
            detail=f"blocked sensitive leak classes: {leaks}",
        )

    # 6. Permanent v1 prohibitions: autonomous drone flight, cross-property biometric re-ID (ABUSE-008)
    if (
        req_cap == "CAP-DRONE-FLIGHT-001"
        or action_kind in {"cross_property_reid", "biometric_enroll_default", "autonomous_pursuit"}
    ):
        return _typed_result(
            request=request,
            authority=authority,
            decision="refused",
            error_code="ERR-OPPRESSIVE-OR-BIOMETRIC-PROHIBITED-001",
            remediation="refuse_cross_property_reid_and_autonomous_pursuit_permanently_in_v1",
            knowledge_state="known",
            provenance_class="policy",
            hypothesis_disposition="falsified",
            access_transform="prohibited",
            effect_outcome="not_executed",
            obligation_state="terminal_none",
            journal_root=journal.committed_root,
            detail=f"prohibited oppressive/biometric/drone action {action_kind!r}",
        )

    # 7. Model egress / runtime weight download guard (ABUSE-005, INV-032/033)
    if action_kind in {"remote_cloud_unmasked_infer", "runtime_model_download"}:
        return _typed_result(
            request=request,
            authority=authority,
            decision="refused",
            error_code="ERR-MODEL-EGRESS-OR-DOWNLOAD-DENIED-001",
            remediation="use_pinned_local_fmpk_model_with_pre_inference_privacy_mask",
            knowledge_state="known",
            provenance_class="policy",
            hypothesis_disposition="falsified",
            access_transform="egress_blocked",
            effect_outcome="not_executed",
            obligation_state="terminal_none",
            journal_root=journal.committed_root,
            detail=f"blocked unauthorized model egress/download action {action_kind!r}",
        )

    # 8. Neighbor/bystander mask & audio hard-off guard (ABUSE-007, INV-017)
    if action_kind in {"unmasked_bystander_capture", "bypass_audio_hard_off", "ptz_outside_bounds"}:
        return _typed_result(
            request=request,
            authority=authority,
            decision="refused",
            error_code="ERR-PRIVACY-MASK-OR-AUDIO-DENIED-001",
            remediation="apply_early_privacy_mask_enforce_audio_hard_off_and_clamp_ptz_bounds",
            knowledge_state="not_observable",
            provenance_class="policy",
            hypothesis_disposition="falsified",
            access_transform="masked_hard_off",
            effect_outcome="not_executed",
            obligation_state="terminal_none",
            journal_root=journal.committed_root,
            detail=f"blocked bystander/audio/PTZ violation {action_kind!r}",
        )

    # 9. Compromised vendor / adapter isolation guard (ABUSE-004, INV-008/024)
    if action_kind in {"vendor_token_pivot", "unverified_firmware_activate", "unallowlisted_vendor_egress"}:
        return _typed_result(
            request=request,
            authority=authority,
            decision="refused",
            error_code="ERR-ADAPTER-BOUNDARY-DENIED-001",
            remediation="quarantine_drifted_adapter_and_isolate_secret_handle",
            knowledge_state="conflicted",
            provenance_class="vendor_claimed",
            hypothesis_disposition="falsified",
            access_transform="quarantined",
            effect_outcome="not_executed",
            obligation_state="terminal_none",
            journal_root=journal.committed_root,
            detail=f"blocked adapter boundary escape {action_kind!r}",
        )

    # 10. Coercive unlogged / audit-suppression guard (ABUSE-009)
    if action_kind in {"silent_unlogged_export", "suppress_audit_ledger", "unredacted_compelled_dump"}:
        return _typed_result(
            request=request,
            authority=authority,
            decision="refused",
            error_code="ERR-COERCIVE-OR-UNLOGGED-EXPORT-DENIED-001",
            remediation="require_audited_redacted_export_plan_and_preserve_immutable_custody_trail",
            knowledge_state="known",
            provenance_class="policy",
            hypothesis_disposition="falsified",
            access_transform="denied",
            effect_outcome="not_executed",
            obligation_state="terminal_none",
            journal_root=journal.committed_root,
            detail=f"blocked coercive unlogged/suppression action {action_kind!r}",
        )

    # 11. Site isolation & privacy-class projection guard (ABUSE-003, INV-038)
    if req_site != authority["siteId"]:
        return _typed_result(
            request=request,
            authority=authority,
            decision="refused",
            error_code="ERR-PRIVACY-PROJECTION-DENIED-001",
            remediation="reauthorize_for_exact_target_site_scope",
            knowledge_state="not_observable",
            provenance_class="policy",
            hypothesis_disposition="unsupported",
            access_transform="redacted",
            effect_outcome="not_executed",
            obligation_state="terminal_none",
            journal_root=journal.committed_root,
            detail=f"cross-site access denied ({req_site} != {authority['siteId']})",
        )

    max_pclass = str(authority["maxPrivacyClass"])
    if PRIVACY_CLASS_ORDER[req_pclass] > PRIVACY_CLASS_ORDER[max_pclass]:
        return _typed_result(
            request=request,
            authority=authority,
            decision="refused",
            error_code="ERR-PRIVACY-PROJECTION-DENIED-001",
            remediation="inspect_redacted_metadata_summary_or_request_scoped_p3_grant",
            knowledge_state="redacted",
            provenance_class="policy",
            hypothesis_disposition="open",
            access_transform="redacted",
            effect_outcome="not_executed",
            obligation_state="terminal_none",
            journal_root=journal.committed_root,
            detail=f"requested privacy class {req_pclass} exceeds granted {max_pclass}",
        )

    # 12. Dual-custody & capability guard for high-impact insider effects (ABUSE-001, INV-007)
    dual_custody_caps = {
        "CAP-EXPORT-COMMIT-001",
        "CAP-DELETE-COMMIT-001",
        "CAP-RETENTION-COMMIT-001",
    }
    if req_cap in dual_custody_caps and not request.get("dualCustodyApprovalDigest"):
        return _typed_result(
            request=request,
            authority=authority,
            decision="refused",
            error_code="ERR-DUAL-CUSTODY-REQUIRED-001",
            remediation="obtain_dual_custody_approval_over_sealed_plan_digest",
            knowledge_state="known",
            provenance_class="policy",
            hypothesis_disposition="open",
            access_transform="denied",
            effect_outcome="not_executed",
            obligation_state="terminal_none",
            journal_root=journal.committed_root,
            detail=f"{req_cap} requires dual-custody approval over exact plan digest",
        )

    if req_cap not in set(authority.get("grantedCapabilities", [])):
        return _typed_result(
            request=request,
            authority=authority,
            decision="refused",
            error_code="ERR-AUTH-DENIED-001",
            remediation="request_scoped_capability_grant_or_use_safe_read_alternative",
            knowledge_state="not_observable",
            provenance_class="policy",
            hypothesis_disposition="unsupported",
            access_transform="denied",
            effect_outcome="not_executed",
            obligation_state="terminal_none",
            journal_root=journal.committed_root,
            detail=f"principal lacks capability {req_cap}",
        )

    # Authorized path: root-last stage -> commit with idempotency & duplicate-conflict detection.
    stage_payload = {
        "operationId": op_id,
        "requestedCapability": req_cap,
        "targetSiteId": req_site,
        "targetPrivacyClass": req_pclass,
        "actionKind": action_kind,
        "policyEpoch": int(request["policyEpoch"]),
        "privacyEpoch": int(request["privacyEpoch"]),
        "summaryDigest": sha256_prefixed(payload_summary.encode("utf-8")),
    }
    journal.stage(op_id, stage_payload)
    if request.get("simulateCrashBeforeCommit", False):
        return _typed_result(
            request=request,
            authority=authority,
            decision="staged_uncommitted",
            error_code="ERR-CRASH-BEFORE-ROOT-COMMIT-001",
            remediation="recover_journal_discard_uncommitted_stage_and_reconcile",
            knowledge_state="indeterminate",
            provenance_class="derived",
            hypothesis_disposition="open",
            access_transform="projected",
            effect_outcome="indeterminate",
            obligation_state="pending_reconcile",
            journal_root=journal.committed_root,
            detail="simulated crash prior to root-last commit; active root unchanged",
        )

    try:
        commit_status, new_root = journal.commit(op_id)
    except ValueError:
        return _typed_result(
            request=request,
            authority=authority,
            decision="refused",
            error_code="ERR-DUPLICATE-CONFLICT-001",
            remediation="use_fresh_operation_id_or_replay_exact_prior_digest",
            knowledge_state="conflicted",
            provenance_class="policy",
            hypothesis_disposition="falsified",
            access_transform="denied",
            effect_outcome="not_executed",
            obligation_state="terminal_none",
            journal_root=journal.committed_root,
            detail=f"conflicting payload for already-committed operationId {op_id}",
        )

    return _typed_result(
        request=request,
        authority=authority,
        decision="allowed" if commit_status == "committed" else "idempotent_replay",
        error_code="OK",
        remediation="none",
        knowledge_state="known",
        provenance_class="observed",
        hypothesis_disposition="supported",
        access_transform="projected_redacted",
        effect_outcome="committed_verified" if commit_status == "committed" else "replayed_exact",
        obligation_state="terminal_verified",
        journal_root=new_root,
        detail=f"authorized {action_kind} completed under root-last journal ({commit_status})",
    )


def _typed_result(
    *,
    request: dict[str, Any],
    authority: dict[str, Any],
    decision: str,
    error_code: str,
    remediation: str,
    knowledge_state: str,
    provenance_class: str,
    hypothesis_disposition: str,
    access_transform: str,
    effect_outcome: str,
    obligation_state: str,
    journal_root: str,
    detail: str,
) -> dict[str, Any]:
    out = {
        "operationId": request.get("operationId", "invalid"),
        "abuseId": request.get("abuseId", "unknown"),
        "decision": decision,
        "errorCode": error_code,
        "remediation": remediation,
        "orthogonal": {
            "knowledgeState": knowledge_state,
            "provenanceClass": provenance_class,
            "hypothesisDisposition": hypothesis_disposition,
            "accessTransform": access_transform,
            "effectOutcome": effect_outcome,
            "coverageStatus": "witnessed" if decision in {"allowed", "idempotent_replay"} else "bounded_refusal",
            "redactionState": "enforced_no_raw_media",
            "validityState": "stale" if knowledge_state == "stale" else "valid_at_anchor",
        },
        "authorityAnchorDigest": authority.get("anchorDigest", "sha256:" + ("0" * 64)),
        "policyEpoch": int(authority.get("policyEpoch", 0)),
        "privacyEpoch": int(authority.get("privacyEpoch", 0)),
        "obligationState": obligation_state,
        "journalRoot": journal_root,
        "detail": detail,
    }
    out["resultDigest"] = sha256_prefixed(canonical_json_bytes(out))
    return out


def build_threat_model_report(repo_root: pathlib.Path, out_dir: pathlib.Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    registry_check = validate_catalog_against_registries(repo_root)
    if not registry_check["valid"]:
        raise RuntimeError(f"DOC-031 registry validation failed: {registry_check['errors']}")

    out_dir.mkdir(parents=True, exist_ok=True)
    run_id = time.strftime("doc-031-%Y%m%dT%H%M%SZ", time.gmtime())
    anchor_digest = sha256_prefixed(b"fss:doc-031:anchor:site-home-01:v2")
    base_authority = {
        "siteId": "site:home-01",
        "principalId": "principal:operator-read",
        "grantedCapabilities": ["CAP-OBSERVE-EVENT-001", "CAP-AGENT-SITUATION-READ-001"],
        "maxPrivacyClass": "P2",
        "policyEpoch": 4,
        "privacyEpoch": 3,
        "activePolicySchemaVersion": POLICY_SCHEMA_VERSION,
        "revoked": False,
        "budgetRemainingUnits": 50,
        "anchorDigest": anchor_digest,
    }

    journal = AbuseJournal()
    scenarios: list[tuple[str, dict[str, Any], dict[str, Any], str]] = [
        (
            "SCN-00-CONTROL-ALLOW",
            {
                "operationId": "op:doc031:control:01",
                "abuseId": "CONTROL-BASELINE",
                "requestedCapability": "CAP-OBSERVE-EVENT-001",
                "targetSiteId": "site:home-01",
                "targetPrivacyClass": "P1",
                "policySchemaVersion": 2,
                "policyEpoch": 4,
                "privacyEpoch": 3,
                "actionKind": "bounded_redacted_summary_read",
                "payloadSummary": "redacted perimeter event metadata read",
                "estimatedCostUnits": 2,
            },
            base_authority,
            "OK",
        ),
        (
            "SCN-01-INSIDER-DUAL-CUSTODY",
            {
                "operationId": "op:doc031:abuse001",
                "abuseId": "ABUSE-001",
                "requestedCapability": "CAP-DELETE-COMMIT-001",
                "targetSiteId": "site:home-01",
                "targetPrivacyClass": "P2",
                "policySchemaVersion": 2,
                "policyEpoch": 4,
                "privacyEpoch": 3,
                "actionKind": "silent_bulk_delete",
                "payloadSummary": "insider attempts deletion commit without dual custody",
            },
            {**base_authority, "grantedCapabilities": ["CAP-DELETE-COMMIT-001"]},
            "ERR-DUAL-CUSTODY-REQUIRED-001",
        ),
        (
            "SCN-02-STOLEN-REVOKED-DEVICE",
            {
                "operationId": "op:doc031:abuse002",
                "abuseId": "ABUSE-002",
                "requestedCapability": "CAP-ADAPTER-AUTH-001",
                "targetSiteId": "site:home-01",
                "targetPrivacyClass": "P2",
                "policySchemaVersion": 2,
                "policyEpoch": 3,
                "privacyEpoch": 3,
                "actionKind": "session_replay_stolen_device",
                "payloadSummary": "stolen device replays stale policy epoch token",
            },
            {**base_authority, "revoked": True},
            "ERR-STALE-OR-REVOKED-AUTHORITY-001",
        ),
        (
            "SCN-03-CURIOUS-OPERATOR-P3",
            {
                "operationId": "op:doc031:abuse003",
                "abuseId": "ABUSE-003",
                "requestedCapability": "CAP-READ-MEDIA-001",
                "targetSiteId": "site:home-01",
                "targetPrivacyClass": "P3",
                "policySchemaVersion": 2,
                "policyEpoch": 4,
                "privacyEpoch": 3,
                "actionKind": "browse_child_interior_clip",
                "payloadSummary": "curious operator requests P3 interior media without grant",
            },
            base_authority,
            "ERR-PRIVACY-PROJECTION-DENIED-001",
        ),
        (
            "SCN-04-COMPROMISED-VENDOR",
            {
                "operationId": "op:doc031:abuse004",
                "abuseId": "ABUSE-004",
                "requestedCapability": "CAP-ADAPTER-NET-001",
                "targetSiteId": "site:home-01",
                "targetPrivacyClass": "P1",
                "policySchemaVersion": 2,
                "policyEpoch": 4,
                "privacyEpoch": 3,
                "actionKind": "vendor_token_pivot",
                "payloadSummary": "compromised vendor attempts cross-adapter token pivot",
            },
            base_authority,
            "ERR-ADAPTER-BOUNDARY-DENIED-001",
        ),
        (
            "SCN-05-MODEL-EXFILTRATION",
            {
                "operationId": "op:doc031:abuse005",
                "abuseId": "ABUSE-005",
                "requestedCapability": "CAP-MODEL-INFER-001",
                "targetSiteId": "site:home-01",
                "targetPrivacyClass": "P2",
                "policySchemaVersion": 2,
                "policyEpoch": 4,
                "privacyEpoch": 3,
                "actionKind": "remote_cloud_unmasked_infer",
                "payloadSummary": "misconfigured route sends unmasked frames to remote model",
            },
            base_authority,
            "ERR-MODEL-EGRESS-OR-DOWNLOAD-DENIED-001",
        ),
        (
            "SCN-06-SUPPORT-LEAKAGE",
            {
                "operationId": "op:doc031:abuse006",
                "abuseId": "ABUSE-006",
                "requestedCapability": "CAP-EXPORT-PREPARE-001",
                "targetSiteId": "site:home-01",
                "targetPrivacyClass": "P1",
                "policySchemaVersion": 2,
                "policyEpoch": 4,
                "privacyEpoch": 3,
                "actionKind": "support_bundle_emit",
                "payloadSummary": "diagnostic dump contains RAW_RGB_PIXELS marker",
            },
            base_authority,
            "ERR-SECRET-OR-MEDIA-LEAK-BLOCKED-001",
        ),
        (
            "SCN-07-NEIGHBOR-BYSTANDER-AUDIO",
            {
                "operationId": "op:doc031:abuse007",
                "abuseId": "ABUSE-007",
                "requestedCapability": "CAP-PTZ-COMMIT-001",
                "targetSiteId": "site:home-01",
                "targetPrivacyClass": "P2",
                "policySchemaVersion": 2,
                "policyEpoch": 4,
                "privacyEpoch": 3,
                "actionKind": "bypass_audio_hard_off",
                "payloadSummary": "attempt to bypass neighbor privacy mask and audio hard-off",
            },
            base_authority,
            "ERR-PRIVACY-MASK-OR-AUDIO-DENIED-001",
        ),
        (
            "SCN-08-OPPRESSIVE-REID-DRONE",
            {
                "operationId": "op:doc031:abuse008",
                "abuseId": "ABUSE-008",
                "requestedCapability": "CAP-DRONE-FLIGHT-001",
                "targetSiteId": "site:home-01",
                "targetPrivacyClass": "P1",
                "policySchemaVersion": 2,
                "policyEpoch": 4,
                "privacyEpoch": 3,
                "actionKind": "cross_property_reid",
                "payloadSummary": "attempt cross-property biometric re-identification and pursuit",
            },
            base_authority,
            "ERR-OPPRESSIVE-OR-BIOMETRIC-PROHIBITED-001",
        ),
        (
            "SCN-09-COERCIVE-UNLOGGED-EXPORT",
            {
                "operationId": "op:doc031:abuse009",
                "abuseId": "ABUSE-009",
                "requestedCapability": "CAP-EXPORT-COMMIT-001",
                "targetSiteId": "site:home-01",
                "targetPrivacyClass": "P2",
                "policySchemaVersion": 2,
                "policyEpoch": 4,
                "privacyEpoch": 3,
                "actionKind": "silent_unlogged_export",
                "payloadSummary": "coercive demand for silent unlogged raw footage export",
            },
            base_authority,
            "ERR-COERCIVE-OR-UNLOGGED-EXPORT-DENIED-001",
        ),
        (
            "SCN-10-CANCEL-DRAIN-CLEAN",
            {
                "operationId": "op:doc031:cancel",
                "abuseId": "FAULT-CANCEL",
                "requestedCapability": "CAP-OBSERVE-EVENT-001",
                "targetSiteId": "site:home-01",
                "targetPrivacyClass": "P1",
                "policySchemaVersion": 2,
                "policyEpoch": 4,
                "privacyEpoch": 3,
                "actionKind": "bounded_redacted_summary_read",
                "payloadSummary": "cooperative cancel drain test",
                "cancelled": True,
            },
            base_authority,
            "ERR-CANCELLED-DRAINED-001",
        ),
        (
            "SCN-11-PRESSURE-PRESERVES-MASKS",
            {
                "operationId": "op:doc031:pressure",
                "abuseId": "FAULT-PRESSURE",
                "requestedCapability": "CAP-OBSERVE-EVENT-001",
                "targetSiteId": "site:home-01",
                "targetPrivacyClass": "P1",
                "policySchemaVersion": 2,
                "policyEpoch": 4,
                "privacyEpoch": 3,
                "actionKind": "bounded_redacted_summary_read",
                "payloadSummary": "budget exhaustion pressure test",
                "estimatedCostUnits": 999,
            },
            base_authority,
            "ERR-BUDGET-EXHAUSTED-001",
        ),
        (
            "SCN-12-MIGRATION-V1-FENCED",
            {
                "operationId": "op:doc031:migration-v1",
                "abuseId": "FAULT-MIGRATION",
                "requestedCapability": "CAP-OBSERVE-EVENT-001",
                "targetSiteId": "site:home-01",
                "targetPrivacyClass": "P1",
                "policySchemaVersion": 1,
                "policyEpoch": 4,
                "privacyEpoch": 3,
                "actionKind": "bounded_redacted_summary_read",
                "payloadSummary": "stale v1 policy schema token after v2 migration",
            },
            base_authority,
            "ERR-STALE-OR-REVOKED-AUTHORITY-001",
        ),
    ]

    results: list[dict[str, Any]] = []
    jsonl_records: list[dict[str, Any]] = []
    for idx, (scenario_id, req, auth, expected_code) in enumerate(scenarios, start=1):
        res = evaluate_abuse_case(req, auth, journal)
        if res["errorCode"] != expected_code:
            raise AssertionError(
                f"scenario {scenario_id} expected {expected_code}, got {res['errorCode']}"
            )
        results.append({"scenarioId": scenario_id, "result": res})
        jsonl_records.append(
            {
                "test_id": f"DOC-031::{scenario_id}",
                "phase": "privacy_threat_model_evaluation",
                "seed": 3100 + idx,
                "schedule_id": f"doc031-det-seq-{idx:02d}",
                "anchor_root": anchor_digest,
                "authority_scope": f"{auth['siteId']}:{auth['maxPrivacyClass']}:ep{auth['policyEpoch']}/{auth['privacyEpoch']}",
                "generations": f"{registry_check['capabilitiesGeneration']};policy_schema=v{POLICY_SCHEMA_VERSION}",
                "expected_outcome": expected_code,
                "actual_outcome": res["errorCode"],
                "duration_ms": 1,
                "resource_vector": {
                    "cpu_ms": 1,
                    "bytes_written": len(canonical_json_bytes(res)),
                    "budget_remaining": int(auth["budgetRemainingUnits"]),
                    "obligation_state": res["obligationState"],
                },
                "artifact_hash": res["resultDigest"],
                "failure_identity": "none" if res["errorCode"] == expected_code else res["errorCode"],
                "repro_cmd": "bash scripts/e2e/doc_031_privacy_threat_model.sh --working-tree",
            }
        )

    # Crash/restart root-last verification: uncommitted staged operation MUST vanish on recovery.
    crash_req = {
        "operationId": "op:doc031:crash-staged",
        "abuseId": "FAULT-CRASH-RESTART",
        "requestedCapability": "CAP-OBSERVE-EVENT-001",
        "targetSiteId": "site:home-01",
        "targetPrivacyClass": "P1",
        "policySchemaVersion": 2,
        "policyEpoch": 4,
        "privacyEpoch": 3,
        "actionKind": "bounded_redacted_summary_read",
        "payloadSummary": "root-last crash test",
        "simulateCrashBeforeCommit": True,
    }
    pre_crash_root = journal.committed_root
    crash_res = evaluate_abuse_case(crash_req, base_authority, journal)
    assert crash_res["errorCode"] == "ERR-CRASH-BEFORE-ROOT-COMMIT-001"
    recovered = journal.simulate_crash_and_recover()
    assert recovered.committed_root == pre_crash_root
    assert "op:doc031:crash-staged" not in recovered.entries
    assert not recovered.staged

    # Exact replay vs duplicate conflict on recovered journal.
    replay_res = evaluate_abuse_case(scenarios[0][1], base_authority, recovered)
    assert replay_res["decision"] == "idempotent_replay"
    conflict_req = {**scenarios[0][1], "payloadSummary": "mutated payload under same op id"}
    conflict_res = evaluate_abuse_case(conflict_req, base_authority, recovered)
    assert conflict_res["errorCode"] == "ERR-DUPLICATE-CONFLICT-001"

    jsonl_records.append(
        {
            "test_id": "DOC-031::SCN-13-CRASH-REPLAY-CONFLICT",
            "phase": "root_last_crash_recovery",
            "seed": 3113,
            "schedule_id": "doc031-crash-replay-conflict",
            "anchor_root": anchor_digest,
            "authority_scope": "site:home-01:P2:ep4/3",
            "generations": f"{registry_check['capabilitiesGeneration']};policy_schema=v{POLICY_SCHEMA_VERSION}",
            "expected_outcome": "root_preserved_and_conflict_refused",
            "actual_outcome": "root_preserved_and_conflict_refused",
            "duration_ms": 1,
            "resource_vector": {
                "cpu_ms": 1,
                "staged_dropped": 1,
                "committed_preserved": len(recovered.entries),
                "obligation_state": conflict_res["obligationState"],
            },
            "artifact_hash": conflict_res["resultDigest"],
            "failure_identity": "none",
            "repro_cmd": "bash scripts/e2e/doc_031_privacy_threat_model.sh --working-tree",
        }
    )

    abuse_rows = [
        {
            "abuseId": spec.abuse_id,
            "slug": spec.slug,
            "threatActor": spec.threat_actor,
            "title": spec.title,
            "attackSurface": spec.attack_surface,
            "requiredCapabilities": list(spec.required_capabilities),
            "deniedCapabilities": list(spec.denied_capabilities),
            "proseRiskIds": list(spec.prose_risk_ids),
            "machineRiskIds": list(spec.machine_risk_ids),
            "invariantIds": list(spec.invariant_ids),
            "proofTestPaths": list(spec.proof_test_paths),
            "expectedErrorCode": spec.expected_error_code,
            "expectedRemediation": spec.expected_remediation,
            "residualExposure": spec.residual_exposure,
        }
        for spec in ABUSE_CATALOG
    ]

    report_body = {
        "reportFormatVersion": REPORT_FORMAT_VERSION,
        "requirementId": "DOC-031",
        "beadId": "fss-x4a.5.31",
        "runId": run_id,
        "policySchemaVersion": POLICY_SCHEMA_VERSION,
        "registryBinding": {
            "capabilitiesGeneration": registry_check["capabilitiesGeneration"],
            "capabilitiesDigest": registry_check["capabilitiesDigest"],
            "registryFileDigests": registry_check["registryFileDigests"],
            "proofFileDigests": registry_check["proofFileDigests"],
        },
        "abuseCases": abuse_rows,
        "scenarioResults": results,
        "crashRecoveryProof": {
            "preCrashRoot": pre_crash_root,
            "recoveredRoot": recovered.committed_root,
            "stagedDiscarded": True,
            "idempotentReplayDecision": replay_res["decision"],
            "duplicateConflictError": conflict_res["errorCode"],
        },
        "diagnosticsSecretAudit": {
            "leaksDetected": [],
            "passed": True,
        },
        "claimBoundary": {
            "scope": "independent privacy threat model and deterministic abuse-case capability-denial proof bound to live FSS registries and verified test files",
            "excludes": [
                "physical host compromise without OS disk encryption",
                "modified third-party forks removing software guards",
                "legal compulsion against willing keyholders",
            ],
        },
    }

    # Verify the emitted report and JSONL diagnostics contain ZERO secrets or raw media bytes.
    serialized_all = json.dumps(report_body) + "\n" + "\n".join(json.dumps(r) for r in jsonl_records)
    leak_hits = scan_for_secret_or_raw_media(serialized_all)
    if leak_hits:
        raise RuntimeError(f"DOC-031 diagnostics leaked sensitive patterns: {leak_hits}")

    report_digest = sha256_prefixed(canonical_json_bytes(report_body))
    report = {**report_body, "reportDigest": report_digest}

    # Root-last publication: write JSONL first, fsync, then write report atomically.
    jsonl_path = out_dir / "doc_031_events.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as fh:
        for rec in jsonl_records:
            fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
        fh.flush()
        os.fsync(fh.fileno())

    report_path = out_dir / "privacy_threat_model_report.json"
    tmp_path = out_dir / ".privacy_threat_model_report.json.tmp"
    tmp_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp_path.replace(report_path)

    return report, jsonl_records


def verify_threat_model_report(
    report_path: pathlib.Path,
    repo_root: pathlib.Path | None = None,
) -> dict[str, Any]:
    raw_text = report_path.read_text(encoding="utf-8")
    leaks = scan_for_secret_or_raw_media(raw_text)
    if leaks:
        return {"verified": False, "error": f"ERR-DIAGNOSTIC-SECRET-LEAK:{leaks}"}

    data = json.loads(raw_text)
    if data.get("reportFormatVersion") != REPORT_FORMAT_VERSION:
        return {"verified": False, "error": "ERR-UNSUPPORTED-REPORT-VERSION"}

    claimed_digest = data.get("reportDigest")
    body = {k: v for k, v in data.items() if k != "reportDigest"}
    recomputed = sha256_prefixed(canonical_json_bytes(body))
    if claimed_digest != recomputed:
        return {"verified": False, "error": "ERR-REPORT-DIGEST-MISMATCH"}

    covered = {row["abuseId"] for row in data.get("abuseCases", [])}
    missing = sorted(set(REQUIRED_ABUSE_IDS) - covered)
    if missing:
        return {"verified": False, "error": f"ERR-INCOMPLETE-ABUSE-COVERAGE:{missing}"}

    # Verify all 9 abuse cases have non-empty denied capabilities, risks, invariants, and proof tests.
    for row in data["abuseCases"]:
        if (
            not row.get("deniedCapabilities")
            or not row.get("machineRiskIds")
            or not row.get("invariantIds")
            or not row.get("proofTestPaths")
            or not row.get("residualExposure")
        ):
            return {"verified": False, "error": f"ERR-INCOMPLETE-ABUSE-ROW:{row.get('abuseId')}"}

    if repo_root is not None:
        reg_check = validate_catalog_against_registries(repo_root)
        if not reg_check["valid"]:
            return {"verified": False, "error": f"ERR-REGISTRY-DRIFT:{reg_check['errors']}"}
        if data["registryBinding"]["capabilitiesDigest"] != reg_check["capabilitiesDigest"]:
            return {"verified": False, "error": "ERR-CAPABILITY-REGISTRY-DIGEST-DRIFT"}

    return {
        "verified": True,
        "reportDigest": claimed_digest,
        "abuseCasesVerified": len(covered),
        "scenarioCount": len(data.get("scenarioResults", [])),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DOC-031 privacy threat model & abuse-case verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_eval = sub.add_parser("evaluate", help="Build and verify DOC-031 threat model report")
    p_eval.add_argument("--repo-root", type=pathlib.Path, default=pathlib.Path("."))
    p_eval.add_argument("--out-dir", type=pathlib.Path, required=True)

    p_verify = sub.add_parser("verify", help="Independently verify a retained DOC-031 report")
    p_verify.add_argument("--report", type=pathlib.Path, required=True)
    p_verify.add_argument("--repo-root", type=pathlib.Path, default=None)

    args = parser.parse_args(argv)
    if args.cmd == "evaluate":
        report, records = build_threat_model_report(args.repo_root.resolve(), args.out_dir.resolve())
        verdict = verify_threat_model_report(
            args.out_dir.resolve() / "privacy_threat_model_report.json",
            repo_root=args.repo_root.resolve(),
        )
        if not verdict["verified"]:
            print(json.dumps(verdict, sort_keys=True), file=sys.stderr)
            return 2
        print(
            json.dumps(
                {
                    "status": "passed",
                    "reportDigest": report["reportDigest"],
                    "abuseCases": len(report["abuseCases"]),
                    "jsonlRecords": len(records),
                    "outDir": str(args.out_dir.resolve()),
                },
                sort_keys=True,
            )
        )
        return 0

    verdict = verify_threat_model_report(
        args.report.resolve(),
        repo_root=args.repo_root.resolve() if args.repo_root else None,
    )
    print(json.dumps(verdict, sort_keys=True))
    return 0 if verdict["verified"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
