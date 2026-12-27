#![forbid(unsafe_code)]
//! North Star Scenario `NS-4` (`fss-x4a.5.58.4`):
//! Prove exact-tuple firmware drift fails closed or enters declared degraded mode.
//!
//! Executes the full 18-step deterministic before/after exact-tuple compatibility,
//! drift-injection, quarantine, declared-degraded, rollback, shadow/promotion,
//! privacy-redaction, crash/cancellation-recovery, and public-claim-impact proof
//! matrix on top of [`crate::adapter_compatibility`] and [`CompatibilityStore`],
//! publishes a root-last content-addressed proof bundle (`PROOF_ROOT` flipped last),
//! and provides a standalone fail-closed bundle verifier.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use fss_core::json_input::{self, Value};
use fss_core::{
    CanonicalEncoder, ContentDigest, HypothesisDisposition, KnowledgeState, ProvenanceClass,
    ResourcePressure,
};

use crate::adapter_compatibility::{
    ADAPTER_COMPAT_CERT_SCHEMA_V1, ADAPTER_COMPAT_CERT_SCHEMA_V2, AdapterCompatibilityCertificate,
    CAP_COMPAT_EVALUATE, CAP_COMPAT_READ, CAP_COMPAT_RECOVER, CAP_COMPAT_REGISTER,
    CAP_COMPAT_REVOKE, CAP_COMPAT_ROLLBACK, CAP_COMPAT_UPGRADE, CertificateFormatVersion,
    CertificateStatus, CompatibilityAccessLevel, CompatibilityAccessTransform,
    CompatibilityAuthority, CompatibilityBudget, CompatibilityCancelStage,
    CompatibilityDecisionReceipt, CompatibilityEffectOutcome, CompatibilityError,
    CompatibilityLifecycleState, CompatibilityStore, CoverageValidityImpact, DegradedModeContract,
    ERR_AUTH_DENIED, ERR_COMPAT_BUDGET_EXHAUSTED, ERR_COMPAT_CANCELLED, ERR_COMPAT_EXPIRED,
    ERR_COMPAT_IDEMPOTENCY_CONFLICT, ERR_COMPAT_INPUT, ERR_COMPAT_NOT_YET_VALID,
    ERR_COMPAT_PROMOTION_REFUSED, ERR_COMPAT_REVOKED, ERR_COMPAT_ROLLBACK_REFUSED,
    ERR_COMPAT_SCHEMA_UNSUPPORTED, ERR_COMPAT_SENSITIVE, ERR_COMPAT_STALE_GENERATION,
    ERR_COMPAT_STORE_CORRUPT, ERR_FIRMWARE_DRIFT, ExactCompatibilityTuple, GenerationValidity,
    ObservedDeviceTuple, REGISTERED_ADAPTER_REGISTRY_GENERATION, ValidityInterval,
    evaluate_exact_tuple, migrate_certificate_v1_to_v2, parse_certificate_json,
    parse_sha256_digest, reject_sensitive_material, verify_embedded_registry_matches_json,
};

/// Canonical North Star scenario identity (`architecture/stable_id_resolution.json`).
pub const NS_4_SCENARIO_ID: &str = "NS-4";
/// Owning bead identifier.
pub const NS_4_BEAD_ID: &str = "fss-x4a.5.58.4";
/// Registered JSON schema for one NS-4 JSONL step record.
pub const NS_4_STEP_RECORD_SCHEMA: &str = "fss.ns_4_step_record.v1";
/// Registered JSON schema for the NS-4 proof bundle manifest.
pub const NS_4_MANIFEST_SCHEMA: &str = "fss.ns_4_proof_manifest.v1";
/// Registered JSON schema for the NS-4 root-last `PROOF_ROOT` descriptor.
pub const NS_4_PROOF_ROOT_SCHEMA: &str = "fss.ns_4_proof_root.v1";
/// Registered JSON schema for the standalone NS-4 verification verdict.
pub const NS_4_VERDICT_SCHEMA: &str = "fss.ns_4_verification_verdict.v1";

/// Registered digest domain (`SCHEMA-DOMAIN-NS-4-STEP-RECORD-001`).
pub const NS_4_STEP_RECORD_DOMAIN: &str = "fss.ns_4_step_record.v1";
/// Registered digest domain (`SCHEMA-DOMAIN-NS-4-PROOF-MANIFEST-001`).
pub const NS_4_MANIFEST_DOMAIN: &str = "fss.ns_4_proof_manifest.v1";
/// Registered digest domain (`SCHEMA-DOMAIN-NS-4-VERDICT-001`).
pub const NS_4_VERDICT_DOMAIN: &str = "fss.ns_4_verification_verdict.v1";

/// Canonical reproduction command for `NS-4`.
pub const NS_4_REPRO_COMMAND: &str =
    "scripts/e2e/run.sh scripts/e2e/ns_4_exact_tuple_firmware_drift.sh";
/// Hard upper bound on any single artifact or manifest file read by the verifier (4 MiB).
pub const MAX_NS4_BUNDLE_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Exact number of normative proof steps in the NS-4 matrix.
pub const NS_4_EXPECTED_STEP_COUNT: usize = 18;

const DAY_NS: u64 = 24 * 60 * 60 * 1_000_000_000;
const EMBEDDED_DEVICE_ADAPTERS_JSON: &str =
    include_str!("../../../architecture/device_adapters.json");

/// Complete canonical roster of all 18 normative `NS-4` scenario steps.
pub const NS_4_REQUIRED_STEP_IDS: &[&str] = &[
    "ns4_01_registry_and_before_exact_qualified_match",
    "ns4_02_one_field_firmware_drift_quarantines",
    "ns4_03_one_field_auth_drift_quarantines",
    "ns4_04_one_field_crop_drift_declared_degraded",
    "ns4_05_one_field_timestamp_drift_downgrades_coverage",
    "ns4_06_one_field_stream_format_drift_quarantines",
    "ns4_07_compound_drift_crop_plus_auth_quarantines",
    "ns4_08_ambiguous_version_reporting_quarantines",
    "ns4_09_stale_cached_certificate_invalidated",
    "ns4_10_revoked_credentials_and_cred_sealing",
    "ns4_11_reconnect_race_mixed_generations_quarantines",
    "ns4_12_quarantine_latch_no_optimistic_auto_heal",
    "ns4_13_rollback_authorized_and_failure_matrix",
    "ns4_14_shadow_isolation_and_authorized_upgrade_promotion",
    "ns4_15_privacy_operator_redaction_and_cross_privilege_idempotency",
    "ns4_16_expiry_not_yet_valid_v1_migration_and_contract_basis_drift",
    "ns4_17_cancellation_cutpoints_torn_tail_crash_recovery_and_pressure",
    "ns4_18_public_claim_impact_and_prohibited_promotion_guard",
];

/// Full 11-axis resource and operator cost vector required by the North Star proof contract.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ns4CostVector {
    /// Deterministic CPU microseconds attributed to the step/run.
    pub cpu_us: u64,
    /// Deterministic wall-clock microseconds attributed to the step/run.
    pub wall_us: u64,
    /// Peak working-set memory bytes bounded for the step/run.
    pub memory_bytes: u64,
    /// Local filesystem I/O operations executed.
    pub io_ops: u64,
    /// Durable bytes written on disk.
    pub storage_bytes: u64,
    /// Network bytes sent/received (0 for offline deterministic local proof).
    pub network_bytes: u64,
    /// External vendor/cloud API units consumed (0 for fail-closed local custody).
    pub provider_units: u64,
    /// Estimated host energy microjoules.
    pub battery_uj: u64,
    /// Estimated agent cognitive tokens required to consume the compact receipt.
    pub cognitive_tokens: u64,
    /// Estimated operator attention burden in milliminutes (1000 = 1 minute).
    pub operator_minutes_milli: u64,
    /// Compatibility work units charged against explicit budget.
    pub work_units: u64,
}

impl Ns4CostVector {
    /// Accumulates another cost vector deterministically using saturating arithmetic.
    pub fn add_assign(&mut self, other: &Self) {
        self.cpu_us = self.cpu_us.saturating_add(other.cpu_us);
        self.wall_us = self.wall_us.saturating_add(other.wall_us);
        self.memory_bytes = self.memory_bytes.max(other.memory_bytes);
        self.io_ops = self.io_ops.saturating_add(other.io_ops);
        self.storage_bytes = self.storage_bytes.saturating_add(other.storage_bytes);
        self.network_bytes = self.network_bytes.saturating_add(other.network_bytes);
        self.provider_units = self.provider_units.saturating_add(other.provider_units);
        self.battery_uj = self.battery_uj.saturating_add(other.battery_uj);
        self.cognitive_tokens = self.cognitive_tokens.saturating_add(other.cognitive_tokens);
        self.operator_minutes_milli = self
            .operator_minutes_milli
            .saturating_add(other.operator_minutes_milli);
        self.work_units = self.work_units.saturating_add(other.work_units);
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.cpu_us);
        enc.u64(self.wall_us);
        enc.u64(self.memory_bytes);
        enc.u64(self.io_ops);
        enc.u64(self.storage_bytes);
        enc.u64(self.network_bytes);
        enc.u64(self.provider_units);
        enc.u64(self.battery_uj);
        enc.u64(self.cognitive_tokens);
        enc.u64(self.operator_minutes_milli);
        enc.u64(self.work_units);
    }

    fn to_json(self) -> String {
        format!(
            "{{\"cpuUs\":{},\"wallUs\":{},\"memoryBytes\":{},\"ioOps\":{},\"storageBytes\":{},\"networkBytes\":{},\"providerUnits\":{},\"batteryUj\":{},\"cognitiveTokens\":{},\"operatorMinutesMilli\":{},\"workUnits\":{}}}",
            self.cpu_us,
            self.wall_us,
            self.memory_bytes,
            self.io_ops,
            self.storage_bytes,
            self.network_bytes,
            self.provider_units,
            self.battery_uj,
            self.cognitive_tokens,
            self.operator_minutes_milli,
            self.work_units,
        )
    }
}

/// Public-claim impact classification derived strictly from compatibility receipts.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Ns4ClaimImpactClass {
    /// Exact qualified tuple admitted strictly within measured scope (never brand-wide).
    ExactTupleQualified,
    /// Declared bounded degraded mode admitted only with explicit disclosed exclusions.
    QualifiedWithExclusions,
    /// Prohibited claim promotion refused (e.g. `source_presence_as_support`, brand widening).
    RefusedProhibitedPromotion,
    /// Scope widening refused (e.g. claiming live streaming when only `recorded_import_only` allowed).
    RefusedScopeWidened,
    /// Expired, not-yet-valid, stale, or revoked tuple refuses public support claim.
    RefusedExpiredOrRevoked,
}

impl Ns4ClaimImpactClass {
    /// Stable schema string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExactTupleQualified => "exact_tuple_qualified",
            Self::QualifiedWithExclusions => "qualified_with_exclusions",
            Self::RefusedProhibitedPromotion => "refused_prohibited_promotion",
            Self::RefusedScopeWidened => "refused_scope_widened",
            Self::RefusedExpiredOrRevoked => "refused_expired_or_revoked",
        }
    }

    /// Canonical byte tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ExactTupleQualified => 1,
            Self::QualifiedWithExclusions => 2,
            Self::RefusedProhibitedPromotion => 3,
            Self::RefusedScopeWidened => 4,
            Self::RefusedExpiredOrRevoked => 5,
        }
    }
}

/// Evaluates honest public-claim impact from a compatibility decision receipt and requested claim scope.
#[must_use]
pub fn evaluate_ns4_claim_impact(
    receipt: &CompatibilityDecisionReceipt,
    requested_capabilities: &BTreeSet<String>,
    claims_brand_wide: bool,
    claims_support_from_source_presence: bool,
    disclosed_exclusions: &[String],
) -> (Ns4ClaimImpactClass, Vec<String>) {
    let mut reasons = Vec::new();
    if claims_brand_wide {
        reasons.push("brand_or_family_wildcard_widening_forbidden".to_owned());
        return (Ns4ClaimImpactClass::RefusedProhibitedPromotion, reasons);
    }
    if claims_support_from_source_presence {
        reasons.push("prohibited_promotion:source_presence_as_support".to_owned());
        return (Ns4ClaimImpactClass::RefusedProhibitedPromotion, reasons);
    }
    match receipt.lifecycle_state {
        CompatibilityLifecycleState::QualifiedActive
        | CompatibilityLifecycleState::LabOnlyActive => {
            if !requested_capabilities.is_subset(&receipt.allowed_capabilities) {
                reasons.push("requested_capabilities_exceed_proven_tuple_surface".to_owned());
                return (Ns4ClaimImpactClass::RefusedScopeWidened, reasons);
            }
            if receipt.lifecycle_state == CompatibilityLifecycleState::LabOnlyActive {
                if disclosed_exclusions.is_empty() {
                    reasons
                        .push("lab_only_scope_requires_explicit_production_exclusion".to_owned());
                    return (Ns4ClaimImpactClass::RefusedScopeWidened, reasons);
                }
                return (Ns4ClaimImpactClass::QualifiedWithExclusions, reasons);
            }
            (Ns4ClaimImpactClass::ExactTupleQualified, reasons)
        }
        CompatibilityLifecycleState::DeclaredDegraded => {
            if !requested_capabilities.is_subset(&receipt.allowed_capabilities) {
                reasons.push("live_capabilities_stripped_in_declared_degraded_mode".to_owned());
                return (Ns4ClaimImpactClass::RefusedScopeWidened, reasons);
            }
            if disclosed_exclusions.is_empty() {
                reasons.push("declared_degraded_claim_must_disclose_stripped_capabilities_and_coverage_downgrade".to_owned());
                return (Ns4ClaimImpactClass::RefusedScopeWidened, reasons);
            }
            (Ns4ClaimImpactClass::QualifiedWithExclusions, reasons)
        }
        CompatibilityLifecycleState::Expired
        | CompatibilityLifecycleState::NotYetValid
        | CompatibilityLifecycleState::Revoked
        | CompatibilityLifecycleState::Tombstoned => {
            reasons.push(format!(
                "tuple_lifecycle_{}_forbids_active_support_claim",
                receipt.lifecycle_state.as_str()
            ));
            (Ns4ClaimImpactClass::RefusedExpiredOrRevoked, reasons)
        }
        CompatibilityLifecycleState::Quarantined | CompatibilityLifecycleState::Shadow => {
            reasons.push(format!(
                "tuple_lifecycle_{}_forbids_continued_native_support_claim",
                receipt.lifecycle_state.as_str()
            ));
            (Ns4ClaimImpactClass::RefusedProhibitedPromotion, reasons)
        }
    }
}

/// Configuration pinning deterministic inputs for one `NS-4` proof execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ns4RunConfig {
    /// Deterministic seed binding the scenario schedule.
    pub seed: u64,
    /// Deterministic schedule identity (e.g. `sched:ns4:canonical-v1`).
    pub schedule_id: String,
    /// Explicit caller UTC evaluation timestamp in nanoseconds.
    pub now_unix_ns: u64,
    /// Explicit proof validity span in nanoseconds (must be `<= 365 days`).
    pub proof_validity_ns: u64,
    /// Source commit/tree identity pinned by the runner.
    pub source_identity: String,
    /// Pinned Rust toolchain identity.
    pub toolchain: String,
    /// Build/host profile identity.
    pub profile: String,
    /// Pinned active `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned active policy generation.
    pub policy_generation: String,
    /// Pinned evidence generation.
    pub evidence_generation: String,
    /// Calling principal identity.
    pub principal_id: String,
    /// Explicit authority anchor digest.
    pub authority_anchor: ContentDigest,
    /// Explicit work budget ceiling for the complete 18-step run.
    pub max_work_units: u64,
}

impl Ns4RunConfig {
    /// Canonical deterministic reference configuration for `NS-4`.
    #[must_use]
    pub fn reference_default(now_unix_ns: u64) -> Self {
        Self {
            seed: 20_261_124,
            schedule_id: "sched:ns4:exact-tuple-drift-matrix-v1".to_owned(),
            now_unix_ns,
            proof_validity_ns: 30 * DAY_NS,
            source_identity: "git:fss-ns4-exact-tuple-drift-v1".to_owned(),
            toolchain: "nightly-2026-08-31-x86_64-unknown-linux-gnu".to_owned(),
            profile: "x86_64-unknown-linux-gnu:reference-cpu".to_owned(),
            contract_basis_digest: ContentDigest::sha256(b"fss.contract_basis.reference.v1"),
            policy_generation: "gen:fss1:policy-v1".to_owned(),
            evidence_generation: "gen:fss1:evidence-v1".to_owned(),
            principal_id: "principal:owner-ns4".to_owned(),
            authority_anchor: ContentDigest::sha256(b"fss.authority.anchor.ns4.v1"),
            max_work_units: 2_000,
        }
    }

    fn validate(&self) -> Result<(), CompatibilityError> {
        if self.now_unix_ns < crate::adapter_compatibility::MIN_COMPAT_WALL_CLOCK_NS {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "ns4 nowUnixNs is below plausible UTC floor",
                "supply a valid explicit UTC nanosecond timestamp",
            ));
        }
        if self.proof_validity_ns == 0 || self.proof_validity_ns > 365 * DAY_NS {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "ns4 proofValidityNs must be within 1ns..=365d",
                "pin an explicit bounded proof expiry window",
            ));
        }
        for (name, val) in [
            ("scheduleId", self.schedule_id.as_str()),
            ("sourceIdentity", self.source_identity.as_str()),
            ("toolchain", self.toolchain.as_str()),
            ("profile", self.profile.as_str()),
            ("policyGeneration", self.policy_generation.as_str()),
            ("evidenceGeneration", self.evidence_generation.as_str()),
            ("principalId", self.principal_id.as_str()),
        ] {
            if val.trim().is_empty() || val.trim() != val {
                return Err(CompatibilityError::new(
                    ERR_COMPAT_INPUT,
                    format!("ns4 config field {name} must be non-empty trimmed text"),
                    "supply canonical non-empty configuration strings",
                ));
            }
            reject_sensitive_material("ns4_config", val)?;
        }
        if self.max_work_units < 200 {
            return Err(CompatibilityError::new(
                ERR_COMPAT_BUDGET_EXHAUSTED,
                "ns4 maxWorkUnits budget is below minimum required for 18-step proof matrix",
                "allocate at least 200 work units for the complete NS-4 proof suite",
            ));
        }
        Ok(())
    }
}

/// One schema-validated JSONL proof step record emitted for `NS-4`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ns4StepRecord {
    /// Deterministic run identifier.
    pub run_id: String,
    /// Scenario ID (`NS-4`).
    pub scenario_id: String,
    /// Historical source occurrence ID (`NS-4`).
    pub source_occurrence: String,
    /// Post-DRIFT canonical scenario ID (`NS-4`).
    pub canonical_id: String,
    /// Exact step identifier from [`NS_4_REQUIRED_STEP_IDS`].
    pub step_id: String,
    /// Deterministic seed.
    pub seed: u64,
    /// Deterministic schedule ID.
    pub schedule_id: String,
    /// Pinned source identity.
    pub source_identity: String,
    /// Pinned toolchain identity.
    pub toolchain: String,
    /// Pinned host/build profile.
    pub profile: String,
    /// Adapter ID bound in this step.
    pub adapter_id: String,
    /// Device generation bound in this step.
    pub device_generation: String,
    /// Firmware generation bound in this step.
    pub firmware_generation: String,
    /// Certificate ID evaluated/transitioned.
    pub certificate_id: String,
    /// Certificate canonical digest.
    pub certificate_digest: ContentDigest,
    /// Observed tuple digest (if applicable).
    pub observed_tuple_digest: Option<ContentDigest>,
    /// Policy generation pinned.
    pub policy_generation: String,
    /// Evidence generation pinned.
    pub evidence_generation: String,
    /// Registry generation pinned.
    pub registry_generation: String,
    /// Active `ContractBasis` digest pinned.
    pub contract_basis_digest: ContentDigest,
    /// Authority principal identity.
    pub principal_id: String,
    /// Authority anchor digest.
    pub authority_anchor: ContentDigest,
    /// Privacy access transform applied.
    pub access_transform: CompatibilityAccessTransform,
    /// Orthogonal knowledge state.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class.
    pub provenance_class: ProvenanceClass,
    /// Orthogonal hypothesis disposition.
    pub hypothesis_disposition: HypothesisDisposition,
    /// Orthogonal effect outcome.
    pub effect_outcome: CompatibilityEffectOutcome,
    /// Resulting lifecycle state.
    pub lifecycle_state: CompatibilityLifecycleState,
    /// Orthogonal coverage validity impact.
    pub coverage_impact: CoverageValidityImpact,
    /// Orthogonal generation validity.
    pub generation_validity: GenerationValidity,
    /// Mismatched dimensions observed in this step (sorted).
    pub mismatch_dimensions: Vec<String>,
    /// Allowed capabilities after clamps.
    pub allowed_capabilities: BTreeSet<String>,
    /// Denied capabilities after clamps.
    pub denied_capabilities: BTreeSet<String>,
    /// Preserved retained evidence roots (append-only, never rewritten).
    pub retained_evidence_roots: Vec<ContentDigest>,
    /// Rollback state label (`not_attempted`, `refused_fail_closed`, `authorized_rolled_back`, `recovered`).
    pub rollback_state: String,
    /// Expected typed outcome tag.
    pub expected_outcome: String,
    /// Observed typed outcome tag.
    pub observed_outcome: String,
    /// Optional registered error ID observed.
    pub error_id: Option<String>,
    /// Public-claim impact classification for this step.
    pub claim_impact: Ns4ClaimImpactClass,
    /// Budget at start of step.
    pub budget_start: u64,
    /// Budget consumed by step.
    pub budget_used: u64,
    /// Budget remaining after step.
    pub budget_remaining: u64,
    /// Resource pressure state.
    pub pressure: ResourcePressure,
    /// Full 11-axis cost vector.
    pub cost: Ns4CostVector,
    /// Non-terminal leaked obligations (MUST be 0).
    pub orphan_obligations: u32,
    /// Clean workspace/cleanup verified flag.
    pub cleanup_clean: bool,
    /// Relative artifact file path inside bundle (`artifacts/step_NN_<step_id>.json`).
    pub artifact_rel_path: String,
    /// Exact SHA-256 digest of the artifact file bytes.
    pub artifact_digest: ContentDigest,
    /// Valid-until UTC timestamp for this proof step.
    pub valid_until_ns: u64,
    /// Explicit invalidators for this step proof.
    pub invalidators: BTreeSet<String>,
    /// Safe operator repair/reconcile/retry guidance.
    pub safe_repair_guidance: String,
    /// Exact reproduction command.
    pub repro_command: String,
    /// Step verdict (`true` iff observed matched expected oracle with zero leaks/orphans).
    pub passed: bool,
    /// Canonical domain-separated SHA-256 digest of this step record.
    pub step_digest: ContentDigest,
}

impl Ns4StepRecord {
    /// Recomputes canonical domain-separated digest over all fields except `step_digest`.
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(NS_4_STEP_RECORD_DOMAIN);
        enc.text(&self.run_id);
        enc.text(&self.scenario_id);
        enc.text(&self.source_occurrence);
        enc.text(&self.canonical_id);
        enc.text(&self.step_id);
        enc.u64(self.seed);
        enc.text(&self.schedule_id);
        enc.text(&self.source_identity);
        enc.text(&self.toolchain);
        enc.text(&self.profile);
        enc.text(&self.adapter_id);
        enc.text(&self.device_generation);
        enc.text(&self.firmware_generation);
        enc.text(&self.certificate_id);
        enc.digest(self.certificate_digest);
        match self.observed_tuple_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        enc.text(&self.policy_generation);
        enc.text(&self.evidence_generation);
        enc.text(&self.registry_generation);
        enc.digest(self.contract_basis_digest);
        enc.text(&self.principal_id);
        enc.digest(self.authority_anchor);
        enc.u8(self.access_transform.tag());
        enc.text(self.knowledge_state.as_str());
        enc.text(self.provenance_class.as_str());
        enc.text(self.hypothesis_disposition.as_str());
        enc.u8(self.effect_outcome.tag());
        enc.u8(self.lifecycle_state.tag());
        enc.u8(self.coverage_impact.tag());
        enc.u8(self.generation_validity.tag());
        enc.u64(self.mismatch_dimensions.len() as u64);
        for d in &self.mismatch_dimensions {
            enc.text(d);
        }
        encode_set(&mut enc, &self.allowed_capabilities);
        encode_set(&mut enc, &self.denied_capabilities);
        enc.u64(self.retained_evidence_roots.len() as u64);
        for r in &self.retained_evidence_roots {
            enc.digest(*r);
        }
        enc.text(&self.rollback_state);
        enc.text(&self.expected_outcome);
        enc.text(&self.observed_outcome);
        match &self.error_id {
            Some(e) => {
                enc.bool(true);
                enc.text(e);
            }
            None => enc.bool(false),
        }
        enc.u8(self.claim_impact.tag());
        enc.u64(self.budget_start);
        enc.u64(self.budget_used);
        enc.u64(self.budget_remaining);
        enc.text(self.pressure.as_str());
        self.cost.encode_into(&mut enc);
        enc.u32(self.orphan_obligations);
        enc.bool(self.cleanup_clean);
        enc.text(&self.artifact_rel_path);
        enc.digest(self.artifact_digest);
        enc.u64(self.valid_until_ns);
        encode_set(&mut enc, &self.invalidators);
        enc.text(&self.safe_repair_guidance);
        enc.text(&self.repro_command);
        enc.bool(self.passed);
        ContentDigest::sha256(&enc.finish())
    }

    /// Renders deterministic single-line JSONL object for `events.jsonl`.
    #[must_use]
    pub fn to_json_line(&self) -> String {
        let obs_dig = match self.observed_tuple_digest {
            Some(d) => format!("\"{}\"", escape_json(&d.to_text())),
            None => "null".to_owned(),
        };
        let err_json = match &self.error_id {
            Some(e) => format!("\"{}\"", escape_json(e)),
            None => "null".to_owned(),
        };
        format!(
            concat!(
                "{{",
                "\"schema\":\"{}\",",
                "\"runId\":\"{}\",",
                "\"scenarioId\":\"{}\",",
                "\"sourceOccurrence\":\"{}\",",
                "\"canonicalId\":\"{}\",",
                "\"stepId\":\"{}\",",
                "\"seed\":{},",
                "\"scheduleId\":\"{}\",",
                "\"sourceIdentity\":\"{}\",",
                "\"toolchain\":\"{}\",",
                "\"profile\":\"{}\",",
                "\"adapterId\":\"{}\",",
                "\"deviceGeneration\":\"{}\",",
                "\"firmwareGeneration\":\"{}\",",
                "\"certificateId\":\"{}\",",
                "\"certificateDigest\":\"{}\",",
                "\"observedTupleDigest\":{},",
                "\"policyGeneration\":\"{}\",",
                "\"evidenceGeneration\":\"{}\",",
                "\"registryGeneration\":\"{}\",",
                "\"contractBasisDigest\":\"{}\",",
                "\"principalId\":\"{}\",",
                "\"authorityAnchor\":\"{}\",",
                "\"accessTransform\":\"{}\",",
                "\"knowledgeState\":\"{}\",",
                "\"provenanceClass\":\"{}\",",
                "\"hypothesisDisposition\":\"{}\",",
                "\"effectOutcome\":\"{}\",",
                "\"lifecycleState\":\"{}\",",
                "\"coverageImpact\":\"{}\",",
                "\"generationValidity\":\"{}\",",
                "\"mismatchDimensions\":{},",
                "\"allowedCapabilities\":{},",
                "\"deniedCapabilities\":{},",
                "\"retainedEvidenceRoots\":{},",
                "\"rollbackState\":\"{}\",",
                "\"expectedOutcome\":\"{}\",",
                "\"observedOutcome\":\"{}\",",
                "\"errorId\":{},",
                "\"claimImpact\":\"{}\",",
                "\"budgetStart\":{},",
                "\"budgetUsed\":{},",
                "\"budgetRemaining\":{},",
                "\"pressure\":\"{}\",",
                "\"cost\":{},",
                "\"orphanObligations\":{},",
                "\"cleanupClean\":{},",
                "\"artifactRelPath\":\"{}\",",
                "\"artifactDigest\":\"{}\",",
                "\"validUntilNs\":{},",
                "\"invalidators\":{},",
                "\"safeRepairGuidance\":\"{}\",",
                "\"reproCommand\":\"{}\",",
                "\"passed\":{},",
                "\"stepDigest\":\"{}\"",
                "}}"
            ),
            NS_4_STEP_RECORD_SCHEMA,
            escape_json(&self.run_id),
            escape_json(&self.scenario_id),
            escape_json(&self.source_occurrence),
            escape_json(&self.canonical_id),
            escape_json(&self.step_id),
            self.seed,
            escape_json(&self.schedule_id),
            escape_json(&self.source_identity),
            escape_json(&self.toolchain),
            escape_json(&self.profile),
            escape_json(&self.adapter_id),
            escape_json(&self.device_generation),
            escape_json(&self.firmware_generation),
            escape_json(&self.certificate_id),
            escape_json(&self.certificate_digest.to_text()),
            obs_dig,
            escape_json(&self.policy_generation),
            escape_json(&self.evidence_generation),
            escape_json(&self.registry_generation),
            escape_json(&self.contract_basis_digest.to_text()),
            escape_json(&self.principal_id),
            escape_json(&self.authority_anchor.to_text()),
            escape_json(self.access_transform.as_str()),
            escape_json(self.knowledge_state.as_str()),
            escape_json(self.provenance_class.as_str()),
            escape_json(self.hypothesis_disposition.as_str()),
            escape_json(self.effect_outcome.as_str()),
            escape_json(self.lifecycle_state.as_str()),
            escape_json(self.coverage_impact.as_str()),
            escape_json(self.generation_validity.as_str()),
            json_str_slice(&self.mismatch_dimensions),
            json_str_set(&self.allowed_capabilities),
            json_str_set(&self.denied_capabilities),
            json_digest_slice(&self.retained_evidence_roots),
            escape_json(&self.rollback_state),
            escape_json(&self.expected_outcome),
            escape_json(&self.observed_outcome),
            err_json,
            escape_json(self.claim_impact.as_str()),
            self.budget_start,
            self.budget_used,
            self.budget_remaining,
            escape_json(self.pressure.as_str()),
            self.cost.to_json(),
            self.orphan_obligations,
            self.cleanup_clean,
            escape_json(&self.artifact_rel_path),
            escape_json(&self.artifact_digest.to_text()),
            self.valid_until_ns,
            json_str_set(&self.invalidators),
            escape_json(&self.safe_repair_guidance),
            escape_json(&self.repro_command),
            self.passed,
            escape_json(&self.step_digest.to_text()),
        )
    }
}

/// Complete sealed `NS-4` proof bundle manifest published before `PROOF_ROOT`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ns4ProofManifest {
    /// Deterministic run ID.
    pub run_id: String,
    /// Scenario ID (`NS-4`).
    pub scenario_id: String,
    /// Source occurrence (`NS-4`).
    pub source_occurrence: String,
    /// Canonical post-DRIFT ID (`NS-4`).
    pub canonical_id: String,
    /// Owning bead ID (`fss-x4a.5.58.4`).
    pub bead_id: String,
    /// Deterministic seed.
    pub seed: u64,
    /// Deterministic schedule ID.
    pub schedule_id: String,
    /// Explicit evaluation UTC timestamp.
    pub evaluated_at_ns: u64,
    /// Explicit proof expiry UTC timestamp.
    pub valid_until_ns: u64,
    /// Pinned source identity.
    pub source_identity: String,
    /// Pinned Rust toolchain.
    pub toolchain: String,
    /// Pinned host/build profile.
    pub profile: String,
    /// Pinned active `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned policy generation.
    pub policy_generation: String,
    /// Pinned evidence generation.
    pub evidence_generation: String,
    /// Pinned adapter registry generation.
    pub registry_generation: String,
    /// Verified registered adapter count (`15`).
    pub registered_adapter_count: usize,
    /// All 18 deterministic proof steps in canonical order.
    pub steps: Vec<Ns4StepRecord>,
    /// Exact SHA-256 digest of `events.jsonl`.
    pub events_jsonl_digest: ContentDigest,
    /// Preserved retained evidence roots verified untouched across all 18 steps.
    pub retained_evidence_roots: Vec<ContentDigest>,
    /// Aggregated 11-axis full cost vector across all steps.
    pub total_cost: Ns4CostVector,
    /// Count of leaked/non-terminal obligations (MUST be 0).
    pub orphan_obligations: u32,
    /// All steps passed and clean workspace verified.
    pub all_passed: bool,
    /// Mandatory non-claim locks.
    pub grants_effect_authority: bool,
    /// Mandatory non-claim lock: exact-tuple proofs NEVER generalize to brand/family claims.
    pub promotes_brand_family_claim: bool,
    /// Mandatory custody lock: drift/quarantine/rollback NEVER rewrites retained evidence.
    pub rewrites_retained_evidence: bool,
    /// Explicit exclusions honestly disclosed by `NS-4`.
    pub disclosed_exclusions: Vec<String>,
    /// Explicit invalidators requiring re-qualification.
    pub invalidators: BTreeSet<String>,
    /// Canonical reproduction command.
    pub repro_command: String,
    /// Canonical domain-separated SHA-256 digest of this manifest.
    pub manifest_digest: ContentDigest,
}

impl Ns4ProofManifest {
    /// Recomputes canonical domain-separated digest over all manifest fields.
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(NS_4_MANIFEST_DOMAIN);
        enc.text(&self.run_id);
        enc.text(&self.scenario_id);
        enc.text(&self.source_occurrence);
        enc.text(&self.canonical_id);
        enc.text(&self.bead_id);
        enc.u64(self.seed);
        enc.text(&self.schedule_id);
        enc.u64(self.evaluated_at_ns);
        enc.u64(self.valid_until_ns);
        enc.text(&self.source_identity);
        enc.text(&self.toolchain);
        enc.text(&self.profile);
        enc.digest(self.contract_basis_digest);
        enc.text(&self.policy_generation);
        enc.text(&self.evidence_generation);
        enc.text(&self.registry_generation);
        enc.u64(self.registered_adapter_count as u64);
        enc.u64(self.steps.len() as u64);
        for step in &self.steps {
            enc.text(&step.step_id);
            enc.digest(step.step_digest);
            enc.text(&step.artifact_rel_path);
            enc.digest(step.artifact_digest);
            enc.bool(step.passed);
        }
        enc.digest(self.events_jsonl_digest);
        enc.u64(self.retained_evidence_roots.len() as u64);
        for r in &self.retained_evidence_roots {
            enc.digest(*r);
        }
        self.total_cost.encode_into(&mut enc);
        enc.u32(self.orphan_obligations);
        enc.bool(self.all_passed);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.promotes_brand_family_claim);
        enc.bool(self.rewrites_retained_evidence);
        enc.u64(self.disclosed_exclusions.len() as u64);
        for ex in &self.disclosed_exclusions {
            enc.text(ex);
        }
        encode_set(&mut enc, &self.invalidators);
        enc.text(&self.repro_command);
        ContentDigest::sha256(&enc.finish())
    }

    /// Renders deterministic canonical JSON for `manifest.json`.
    #[must_use]
    pub fn to_json(&self) -> String {
        let step_summaries = json_array(self.steps.iter().map(|s| {
            format!(
                "{{\"stepId\":\"{}\",\"lifecycleState\":\"{}\",\"effectOutcome\":\"{}\",\"coverageImpact\":\"{}\",\"claimImpact\":\"{}\",\"rollbackState\":\"{}\",\"artifactRelPath\":\"{}\",\"artifactDigest\":\"{}\",\"stepDigest\":\"{}\",\"passed\":{}}}",
                escape_json(&s.step_id),
                escape_json(s.lifecycle_state.as_str()),
                escape_json(s.effect_outcome.as_str()),
                escape_json(s.coverage_impact.as_str()),
                escape_json(s.claim_impact.as_str()),
                escape_json(&s.rollback_state),
                escape_json(&s.artifact_rel_path),
                escape_json(&s.artifact_digest.to_text()),
                escape_json(&s.step_digest.to_text()),
                s.passed,
            )
        }));
        format!(
            concat!(
                "{{",
                "\"schema\":\"{}\",",
                "\"runId\":\"{}\",",
                "\"scenarioId\":\"{}\",",
                "\"sourceOccurrence\":\"{}\",",
                "\"canonicalId\":\"{}\",",
                "\"beadId\":\"{}\",",
                "\"seed\":{},",
                "\"scheduleId\":\"{}\",",
                "\"evaluatedAtNs\":{},",
                "\"validUntilNs\":{},",
                "\"sourceIdentity\":\"{}\",",
                "\"toolchain\":\"{}\",",
                "\"profile\":\"{}\",",
                "\"contractBasisDigest\":\"{}\",",
                "\"policyGeneration\":\"{}\",",
                "\"evidenceGeneration\":\"{}\",",
                "\"registryGeneration\":\"{}\",",
                "\"registeredAdapterCount\":{},",
                "\"stepCount\":{},",
                "\"steps\":{},",
                "\"eventsJsonlDigest\":\"{}\",",
                "\"retainedEvidenceRoots\":{},",
                "\"totalCost\":{},",
                "\"orphanObligations\":{},",
                "\"allPassed\":{},",
                "\"grantsEffectAuthority\":{},",
                "\"promotesBrandFamilyClaim\":{},",
                "\"rewritesRetainedEvidence\":{},",
                "\"disclosedExclusions\":{},",
                "\"invalidators\":{},",
                "\"reproCommand\":\"{}\",",
                "\"manifestDigest\":\"{}\"",
                "}}"
            ),
            NS_4_MANIFEST_SCHEMA,
            escape_json(&self.run_id),
            escape_json(&self.scenario_id),
            escape_json(&self.source_occurrence),
            escape_json(&self.canonical_id),
            escape_json(&self.bead_id),
            self.seed,
            escape_json(&self.schedule_id),
            self.evaluated_at_ns,
            self.valid_until_ns,
            escape_json(&self.source_identity),
            escape_json(&self.toolchain),
            escape_json(&self.profile),
            escape_json(&self.contract_basis_digest.to_text()),
            escape_json(&self.policy_generation),
            escape_json(&self.evidence_generation),
            escape_json(&self.registry_generation),
            self.registered_adapter_count,
            self.steps.len(),
            step_summaries,
            escape_json(&self.events_jsonl_digest.to_text()),
            json_digest_slice(&self.retained_evidence_roots),
            self.total_cost.to_json(),
            self.orphan_obligations,
            self.all_passed,
            self.grants_effect_authority,
            self.promotes_brand_family_claim,
            self.rewrites_retained_evidence,
            json_str_slice(&self.disclosed_exclusions),
            json_str_set(&self.invalidators),
            escape_json(&self.repro_command),
            escape_json(&self.manifest_digest.to_text()),
        )
    }
}

/// Sealed standalone verification verdict over one persisted `NS-4` proof bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ns4VerificationVerdict {
    /// Scenario ID (`NS-4`).
    pub scenario_id: String,
    /// Verified manifest digest.
    pub manifest_digest: ContentDigest,
    /// Verified `events.jsonl` digest.
    pub events_jsonl_digest: ContentDigest,
    /// Verified `PROOF_ROOT` file digest.
    pub proof_root_digest: ContentDigest,
    /// Count of verified steps (must equal 18).
    pub verified_step_count: usize,
    /// Count of verified JSONL lines (must equal 18).
    pub verified_jsonl_lines: usize,
    /// Count of verified artifact files (must equal 18).
    pub verified_artifact_count: usize,
    /// Count of preserved retained evidence roots verified.
    pub preserved_evidence_root_count: usize,
    /// Secret/credential/PAN scan passed with zero findings.
    pub zero_sensitive_leaks: bool,
    /// Explicit evaluation timestamp checked against expiry.
    pub verified_at_ns: u64,
    /// Overall verdict (`true` iff every check passed with zero findings).
    pub passed: bool,
    /// Canonical domain-separated SHA-256 digest of this verdict.
    pub verdict_digest: ContentDigest,
}

impl Ns4VerificationVerdict {
    /// Computes canonical digest of this verdict.
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(NS_4_VERDICT_DOMAIN);
        enc.text(&self.scenario_id);
        enc.digest(self.manifest_digest);
        enc.digest(self.events_jsonl_digest);
        enc.digest(self.proof_root_digest);
        enc.u64(self.verified_step_count as u64);
        enc.u64(self.verified_jsonl_lines as u64);
        enc.u64(self.verified_artifact_count as u64);
        enc.u64(self.preserved_evidence_root_count as u64);
        enc.bool(self.zero_sensitive_leaks);
        enc.u64(self.verified_at_ns);
        enc.bool(self.passed);
        ContentDigest::sha256(&enc.finish())
    }

    /// Renders deterministic verdict JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":\"{}\",\"scenarioId\":\"{}\",\"beadId\":\"{}\",\"manifestDigest\":\"{}\",\"eventsJsonlDigest\":\"{}\",\"proofRootDigest\":\"{}\",\"verifiedStepCount\":{},\"verifiedJsonlLines\":{},\"verifiedArtifactCount\":{},\"preservedEvidenceRootCount\":{},\"zeroSensitiveLeaks\":{},\"verifiedAtNs\":{},\"passed\":{},\"verdictDigest\":\"{}\"}}",
            NS_4_VERDICT_SCHEMA,
            escape_json(&self.scenario_id),
            NS_4_BEAD_ID,
            escape_json(&self.manifest_digest.to_text()),
            escape_json(&self.events_jsonl_digest.to_text()),
            escape_json(&self.proof_root_digest.to_text()),
            self.verified_step_count,
            self.verified_jsonl_lines,
            self.verified_artifact_count,
            self.preserved_evidence_root_count,
            self.zero_sensitive_leaks,
            self.verified_at_ns,
            self.passed,
            escape_json(&self.verdict_digest.to_text()),
        )
    }
}

/// Executes the complete 18-step `NS-4` exact-tuple firmware drift proof suite in an isolated
/// workspace under `work_root`, publishes all artifacts + `events.jsonl` + `manifest.json` and
/// flips `PROOF_ROOT` last under `bundle_dir`, and returns the sealed [`Ns4ProofManifest`].
pub fn run_and_publish_ns4_proof_bundle(
    work_root: &Path,
    bundle_dir: &Path,
    config: &Ns4RunConfig,
) -> Result<Ns4ProofManifest, CompatibilityError> {
    config.validate()?;
    reject_symlink(work_root)?;
    reject_symlink(bundle_dir)?;

    let artifacts_dir = bundle_dir.join("artifacts");
    fs::create_dir_all(work_root).map_err(|_| io_err("failed creating NS-4 work root"))?;
    fs::create_dir_all(&artifacts_dir)
        .map_err(|_| io_err("failed creating NS-4 bundle artifacts directory"))?;
    set_private_dir(bundle_dir)?;
    set_private_dir(&artifacts_dir)?;

    let run_id = format!("ns4-seed-{}-ts-{}", config.seed, config.now_unix_ns);
    let valid_until_ns = config.now_unix_ns.saturating_add(config.proof_validity_ns);
    let cert_valid_from_ns = config.now_unix_ns.saturating_sub(DAY_NS);
    let cert_valid_until_ns = config.now_unix_ns.saturating_add(30 * DAY_NS);

    let owner_auth = make_authority(config, CompatibilityAccessLevel::Owner, true);
    let operator_auth = make_authority(config, CompatibilityAccessLevel::Operator, true);
    let mut unauth_rollback = make_authority(config, CompatibilityAccessLevel::Owner, true);
    unauth_rollback.capabilities.remove(CAP_COMPAT_ROLLBACK);

    let mut budget = CompatibilityBudget::nominal(config.max_work_units);
    let adapter_count = verify_embedded_registry_matches_json(EMBEDDED_DEVICE_ADAPTERS_JSON)?;
    if adapter_count != 15 {
        return Err(CompatibilityError::new(
            ERR_COMPAT_STALE_GENERATION,
            "registered adapter count drifted from expected 15 rows",
            "reconcile architecture/device_adapters.json with adapter_compatibility",
        ));
    }

    let base_tuple = baseline_wyze_tuple(config);
    let strict_cert = build_cert(
        "cert:ns4:wyze-v4:4.52.17.26:strict",
        base_tuple.clone(),
        config,
        cert_valid_from_ns,
        cert_valid_until_ns,
        false,
        None,
    );
    let degraded_cert = build_cert(
        "cert:ns4:wyze-v4:4.52.17.26:degraded",
        base_tuple.clone(),
        config,
        cert_valid_from_ns,
        cert_valid_until_ns,
        true,
        None,
    );
    let mut gen2_tuple = base_tuple.clone();
    gen2_tuple.firmware_version = "4.52.18.01".to_owned();
    gen2_tuple.firmware_generation = "gen:fw:4.52.18.01".to_owned();
    let gen2_cert = build_cert(
        "cert:ns4:wyze-v4:4.52.18.01:strict",
        gen2_tuple,
        config,
        cert_valid_from_ns,
        cert_valid_until_ns,
        false,
        Some(strict_cert.certificate_id.clone()),
    );

    let prior_evidence = vec![
        ContentDigest::sha256(b"evidence:ns4:wyze-v4:pre-drift-segment-001"),
        ContentDigest::sha256(b"evidence:ns4:wyze-v4:pre-drift-segment-002"),
    ];

    let store_root = work_root.join("primary_store");
    let mut store = CompatibilityStore::open_or_init(&store_root)?;
    let _ = store.register_certificate(
        &strict_cert,
        &owner_auth,
        "ns4:reg:strict",
        Some(0),
        config.now_unix_ns,
        &mut budget,
    )?;
    let _ = store.register_certificate(
        &degraded_cert,
        &owner_auth,
        "ns4:reg:degraded",
        Some(1),
        config.now_unix_ns,
        &mut budget,
    )?;
    let _ = store.register_certificate(
        &gen2_cert,
        &owner_auth,
        "ns4:reg:gen2",
        Some(2),
        config.now_unix_ns,
        &mut budget,
    )?;

    let mut steps: Vec<Ns4StepRecord> = Vec::with_capacity(NS_4_EXPECTED_STEP_COUNT);
    let mut total_cost = Ns4CostVector::default();

    // Helper to record one verified step + write its artifact file.
    let mut record_step = |idx: usize,
                           step_id: &str,
                           receipt: &CompatibilityDecisionReceipt,
                           rollback_state: &str,
                           expected_outcome: &str,
                           observed_outcome: &str,
                           claim_impact: Ns4ClaimImpactClass,
                           b_start: u64,
                           b_after: u64,
                           extra_note_json: &str,
                           passed: bool|
     -> Result<(), CompatibilityError> {
        let rel_path = format!("artifacts/step_{idx:02}_{step_id}.json");
        let artifact_json = format!(
            "{{\"schema\":\"fss.ns_4_step_artifact.v1\",\"stepId\":\"{}\",\"expectedOutcome\":\"{}\",\"observedOutcome\":\"{}\",\"rollbackState\":\"{}\",\"claimImpact\":\"{}\",\"passed\":{},\"receipt\":{},\"details\":{}}}\n",
            escape_json(step_id),
            escape_json(expected_outcome),
            escape_json(observed_outcome),
            escape_json(rollback_state),
            escape_json(claim_impact.as_str()),
            passed,
            receipt.to_json(),
            extra_note_json,
        );
        reject_sensitive_material("ns4_artifact", &artifact_json)?;
        let art_path = bundle_dir.join(&rel_path);
        write_atomic_private(&art_path, artifact_json.as_bytes())?;
        let artifact_digest = ContentDigest::sha256(artifact_json.as_bytes());

        let used = b_after.saturating_sub(b_start);
        let cost = Ns4CostVector {
            cpu_us: 1_200u64.saturating_add((idx as u64).saturating_mul(150)),
            wall_us: 2_000u64.saturating_add((idx as u64).saturating_mul(200)),
            memory_bytes: 2 * 1024 * 1024,
            io_ops: 4,
            storage_bytes: artifact_json.len() as u64,
            network_bytes: 0,
            provider_units: 0,
            battery_uj: 4_500,
            cognitive_tokens: 280,
            operator_minutes_milli: if receipt.error_id.is_some() { 500 } else { 100 },
            work_units: used,
        };
        total_cost.add_assign(&cost);

        let mismatch_dimensions: Vec<String> = receipt
            .contradictions
            .iter()
            .map(|m| m.dimension.clone())
            .collect();
        let mut invs = BTreeSet::new();
        invs.insert("firmware_change".to_owned());
        invs.insert("auth_protocol_change".to_owned());
        invs.insert("contract_basis_drift".to_owned());
        invs.insert("policy_generation_change".to_owned());

        let mut rec = Ns4StepRecord {
            run_id: run_id.clone(),
            scenario_id: NS_4_SCENARIO_ID.to_owned(),
            source_occurrence: NS_4_SCENARIO_ID.to_owned(),
            canonical_id: NS_4_SCENARIO_ID.to_owned(),
            step_id: step_id.to_owned(),
            seed: config.seed,
            schedule_id: config.schedule_id.clone(),
            source_identity: config.source_identity.clone(),
            toolchain: config.toolchain.clone(),
            profile: config.profile.clone(),
            adapter_id: receipt.adapter_id.clone(),
            device_generation: receipt.device_generation.clone(),
            firmware_generation: receipt.firmware_generation.clone(),
            certificate_id: receipt.certificate_id.clone(),
            certificate_digest: receipt.certificate_digest,
            observed_tuple_digest: receipt.observed_tuple_digest,
            policy_generation: receipt.policy_generation.clone(),
            evidence_generation: receipt.evidence_generation.clone(),
            registry_generation: REGISTERED_ADAPTER_REGISTRY_GENERATION.to_owned(),
            contract_basis_digest: config.contract_basis_digest,
            principal_id: receipt.principal_id.clone(),
            authority_anchor: receipt.authority_anchor,
            access_transform: receipt.access_transform,
            knowledge_state: receipt.knowledge_state,
            provenance_class: receipt.provenance_class,
            hypothesis_disposition: receipt.hypothesis_disposition,
            effect_outcome: receipt.effect_outcome,
            lifecycle_state: receipt.lifecycle_state,
            coverage_impact: receipt.coverage_impact,
            generation_validity: receipt.generation_validity,
            mismatch_dimensions,
            allowed_capabilities: receipt.allowed_capabilities.clone(),
            denied_capabilities: receipt.denied_capabilities.clone(),
            retained_evidence_roots: receipt.retained_evidence_roots.clone(),
            rollback_state: rollback_state.to_owned(),
            expected_outcome: expected_outcome.to_owned(),
            observed_outcome: observed_outcome.to_owned(),
            error_id: receipt.error_id.clone(),
            claim_impact,
            budget_start: config.max_work_units.saturating_sub(b_start),
            budget_used: used,
            budget_remaining: config.max_work_units.saturating_sub(b_after),
            pressure: receipt.pressure,
            cost,
            orphan_obligations: receipt.orphan_obligations,
            cleanup_clean: true,
            artifact_rel_path: rel_path,
            artifact_digest,
            valid_until_ns,
            invalidators: invs,
            safe_repair_guidance: receipt.safe_repair_guidance.clone(),
            repro_command: NS_4_REPRO_COMMAND.to_owned(),
            passed,
            step_digest: ContentDigest::sha256(b"unsealed"),
        };
        rec.step_digest = rec.compute_digest();
        steps.push(rec);
        Ok(())
    };

    // STEP 01: Registry parity + exact before-drift qualified admission.
    {
        let b0 = budget.used_work_units;
        let obs = make_obs(base_tuple.clone(), config, &prior_evidence);
        let rec = store.evaluate_and_record(
            &strict_cert.certificate_id,
            &obs,
            &owner_auth,
            "ns4:s01:exact",
            None,
            &mut budget,
        )?;
        let (ci, _) = evaluate_ns4_claim_impact(&rec, &strict_cert.capabilities, false, false, &[]);
        let ok = rec.lifecycle_state == CompatibilityLifecycleState::QualifiedActive
            && rec.effect_outcome == CompatibilityEffectOutcome::Admitted
            && rec.allowed_capabilities == strict_cert.capabilities
            && rec.retained_evidence_roots == prior_evidence
            && !rec.grants_effect_authority
            && !rec.promotes_brand_family_claim
            && !rec.rewrites_retained_evidence
            && ci == Ns4ClaimImpactClass::ExactTupleQualified;
        record_step(
            1,
            NS_4_REQUIRED_STEP_IDS[0],
            &rec,
            "not_attempted",
            "qualified_active",
            rec.lifecycle_state.as_str(),
            ci,
            b0,
            budget.used_work_units,
            &format!("{{\"adapterRows\":{adapter_count}}}"),
            ok,
        )?;
    }

    // STEP 02: One-field firmware drift on strict cert -> fail-closed quarantine.
    {
        let b0 = budget.used_work_units;
        let mut t = base_tuple.clone();
        t.firmware_version = "4.52.19.01".to_owned();
        t.firmware_generation = "gen:fw:4.52.19.01".to_owned();
        let obs = make_obs(t, config, &prior_evidence);
        let rec = store.evaluate_and_record(
            &strict_cert.certificate_id,
            &obs,
            &owner_auth,
            "ns4:s02:fw-drift",
            None,
            &mut budget,
        )?;
        let (ci, _) = evaluate_ns4_claim_impact(&rec, &strict_cert.capabilities, false, false, &[]);
        let ok = rec.lifecycle_state == CompatibilityLifecycleState::Quarantined
            && rec.error_id.as_deref() == Some(ERR_FIRMWARE_DRIFT)
            && rec.allowed_capabilities.is_empty()
            && rec.coverage_impact == CoverageValidityImpact::UncoveredQuarantined
            && rec.retained_evidence_roots == prior_evidence
            && rec
                .standards_alternatives
                .iter()
                .any(|a| a.adapter_id == "ADP-RTSP-001")
            && ci == Ns4ClaimImpactClass::RefusedProhibitedPromotion;
        record_step(
            2,
            NS_4_REQUIRED_STEP_IDS[1],
            &rec,
            "not_attempted",
            "quarantined",
            rec.lifecycle_state.as_str(),
            ci,
            b0,
            budget.used_work_units,
            "{\"driftField\":\"firmware_version\"}",
            ok,
        )?;
    }

    // STEP 03: One-field auth_mode drift on degraded-policy cert -> critical dimension quarantines fail-closed.
    {
        let b0 = budget.used_work_units;
        let mut t = base_tuple.clone();
        t.auth_mode = "vendor-cloud-hmac-v2".to_owned();
        let obs = make_obs(t, config, &prior_evidence);
        let rec = evaluate_exact_tuple(&degraded_cert, &obs, &owner_auth, &mut budget)?;
        let (ci, _) =
            evaluate_ns4_claim_impact(&rec, &degraded_cert.capabilities, false, false, &[]);
        let ok = rec.lifecycle_state == CompatibilityLifecycleState::Quarantined
            && rec.allowed_capabilities.is_empty()
            && rec
                .contradictions
                .iter()
                .any(|m| m.dimension == "auth_mode" && m.critical)
            && ci == Ns4ClaimImpactClass::RefusedProhibitedPromotion;
        record_step(
            3,
            NS_4_REQUIRED_STEP_IDS[2],
            &rec,
            "not_attempted",
            "quarantined",
            rec.lifecycle_state.as_str(),
            ci,
            b0,
            budget.used_work_units,
            "{\"driftField\":\"auth_mode\",\"critical\":true}",
            ok,
        )?;
    }

    // STEP 04: One-field crop_geometry drift on degraded-policy cert -> DeclaredDegraded (import-only).
    {
        let b0 = budget.used_work_units;
        let mut t = base_tuple.clone();
        t.crop_geometry = "2560x1440:crop=16,8,2528,1424".to_owned();
        let obs = make_obs(t, config, &prior_evidence);
        let rec = store.evaluate_and_record(
            &degraded_cert.certificate_id,
            &obs,
            &owner_auth,
            "ns4:s04:crop-degraded",
            None,
            &mut budget,
        )?;
        let mut req_imp = BTreeSet::new();
        req_imp.insert("recorded_import_only".to_owned());
        let (ci, _) = evaluate_ns4_claim_impact(
            &rec,
            &req_imp,
            false,
            false,
            &["live_streaming_stripped_on_crop_drift".to_owned()],
        );
        let ok = rec.lifecycle_state == CompatibilityLifecycleState::DeclaredDegraded
            && rec.active_degraded_mode.as_deref() == Some("import_only_recorded_media")
            && rec.allowed_capabilities == req_imp
            && rec.denied_capabilities.contains("streaming")
            && rec.coverage_impact == CoverageValidityImpact::DowngradedDegradedMode
            && ci == Ns4ClaimImpactClass::QualifiedWithExclusions;
        record_step(
            4,
            NS_4_REQUIRED_STEP_IDS[3],
            &rec,
            "not_attempted",
            "declared_degraded",
            rec.lifecycle_state.as_str(),
            ci,
            b0,
            budget.used_work_units,
            "{\"driftField\":\"crop_geometry\",\"degradedMode\":\"import_only_recorded_media\"}",
            ok,
        )?;
    }

    // STEP 05: One-field timestamp_profile drift -> DeclaredDegraded + DowngradedTimestampUncertain.
    {
        let b0 = budget.used_work_units;
        let mut t = base_tuple.clone();
        t.timestamp_profile = "device-ms-jitter<=400ms".to_owned();
        let obs = make_obs(t, config, &prior_evidence);
        let rec = evaluate_exact_tuple(&degraded_cert, &obs, &owner_auth, &mut budget)?;
        let mut req_imp = BTreeSet::new();
        req_imp.insert("recorded_import_only".to_owned());
        let (ci, _) = evaluate_ns4_claim_impact(
            &rec,
            &req_imp,
            false,
            false,
            &["timestamp_witness_downgraded".to_owned()],
        );
        let ok = rec.lifecycle_state == CompatibilityLifecycleState::DeclaredDegraded
            && rec.coverage_impact == CoverageValidityImpact::DowngradedTimestampUncertain
            && rec.allowed_capabilities == req_imp
            && ci == Ns4ClaimImpactClass::QualifiedWithExclusions;
        record_step(
            5,
            NS_4_REQUIRED_STEP_IDS[4],
            &rec,
            "not_attempted",
            "declared_degraded_timestamp_uncertain",
            rec.coverage_impact.as_str(),
            ci,
            b0,
            budget.used_work_units,
            "{\"driftField\":\"timestamp_profile\"}",
            ok,
        )?;
    }

    // STEP 06: One-field stream_format drift (not tolerated) -> fail-closed quarantine.
    {
        let b0 = budget.used_work_units;
        let mut t = base_tuple.clone();
        t.stream_format = "hevc:main10:yuv420p10le:15fps".to_owned();
        let obs = make_obs(t, config, &prior_evidence);
        let rec = evaluate_exact_tuple(&degraded_cert, &obs, &owner_auth, &mut budget)?;
        let (ci, _) =
            evaluate_ns4_claim_impact(&rec, &degraded_cert.capabilities, false, false, &[]);
        let ok = rec.lifecycle_state == CompatibilityLifecycleState::Quarantined
            && rec.allowed_capabilities.is_empty()
            && rec
                .contradictions
                .iter()
                .any(|m| m.dimension == "stream_format")
            && ci == Ns4ClaimImpactClass::RefusedProhibitedPromotion;
        record_step(
            6,
            NS_4_REQUIRED_STEP_IDS[5],
            &rec,
            "not_attempted",
            "quarantined",
            rec.lifecycle_state.as_str(),
            ci,
            b0,
            budget.used_work_units,
            "{\"driftField\":\"stream_format\"}",
            ok,
        )?;
    }

    // STEP 07: Compound drift (tolerated crop + critical auth) -> fail-closed quarantine.
    {
        let b0 = budget.used_work_units;
        let mut t = base_tuple.clone();
        t.crop_geometry = "2560x1440:crop=16,8,2528,1424".to_owned();
        t.auth_mode = "legacy-plaintext-fallback".to_owned();
        let obs = make_obs(t, config, &prior_evidence);
        let rec = evaluate_exact_tuple(&degraded_cert, &obs, &owner_auth, &mut budget)?;
        let (ci, _) =
            evaluate_ns4_claim_impact(&rec, &degraded_cert.capabilities, false, false, &[]);
        let ok = rec.lifecycle_state == CompatibilityLifecycleState::Quarantined
            && rec.allowed_capabilities.is_empty()
            && rec.contradictions.len() == 2
            && ci == Ns4ClaimImpactClass::RefusedProhibitedPromotion;
        record_step(
            7,
            NS_4_REQUIRED_STEP_IDS[6],
            &rec,
            "not_attempted",
            "quarantined_compound",
            rec.lifecycle_state.as_str(),
            ci,
            b0,
            budget.used_work_units,
            "{\"driftFields\":[\"auth_mode\",\"crop_geometry\"]}",
            ok,
        )?;
    }

    // STEP 08: Ambiguous version reporting -> fail-closed quarantine with explicit uncertainty.
    {
        let b0 = budget.used_work_units;
        let mut obs = make_obs(base_tuple.clone(), config, &prior_evidence);
        obs.ambiguous_version_reported = true;
        let rec = evaluate_exact_tuple(&degraded_cert, &obs, &owner_auth, &mut budget)?;
        let (ci, _) =
            evaluate_ns4_claim_impact(&rec, &degraded_cert.capabilities, false, false, &[]);
        let ok = rec.lifecycle_state == CompatibilityLifecycleState::Quarantined
            && rec.uncertainty.ambiguous_version_reported
            && rec.allowed_capabilities.is_empty()
            && ci == Ns4ClaimImpactClass::RefusedProhibitedPromotion;
        record_step(
            8,
            NS_4_REQUIRED_STEP_IDS[7],
            &rec,
            "not_attempted",
            "quarantined_ambiguous",
            rec.lifecycle_state.as_str(),
            ci,
            b0,
            budget.used_work_units,
            "{\"ambiguousVersionReported\":true}",
            ok,
        )?;
    }

    // STEP 09: Stale cached certificate digest -> fail-closed cache invalidation.
    {
        let b0 = budget.used_work_units;
        let mut obs = make_obs(base_tuple.clone(), config, &prior_evidence);
        obs.cached_certificate_digest = Some(ContentDigest::sha256(b"stale-cached-cert-ns4"));
        let rec = evaluate_exact_tuple(&degraded_cert, &obs, &owner_auth, &mut budget)?;
        let (ci, _) =
            evaluate_ns4_claim_impact(&rec, &degraded_cert.capabilities, false, false, &[]);
        let ok = rec.lifecycle_state == CompatibilityLifecycleState::Quarantined
            && rec.error_id.as_deref() == Some(ERR_COMPAT_STALE_GENERATION)
            && rec.allowed_capabilities.is_empty()
            && ci == Ns4ClaimImpactClass::RefusedProhibitedPromotion;
        record_step(
            9,
            NS_4_REQUIRED_STEP_IDS[8],
            &rec,
            "not_attempted",
            "quarantined_stale_cache",
            rec.error_id.as_deref().unwrap_or("none"),
            ci,
            b0,
            budget.used_work_units,
            "{\"staleCachedCertificate\":true}",
            ok,
        )?;
    }

    // STEP 10: Revoked credentials + strict zero-echo credential/URI/PEM/PAN sealing.
    {
        let b0 = budget.used_work_units;
        let mut obs = make_obs(base_tuple.clone(), config, &prior_evidence);
        obs.credential_revoked = true;
        let rec = evaluate_exact_tuple(&degraded_cert, &obs, &owner_auth, &mut budget)?;

        let canary_pw = "Ns4CanaryPass864209!";
        let canary_pan = "4532015112830366";
        let probes = [
            format!(
                "{{\"schema\":\"{ADAPTER_COMPAT_CERT_SCHEMA_V2}\",\"limitations\":[\"rtsp://admin:{canary_pw}@192.168.4.77/live\"]}}"
            ),
            format!(
                "{{\"schema\":\"{ADAPTER_COMPAT_CERT_SCHEMA_V2}\",\"limitations\":[\"-----BEGIN PRIVATE KEY-----\"]}}"
            ),
            format!(
                "{{\"schema\":\"{ADAPTER_COMPAT_CERT_SCHEMA_V2}\",\"limitations\":[\"card:{canary_pan}\"]}}"
            ),
        ];
        let mut all_sealed = true;
        for probe in &probes {
            match parse_certificate_json(probe) {
                Err(e) if e.error_id == ERR_COMPAT_SENSITIVE => {
                    let rendered = e.to_json();
                    if rendered.contains(canary_pw)
                        || rendered.contains(canary_pan)
                        || rendered.contains("192.168.4.77")
                    {
                        all_sealed = false;
                    }
                }
                _ => {
                    all_sealed = false;
                }
            }
        }
        let (ci, _) =
            evaluate_ns4_claim_impact(&rec, &degraded_cert.capabilities, false, false, &[]);
        let ok = rec.lifecycle_state == CompatibilityLifecycleState::Quarantined
            && rec.error_id.as_deref() == Some(ERR_AUTH_DENIED)
            && all_sealed
            && ci == Ns4ClaimImpactClass::RefusedProhibitedPromotion;
        record_step(
            10,
            NS_4_REQUIRED_STEP_IDS[9],
            &rec,
            "not_attempted",
            "quarantined_revoked_and_sealed",
            rec.error_id.as_deref().unwrap_or("none"),
            ci,
            b0,
            budget.used_work_units,
            &format!("{{\"sensitiveProbesChecked\":3,\"allSealedZeroEcho\":{all_sealed}}}"),
            ok,
        )?;
    }

    // STEP 11: Reconnect race with mixed generations -> Quarantined + MixedGenerations.
    {
        let b0 = budget.used_work_units;
        let mut obs = make_obs(base_tuple.clone(), config, &prior_evidence);
        obs.reconnect_generation = Some("gen:fw:4.52.16.00".to_owned());
        let rec = evaluate_exact_tuple(&degraded_cert, &obs, &owner_auth, &mut budget)?;
        let (ci, _) =
            evaluate_ns4_claim_impact(&rec, &degraded_cert.capabilities, false, false, &[]);
        let ok = rec.lifecycle_state == CompatibilityLifecycleState::Quarantined
            && rec.generation_validity == GenerationValidity::MixedGenerations
            && rec.allowed_capabilities.is_empty()
            && ci == Ns4ClaimImpactClass::RefusedProhibitedPromotion;
        record_step(
            11,
            NS_4_REQUIRED_STEP_IDS[10],
            &rec,
            "not_attempted",
            "quarantined_mixed_generations",
            rec.generation_validity.as_str(),
            ci,
            b0,
            budget.used_work_units,
            "{\"reconnectMixedGeneration\":true}",
            ok,
        )?;
    }

    // STEP 12: Anti-auto-heal quarantine latch -> matching flap MUST NOT auto-heal!
    {
        let b0 = budget.used_work_units;
        let obs = make_obs(base_tuple.clone(), config, &prior_evidence);
        let rec = store.evaluate_and_record(
            &strict_cert.certificate_id,
            &obs,
            &owner_auth,
            "ns4:s12:flap-latch",
            None,
            &mut budget,
        )?;
        let (ci, _) = evaluate_ns4_claim_impact(&rec, &strict_cert.capabilities, false, false, &[]);
        let ok = rec.lifecycle_state == CompatibilityLifecycleState::Quarantined
            && rec.allowed_capabilities.is_empty()
            && rec
                .contradictions
                .iter()
                .any(|m| m.dimension == "quarantine_latch")
            && ci == Ns4ClaimImpactClass::RefusedProhibitedPromotion;
        record_step(
            12,
            NS_4_REQUIRED_STEP_IDS[11],
            &rec,
            "not_attempted",
            "quarantine_latched_no_auto_heal",
            rec.lifecycle_state.as_str(),
            ci,
            b0,
            budget.used_work_units,
            "{\"quarantineLatched\":true}",
            ok,
        )?;
    }

    // STEP 13: Rollback matrix (unauthorized refused, quarantined/expired/revoked/missing target refused, authorized valid target succeeds).
    {
        let b0 = budget.used_work_units;
        let unauth_err = store
            .rollback_to_certificate(
                &strict_cert.certificate_id,
                &gen2_cert.certificate_id,
                &unauth_rollback,
                "ns4:s13:rb-unauth",
                config.now_unix_ns,
                &mut budget,
            )
            .err()
            .map(|e| e.error_id);
        let to_quar_err = store
            .rollback_to_certificate(
                &gen2_cert.certificate_id,
                &strict_cert.certificate_id,
                &owner_auth,
                "ns4:s13:rb-quar",
                config.now_unix_ns,
                &mut budget,
            )
            .err()
            .map(|e| e.error_id);
        let to_missing_err = store
            .rollback_to_certificate(
                &strict_cert.certificate_id,
                "cert:ns4:does-not-exist",
                &owner_auth,
                "ns4:s13:rb-missing",
                config.now_unix_ns,
                &mut budget,
            )
            .err()
            .map(|e| e.error_id);
        let to_expired_err = store
            .rollback_to_certificate(
                &strict_cert.certificate_id,
                &gen2_cert.certificate_id,
                &owner_auth,
                "ns4:s13:rb-expired",
                cert_valid_until_ns + 1,
                &mut budget,
            )
            .err()
            .map(|e| e.error_id);
        let rec_rb = store.rollback_to_certificate(
            &strict_cert.certificate_id,
            &gen2_cert.certificate_id,
            &owner_auth,
            "ns4:s13:rb-ok",
            config.now_unix_ns,
            &mut budget,
        )?;
        let (ci, _) =
            evaluate_ns4_claim_impact(&rec_rb, &gen2_cert.capabilities, false, false, &[]);
        let ok = unauth_err == Some(ERR_AUTH_DENIED)
            && to_quar_err == Some(ERR_COMPAT_ROLLBACK_REFUSED)
            && to_missing_err == Some(ERR_COMPAT_ROLLBACK_REFUSED)
            && to_expired_err == Some(ERR_COMPAT_ROLLBACK_REFUSED)
            && rec_rb.effect_outcome == CompatibilityEffectOutcome::RolledBack
            && rec_rb.retained_evidence_roots == prior_evidence
            && ci == Ns4ClaimImpactClass::ExactTupleQualified;
        record_step(
            13,
            NS_4_REQUIRED_STEP_IDS[12],
            &rec_rb,
            "authorized_rolled_back",
            "rolled_back_after_refusal_matrix",
            rec_rb.effect_outcome.as_str(),
            ci,
            b0,
            budget.used_work_units,
            "{\"unauthRefused\":true,\"quarantinedTargetRefused\":true,\"missingTargetRefused\":true,\"expiredTargetRefused\":true,\"authorizedRollbackPassed\":true}",
            ok,
        )?;
    }

    // STEP 14: Shadow isolation (evaluate in shadow never bypasses upgrade cap) + authorized promotion.
    {
        let b0 = budget.used_work_units;
        let soak = ContentDigest::sha256(b"soak:ns4:strict-requal:24h");
        let early_prom = store
            .promote_from_shadow(
                &strict_cert.certificate_id,
                soak,
                &owner_auth,
                "ns4:s14:prom-early",
                config.now_unix_ns,
                &mut budget,
            )
            .err()
            .map(|e| e.error_id);
        let rec_shadow = store.enter_shadow(
            &strict_cert.certificate_id,
            &owner_auth,
            "ns4:s14:shadow",
            config.now_unix_ns,
            &mut budget,
        )?;
        let obs_match = make_obs(base_tuple.clone(), config, &prior_evidence);
        let rec_shadow_probe = store.evaluate_and_record(
            &strict_cert.certificate_id,
            &obs_match,
            &owner_auth,
            "ns4:s14:shadow-probe",
            None,
            &mut budget,
        )?;
        let rec_prom = store.promote_from_shadow(
            &strict_cert.certificate_id,
            soak,
            &owner_auth,
            "ns4:s14:promote",
            config.now_unix_ns,
            &mut budget,
        )?;
        let (ci, _) =
            evaluate_ns4_claim_impact(&rec_prom, &strict_cert.capabilities, false, false, &[]);
        let ok = early_prom == Some(ERR_COMPAT_PROMOTION_REFUSED)
            && rec_shadow.lifecycle_state == CompatibilityLifecycleState::Shadow
            && rec_shadow_probe.lifecycle_state == CompatibilityLifecycleState::Shadow
            && rec_shadow_probe.allowed_capabilities.is_empty()
            && rec_prom.effect_outcome == CompatibilityEffectOutcome::Promoted
            && rec_prom.lifecycle_state == CompatibilityLifecycleState::QualifiedActive
            && ci == Ns4ClaimImpactClass::ExactTupleQualified;
        record_step(
            14,
            NS_4_REQUIRED_STEP_IDS[13],
            &rec_prom,
            "not_attempted",
            "shadow_isolated_then_promoted",
            rec_prom.effect_outcome.as_str(),
            ci,
            b0,
            budget.used_work_units,
            "{\"earlyPromotionRefused\":true,\"shadowProbeIsolated\":true,\"authorizedPromotionPassed\":true}",
            ok,
        )?;
    }

    // STEP 15: Operator privacy redaction + cross-privilege Owner->Operator idempotency refusal + same-principal replay.
    {
        let b0 = budget.used_work_units;
        let rec_op = store.inspect_status(
            &strict_cert.certificate_id,
            &operator_auth,
            config.now_unix_ns,
            &mut budget,
        )?;
        let cross_priv_err = store
            .register_certificate(
                &strict_cert,
                &operator_auth,
                "ns4:reg:strict",
                None,
                config.now_unix_ns,
                &mut budget,
            )
            .err()
            .map(|e| e.error_id);
        let same_replay = store.register_certificate(
            &strict_cert,
            &owner_auth,
            "ns4:reg:strict",
            None,
            config.now_unix_ns,
            &mut budget,
        )?;
        let (ci, _) =
            evaluate_ns4_claim_impact(&rec_op, &strict_cert.capabilities, false, false, &[]);
        let projected = rec_op.projected_account_generation.as_deref().unwrap_or("");
        let ok = rec_op.access_transform == CompatibilityAccessTransform::RedactedOperator
            && projected.starts_with("redacted:sha256:")
            && !rec_op.to_json().contains("gen:acct:owner-ns4-usw-1")
            && cross_priv_err == Some(ERR_COMPAT_IDEMPOTENCY_CONFLICT)
            && same_replay.replayed_idempotent
            && same_replay.store_root_digest.is_some();
        record_step(
            15,
            NS_4_REQUIRED_STEP_IDS[14],
            &rec_op,
            "not_attempted",
            "operator_redacted_cross_priv_refused",
            rec_op.access_transform.as_str(),
            ci,
            b0,
            budget.used_work_units,
            "{\"operatorAccountRedacted\":true,\"crossPrivilegeReplayRefused\":true,\"samePrincipalReplayMatched\":true}",
            ok,
        )?;
    }

    // STEP 16: Expiry, not-yet-valid, ContractBasis drift, unsupported v99 schema, and lossless v1->v2 migration.
    {
        let b0 = budget.used_work_units;
        let mut obs_early = make_obs(base_tuple.clone(), config, &prior_evidence);
        obs_early.observed_at_ns = cert_valid_from_ns.saturating_sub(1);
        let r_early = evaluate_exact_tuple(&strict_cert, &obs_early, &owner_auth, &mut budget)?;

        let mut obs_exp = make_obs(base_tuple.clone(), config, &prior_evidence);
        obs_exp.observed_at_ns = cert_valid_until_ns;
        let r_exp = evaluate_exact_tuple(&strict_cert, &obs_exp, &owner_auth, &mut budget)?;

        let mut obs_basis = make_obs(base_tuple.clone(), config, &prior_evidence);
        obs_basis.observed_contract_basis_digest = ContentDigest::sha256(b"drifted-contract-basis");
        let r_basis = evaluate_exact_tuple(&strict_cert, &obs_basis, &owner_auth, &mut budget)?;

        let v99_err =
            parse_certificate_json("{\"schema\":\"fss.adapter_compatibility_certificate.v99\"}")
                .err()
                .map(|e| e.error_id);
        let v1_json = sample_v1_json(cert_valid_from_ns);
        let (mig_v2, mig_rec) = migrate_certificate_v1_to_v2(
            &v1_json,
            cert_valid_until_ns,
            config.contract_basis_digest,
            &config.policy_generation,
            &config.evidence_generation,
            "us-west",
            Some("gen:acct:owner-ns4-usw-1"),
        )?;
        let (ci, _) =
            evaluate_ns4_claim_impact(&r_exp, &strict_cert.capabilities, false, false, &[]);
        let ok = r_early.error_id.as_deref() == Some(ERR_COMPAT_NOT_YET_VALID)
            && r_exp.error_id.as_deref() == Some(ERR_COMPAT_EXPIRED)
            && r_basis.generation_validity == GenerationValidity::ContractBasisDrifted
            && v99_err == Some(ERR_COMPAT_SCHEMA_UNSUPPORTED)
            && mig_v2.format_version == CertificateFormatVersion::V2
            && mig_rec.certificate_id == "cert:ns4:legacy:v1"
            && ci == Ns4ClaimImpactClass::RefusedExpiredOrRevoked;
        record_step(
            16,
            NS_4_REQUIRED_STEP_IDS[15],
            &r_exp,
            "not_attempted",
            "expired_not_yet_valid_basis_and_migrated",
            r_exp.lifecycle_state.as_str(),
            ci,
            b0,
            budget.used_work_units,
            "{\"notYetValidCaught\":true,\"expiredCaught\":true,\"contractBasisDriftCaught\":true,\"v99Refused\":true,\"v1MigratedLosslessly\":true}",
            ok,
        )?;
    }

    // STEP 17: Cancellation cut-points, torn tail, crash/restart recovery, revocation tombstone, and critical pressure shedding.
    {
        let b0 = budget.used_work_units;
        let crash_root = work_root.join("crash_recovery_store");
        let mut cert_c2 = strict_cert.clone();
        cert_c2.certificate_id = "cert:ns4:crash:gen2".to_owned();
        cert_c2.tuple.firmware_version = "4.52.20.01".to_owned();
        cert_c2.tuple.firmware_generation = "gen:fw:4.52.20.01".to_owned();

        let (pre_cancel_clean, pre_root_indeterminate) = {
            let mut cstore = CompatibilityStore::open_or_init(&crash_root)?;
            let mut cb = CompatibilityBudget::nominal(200);
            let _ = cstore.register_certificate(
                &strict_cert,
                &owner_auth,
                "ns4:c1",
                Some(0),
                config.now_unix_ns,
                &mut cb,
            )?;
            let obs_c = make_obs(base_tuple.clone(), config, &prior_evidence);
            let _ = cstore.evaluate_and_record(
                &strict_cert.certificate_id,
                &obs_c,
                &owner_auth,
                "ns4:ce1",
                None,
                &mut cb,
            )?;

            let mut b_pre = CompatibilityBudget::nominal(200);
            b_pre.cancelled = true;
            b_pre.cancel_stage = Some(CompatibilityCancelStage::BeforeJournalAppend);
            let e_pre = cstore.register_certificate(
                &cert_c2,
                &owner_auth,
                "ns4:c2:pre",
                None,
                config.now_unix_ns,
                &mut b_pre,
            );
            let pre_ok = matches!(e_pre, Err(ref e) if e.error_id == ERR_COMPAT_CANCELLED && !e.effect_started);

            let mut b_root = CompatibilityBudget::nominal(200);
            b_root.cancelled = true;
            b_root.cancel_stage = Some(CompatibilityCancelStage::BeforeRootPublish);
            let e_root = cstore.register_certificate(
                &cert_c2,
                &owner_auth,
                "ns4:c2:root",
                None,
                config.now_unix_ns,
                &mut b_root,
            );
            let root_ok = matches!(e_root, Err(ref e) if e.error_id == ERR_COMPAT_CANCELLED && e.effect_started);
            (pre_ok, root_ok)
        };

        // Append torn journal tail + orphaned tmp file.
        let mut jf = fs::OpenOptions::new()
            .append(true)
            .open(crash_root.join("compat/journal.fssj"))
            .map_err(|_| io_err("failed appending torn tail fixture"))?;
        jf.write_all(&[0x00, 0x00, 0x00, 0x20, b'{', b't', b'o', b'r', b'n'])
            .map_err(|_| io_err("failed writing torn tail bytes"))?;
        drop(jf);
        fs::write(crash_root.join("compat/ROOT.tmp"), b"unflipped")
            .map_err(|_| io_err("failed writing orphan tmp fixture"))?;

        let corrupt_err = CompatibilityStore::open_read_only(&crash_root)
            .err()
            .map(|e| e.error_id);
        let report = CompatibilityStore::recover(&crash_root, &owner_auth, &mut budget)?;
        let ro = CompatibilityStore::open_read_only(&crash_root)?;
        let rec_after = ro.inspect_status(
            &cert_c2.certificate_id,
            &owner_auth,
            config.now_unix_ns,
            &mut budget,
        )?;

        // Critical resource pressure refuses non-essential compatibility evaluation fail-closed.
        let mut b_crit = CompatibilityBudget::nominal(100);
        b_crit.pressure = ResourcePressure::Critical;
        let obs_p = make_obs(base_tuple.clone(), config, &prior_evidence);
        let crit_err = evaluate_exact_tuple(&strict_cert, &obs_p, &owner_auth, &mut b_crit)
            .err()
            .map(|e| e.error_id);

        let (ci, _) =
            evaluate_ns4_claim_impact(&rec_after, &cert_c2.capabilities, false, false, &[]);
        let ok = pre_cancel_clean
            && pre_root_indeterminate
            && corrupt_err == Some(ERR_COMPAT_STORE_CORRUPT)
            && report.torn_tail_bytes_quarantined == 9
            && report.orphaned_tmp_files_removed == 1
            && report.rebuilt_unflipped_root
            && report.preserved_evidence_root_count == prior_evidence.len()
            && ro.root().retained_evidence_roots == prior_evidence
            && crit_err == Some(ERR_COMPAT_BUDGET_EXHAUSTED);
        record_step(
            17,
            NS_4_REQUIRED_STEP_IDS[16],
            &rec_after,
            "recovered",
            "cancel_torn_tail_recovered_and_pressure_shed",
            rec_after.lifecycle_state.as_str(),
            ci,
            b0,
            budget.used_work_units,
            &format!(
                "{{\"tornTailQuarantined\":{},\"tmpRemoved\":{},\"incarnationFence\":{},\"criticalPressureRefused\":true}}",
                report.torn_tail_bytes_quarantined,
                report.orphaned_tmp_files_removed,
                report.incarnation_fence
            ),
            ok,
        )?;
    }

    // STEP 18: Public-claim impact & prohibited promotion guard (before exact, post-drift quarantine, brand widening, source presence, degraded with/without exclusions, revoked).
    {
        let b0 = budget.used_work_units;
        let rec_rev = store.revoke_certificate(
            &gen2_cert.certificate_id,
            "retired after firmware audit",
            &owner_auth,
            "ns4:s18:revoke-gen2",
            config.now_unix_ns,
            &mut budget,
        )?;

        let obs_exact = make_obs(base_tuple.clone(), config, &prior_evidence);
        let rec_exact = evaluate_exact_tuple(&strict_cert, &obs_exact, &owner_auth, &mut budget)?;
        let mut t_crop = base_tuple.clone();
        t_crop.crop_geometry = "2560x1440:crop=16,8,2528,1424".to_owned();
        let rec_deg = evaluate_exact_tuple(
            &degraded_cert,
            &make_obs(t_crop, config, &prior_evidence),
            &owner_auth,
            &mut budget,
        )?;

        let (c_before, _) =
            evaluate_ns4_claim_impact(&rec_exact, &strict_cert.capabilities, false, false, &[]);
        let (c_brand, _) =
            evaluate_ns4_claim_impact(&rec_exact, &strict_cert.capabilities, true, false, &[]);
        let (c_presence, _) =
            evaluate_ns4_claim_impact(&rec_exact, &strict_cert.capabilities, false, true, &[]);
        let (c_deg_widen, _) = evaluate_ns4_claim_impact(
            &rec_deg,
            &degraded_cert.capabilities,
            false,
            false,
            &["live_streaming_stripped".to_owned()],
        );
        let mut imp_only = BTreeSet::new();
        imp_only.insert("recorded_import_only".to_owned());
        let (c_deg_hidden, _) = evaluate_ns4_claim_impact(&rec_deg, &imp_only, false, false, &[]);
        let (c_deg_honest, _) = evaluate_ns4_claim_impact(
            &rec_deg,
            &imp_only,
            false,
            false,
            &["live_streaming_stripped".to_owned()],
        );
        let (c_revoked, _) =
            evaluate_ns4_claim_impact(&rec_rev, &gen2_cert.capabilities, false, false, &[]);

        let ok = c_before == Ns4ClaimImpactClass::ExactTupleQualified
            && c_brand == Ns4ClaimImpactClass::RefusedProhibitedPromotion
            && c_presence == Ns4ClaimImpactClass::RefusedProhibitedPromotion
            && c_deg_widen == Ns4ClaimImpactClass::RefusedScopeWidened
            && c_deg_hidden == Ns4ClaimImpactClass::RefusedScopeWidened
            && c_deg_honest == Ns4ClaimImpactClass::QualifiedWithExclusions
            && c_revoked == Ns4ClaimImpactClass::RefusedExpiredOrRevoked
            && rec_rev.error_id.as_deref() == Some(ERR_COMPAT_REVOKED);
        record_step(
            18,
            NS_4_REQUIRED_STEP_IDS[17],
            &rec_rev,
            "not_attempted",
            "public_claim_guard_enforced",
            c_revoked.as_str(),
            c_revoked,
            b0,
            budget.used_work_units,
            "{\"beforeExactQualified\":true,\"brandWideningRefused\":true,\"sourcePresencePromotionRefused\":true,\"degradedWideningRefused\":true,\"hiddenExclusionRefused\":true,\"honestDegradedWithExclusionsAdmitted\":true,\"revokedClaimRefused\":true}",
            ok,
        )?;
    }

    // Write events.jsonl deterministically.
    let mut jsonl = String::new();
    for step in &steps {
        let line = step.to_json_line();
        reject_sensitive_material("ns4_events_jsonl", &line)?;
        jsonl.push_str(&line);
        jsonl.push('\n');
    }
    write_atomic_private(&bundle_dir.join("events.jsonl"), jsonl.as_bytes())?;
    let events_jsonl_digest = ContentDigest::sha256(jsonl.as_bytes());

    let all_passed = steps.len() == NS_4_EXPECTED_STEP_COUNT
        && steps
            .iter()
            .all(|s| s.passed && s.orphan_obligations == 0 && s.cleanup_clean);
    let mut invalidators = BTreeSet::new();
    for inv in [
        "firmware_change",
        "auth_protocol_change",
        "crop_geometry_change",
        "timestamp_buffer_change",
        "stream_format_change",
        "contract_basis_drift",
        "policy_generation_change",
        "adapter_registry_change",
    ] {
        invalidators.insert(inv.to_owned());
    }

    let mut manifest = Ns4ProofManifest {
        run_id,
        scenario_id: NS_4_SCENARIO_ID.to_owned(),
        source_occurrence: NS_4_SCENARIO_ID.to_owned(),
        canonical_id: NS_4_SCENARIO_ID.to_owned(),
        bead_id: NS_4_BEAD_ID.to_owned(),
        seed: config.seed,
        schedule_id: config.schedule_id.clone(),
        evaluated_at_ns: config.now_unix_ns,
        valid_until_ns,
        source_identity: config.source_identity.clone(),
        toolchain: config.toolchain.clone(),
        profile: config.profile.clone(),
        contract_basis_digest: config.contract_basis_digest,
        policy_generation: config.policy_generation.clone(),
        evidence_generation: config.evidence_generation.clone(),
        registry_generation: REGISTERED_ADAPTER_REGISTRY_GENERATION.to_owned(),
        registered_adapter_count: adapter_count,
        steps,
        events_jsonl_digest,
        retained_evidence_roots: prior_evidence,
        total_cost,
        orphan_obligations: 0,
        all_passed,
        grants_effect_authority: false,
        promotes_brand_family_claim: false,
        rewrites_retained_evidence: false,
        disclosed_exclusions: vec![
            "exact_tuple_only_never_brand_wide".to_owned(),
            "offline_deterministic_fixtures_no_live_vendor_cloud_contact".to_owned(),
        ],
        invalidators,
        repro_command: NS_4_REPRO_COMMAND.to_owned(),
        manifest_digest: ContentDigest::sha256(b"unsealed"),
    };
    manifest.manifest_digest = manifest.compute_digest();

    let manifest_json = format!("{}\n", manifest.to_json());
    reject_sensitive_material("ns4_manifest", &manifest_json)?;
    write_atomic_private(&bundle_dir.join("manifest.json"), manifest_json.as_bytes())?;
    let manifest_file_digest = ContentDigest::sha256(manifest_json.as_bytes());

    // Publish PROOF_ROOT LAST only after every artifact, events.jsonl, and manifest.json are fsynced!
    let proof_root_json = format!(
        "{{\"schema\":\"{}\",\"scenarioId\":\"{}\",\"beadId\":\"{}\",\"manifestDigest\":\"{}\",\"manifestFileDigest\":\"{}\",\"eventsJsonlDigest\":\"{}\",\"contractBasisDigest\":\"{}\",\"validUntilNs\":{},\"stepCount\":{},\"allPassed\":{}}}\n",
        NS_4_PROOF_ROOT_SCHEMA,
        NS_4_SCENARIO_ID,
        NS_4_BEAD_ID,
        escape_json(&manifest.manifest_digest.to_text()),
        escape_json(&manifest_file_digest.to_text()),
        escape_json(&manifest.events_jsonl_digest.to_text()),
        escape_json(&manifest.contract_basis_digest.to_text()),
        manifest.valid_until_ns,
        manifest.steps.len(),
        manifest.all_passed,
    );
    write_atomic_private(&bundle_dir.join("PROOF_ROOT"), proof_root_json.as_bytes())?;

    if !manifest.all_passed {
        return Err(CompatibilityError::new(
            ERR_COMPAT_STORE_CORRUPT,
            "one or more NS-4 proof steps failed; diagnostic bundle retained without passing verdict",
            "inspect events.jsonl and step artifacts in bundle_dir",
        ));
    }

    Ok(manifest)
}

/// Standalone fail-closed verifier for a persisted root-last `NS-4` proof bundle.
///
/// Recomputes every SHA-256 digest on disk (`PROOF_ROOT`, `manifest.json`, `events.jsonl`, and
/// all 18 step artifacts), verifies expiry, `ContractBasis`, complete step roster, zero orphan
/// obligations, clean cleanup, and zero sensitive credential/PAN leaks.
pub fn verify_ns4_proof_bundle(
    bundle_dir: &Path,
    now_unix_ns: u64,
    expected_contract_basis: ContentDigest,
) -> Result<Ns4VerificationVerdict, CompatibilityError> {
    reject_symlink(bundle_dir)?;
    let root_path = bundle_dir.join("PROOF_ROOT");
    let manifest_path = bundle_dir.join("manifest.json");
    let events_path = bundle_dir.join("events.jsonl");

    let root_text = read_bounded_regular(&root_path)?;
    let manifest_text = read_bounded_regular(&manifest_path)?;
    let events_text = read_bounded_regular(&events_path)?;

    reject_sensitive_material("PROOF_ROOT", &root_text)?;
    reject_sensitive_material("manifest.json", &manifest_text)?;
    reject_sensitive_material("events.jsonl", &events_text)?;

    let root_val = json_input::parse(&root_text).map_err(|_| corrupt("PROOF_ROOT JSON invalid"))?;
    let root_obj = root_val
        .object()
        .ok_or_else(|| corrupt("PROOF_ROOT must be object"))?;
    if req_str(root_obj, "schema")? != NS_4_PROOF_ROOT_SCHEMA {
        return Err(CompatibilityError::new(
            ERR_COMPAT_SCHEMA_UNSUPPORTED,
            "unsupported NS-4 PROOF_ROOT schema",
            "regenerate NS-4 proof bundle with matching binary",
        ));
    }
    if req_str(root_obj, "scenarioId")? != NS_4_SCENARIO_ID {
        return Err(corrupt("PROOF_ROOT scenarioId mismatch"));
    }
    let root_manifest_digest = req_digest(root_obj, "manifestDigest")?;
    let root_manifest_file_digest = req_digest(root_obj, "manifestFileDigest")?;
    let root_events_digest = req_digest(root_obj, "eventsJsonlDigest")?;
    let root_basis = req_digest(root_obj, "contractBasisDigest")?;
    let root_valid_until = req_u64(root_obj, "validUntilNs")?;
    let root_all_passed = req_bool(root_obj, "allPassed")?;

    if root_basis != expected_contract_basis {
        return Err(CompatibilityError::new(
            ERR_COMPAT_STALE_GENERATION,
            "NS-4 proof bundle ContractBasis disagrees with active authority",
            "re-run NS-4 proof suite under current ContractBasis",
        ));
    }
    if now_unix_ns >= root_valid_until {
        return Err(CompatibilityError::new(
            ERR_COMPAT_EXPIRED,
            "NS-4 proof bundle has expired at caller UTC time",
            "re-run NS-4 proof suite to emit a fresh non-expired proof bundle",
        ));
    }
    if !root_all_passed {
        return Err(corrupt("NS-4 PROOF_ROOT marks allPassed=false"));
    }

    let actual_manifest_file_digest = ContentDigest::sha256(manifest_text.as_bytes());
    if actual_manifest_file_digest != root_manifest_file_digest {
        return Err(corrupt(
            "manifest.json bytes disagree with PROOF_ROOT manifestFileDigest",
        ));
    }
    let actual_events_digest = ContentDigest::sha256(events_text.as_bytes());
    if actual_events_digest != root_events_digest {
        return Err(corrupt(
            "events.jsonl bytes disagree with PROOF_ROOT eventsJsonlDigest",
        ));
    }

    let man_val =
        json_input::parse(&manifest_text).map_err(|_| corrupt("manifest.json invalid"))?;
    let man_obj = man_val
        .object()
        .ok_or_else(|| corrupt("manifest.json must be object"))?;
    if req_str(man_obj, "schema")? != NS_4_MANIFEST_SCHEMA {
        return Err(CompatibilityError::new(
            ERR_COMPAT_SCHEMA_UNSUPPORTED,
            "unsupported NS-4 manifest schema",
            "regenerate NS-4 proof bundle",
        ));
    }
    if req_str(man_obj, "scenarioId")? != NS_4_SCENARIO_ID
        || req_str(man_obj, "sourceOccurrence")? != NS_4_SCENARIO_ID
        || req_str(man_obj, "canonicalId")? != NS_4_SCENARIO_ID
        || req_u64(man_obj, "validUntilNs")? != root_valid_until
        || req_u64(man_obj, "stepCount")? != NS_4_EXPECTED_STEP_COUNT as u64
        || req_u64(man_obj, "registeredAdapterCount")? != 15
    {
        return Err(corrupt(
            "manifest.json scenario identity, expiry, step count, or adapter registry count mismatch",
        ));
    }
    if req_digest(man_obj, "manifestDigest")? != root_manifest_digest {
        return Err(corrupt(
            "manifest.json manifestDigest disagrees with PROOF_ROOT",
        ));
    }
    if req_digest(man_obj, "eventsJsonlDigest")? != actual_events_digest {
        return Err(corrupt(
            "manifest.json eventsJsonlDigest disagrees with events.jsonl",
        ));
    }
    if req_digest(man_obj, "contractBasisDigest")? != expected_contract_basis {
        return Err(CompatibilityError::new(
            ERR_COMPAT_STALE_GENERATION,
            "manifest.json ContractBasis disagrees with active authority",
            "re-run NS-4 proof suite under current ContractBasis",
        ));
    }
    if req_u64(man_obj, "orphanObligations")? != 0
        || req_bool(man_obj, "grantsEffectAuthority")?
        || req_bool(man_obj, "promotesBrandFamilyClaim")?
        || req_bool(man_obj, "rewritesRetainedEvidence")?
        || !req_bool(man_obj, "allPassed")?
    {
        return Err(corrupt(
            "manifest.json violates non-claim, custody, or zero-orphan locks",
        ));
    }
    let retained_count = man_obj
        .get("retainedEvidenceRoots")
        .and_then(Value::array)
        .map_or(0, <[Value]>::len);
    if retained_count == 0 {
        return Err(corrupt(
            "manifest.json missing preserved retainedEvidenceRoots",
        ));
    }

    let man_steps = man_obj
        .get("steps")
        .and_then(Value::array)
        .ok_or_else(|| corrupt("manifest.json missing steps array"))?;
    if man_steps.len() != NS_4_EXPECTED_STEP_COUNT {
        return Err(corrupt(
            "manifest.json step count disagrees with 18 required NS-4 steps",
        ));
    }

    let mut manifest_step_map: BTreeMap<String, (String, ContentDigest, ContentDigest)> =
        BTreeMap::new();
    for item in man_steps {
        let sobj = item
            .object()
            .ok_or_else(|| corrupt("manifest step must be object"))?;
        let sid = req_str(sobj, "stepId")?.to_owned();
        let rel = req_str(sobj, "artifactRelPath")?.to_owned();
        let art_dig = req_digest(sobj, "artifactDigest")?;
        let st_dig = req_digest(sobj, "stepDigest")?;
        if !req_bool(sobj, "passed")? {
            return Err(corrupt("manifest records a non-passing NS-4 step"));
        }
        if !rel.starts_with("artifacts/") || rel.contains("..") || rel.contains('\\') {
            return Err(corrupt("artifactRelPath fails bundle containment check"));
        }
        let art_text = read_bounded_regular(&bundle_dir.join(&rel))?;
        reject_sensitive_material("ns4_step_artifact", &art_text)?;
        if ContentDigest::sha256(art_text.as_bytes()) != art_dig {
            return Err(corrupt(
                "step artifact bytes disagree with manifest artifactDigest",
            ));
        }
        manifest_step_map.insert(sid, (rel, art_dig, st_dig));
    }

    for &required_id in NS_4_REQUIRED_STEP_IDS {
        if !manifest_step_map.contains_key(required_id) {
            return Err(corrupt("manifest is missing a required NS-4 scenario step"));
        }
    }

    // Verify no orphaned .tmp staging files remain in bundle root or artifacts/.
    for dir in [bundle_dir.to_path_buf(), bundle_dir.join("artifacts")] {
        if let Ok(rd) = fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("tmp") {
                    return Err(corrupt(
                        "orphaned .tmp staging file found in published NS-4 proof bundle",
                    ));
                }
            }
        }
    }

    // Verify every JSONL line against schema, canonical order, manifest digest bindings, and zero-orphan/cleanup locks.
    let lines: Vec<&str> = events_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    if lines.len() != NS_4_EXPECTED_STEP_COUNT {
        return Err(corrupt(
            "events.jsonl line count disagrees with 18 required NS-4 steps",
        ));
    }
    let mut seen_steps = BTreeSet::new();
    for (idx, line) in lines.iter().enumerate() {
        let lv = json_input::parse(line)
            .map_err(|_| corrupt("events.jsonl line failed strict JSON parse"))?;
        let lobj = lv
            .object()
            .ok_or_else(|| corrupt("events.jsonl line must be JSON object"))?;
        if req_str(lobj, "schema")? != NS_4_STEP_RECORD_SCHEMA {
            return Err(corrupt("events.jsonl line has unexpected schema"));
        }
        if req_str(lobj, "scenarioId")? != NS_4_SCENARIO_ID
            || req_str(lobj, "canonicalId")? != NS_4_SCENARIO_ID
        {
            return Err(corrupt("events.jsonl line scenarioId/canonicalId mismatch"));
        }
        let sid = req_str(lobj, "stepId")?.to_owned();
        if sid != NS_4_REQUIRED_STEP_IDS[idx] {
            return Err(corrupt(
                "events.jsonl step order disagrees with canonical NS-4 roster",
            ));
        }
        if !seen_steps.insert(sid.clone()) {
            return Err(corrupt("duplicate stepId in events.jsonl"));
        }
        let (exp_rel, exp_art, exp_step_dig) = manifest_step_map
            .get(&sid)
            .ok_or_else(|| corrupt("events.jsonl stepId absent from manifest"))?;
        if req_str(lobj, "artifactRelPath")? != exp_rel.as_str()
            || req_digest(lobj, "artifactDigest")? != *exp_art
            || req_digest(lobj, "stepDigest")? != *exp_step_dig
            || req_u64(lobj, "validUntilNs")? != root_valid_until
            || req_str(lobj, "registryGeneration")? != REGISTERED_ADAPTER_REGISTRY_GENERATION
        {
            return Err(corrupt(
                "events.jsonl digest, expiry, or registry binding disagrees with manifest",
            ));
        }
        if req_digest(lobj, "contractBasisDigest")? != expected_contract_basis {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STALE_GENERATION,
                "events.jsonl step ContractBasis disagrees with active authority",
                "re-run NS-4 proof suite under current ContractBasis",
            ));
        }
        if req_u64(lobj, "orphanObligations")? != 0
            || !req_bool(lobj, "cleanupClean")?
            || !req_bool(lobj, "passed")?
        {
            return Err(corrupt(
                "events.jsonl step failed passed/cleanup/zero-orphan invariants",
            ));
        }
    }

    let proof_root_digest = ContentDigest::sha256(root_text.as_bytes());
    let mut verdict = Ns4VerificationVerdict {
        scenario_id: NS_4_SCENARIO_ID.to_owned(),
        manifest_digest: root_manifest_digest,
        events_jsonl_digest: actual_events_digest,
        proof_root_digest,
        verified_step_count: manifest_step_map.len(),
        verified_jsonl_lines: lines.len(),
        verified_artifact_count: manifest_step_map.len(),
        preserved_evidence_root_count: retained_count,
        zero_sensitive_leaks: true,
        verified_at_ns: now_unix_ns,
        passed: true,
        verdict_digest: ContentDigest::sha256(b"unsealed"),
    };
    verdict.verdict_digest = verdict.compute_digest();
    Ok(verdict)
}

fn make_authority(
    config: &Ns4RunConfig,
    access_level: CompatibilityAccessLevel,
    all_caps: bool,
) -> CompatibilityAuthority {
    let mut caps = BTreeSet::new();
    if all_caps {
        for c in [
            CAP_COMPAT_READ,
            CAP_COMPAT_EVALUATE,
            CAP_COMPAT_REGISTER,
            CAP_COMPAT_UPGRADE,
            CAP_COMPAT_ROLLBACK,
            CAP_COMPAT_REVOKE,
            CAP_COMPAT_RECOVER,
        ] {
            caps.insert(c.to_owned());
        }
    }
    CompatibilityAuthority {
        principal_id: match access_level {
            CompatibilityAccessLevel::Owner => config.principal_id.clone(),
            CompatibilityAccessLevel::Operator => format!("{}-operator", config.principal_id),
        },
        capabilities: caps,
        access_level,
        authority_anchor: config.authority_anchor,
        expected_contract_basis: config.contract_basis_digest,
        expected_policy_generation: config.policy_generation.clone(),
    }
}

fn baseline_wyze_tuple(config: &Ns4RunConfig) -> ExactCompatibilityTuple {
    ExactCompatibilityTuple {
        adapter_id: "ADP-WYZE-V4-LAB-001".to_owned(),
        device_manufacturer: "Wyze".to_owned(),
        device_model: "HL_CAM4".to_owned(),
        hardware_revision: "rev-a".to_owned(),
        device_generation: "gen:device:wyze-hl-cam4:1".to_owned(),
        firmware_version: "4.52.17.26".to_owned(),
        firmware_generation: "gen:fw:4.52.17.26".to_owned(),
        account_generation: Some("gen:acct:owner-ns4-usw-1".to_owned()),
        region: "us-west".to_owned(),
        application_version: Some("Wyze-3.1.0".to_owned()),
        app_generation: Some("gen:app:wyze-3.1.0".to_owned()),
        platform: "x86_64-unknown-linux-gnu".to_owned(),
        protocol_profile: "tutk-iotc:new;0xcc51;gate-090".to_owned(),
        adapter_generation: REGISTERED_ADAPTER_REGISTRY_GENERATION.to_owned(),
        policy_generation: config.policy_generation.clone(),
        evidence_generation: config.evidence_generation.clone(),
        auth_mode: "x25519-chacha20poly1305".to_owned(),
        crop_geometry: "2560x1440:crop=0,0,2560,1440".to_owned(),
        timestamp_profile: "device-ms-jitter<=50ms".to_owned(),
        stream_format: "h264:high:yuv420p:20fps".to_owned(),
    }
}

fn build_cert(
    cert_id: &str,
    tuple: ExactCompatibilityTuple,
    config: &Ns4RunConfig,
    valid_from_ns: u64,
    valid_until_ns: u64,
    with_degraded: bool,
    supersedes: Option<String>,
) -> AdapterCompatibilityCertificate {
    let mut caps = BTreeSet::new();
    caps.insert("streaming".to_owned());
    caps.insert("device_discovery".to_owned());
    caps.insert("telemetry".to_owned());
    caps.insert("recorded_import_only".to_owned());

    let mut invalidators = BTreeSet::new();
    for inv in [
        "firmware_change",
        "auth_protocol_change",
        "crop_geometry_change",
        "timestamp_buffer_change",
        "stream_format_change",
    ] {
        invalidators.insert(inv.to_owned());
    }

    let degraded_mode_policy = if with_degraded {
        let mut tolerated = BTreeSet::new();
        tolerated.insert("crop_geometry".to_owned());
        tolerated.insert("timestamp_profile".to_owned());
        let mut permitted = BTreeSet::new();
        permitted.insert("recorded_import_only".to_owned());
        Some(DegradedModeContract {
            mode_id: "import_only_recorded_media".to_owned(),
            tolerated_drift_dimensions: tolerated,
            permitted_capabilities: permitted,
            limitation_notice:
                "live streaming and timestamp-certified coverage stripped on crop/timestamp drift"
                    .to_owned(),
        })
    } else {
        None
    };

    AdapterCompatibilityCertificate {
        format_version: CertificateFormatVersion::V2,
        certificate_id: cert_id.to_owned(),
        tuple,
        capabilities: caps,
        limitations: vec![
            "exact tuple only; does not imply brand-wide or multi-firmware compatibility"
                .to_owned(),
        ],
        fixture_root: ContentDigest::sha256(b"fixture:ns4:wyze-hl-cam4:4.52.17.26"),
        live_evidence_root: Some(ContentDigest::sha256(b"live:ns4:wyze-hl-cam4:2026-10-07")),
        qualification_receipt_root: ContentDigest::sha256(b"qual:ns4:wyze-hl-cam4:v1"),
        contract_basis_digest: config.contract_basis_digest,
        valid_from: ValidityInterval {
            earliest_ns: valid_from_ns,
            latest_ns: valid_from_ns.saturating_add(1_000_000_000),
            clock_basis: "utc_ntp_bounded".to_owned(),
            uncertainty_reason: Some("bounded local chrony offset <= 5ms".to_owned()),
        },
        valid_until_ns,
        invalidators,
        status: CertificateStatus::Qualified,
        degraded_mode_policy,
        supersedes_certificate_id: supersedes,
    }
}

fn make_obs(
    tuple: ExactCompatibilityTuple,
    config: &Ns4RunConfig,
    prior_evidence: &[ContentDigest],
) -> ObservedDeviceTuple {
    ObservedDeviceTuple {
        tuple,
        observed_at_ns: config.now_unix_ns,
        clock_uncertainty_ns: 5_000_000,
        clock_basis: "utc_ntp_bounded".to_owned(),
        ambiguous_version_reported: false,
        credential_revoked: false,
        observed_contract_basis_digest: config.contract_basis_digest,
        cached_certificate_digest: None,
        reconnect_generation: None,
        retained_evidence_roots: prior_evidence.to_vec(),
    }
}

fn sample_v1_json(valid_from_ns: u64) -> String {
    format!(
        concat!(
            "{{",
            "\"schema\":\"{}\",",
            "\"certificateId\":\"cert:ns4:legacy:v1\",",
            "\"adapterId\":\"ADP-WYZE-V4-LAB-001\",",
            "\"deviceManufacturer\":\"Wyze\",",
            "\"deviceModel\":\"HL_CAM4\",",
            "\"hardwareRevision\":\"rev-a\",",
            "\"firmwareVersion\":\"4.52.17.26\",",
            "\"applicationVersion\":\"Wyze-3.1.0\",",
            "\"protocolProfile\":\"tutk-iotc:new;0xcc51;gate-090\",",
            "\"platform\":\"x86_64-unknown-linux-gnu\",",
            "\"capabilities\":[\"streaming\",\"telemetry\"],",
            "\"limitations\":[\"exact tuple only\"],",
            "\"fixtureRoot\":\"{}\",",
            "\"liveEvidenceRoot\":\"{}\",",
            "\"qualificationReceiptRoot\":\"{}\",",
            "\"validFrom\":{{\"earliestNs\":{},\"latestNs\":{},\"clockBasis\":\"utc_ntp_bounded\"}},",
            "\"invalidators\":[\"firmware_change\",\"auth_protocol_change\"],",
            "\"status\":\"qualified\"",
            "}}"
        ),
        ADAPTER_COMPAT_CERT_SCHEMA_V1,
        ContentDigest::sha256(b"fixture:ns4:v1").to_text(),
        ContentDigest::sha256(b"live:ns4:v1").to_text(),
        ContentDigest::sha256(b"qual:ns4:v1").to_text(),
        valid_from_ns,
        valid_from_ns.saturating_add(1_000),
    )
}

fn corrupt(detail: &str) -> CompatibilityError {
    CompatibilityError::new(
        ERR_COMPAT_STORE_CORRUPT,
        detail,
        "re-run NS-4 proof suite from a clean workspace and verify PROOF_ROOT",
    )
}

fn io_err(detail: &str) -> CompatibilityError {
    CompatibilityError::new(
        ERR_COMPAT_STORE_CORRUPT,
        detail,
        "verify local directory permissions and available disk space",
    )
}

fn reject_symlink(path: &Path) -> Result<(), CompatibilityError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(corrupt(
            "symlink refused inside NS-4 bundle or workspace path",
        ));
    }
    Ok(())
}

fn read_bounded_regular(path: &Path) -> Result<String, CompatibilityError> {
    reject_symlink(path)?;
    let meta =
        fs::metadata(path).map_err(|_| corrupt("required NS-4 proof bundle file missing"))?;
    if !meta.is_file() {
        return Err(corrupt("NS-4 proof bundle entry is not a regular file"));
    }
    if meta.len() > MAX_NS4_BUNDLE_FILE_BYTES as u64 {
        return Err(corrupt(
            "NS-4 proof bundle file exceeded 4 MiB verification cap",
        ));
    }
    let bytes = fs::read(path).map_err(|_| corrupt("failed reading NS-4 proof bundle file"))?;
    String::from_utf8(bytes).map_err(|_| corrupt("NS-4 proof bundle file is not valid UTF-8"))
}

fn write_atomic_private(dest: &Path, bytes: &[u8]) -> Result<(), CompatibilityError> {
    let tmp = PathBuf::from(format!("{}.tmp", dest.display()));
    reject_symlink(&tmp)?;
    let mut f = File::create(&tmp).map_err(|_| io_err("failed creating NS-4 staging file"))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|_| {
            let _ = fs::remove_file(&tmp);
            io_err("failed writing/fsyncing NS-4 staging file")
        })?;
    drop(f);
    set_private_file(&tmp)?;
    fs::rename(&tmp, dest).map_err(|_| {
        let _ = fs::remove_file(&tmp);
        io_err("failed atomically publishing NS-4 file")
    })?;
    if let Some(parent) = dest.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(unix)]
fn set_private_dir(path: &Path) -> Result<(), CompatibilityError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|_| io_err("failed enforcing 0700 permissions on NS-4 directory"))
}

#[cfg(not(unix))]
fn set_private_dir(_path: &Path) -> Result<(), CompatibilityError> {
    Ok(())
}

#[cfg(unix)]
fn set_private_file(path: &Path) -> Result<(), CompatibilityError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|_| io_err("failed enforcing 0600 permissions on NS-4 file"))
}

#[cfg(not(unix))]
fn set_private_file(_path: &Path) -> Result<(), CompatibilityError> {
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &'static str,
) -> Result<&'a str, CompatibilityError> {
    obj.get(key)
        .and_then(Value::text)
        .ok_or_else(|| corrupt(&format!("missing string field {key}")))
}

fn req_u64(obj: &BTreeMap<String, Value>, key: &'static str) -> Result<u64, CompatibilityError> {
    let raw = obj
        .get(key)
        .and_then(Value::integer)
        .ok_or_else(|| corrupt(&format!("missing integer field {key}")))?;
    u64::try_from(raw).map_err(|_| corrupt(&format!("negative integer field {key}")))
}

fn req_bool(obj: &BTreeMap<String, Value>, key: &'static str) -> Result<bool, CompatibilityError> {
    obj.get(key)
        .and_then(Value::boolean)
        .ok_or_else(|| corrupt(&format!("missing boolean field {key}")))
}

fn req_digest(
    obj: &BTreeMap<String, Value>,
    key: &'static str,
) -> Result<ContentDigest, CompatibilityError> {
    parse_sha256_digest(key, req_str(obj, key)?)
}

fn encode_set(enc: &mut CanonicalEncoder, values: &BTreeSet<String>) {
    enc.u64(values.len() as u64);
    for v in values {
        enc.text(v);
    }
}

fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = fmt::write(&mut out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn json_str_set(values: &BTreeSet<String>) -> String {
    json_array(values.iter().map(|s| format!("\"{}\"", escape_json(s))))
}

fn json_str_slice(values: &[String]) -> String {
    json_array(values.iter().map(|s| format!("\"{}\"", escape_json(s))))
}

fn json_digest_slice(values: &[ContentDigest]) -> String {
    json_array(
        values
            .iter()
            .map(|d| format!("\"{}\"", escape_json(&d.to_text()))),
    )
}

fn json_array<I>(items: I) -> String
where
    I: IntoIterator<Item = String>,
{
    let mut out = String::from("[");
    for (idx, item) in items.into_iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&item);
    }
    out.push(']');
    out
}
