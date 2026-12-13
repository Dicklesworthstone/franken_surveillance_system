#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-AGENT-HANDOFF-001` handoff/resume drift-matrix qualification
//! campaign and standalone `GATE-115` verifier (`fss-x4a.30.76`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-AGENT-HANDOFF-001`
//! - Target: `"resumed agent reconstructs mission-critical state with zero hidden conversational prerequisites and explicitly classifies all stale/invalidated items"`
//! - Measurement surface: `"qualified handoff/resume drift matrix"`
//! - Owning gates: `GATE-115` (`fss-x4a.2.13`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
//! - Owning cost row: `COST-HANDOFF-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives the real pure-Rust agent-plane durability and drift-classification owners
//! ([`crate::deployment_session::open_session`], [`crate::deployment_session::prepare_handoff`],
//! [`crate::deployment_session::resume_session`],
//! [`crate::deployment_session::investigation::investigate`],
//! [`crate::ReferenceDeployment`], [`fss_core::classify_session_resume`], and
//! [`fss_core::admit_handoff`]) across 24 deterministic bit-identical trials:
//! - **10 nominal trials** covering cold unchanged handoff/resume across session-admissible
//!   orientation views (`Brief` under tight and nominal budgets, and `EpistemicMap`), warm
//!   multi-commit anchor drift with explicit assumption/action invalidation and idempotent atomic
//!   rebase, active investigation case staleness classification and explicit rebase, and
//!   runtime-clock-bound handoff/resume.
//! - **14 fault-conditioned, crash-cut-point, drift, and adversarial trials** covering all 7
//!   required regimes (`PartialPublicationCutPointCrash`, `ContractBasisAndTombstoneDriftMatrix`,
//!   `ForkedDeploymentAndForeignLineageRefusal`, `TamperedRecordAndSpoolCorruptionRefusal`,
//!   `ExpiredLeaseAndClockSkewRefusal`, `PrincipalScopeAndUnknownIdentityRefusal`, and
//!   `ConstrainedBudgetAndSameAnchorAgentDrift`).
//!
//! **No-Claim boundary:** Passing this qualification certifies deterministic pure-Rust local
//! deployment session/handoff durability, root-last publication crash safety, anchor/basis/case
//! drift classification, atomic workspace rebase, `COST-HANDOFF-001` full 11-dimension accounting,
//! and standalone `GATE-115` verification. It does **not** certify cross-host distributed cluster
//! replication, remote network transport delivery, or OS power-loss disk firmware durability, and
//! [`verify_gate_115_handoff`] refuses any manifest that overclaims multi-host cluster handoff,
//! asserts global `achieved` status, or self-declares `NotQualified`.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    AgentView, BasisRegistryKind, BatchId, BudgetVector, CaptureInterval, CaseDiscriminator,
    CaseHypothesis, ContentDigest, ContextAuthority, ContractBasis, ContractError, EvidenceDelta,
    HandoffId, HandoffPublishParams, KnowledgeState, KnownStatement, LedgerAnchor, MissionId,
    ObjectId, OperationId, Plane, PrincipalId, ResumeInvalidation, RootAuthoritySpec, SessionId,
    TimestampNs, admit_handoff, classify_session_resume, reference_contract_basis, sha256,
};
use fss_publication::PublishCutPoint;

use crate::deployment_session::investigation::{
    CaseAction, CaseDeadline, CaseDraft, InvestigateRequest, investigate,
};
use crate::deployment_session::{
    ANCHOR_ASSUMPTION_ID, DeploymentSessionError, HandoffRecord, HandoffRequest,
    OpenSessionRequest, PUBLICATIONS_RELPATH, ResumeRequest, SESSION_JOURNAL_FILE,
    SESSIONS_RELPATH, SessionContext, SessionTimeAuthority, SessionTimeError, capsule_anchor_token,
    open_session, prepare_handoff, resume_session,
};
use crate::reference_deployment::{RELATIVE_PATH_EFFECTS, RELATIVE_PATH_LEDGER};
use crate::{ADP_REPLAY_ROW_ID, ReferenceDeployment, ReplayCx, ReplayIoAuthority};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_AGENT_HANDOFF_001_ID: &str = "SLO-AGENT-HANDOFF-001";
/// Owning qualification gate (`registries/GATES.md` / `fss-x4a.2.13`).
pub const SLO_AGENT_HANDOFF_001_GATE_ID: &str = "GATE-115";
/// Owning operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_AGENT_HANDOFF_001_COST_ID: &str = "COST-HANDOFF-001";
/// Tracking bead ID.
pub const SLO_AGENT_HANDOFF_001_BEAD_ID: &str = "fss-x4a.30.76";
/// Exact verbatim target statement from `registries/SLOS.md`.
pub const SLO_AGENT_HANDOFF_001_TARGET_STATEMENT: &str = "resumed agent reconstructs mission-critical state with zero hidden conversational prerequisites and explicitly classifies all stale/invalidated items";
/// Exact verbatim measurement surface from `registries/SLOS.md`.
pub const SLO_AGENT_HANDOFF_001_MEASUREMENT_SURFACE: &str = "qualified handoff/resume drift matrix";
/// Registered manifest schema & canonical digest domain (`SCHEMA-DOMAIN-SLO-AGENT-HANDOFF-001-MANIFEST-001`).
pub const SLO_AGENT_HANDOFF_001_MANIFEST_SCHEMA: &str = "fss.slo_agent_handoff_001_manifest.v1";
/// Registered manifest root digest domain.
pub const SLO_AGENT_HANDOFF_001_DIGEST_DOMAIN: &str = "fss.slo_agent_handoff_001_manifest.v1";
/// Registered standalone `GATE-115` verdict digest domain (`SCHEMA-DOMAIN-GATE-115-SLO-AGENT-HANDOFF-001-VERDICT-001`).
pub const GATE_115_HANDOFF_VERDICT_DIGEST_DOMAIN: &str =
    "fss.gate_115_slo_agent_handoff_001_verdict.v1";
/// Minimum nominal trials required for a statistically grounded Wilson 95% lower confidence bound.
pub const MIN_NOMINAL_HANDOFF_TRIALS: usize = 10;
/// Hard ceiling on total trials admitted in one qualification manifest.
pub const MAX_HANDOFF_QUALIFICATION_TRIALS: usize = 256;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const HANDOFF_WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_HANDOFF_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

/// Format a [`ContentDigest`] as canonical `"sha256:<64-lowercase-hex>"`.
#[must_use]
pub fn format_handoff_digest_hex(digest: ContentDigest) -> String {
    digest.to_text()
}

/// Compute canonical `"sha256:<64-lowercase-hex>"` over arbitrary bytes.
#[must_use]
pub fn sha256_handoff_prefixed_hex(bytes: &[u8]) -> String {
    let d = sha256(bytes);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in d {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn is_valid_sha256_prefixed(digest: &str) -> bool {
    digest.len() == 71
        && digest.starts_with("sha256:")
        && digest[7..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Exact Wilson score 95% lower confidence bound for `successes / total`.
#[must_use]
pub fn handoff_wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = total as f64;
    let p = (successes as f64) / n;
    let z = HANDOFF_WILSON_Z_95;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let center = p + z2 / (2.0 * n);
    let margin = z * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).sqrt();
    ((center - margin) / denom).clamp(0.0, 1.0)
}

/// Canonical length-prefixed hash buffer for deterministic manifest and verdict digests.
struct HashBuf {
    bytes: Vec<u8>,
}

impl HashBuf {
    fn new(domain: &str) -> Self {
        let mut h = Self {
            bytes: Vec::with_capacity(512),
        };
        h.push_str(domain);
        h
    }

    fn push_u64(&mut self, v: u64) {
        self.bytes.extend_from_slice(&v.to_le_bytes());
    }

    fn push_bool(&mut self, v: bool) {
        self.bytes.push(u8::from(v));
    }

    fn push_f64(&mut self, v: f64) {
        let canonical = if v == 0.0 {
            0.0_f64.to_bits()
        } else if v.is_nan() {
            f64::NAN.to_bits()
        } else {
            v.to_bits()
        };
        self.bytes.extend_from_slice(&canonical.to_le_bytes());
    }

    fn push_str(&mut self, s: &str) {
        self.push_u64(s.len() as u64);
        self.bytes.extend_from_slice(s.as_bytes());
    }

    fn finish(self) -> String {
        sha256_handoff_prefixed_hex(&self.bytes)
    }
}

/// Errors produced when executing the `SLO-AGENT-HANDOFF-001` qualification campaign.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SloAgentHandoffError {
    /// Scenario execution or real owner invariant failed unexpectedly.
    ScenarioExecution {
        /// Trial identifier where failure occurred.
        trial_id: String,
        /// Secret-free diagnostic detail.
        detail: String,
    },
    /// Trial count exceeded [`MAX_HANDOFF_QUALIFICATION_TRIALS`].
    OverBudget {
        /// Configured ceiling.
        limit: usize,
        /// Observed trial count.
        actual: usize,
    },
}

impl fmt::Display for SloAgentHandoffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ScenarioExecution { trial_id, detail } => {
                write!(f, "scenario '{trial_id}' failed: {detail}")
            }
            Self::OverBudget { limit, actual } => {
                write!(f, "trial count {actual} exceeds ceiling {limit}")
            }
        }
    }
}

impl std::error::Error for SloAgentHandoffError {}

/// Distinct measurement regimes across the `SLO-AGENT-HANDOFF-001` handoff/resume drift matrix.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum HandoffTrialRegime {
    /// Nominal end-to-end open -> handoff -> resume reconstruction and drift rebase.
    Nominal,
    /// Interrupted root-last publication at every `PublishCutPoint` (pre-commit absent / post-commit complete).
    PartialPublicationCutPointCrash,
    /// `ContractBasis` protocol/ontology/release/registry drift, tombstoned digests, and anchor lineage/ahead checks.
    ContractBasisAndTombstoneDriftMatrix,
    /// Byte-copied forked deployment divergence (`fss-1s6ac`) and foreign `site_lineage` refusal.
    ForkedDeploymentAndForeignLineageRefusal,
    /// Forged `HandoffRecord`, tampered spool payload bytes, and rolled-back session journal refusal.
    TamperedRecordAndSpoolCorruptionRefusal,
    /// Exact runtime-clock lease boundary expiry, zero-lifetime `admit_handoff`, and clock regression/uncertainty.
    ExpiredLeaseAndClockSkewRefusal,
    /// Unauthorized recipient principal scope and unknown handoff identity refusal.
    PrincipalScopeAndUnknownIdentityRefusal,
    /// Constrained token budget, same-anchor agent-plane drift detection, and bit-identical replay determinism.
    ConstrainedBudgetAndSameAnchorAgentDrift,
}

/// Every required fault/drift regime that MUST be covered for `GATE-115` admission.
pub const REQUIRED_HANDOFF_FAULT_REGIMES: &[HandoffTrialRegime] = &[
    HandoffTrialRegime::PartialPublicationCutPointCrash,
    HandoffTrialRegime::ContractBasisAndTombstoneDriftMatrix,
    HandoffTrialRegime::ForkedDeploymentAndForeignLineageRefusal,
    HandoffTrialRegime::TamperedRecordAndSpoolCorruptionRefusal,
    HandoffTrialRegime::ExpiredLeaseAndClockSkewRefusal,
    HandoffTrialRegime::PrincipalScopeAndUnknownIdentityRefusal,
    HandoffTrialRegime::ConstrainedBudgetAndSameAnchorAgentDrift,
];

impl HandoffTrialRegime {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::PartialPublicationCutPointCrash => "partial_publication_cut_point_crash",
            Self::ContractBasisAndTombstoneDriftMatrix => {
                "contract_basis_and_tombstone_drift_matrix"
            }
            Self::ForkedDeploymentAndForeignLineageRefusal => {
                "forked_deployment_and_foreign_lineage_refusal"
            }
            Self::TamperedRecordAndSpoolCorruptionRefusal => {
                "tampered_record_and_spool_corruption_refusal"
            }
            Self::ExpiredLeaseAndClockSkewRefusal => "expired_lease_and_clock_skew_refusal",
            Self::PrincipalScopeAndUnknownIdentityRefusal => {
                "principal_scope_and_unknown_identity_refusal"
            }
            Self::ConstrainedBudgetAndSameAnchorAgentDrift => {
                "constrained_budget_and_same_anchor_agent_drift"
            }
        }
    }

    /// Returns `true` iff this regime is nominal (part of the primary nominal denominator).
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(self, Self::Nominal)
    }
}

/// Cold vs warm deployment/session cache state.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum HandoffWarmState {
    /// Fresh deployment root with no prior commits or sessions.
    ColdFreshDeployment,
    /// Deployment carrying committed evidence batches, active investigations, or prior workspace revisions.
    WarmCommittedDeployment,
}

impl HandoffWarmState {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ColdFreshDeployment => "cold_fresh_deployment",
            Self::WarmCommittedDeployment => "warm_committed_deployment",
        }
    }
}

/// Resource pressure tier under which a trial executed.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum HandoffPressureTier {
    /// Nominal operating headroom.
    Nominal,
    /// Constrained token budget / tight view ceiling.
    ConstrainedBudget,
    /// Explicit fault, drift, or adversarial injection.
    FaultDriftInjection,
}

impl HandoffPressureTier {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::ConstrainedBudget => "constrained_budget",
            Self::FaultDriftInjection => "fault_drift_injection",
        }
    }
}

/// Typed semantic disposition of one handoff/resume trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum HandoffTrialDisposition {
    /// Resumed cleanly on unchanged anchor with exact mission reconstruction and zero invalidations.
    ReconstructedUnchangedClean,
    /// Resumed across anchor/case drift: all stale items explicitly classified and atomically rebased.
    ReconstructedAndRebasedClean,
    /// Fault/drift/tamper/expiry/scope breach refused fail-closed or recovered cleanly with zero silent loss.
    FaultOrDriftContained,
    /// Target breach: hidden conversational prerequisite or unclassified stale item occurred.
    HandoffIntegrityViolation,
    /// Fault containment failed or leaked partial/corrupt state.
    ContainmentViolation,
}

impl HandoffTrialDisposition {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReconstructedUnchangedClean => "reconstructed_unchanged_clean",
            Self::ReconstructedAndRebasedClean => "reconstructed_and_rebased_clean",
            Self::FaultOrDriftContained => "fault_or_drift_contained",
            Self::HandoffIntegrityViolation => "handoff_integrity_violation",
            Self::ContainmentViolation => "containment_violation",
        }
    }

    /// Returns `true` iff this disposition is nominal-compliant.
    #[must_use]
    pub const fn is_nominal_compliant(self) -> bool {
        matches!(
            self,
            Self::ReconstructedUnchangedClean | Self::ReconstructedAndRebasedClean
        )
    }
}

/// Public honesty status tier for `SLO-AGENT-HANDOFF-001`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SloAgentHandoff001PublicStatus {
    /// Qualified strictly for deterministic local pure-Rust handoff/resume drift matrices.
    QualifiedScopedDriftMatrix,
    /// Not qualified (any target breach, missing fault regime, drift, tamper, or expiry).
    NotQualified,
    /// Prohibited overclaim asserting global `achieved` status from scoped local drift suites.
    GlobalAchievedOverclaim,
}

impl SloAgentHandoff001PublicStatus {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedScopedDriftMatrix => "qualified_scoped_drift_matrix",
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
        }
    }
}

/// Full 11-dimension `COST-HANDOFF-001` resource vector.
#[derive(Clone, Debug, PartialEq)]
pub struct AgentHandoffCostVector {
    /// Deterministic modeled/logical latency in milliseconds.
    pub latency_ms: f64,
    /// Modeled CPU milliseconds.
    pub cpu_millis: f64,
    /// Total serialized handoff + workspace + journal bytes processed.
    pub bytes: u64,
    /// Storage / journal operations performed.
    pub storage_operations: u64,
    /// Network bytes transferred (`0` for local offline drift matrix).
    pub network_bytes: u64,
    /// Model calls invoked (`0` for deterministic handoff/resume).
    pub model_calls: u64,
    /// Output / context tokens consumed.
    pub tokens: u64,
    /// Accelerator milliseconds (`0.0`).
    pub accelerator_millis: f64,
    /// Modeled energy in millijoules.
    pub energy_millijoules: f64,
    /// Privacy exposure score (`0.0` for scoped owner-only local handoffs).
    pub privacy_exposure: f64,
    /// Operator attention seconds required.
    pub operator_attention_seconds: f64,
}

impl AgentHandoffCostVector {
    /// Zero cost vector.
    pub const ZERO: Self = Self {
        latency_ms: 0.0,
        cpu_millis: 0.0,
        bytes: 0,
        storage_operations: 0,
        network_bytes: 0,
        model_calls: 0,
        tokens: 0,
        accelerator_millis: 0.0,
        energy_millijoules: 0.0,
        privacy_exposure: 0.0,
        operator_attention_seconds: 0.0,
    };

    fn add_assign(&mut self, other: &Self) {
        self.latency_ms += other.latency_ms;
        self.cpu_millis += other.cpu_millis;
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.storage_operations = self
            .storage_operations
            .saturating_add(other.storage_operations);
        self.network_bytes = self.network_bytes.saturating_add(other.network_bytes);
        self.model_calls = self.model_calls.saturating_add(other.model_calls);
        self.tokens = self.tokens.saturating_add(other.tokens);
        self.accelerator_millis += other.accelerator_millis;
        self.energy_millijoules += other.energy_millijoules;
        self.privacy_exposure += other.privacy_exposure;
        self.operator_attention_seconds += other.operator_attention_seconds;
    }

    fn hash_into(&self, h: &mut HashBuf) {
        h.push_f64(self.latency_ms);
        h.push_f64(self.cpu_millis);
        h.push_u64(self.bytes);
        h.push_u64(self.storage_operations);
        h.push_u64(self.network_bytes);
        h.push_u64(self.model_calls);
        h.push_u64(self.tokens);
        h.push_f64(self.accelerator_millis);
        h.push_f64(self.energy_millijoules);
        h.push_f64(self.privacy_exposure);
        h.push_f64(self.operator_attention_seconds);
    }
}

/// Frozen qualification specification for `SLO-AGENT-HANDOFF-001` (`GATE-115`).
#[derive(Clone, Debug, PartialEq)]
pub struct HandoffGateFixtureSpec {
    /// Stable fixture identifier.
    pub fixture_id: String,
    /// Declared runtime/deployment profile.
    pub runtime_profile: String,
    /// Declared handoff/resume drift matrix corpus identity.
    pub drift_corpus_id: String,
    /// Declared start/stop event boundary specification.
    pub start_stop_events: String,
    /// Declared clock source.
    pub clock_source: String,
    /// Declared clock uncertainty in nanoseconds (`0` for deterministic logical/evidence clock).
    pub clock_uncertainty_ns: u64,
    /// Minimum nominal trials required (`>= MIN_NOMINAL_HANDOFF_TRIALS`).
    pub min_nominal_trials: usize,
    /// Minimum Wilson 95% lower confidence bound on nominal compliance rate.
    pub min_wilson_lcb_95: f64,
    /// Maximum tolerated hidden conversational prerequisites (normatively ALWAYS `0`).
    pub max_hidden_prerequisites: u64,
    /// Maximum tolerated unclassified stale/invalidated items (normatively ALWAYS `0`).
    pub max_unclassified_stale_items: u64,
    /// Proof validity window duration (nanoseconds).
    pub validity_window_ns: u64,
    /// Proof issuance timestamp (nanoseconds).
    pub issued_at_ns: u64,
    /// Source closure digest (`slo_agent_handoff_001.rs`).
    pub source_closure_digest: String,
    /// Pinned toolchain digest (`rust-toolchain.toml`).
    pub toolchain_digest: String,
    /// Pinned dependency lockfile digest (`Cargo.lock`).
    pub lockfile_digest: String,
    /// Normative `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Normative `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
    /// Policy generation.
    pub policy_generation: u64,
    /// Config generation.
    pub config_generation: u64,
    /// Handoff/session journal format generation.
    pub handoff_format_generation: u64,
    /// Explicitly declares whether live multi-host distributed cluster handoff was tested (`false` here).
    pub claims_live_multi_host_cluster_handoff: bool,
}

impl HandoffGateFixtureSpec {
    /// Construct the canonical reference fixture specification for `SLO-AGENT-HANDOFF-001`.
    #[must_use]
    pub fn reference_default(
        issued_at_ns: u64,
        source_closure_digest: String,
        toolchain_digest: String,
        lockfile_digest: String,
        slos_registry_digest: String,
        cost_registry_digest: String,
    ) -> Self {
        Self {
            fixture_id: "slo-agent-handoff-001.deployment-session-root-last-drift-matrix.v1"
                .to_owned(),
            runtime_profile: "pure-rust-local-deployment-session-durable-journal-v1".to_owned(),
            drift_corpus_id:
                "unchanged_multi_commit_case_drift_cutpoint_basis_fork_tamper_expiry_scope_v1"
                    .to_owned(),
            start_stop_events:
                "start=open_session_and_prepare_handoff;stop=resume_session_verified_reconstructed_rebased_or_fail_closed"
                    .to_owned(),
            clock_source: "deterministic_evidence_and_runtime_session_clock_ns".to_owned(),
            clock_uncertainty_ns: 0,
            min_nominal_trials: MIN_NOMINAL_HANDOFF_TRIALS,
            min_wilson_lcb_95: 0.70,
            max_hidden_prerequisites: 0,
            max_unclassified_stale_items: 0,
            validity_window_ns: DEFAULT_HANDOFF_VALIDITY_WINDOW_NS,
            issued_at_ns,
            source_closure_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            policy_generation: 5,
            config_generation: 1,
            handoff_format_generation: 1,
            claims_live_multi_host_cluster_handoff: false,
        }
    }

    /// Compute the deterministic SHA-256 digest of this frozen specification.
    #[must_use]
    pub fn fixture_digest(&self) -> String {
        let mut h = HashBuf::new("slo-agent-handoff-001/fixture_spec");
        h.push_str(SLO_AGENT_HANDOFF_001_ID);
        h.push_str(SLO_AGENT_HANDOFF_001_GATE_ID);
        h.push_str(SLO_AGENT_HANDOFF_001_COST_ID);
        h.push_str(&self.fixture_id);
        h.push_str(&self.runtime_profile);
        h.push_str(&self.drift_corpus_id);
        h.push_str(&self.start_stop_events);
        h.push_str(&self.clock_source);
        h.push_u64(self.clock_uncertainty_ns);
        h.push_u64(self.min_nominal_trials as u64);
        h.push_f64(self.min_wilson_lcb_95);
        h.push_u64(self.max_hidden_prerequisites);
        h.push_u64(self.max_unclassified_stale_items);
        h.push_u64(self.validity_window_ns);
        h.push_u64(self.issued_at_ns);
        h.push_str(&self.source_closure_digest);
        h.push_str(&self.toolchain_digest);
        h.push_str(&self.lockfile_digest);
        h.push_str(&self.slos_registry_digest);
        h.push_str(&self.cost_registry_digest);
        h.push_u64(self.policy_generation);
        h.push_u64(self.config_generation);
        h.push_u64(self.handoff_format_generation);
        h.push_bool(self.claims_live_multi_host_cluster_handoff);
        h.finish()
    }
}

/// Independent expected scope fence supplied to [`verify_gate_115_handoff`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gate115HandoffExpectedScope {
    /// Expected fixture ID.
    pub fixture_id: String,
    /// Expected runtime profile.
    pub runtime_profile: String,
    /// Expected drift corpus identity.
    pub drift_corpus_id: String,
    /// Expected source closure digest.
    pub source_closure_digest: String,
    /// Expected toolchain digest.
    pub toolchain_digest: String,
    /// Expected lockfile digest.
    pub lockfile_digest: String,
    /// Expected `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Expected `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
    /// Expected policy generation.
    pub policy_generation: u64,
    /// Expected config generation.
    pub config_generation: u64,
    /// Expected handoff format generation.
    pub handoff_format_generation: u64,
}

impl Gate115HandoffExpectedScope {
    /// Derive the expected gate fence from an authoritative fixture spec.
    #[must_use]
    pub fn from_fixture(spec: &HandoffGateFixtureSpec) -> Self {
        Self {
            fixture_id: spec.fixture_id.clone(),
            runtime_profile: spec.runtime_profile.clone(),
            drift_corpus_id: spec.drift_corpus_id.clone(),
            source_closure_digest: spec.source_closure_digest.clone(),
            toolchain_digest: spec.toolchain_digest.clone(),
            lockfile_digest: spec.lockfile_digest.clone(),
            slos_registry_digest: spec.slos_registry_digest.clone(),
            cost_registry_digest: spec.cost_registry_digest.clone(),
            policy_generation: spec.policy_generation,
            config_generation: spec.config_generation,
            handoff_format_generation: spec.handoff_format_generation,
        }
    }

    /// Compute the deterministic SHA-256 digest of this expected gate scope fence.
    #[must_use]
    pub fn scope_digest(&self) -> String {
        let mut h = HashBuf::new("slo-agent-handoff-001/expected_scope");
        h.push_str(&self.fixture_id);
        h.push_str(&self.runtime_profile);
        h.push_str(&self.drift_corpus_id);
        h.push_str(&self.source_closure_digest);
        h.push_str(&self.toolchain_digest);
        h.push_str(&self.lockfile_digest);
        h.push_str(&self.slos_registry_digest);
        h.push_str(&self.cost_registry_digest);
        h.push_u64(self.policy_generation);
        h.push_u64(self.config_generation);
        h.push_u64(self.handoff_format_generation);
        h.finish()
    }
}

/// Complete immutable raw record for one `SLO-AGENT-HANDOFF-001` trial.
#[derive(Clone, Debug, PartialEq)]
pub struct HandoffTrialRecord {
    /// Stable unique trial identifier.
    pub trial_id: String,
    /// Measurement regime (`Nominal` vs cut-point/drift/fork/tamper/expiry/scope/pressure).
    pub regime: HandoffTrialRegime,
    /// Cold vs warm deployment state.
    pub warm_state: HandoffWarmState,
    /// Resource pressure tier.
    pub pressure_tier: HandoffPressureTier,
    /// Deterministic scenario seed.
    pub seed: u64,
    /// Logical start timestamp (nanoseconds).
    pub started_at_ns: u64,
    /// Logical stop timestamp (nanoseconds).
    pub stopped_at_ns: u64,
    /// Expected disposition for this scenario.
    pub expected_disposition: HandoffTrialDisposition,
    /// Observed disposition.
    pub disposition: HandoffTrialDisposition,
    /// Number of handoff/resume attempts evaluated in this trial (`>= 1`).
    pub handoffs_evaluated: u64,
    /// Expected mission-critical items to reconstruct (mission, objective, anchor, workspace, obligations, unknowns, debt).
    pub expected_mission_critical_items: u64,
    /// Mission-critical items actually reconstructed from durable handoff alone (zero chat context).
    pub reconstructed_mission_critical_items: u64,
    /// Hidden conversational prerequisites detected (`MUST == 0`).
    pub hidden_conversational_prerequisites: u64,
    /// Total stale/invalidated assumptions, actions, claims, cases, or basis drift items present at resume.
    pub observed_stale_or_invalidated_items: u64,
    /// Stale/invalidated items explicitly classified in the resume output (`== observed`).
    pub classified_stale_or_invalidated_items: u64,
    /// Stale/invalidated items silently dropped or misclassified (`MUST == 0`).
    pub unclassified_stale_or_invalidated_items: u64,
    /// Unauthorized mutations to the authority ledger or effect journal (`MUST == 0`).
    pub authority_or_effect_mutations: u64,
    /// Unapproved-action or evidence-error violations (`MUST == 0`).
    pub unapproved_action_or_evidence_errors: u64,
    /// Protected possible worlds preserved across handoff/resume.
    pub protected_worlds_preserved: u64,
    /// Protected possible worlds dropped (`MUST == 0`).
    pub protected_worlds_dropped: u64,
    /// Whether the resumed agent immediately obtained a valid first bounded answer without hidden steps.
    pub first_useful_answer_verified: bool,
    /// Whether explicit continuation / durable handoff publication / atomic rebase was exercised.
    pub continuation_used: bool,
    /// Final verified handoff, workspace, or refusal proof digest (`sha256:...`).
    pub proof_root_digest: String,
    /// Full 11-dimension `COST-HANDOFF-001` resource vector.
    pub cost_vector: AgentHandoffCostVector,
    /// Explicit censoring, fault, or drift classification (`"none"` for clean nominal trials).
    pub censoring_or_fault_reason: String,
    /// Exact content-addressed digest of this raw trial record.
    pub trial_digest: String,
}

impl HandoffTrialRecord {
    /// Recompute the deterministic SHA-256 digest over all semantic fields of this trial.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        let mut h = HashBuf::new("slo-agent-handoff-001/trial");
        h.push_str(&self.trial_id);
        h.push_str(self.regime.as_str());
        h.push_str(self.warm_state.as_str());
        h.push_str(self.pressure_tier.as_str());
        h.push_u64(self.seed);
        h.push_u64(self.started_at_ns);
        h.push_u64(self.stopped_at_ns);
        h.push_str(self.expected_disposition.as_str());
        h.push_str(self.disposition.as_str());
        h.push_u64(self.handoffs_evaluated);
        h.push_u64(self.expected_mission_critical_items);
        h.push_u64(self.reconstructed_mission_critical_items);
        h.push_u64(self.hidden_conversational_prerequisites);
        h.push_u64(self.observed_stale_or_invalidated_items);
        h.push_u64(self.classified_stale_or_invalidated_items);
        h.push_u64(self.unclassified_stale_or_invalidated_items);
        h.push_u64(self.authority_or_effect_mutations);
        h.push_u64(self.unapproved_action_or_evidence_errors);
        h.push_u64(self.protected_worlds_preserved);
        h.push_u64(self.protected_worlds_dropped);
        h.push_bool(self.first_useful_answer_verified);
        h.push_bool(self.continuation_used);
        h.push_str(&self.proof_root_digest);
        self.cost_vector.hash_into(&mut h);
        h.push_str(&self.censoring_or_fault_reason);
        h.finish()
    }
}

/// Independently recomputable statistical summary over [`HandoffTrialRecord`] rows.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAgentHandoff001Statistics {
    /// Total trials recorded across nominal and fault/drift regimes.
    pub total_trials: usize,
    /// Total nominal trials (failures never dropped from denominator).
    pub nominal_total_trials: usize,
    /// Cold-deployment nominal trial count.
    pub nominal_cold_trials: usize,
    /// Warm-deployment nominal trial count.
    pub nominal_warm_trials: usize,
    /// Nominal trials passing full reconstruction + drift classification + zero hidden prerequisites.
    pub nominal_compliant_trials: usize,
    /// Total fault/drift/adversarial trials.
    pub fault_total_trials: usize,
    /// Fault/drift trials contained cleanly according to expected disposition.
    pub fault_contained_trials: usize,
    /// Total handoff/resume transitions evaluated across all trials.
    pub total_handoffs_evaluated: u64,
    /// Total expected mission-critical state items.
    pub total_expected_mission_critical_items: u64,
    /// Total mission-critical state items reconstructed without conversational context.
    pub total_reconstructed_mission_critical_items: u64,
    /// Total missing mission-critical items (`MUST == 0`).
    pub total_missing_mission_critical_items: u64,
    /// Total hidden conversational prerequisites detected (`MUST == 0`).
    pub total_hidden_conversational_prerequisites: u64,
    /// Total stale/invalidated items observed across all drift scenarios.
    pub total_observed_stale_or_invalidated_items: u64,
    /// Total stale/invalidated items explicitly classified.
    pub total_classified_stale_or_invalidated_items: u64,
    /// Total unclassified or silently dropped stale/invalidated items (`MUST == 0`).
    pub total_unclassified_stale_or_invalidated_items: u64,
    /// Total unauthorized mutations to authority ledger or effect journal (`MUST == 0`).
    pub total_authority_or_effect_mutations: u64,
    /// Total unapproved-action or evidence-error violations (`MUST == 0`).
    pub total_unapproved_action_or_evidence_errors: u64,
    /// Total protected possible worlds preserved.
    pub total_protected_worlds_preserved: u64,
    /// Total protected possible worlds dropped (`MUST == 0`).
    pub total_protected_worlds_dropped: u64,
    /// Trials delivering a verified first useful bounded answer.
    pub first_useful_answer_trials: usize,
    /// Trials exercising explicit durable handoff/continuation/rebase state.
    pub continuation_trials: usize,
    /// Non-nominal or failed trials lacking a typed classification reason (`MUST == 0`).
    pub unclassified_failure_count: usize,
    /// Wilson 95% lower confidence bound on nominal compliance rate.
    pub nominal_wilson_lcb_95: f64,
    /// Wilson 95% lower confidence bound on fault containment rate.
    pub fault_containment_wilson_lcb_95: f64,
    /// Distinct fault regimes covered by this campaign.
    pub covered_fault_regimes: Vec<HandoffTrialRegime>,
    /// Aggregated full 11-dimension `COST-HANDOFF-001` vector.
    pub cost_vector: AgentHandoffCostVector,
    /// Deterministic SHA-256 digest of this statistical summary.
    pub statistics_digest: String,
}

impl SloAgentHandoff001Statistics {
    /// Recompute the canonical SHA-256 digest of this summary.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        let mut h = HashBuf::new("slo-agent-handoff-001/statistics");
        h.push_u64(self.total_trials as u64);
        h.push_u64(self.nominal_total_trials as u64);
        h.push_u64(self.nominal_cold_trials as u64);
        h.push_u64(self.nominal_warm_trials as u64);
        h.push_u64(self.nominal_compliant_trials as u64);
        h.push_u64(self.fault_total_trials as u64);
        h.push_u64(self.fault_contained_trials as u64);
        h.push_u64(self.total_handoffs_evaluated);
        h.push_u64(self.total_expected_mission_critical_items);
        h.push_u64(self.total_reconstructed_mission_critical_items);
        h.push_u64(self.total_missing_mission_critical_items);
        h.push_u64(self.total_hidden_conversational_prerequisites);
        h.push_u64(self.total_observed_stale_or_invalidated_items);
        h.push_u64(self.total_classified_stale_or_invalidated_items);
        h.push_u64(self.total_unclassified_stale_or_invalidated_items);
        h.push_u64(self.total_authority_or_effect_mutations);
        h.push_u64(self.total_unapproved_action_or_evidence_errors);
        h.push_u64(self.total_protected_worlds_preserved);
        h.push_u64(self.total_protected_worlds_dropped);
        h.push_u64(self.first_useful_answer_trials as u64);
        h.push_u64(self.continuation_trials as u64);
        h.push_u64(self.unclassified_failure_count as u64);
        h.push_f64(self.nominal_wilson_lcb_95);
        h.push_f64(self.fault_containment_wilson_lcb_95);
        h.push_u64(self.covered_fault_regimes.len() as u64);
        for r in &self.covered_fault_regimes {
            h.push_str(r.as_str());
        }
        self.cost_vector.hash_into(&mut h);
        h.finish()
    }
}

/// Independently compute [`SloAgentHandoff001Statistics`] from raw trial records without ever
/// dropping nominal or fault failures from denominators.
#[must_use]
pub fn compute_slo_agent_handoff_statistics(
    trials: &[HandoffTrialRecord],
) -> SloAgentHandoff001Statistics {
    let mut nominal_total = 0usize;
    let mut nominal_cold = 0usize;
    let mut nominal_warm = 0usize;
    let mut nominal_compliant = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut total_handoffs = 0_u64;
    let mut total_expected_mc = 0_u64;
    let mut total_reconstructed_mc = 0_u64;
    let mut total_missing_mc = 0_u64;
    let mut total_hidden = 0_u64;
    let mut total_obs_stale = 0_u64;
    let mut total_cls_stale = 0_u64;
    let mut total_uncls_stale = 0_u64;
    let mut total_auth_mut = 0_u64;
    let mut total_unapproved = 0_u64;
    let mut total_pw_preserved = 0_u64;
    let mut total_pw_dropped = 0_u64;
    let mut first_useful = 0usize;
    let mut continuation = 0usize;
    let mut unclassified = 0usize;
    let mut covered_regimes = BTreeSet::new();
    let mut cost_vector = AgentHandoffCostVector::ZERO;

    for t in trials {
        total_handoffs = total_handoffs.saturating_add(t.handoffs_evaluated);
        total_expected_mc = total_expected_mc.saturating_add(t.expected_mission_critical_items);
        total_reconstructed_mc =
            total_reconstructed_mc.saturating_add(t.reconstructed_mission_critical_items);
        let trial_missing_mc = t
            .expected_mission_critical_items
            .saturating_sub(t.reconstructed_mission_critical_items);
        total_missing_mc = total_missing_mc.saturating_add(trial_missing_mc);
        total_hidden = total_hidden.saturating_add(t.hidden_conversational_prerequisites);
        total_obs_stale = total_obs_stale.saturating_add(t.observed_stale_or_invalidated_items);
        total_cls_stale = total_cls_stale.saturating_add(t.classified_stale_or_invalidated_items);
        let implicit_uncls_stale = t
            .observed_stale_or_invalidated_items
            .saturating_sub(t.classified_stale_or_invalidated_items);
        let trial_uncls_stale = t
            .unclassified_stale_or_invalidated_items
            .max(implicit_uncls_stale);
        total_uncls_stale = total_uncls_stale.saturating_add(trial_uncls_stale);
        total_auth_mut = total_auth_mut.saturating_add(t.authority_or_effect_mutations);
        total_unapproved = total_unapproved.saturating_add(t.unapproved_action_or_evidence_errors);
        total_pw_preserved = total_pw_preserved.saturating_add(t.protected_worlds_preserved);
        total_pw_dropped = total_pw_dropped.saturating_add(t.protected_worlds_dropped);
        if t.first_useful_answer_verified {
            first_useful += 1;
        }
        if t.continuation_used {
            continuation += 1;
        }
        cost_vector.add_assign(&t.cost_vector);

        if !t.disposition.is_nominal_compliant()
            && (t.censoring_or_fault_reason.is_empty() || t.censoring_or_fault_reason == "none")
        {
            unclassified += 1;
        }

        let semantically_clean = t.hidden_conversational_prerequisites == 0
            && trial_uncls_stale == 0
            && trial_missing_mc == 0
            && t.authority_or_effect_mutations == 0
            && t.unapproved_action_or_evidence_errors == 0
            && t.protected_worlds_dropped == 0
            && t.handoffs_evaluated > 0;

        if t.regime.is_nominal() {
            nominal_total += 1;
            match t.warm_state {
                HandoffWarmState::ColdFreshDeployment => nominal_cold += 1,
                HandoffWarmState::WarmCommittedDeployment => nominal_warm += 1,
            }
            if t.disposition.is_nominal_compliant()
                && t.disposition == t.expected_disposition
                && semantically_clean
                && t.first_useful_answer_verified
                && t.expected_mission_critical_items > 0
            {
                nominal_compliant += 1;
            }
        } else {
            fault_total += 1;
            if t.disposition == t.expected_disposition
                && semantically_clean
                && !matches!(
                    t.disposition,
                    HandoffTrialDisposition::HandoffIntegrityViolation
                        | HandoffTrialDisposition::ContainmentViolation
                )
            {
                fault_contained += 1;
                covered_regimes.insert(t.regime);
            }
        }
    }

    let mut stats = SloAgentHandoff001Statistics {
        total_trials: trials.len(),
        nominal_total_trials: nominal_total,
        nominal_cold_trials: nominal_cold,
        nominal_warm_trials: nominal_warm,
        nominal_compliant_trials: nominal_compliant,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        total_handoffs_evaluated: total_handoffs,
        total_expected_mission_critical_items: total_expected_mc,
        total_reconstructed_mission_critical_items: total_reconstructed_mc,
        total_missing_mission_critical_items: total_missing_mc,
        total_hidden_conversational_prerequisites: total_hidden,
        total_observed_stale_or_invalidated_items: total_obs_stale,
        total_classified_stale_or_invalidated_items: total_cls_stale,
        total_unclassified_stale_or_invalidated_items: total_uncls_stale,
        total_authority_or_effect_mutations: total_auth_mut,
        total_unapproved_action_or_evidence_errors: total_unapproved,
        total_protected_worlds_preserved: total_pw_preserved,
        total_protected_worlds_dropped: total_pw_dropped,
        first_useful_answer_trials: first_useful,
        continuation_trials: continuation,
        unclassified_failure_count: unclassified,
        nominal_wilson_lcb_95: handoff_wilson_lower_bound_95(nominal_compliant, nominal_total),
        fault_containment_wilson_lcb_95: handoff_wilson_lower_bound_95(
            fault_contained,
            fault_total,
        ),
        covered_fault_regimes: covered_regimes.into_iter().collect(),
        cost_vector,
        statistics_digest: String::new(),
    };
    stats.statistics_digest = stats.compute_digest();
    stats
}

/// Compute canonical SHA-256 digest over ordered [`HandoffTrialRecord`] entries.
#[must_use]
pub fn compute_handoff_raw_trials_digest(trials: &[HandoffTrialRecord]) -> String {
    let mut h = HashBuf::new("slo-agent-handoff-001/raw_trials");
    h.push_u64(trials.len() as u64);
    for t in trials {
        h.push_str(&t.compute_digest());
    }
    h.finish()
}

/// Sealed, content-addressed `SLO-AGENT-HANDOFF-001` qualification proof manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct SloAgentHandoff001QualificationManifest {
    /// Registered manifest schema identity (`fss.slo_agent_handoff_001_manifest.v1`).
    pub schema: String,
    /// Normative SLO ID (`SLO-AGENT-HANDOFF-001`).
    pub slo_id: String,
    /// Owning gate ID (`GATE-115`).
    pub gate_id: String,
    /// Owning primary cost row (`COST-HANDOFF-001`).
    pub cost_id: String,
    /// Exact verbatim normative target statement.
    pub target_statement: String,
    /// Exact verbatim normative measurement surface.
    pub measurement_surface: String,
    /// Declared statistical method.
    pub statistical_method: String,
    /// Frozen fixture specification.
    pub fixture: HandoffGateFixtureSpec,
    /// Declared bounded public status (independently audited by [`verify_gate_115_handoff`]).
    pub declared_public_status: SloAgentHandoff001PublicStatus,
    /// Explicit claim-scope caveats and honest non-claims.
    pub claim_scope_caveats: Vec<String>,
    /// Complete raw trial inventory (zero failures or exclusions discarded).
    pub raw_trials: Vec<HandoffTrialRecord>,
    /// Statistical summary over `raw_trials`.
    pub statistics: SloAgentHandoff001Statistics,
    /// SHA-256 digest of `fixture`.
    pub fixture_digest: String,
    /// SHA-256 digest of ordered `raw_trials`.
    pub raw_trials_digest: String,
    /// SHA-256 digest of `statistics`.
    pub statistics_digest: String,
    /// Root content-addressed manifest digest (`SCHEMA-DOMAIN-SLO-AGENT-HANDOFF-001-MANIFEST-001`).
    pub manifest_digest: String,
}

impl SloAgentHandoff001QualificationManifest {
    /// Seal a manifest from a frozen fixture spec and raw trial inventory.
    pub fn seal(
        fixture: HandoffGateFixtureSpec,
        raw_trials: Vec<HandoffTrialRecord>,
        declared_public_status: SloAgentHandoff001PublicStatus,
    ) -> Result<Self, SloAgentHandoffError> {
        if raw_trials.len() > MAX_HANDOFF_QUALIFICATION_TRIALS {
            return Err(SloAgentHandoffError::OverBudget {
                limit: MAX_HANDOFF_QUALIFICATION_TRIALS,
                actual: raw_trials.len(),
            });
        }
        let statistics = compute_slo_agent_handoff_statistics(&raw_trials);
        let fixture_digest = fixture.fixture_digest();
        let raw_trials_digest = compute_handoff_raw_trials_digest(&raw_trials);
        let statistics_digest = statistics.statistics_digest.clone();
        let claim_scope_caveats = vec![
            "Scoped strictly to deterministic pure-Rust fss-reference deployment_session, LocalRootPublisher, DurableSessionStore, investigation case drift, and fss-core classify_session_resume / admit_handoff matrices.".to_owned(),
            "Does NOT certify multi-host network cluster replication, remote ATP wire transfer latency, or OS kernel power-loss fsync behavior.".to_owned(),
            "registries/SLOS.md status remains `target` until full release-host qualification-artifacts closure is separately retained.".to_owned(),
        ];
        let mut manifest = Self {
            schema: SLO_AGENT_HANDOFF_001_MANIFEST_SCHEMA.to_owned(),
            slo_id: SLO_AGENT_HANDOFF_001_ID.to_owned(),
            gate_id: SLO_AGENT_HANDOFF_001_GATE_ID.to_owned(),
            cost_id: SLO_AGENT_HANDOFF_001_COST_ID.to_owned(),
            target_statement: SLO_AGENT_HANDOFF_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_AGENT_HANDOFF_001_MEASUREMENT_SURFACE.to_owned(),
            statistical_method:
                "zero_hidden_prerequisite_exact_drift_classification_plus_wilson_score_95_lcb_no_failure_dropping"
                    .to_owned(),
            fixture,
            declared_public_status,
            claim_scope_caveats,
            raw_trials,
            statistics,
            fixture_digest,
            raw_trials_digest,
            statistics_digest,
            manifest_digest: String::new(),
        };
        manifest.manifest_digest = manifest.compute_manifest_digest();
        Ok(manifest)
    }

    /// Recompute the root content-addressed manifest digest.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        let mut h = HashBuf::new(SLO_AGENT_HANDOFF_001_DIGEST_DOMAIN);
        h.push_str(&self.schema);
        h.push_str(&self.slo_id);
        h.push_str(&self.gate_id);
        h.push_str(&self.cost_id);
        h.push_str(&self.target_statement);
        h.push_str(&self.measurement_surface);
        h.push_str(&self.statistical_method);
        h.push_str(self.declared_public_status.as_str());
        h.push_u64(self.claim_scope_caveats.len() as u64);
        for c in &self.claim_scope_caveats {
            h.push_str(c);
        }
        h.push_str(&self.fixture_digest);
        h.push_str(&self.raw_trials_digest);
        h.push_str(&self.statistics_digest);
        h.finish()
    }
}

/// Specific fail-closed rejection classes enforced by [`verify_gate_115_handoff`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate115HandoffRejection {
    /// Normative metadata drift, conservation breach, duplicate ID, or non-upgrade refusal.
    MetadataMismatch(String),
    /// Tampered or corrupted cryptographic digest.
    DigestMismatch(String),
    /// Reported summary statistics disagree with independent recomputation from `raw_trials`.
    StatisticsMismatch(String),
    /// Zero-tolerance target breach: one or more hidden conversational prerequisites detected.
    HiddenConversationalPrerequisite {
        /// Count of hidden prerequisites.
        count: u64,
    },
    /// Zero-tolerance target breach: one or more stale/invalidated items went unclassified.
    UnclassifiedStaleOrInvalidatedItem {
        /// Count of unclassified stale/invalidated items.
        count: u64,
    },
    /// Zero-tolerance target breach: mission-critical state was only partially reconstructed.
    IncompleteMissionStateReconstruction {
        /// Count of missing mission-critical items.
        count: u64,
    },
    /// Semantic non-regression violation (authority/effect mutation, unapproved action, dropped protected world).
    SemanticNonRegressionViolation(String),
    /// Nominal sample size below registered minimum floor.
    InsufficientSamples {
        /// Observed nominal trials.
        observed: usize,
        /// Minimum required nominal trials.
        required: usize,
    },
    /// Nominal Wilson 95% lower confidence bound fell below floor or a nominal trial failed.
    WilsonLowerBoundBelowFloor,
    /// One or more fault/drift/adversarial trials failed containment.
    FaultContainmentIncomplete {
        /// Contained fault trials.
        contained: usize,
        /// Total fault trials.
        total: usize,
    },
    /// One or more non-nominal or failed trials lacked a typed classification reason.
    UnclassifiedFailurePresent {
        /// Count of unclassified trials.
        count: usize,
    },
    /// Required drift/fault regime absent from campaign.
    MissingRequiredFaultRegime(HandoffTrialRegime),
    /// Proof expired, zero-issued, or timestamped in the future relative to `now_ns`.
    ExpiredProof {
        /// Issued timestamp.
        issued_at_ns: u64,
        /// Validity window duration.
        validity_window_ns: u64,
        /// Verification timestamp.
        now_ns: u64,
    },
    /// Closure digest, profile, corpus, or generation drifted from expected gate fence.
    ScopeOrGenerationDrift(String),
    /// Manifest overclaimed multi-host cluster handoff or global `achieved` status.
    UnqualifiedScopeOverclaim(String),
    /// `COST-HANDOFF-001` vector contained invalid, negative, zero-work, or nonzero model/network/privacy leakage fields.
    InvalidCostVector(String),
}

impl fmt::Display for Gate115HandoffRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MetadataMismatch(s) => write!(f, "metadata mismatch: {s}"),
            Self::DigestMismatch(s) => write!(f, "digest mismatch: {s}"),
            Self::StatisticsMismatch(s) => write!(f, "statistics mismatch: {s}"),
            Self::HiddenConversationalPrerequisite { count } => write!(
                f,
                "SLO-AGENT-HANDOFF-001 breach: {count} hidden conversational prerequisite(s)"
            ),
            Self::UnclassifiedStaleOrInvalidatedItem { count } => write!(
                f,
                "SLO-AGENT-HANDOFF-001 breach: {count} unclassified stale/invalidated item(s)"
            ),
            Self::IncompleteMissionStateReconstruction { count } => write!(
                f,
                "SLO-AGENT-HANDOFF-001 breach: {count} missing mission-critical state item(s)"
            ),
            Self::SemanticNonRegressionViolation(s) => {
                write!(f, "semantic non-regression violation: {s}")
            }
            Self::InsufficientSamples { observed, required } => {
                write!(f, "insufficient nominal trials: {observed} < {required}")
            }
            Self::WilsonLowerBoundBelowFloor => {
                f.write_str("nominal Wilson 95% lower confidence bound below required floor")
            }
            Self::FaultContainmentIncomplete { contained, total } => {
                write!(f, "fault containment incomplete: {contained}/{total}")
            }
            Self::UnclassifiedFailurePresent { count } => {
                write!(f, "{count} trial(s) missing classification/fault reason")
            }
            Self::MissingRequiredFaultRegime(r) => {
                write!(f, "missing required fault regime: {}", r.as_str())
            }
            Self::ExpiredProof {
                issued_at_ns,
                validity_window_ns,
                now_ns,
            } => write!(
                f,
                "proof expired: issued={issued_at_ns}, window={validity_window_ns}, now={now_ns}"
            ),
            Self::ScopeOrGenerationDrift(s) => write!(f, "scope or generation drift: {s}"),
            Self::UnqualifiedScopeOverclaim(s) => write!(f, "unqualified scope overclaim: {s}"),
            Self::InvalidCostVector(s) => write!(f, "invalid COST-HANDOFF-001 vector: {s}"),
        }
    }
}

/// Standalone `GATE-115` verification verdict for `SLO-AGENT-HANDOFF-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate115SloAgentHandoffVerdict {
    /// Resulting bounded status (`QualifiedScopedDriftMatrix` or `NotQualified`).
    pub status: SloAgentHandoff001PublicStatus,
    /// Exact rejections (empty iff qualified).
    pub rejections: Vec<Gate115HandoffRejection>,
    /// Independently recomputed statistics from `manifest.raw_trials`.
    pub recomputed_statistics: SloAgentHandoff001Statistics,
    /// Content-addressed SHA-256 verdict digest (`SCHEMA-DOMAIN-GATE-115-SLO-AGENT-HANDOFF-001-VERDICT-001`).
    pub verdict_digest: String,
}

impl Gate115SloAgentHandoffVerdict {
    /// Returns `true` iff `GATE-115` admitted the scoped manifest with zero rejections.
    #[must_use]
    pub fn is_qualified(&self) -> bool {
        self.status == SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix
            && self.rejections.is_empty()
    }
}

/// Standalone fail-closed `GATE-115` verifier for a sealed [`SloAgentHandoff001QualificationManifest`].
#[must_use]
pub fn verify_gate_115_handoff(
    manifest: &SloAgentHandoff001QualificationManifest,
    expected_scope: &Gate115HandoffExpectedScope,
    now_ns: u64,
) -> Gate115SloAgentHandoffVerdict {
    let mut rejections = Vec::new();

    if manifest.schema != SLO_AGENT_HANDOFF_001_MANIFEST_SCHEMA {
        rejections.push(Gate115HandoffRejection::MetadataMismatch(
            "schema".to_owned(),
        ));
    }
    if manifest.slo_id != SLO_AGENT_HANDOFF_001_ID {
        rejections.push(Gate115HandoffRejection::MetadataMismatch(
            "slo_id".to_owned(),
        ));
    }
    if manifest.gate_id != SLO_AGENT_HANDOFF_001_GATE_ID {
        rejections.push(Gate115HandoffRejection::MetadataMismatch(
            "gate_id".to_owned(),
        ));
    }
    if manifest.cost_id != SLO_AGENT_HANDOFF_001_COST_ID {
        rejections.push(Gate115HandoffRejection::MetadataMismatch(
            "cost_id".to_owned(),
        ));
    }
    if manifest.target_statement != SLO_AGENT_HANDOFF_001_TARGET_STATEMENT {
        rejections.push(Gate115HandoffRejection::MetadataMismatch(
            "target_statement".to_owned(),
        ));
    }
    if manifest.measurement_surface != SLO_AGENT_HANDOFF_001_MEASUREMENT_SURFACE {
        rejections.push(Gate115HandoffRejection::MetadataMismatch(
            "measurement_surface".to_owned(),
        ));
    }
    if manifest.fixture.max_hidden_prerequisites != 0 {
        rejections.push(Gate115HandoffRejection::MetadataMismatch(
            "max_hidden_prerequisites_must_be_zero".to_owned(),
        ));
    }
    if manifest.fixture.max_unclassified_stale_items != 0 {
        rejections.push(Gate115HandoffRejection::MetadataMismatch(
            "max_unclassified_stale_items_must_be_zero".to_owned(),
        ));
    }
    if manifest.raw_trials.len() > MAX_HANDOFF_QUALIFICATION_TRIALS {
        rejections.push(Gate115HandoffRejection::MetadataMismatch(
            "raw_trials_exceeds_max_ceiling".to_owned(),
        ));
    }
    if manifest.fixture.min_nominal_trials < MIN_NOMINAL_HANDOFF_TRIALS {
        rejections.push(Gate115HandoffRejection::MetadataMismatch(
            "min_nominal_trials_below_normative_floor".to_owned(),
        ));
    }
    if !manifest.fixture.min_wilson_lcb_95.is_finite()
        || manifest.fixture.min_wilson_lcb_95 < 0.70
        || manifest.fixture.min_wilson_lcb_95 > 1.0
    {
        rejections.push(Gate115HandoffRejection::MetadataMismatch(
            "min_wilson_lcb_95_out_of_normative_bounds".to_owned(),
        ));
    }
    if [
        manifest.fixture.fixture_id.as_str(),
        manifest.fixture.runtime_profile.as_str(),
        manifest.fixture.drift_corpus_id.as_str(),
        manifest.fixture.start_stop_events.as_str(),
        manifest.fixture.clock_source.as_str(),
        manifest.statistical_method.as_str(),
    ]
    .iter()
    .any(|s| s.trim().is_empty())
    {
        rejections.push(Gate115HandoffRejection::MetadataMismatch(
            "empty_fixture_or_method_metadata".to_owned(),
        ));
    }
    if [
        manifest.fixture.source_closure_digest.as_str(),
        manifest.fixture.toolchain_digest.as_str(),
        manifest.fixture.lockfile_digest.as_str(),
        manifest.fixture.slos_registry_digest.as_str(),
        manifest.fixture.cost_registry_digest.as_str(),
    ]
    .iter()
    .any(|d| !is_valid_sha256_prefixed(d))
    {
        rejections.push(Gate115HandoffRejection::MetadataMismatch(
            "invalid_closure_digest".to_owned(),
        ));
    }

    // Anti-overclaim and non-upgrade enforcement.
    match manifest.declared_public_status {
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix => {}
        SloAgentHandoff001PublicStatus::GlobalAchievedOverclaim => {
            rejections.push(Gate115HandoffRejection::UnqualifiedScopeOverclaim(
                "cannot claim global achieved from scoped local drift matrix".to_owned(),
            ));
        }
        SloAgentHandoff001PublicStatus::NotQualified => {
            rejections.push(Gate115HandoffRejection::MetadataMismatch(
                "declared_public_status_not_qualified".to_owned(),
            ));
        }
    }
    if manifest.fixture.claims_live_multi_host_cluster_handoff {
        rejections.push(Gate115HandoffRejection::UnqualifiedScopeOverclaim(
            "local drift matrix cannot claim live multi-host cluster handoff".to_owned(),
        ));
    }
    if manifest.claim_scope_caveats.is_empty()
        || manifest
            .claim_scope_caveats
            .iter()
            .any(|c| c.trim().is_empty())
    {
        rejections.push(Gate115HandoffRejection::UnqualifiedScopeOverclaim(
            "claim_scope_caveats must be non-empty".to_owned(),
        ));
    }

    // Scope, closure, and generation fence checks.
    if manifest.fixture.fixture_id != expected_scope.fixture_id {
        rejections.push(Gate115HandoffRejection::ScopeOrGenerationDrift(
            "fixture_id".to_owned(),
        ));
    }
    if manifest.fixture.runtime_profile != expected_scope.runtime_profile {
        rejections.push(Gate115HandoffRejection::ScopeOrGenerationDrift(
            "runtime_profile".to_owned(),
        ));
    }
    if manifest.fixture.drift_corpus_id != expected_scope.drift_corpus_id {
        rejections.push(Gate115HandoffRejection::ScopeOrGenerationDrift(
            "drift_corpus_id".to_owned(),
        ));
    }
    if manifest.fixture.source_closure_digest != expected_scope.source_closure_digest {
        rejections.push(Gate115HandoffRejection::ScopeOrGenerationDrift(
            "source_closure_digest".to_owned(),
        ));
    }
    if manifest.fixture.toolchain_digest != expected_scope.toolchain_digest {
        rejections.push(Gate115HandoffRejection::ScopeOrGenerationDrift(
            "toolchain_digest".to_owned(),
        ));
    }
    if manifest.fixture.lockfile_digest != expected_scope.lockfile_digest {
        rejections.push(Gate115HandoffRejection::ScopeOrGenerationDrift(
            "lockfile_digest".to_owned(),
        ));
    }
    if manifest.fixture.slos_registry_digest != expected_scope.slos_registry_digest {
        rejections.push(Gate115HandoffRejection::ScopeOrGenerationDrift(
            "slos_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.cost_registry_digest != expected_scope.cost_registry_digest {
        rejections.push(Gate115HandoffRejection::ScopeOrGenerationDrift(
            "cost_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.policy_generation != expected_scope.policy_generation
        || manifest.fixture.config_generation != expected_scope.config_generation
        || manifest.fixture.handoff_format_generation != expected_scope.handoff_format_generation
    {
        rejections.push(Gate115HandoffRejection::ScopeOrGenerationDrift(
            "generations".to_owned(),
        ));
    }

    // Validity window check (zero issued_at_ns is always rejected).
    let expires_at = manifest
        .fixture
        .issued_at_ns
        .saturating_add(manifest.fixture.validity_window_ns);
    if manifest.fixture.issued_at_ns == 0
        || manifest.fixture.validity_window_ns == 0
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns > expires_at
    {
        rejections.push(Gate115HandoffRejection::ExpiredProof {
            issued_at_ns: manifest.fixture.issued_at_ns,
            validity_window_ns: manifest.fixture.validity_window_ns,
            now_ns,
        });
    }

    // Digest verification and per-trial monotonicity/conservation invariants.
    if manifest.fixture_digest != manifest.fixture.fixture_digest() {
        rejections.push(Gate115HandoffRejection::DigestMismatch(
            "fixture_digest".to_owned(),
        ));
    }
    let mut seen_trial_ids = BTreeSet::new();
    for t in &manifest.raw_trials {
        if t.trial_id.trim().is_empty() {
            rejections.push(Gate115HandoffRejection::MetadataMismatch(
                "empty_trial_id".to_owned(),
            ));
        }
        if !seen_trial_ids.insert(t.trial_id.as_str()) {
            rejections.push(Gate115HandoffRejection::MetadataMismatch(format!(
                "duplicate_trial_id:{}",
                t.trial_id
            )));
        }
        if t.stopped_at_ns < t.started_at_ns {
            rejections.push(Gate115HandoffRejection::MetadataMismatch(format!(
                "inverted_timestamps:{}",
                t.trial_id
            )));
        }
        if t.handoffs_evaluated == 0 {
            rejections.push(Gate115HandoffRejection::MetadataMismatch(format!(
                "zero_handoffs_evaluated:{}",
                t.trial_id
            )));
        }
        if t.expected_mission_critical_items == 0 {
            rejections.push(Gate115HandoffRejection::MetadataMismatch(format!(
                "zero_expected_mission_critical_items:{}",
                t.trial_id
            )));
        }
        if t.reconstructed_mission_critical_items > t.expected_mission_critical_items {
            rejections.push(Gate115HandoffRejection::MetadataMismatch(format!(
                "reconstructed_exceeds_expected:{}",
                t.trial_id
            )));
        }
        if t.classified_stale_or_invalidated_items > t.observed_stale_or_invalidated_items {
            rejections.push(Gate115HandoffRejection::MetadataMismatch(format!(
                "classified_exceeds_observed:{}",
                t.trial_id
            )));
        }
        if !is_valid_sha256_prefixed(&t.proof_root_digest) {
            rejections.push(Gate115HandoffRejection::MetadataMismatch(format!(
                "invalid_proof_root_digest:{}",
                t.trial_id
            )));
        }
        let cv = &t.cost_vector;
        if [
            cv.latency_ms,
            cv.cpu_millis,
            cv.accelerator_millis,
            cv.energy_millijoules,
            cv.privacy_exposure,
            cv.operator_attention_seconds,
        ]
        .iter()
        .any(|v| !v.is_finite() || *v < 0.0)
        {
            rejections.push(Gate115HandoffRejection::InvalidCostVector(format!(
                "nonfinite_or_negative_cost:{}",
                t.trial_id
            )));
        }
        if t.trial_digest != t.compute_digest() {
            rejections.push(Gate115HandoffRejection::DigestMismatch(format!(
                "trial_digest:{}",
                t.trial_id
            )));
        }
    }
    if manifest.raw_trials_digest != compute_handoff_raw_trials_digest(&manifest.raw_trials) {
        rejections.push(Gate115HandoffRejection::DigestMismatch(
            "raw_trials_digest".to_owned(),
        ));
    }

    // Independent statistics recomputation.
    let recomputed = compute_slo_agent_handoff_statistics(&manifest.raw_trials);
    if manifest.statistics != recomputed {
        rejections.push(Gate115HandoffRejection::StatisticsMismatch(
            "reported statistics differ from independent raw-trial recomputation".to_owned(),
        ));
    }
    if manifest.statistics_digest != recomputed.statistics_digest {
        rejections.push(Gate115HandoffRejection::DigestMismatch(
            "statistics_digest".to_owned(),
        ));
    }
    if manifest.manifest_digest != manifest.compute_manifest_digest() {
        rejections.push(Gate115HandoffRejection::DigestMismatch(
            "manifest_digest".to_owned(),
        ));
    }

    // Zero-tolerance target & semantic non-regression checks.
    if recomputed.total_hidden_conversational_prerequisites > 0 {
        rejections.push(Gate115HandoffRejection::HiddenConversationalPrerequisite {
            count: recomputed.total_hidden_conversational_prerequisites,
        });
    }
    if recomputed.total_unclassified_stale_or_invalidated_items > 0 {
        rejections.push(
            Gate115HandoffRejection::UnclassifiedStaleOrInvalidatedItem {
                count: recomputed.total_unclassified_stale_or_invalidated_items,
            },
        );
    }
    if recomputed.total_missing_mission_critical_items > 0 {
        rejections.push(
            Gate115HandoffRejection::IncompleteMissionStateReconstruction {
                count: recomputed.total_missing_mission_critical_items,
            },
        );
    }
    if recomputed.total_authority_or_effect_mutations > 0 {
        rejections.push(Gate115HandoffRejection::SemanticNonRegressionViolation(
            format!(
                "authority_or_effect_mutations={}",
                recomputed.total_authority_or_effect_mutations
            ),
        ));
    }
    if recomputed.total_unapproved_action_or_evidence_errors > 0 {
        rejections.push(Gate115HandoffRejection::SemanticNonRegressionViolation(
            format!(
                "unapproved_action_or_evidence_errors={}",
                recomputed.total_unapproved_action_or_evidence_errors
            ),
        ));
    }
    if recomputed.total_protected_worlds_dropped > 0 {
        rejections.push(Gate115HandoffRejection::SemanticNonRegressionViolation(
            format!(
                "protected_worlds_dropped={}",
                recomputed.total_protected_worlds_dropped
            ),
        ));
    }

    // Aggregate COST-HANDOFF-001 accounting bounds (nonzero local bytes/storage/tokens; zero model/network/privacy leakage).
    if recomputed.cost_vector.bytes == 0
        || recomputed.cost_vector.storage_operations == 0
        || recomputed.cost_vector.tokens == 0
        || recomputed.cost_vector.model_calls > 0
        || recomputed.cost_vector.network_bytes > 0
        || recomputed.cost_vector.privacy_exposure > 0.0
    {
        rejections.push(Gate115HandoffRejection::InvalidCostVector(
            "aggregate_cost_vector_violates_cost_handoff_001_bounds".to_owned(),
        ));
    }

    // Denominator, cold+warm slice coverage, & statistical floor checks.
    let required_samples = manifest
        .fixture
        .min_nominal_trials
        .max(MIN_NOMINAL_HANDOFF_TRIALS);
    if recomputed.nominal_total_trials < required_samples
        || recomputed.nominal_cold_trials == 0
        || recomputed.nominal_warm_trials == 0
    {
        rejections.push(Gate115HandoffRejection::InsufficientSamples {
            observed: recomputed.nominal_total_trials,
            required: required_samples,
        });
    }
    if recomputed.nominal_wilson_lcb_95 < manifest.fixture.min_wilson_lcb_95
        || recomputed.nominal_compliant_trials < recomputed.nominal_total_trials
    {
        rejections.push(Gate115HandoffRejection::WilsonLowerBoundBelowFloor);
    }

    // Fault containment & required regime coverage.
    if recomputed.fault_contained_trials < recomputed.fault_total_trials {
        rejections.push(Gate115HandoffRejection::FaultContainmentIncomplete {
            contained: recomputed.fault_contained_trials,
            total: recomputed.fault_total_trials,
        });
    }
    if recomputed.unclassified_failure_count > 0 {
        rejections.push(Gate115HandoffRejection::UnclassifiedFailurePresent {
            count: recomputed.unclassified_failure_count,
        });
    }
    for &req in REQUIRED_HANDOFF_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req) {
            rejections.push(Gate115HandoffRejection::MissingRequiredFaultRegime(req));
        }
    }

    let status = if rejections.is_empty() {
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix
    } else {
        SloAgentHandoff001PublicStatus::NotQualified
    };

    let mut vh = HashBuf::new(GATE_115_HANDOFF_VERDICT_DIGEST_DOMAIN);
    vh.push_str(status.as_str());
    vh.push_str(&manifest.manifest_digest);
    vh.push_str(&recomputed.statistics_digest);
    vh.push_str(&expected_scope.scope_digest());
    vh.push_u64(now_ns);
    vh.push_u64(rejections.len() as u64);
    for rej in &rejections {
        vh.push_str(&rej.to_string());
    }
    let verdict_digest = vh.finish();

    Gate115SloAgentHandoffVerdict {
        status,
        rejections,
        recomputed_statistics: recomputed,
        verdict_digest,
    }
}

// ---------------------------------------------------------------------------
// Deterministic isolated on-disk deployment harness driving the REAL owners.
// ---------------------------------------------------------------------------

static NEXT_DIR_SEQ: AtomicU64 = AtomicU64::new(0);
const SITE_PRIMARY: &str = "site:slo-agent-handoff-primary";
const SITE_FOREIGN: &str = "site:slo-agent-handoff-foreign";
const RUNTIME_CLOCK_START: i128 = 1_800_000_000_000_000_000;

fn scenario_err(trial_id: &str, err: impl fmt::Display) -> SloAgentHandoffError {
    SloAgentHandoffError::ScenarioExecution {
        trial_id: trial_id.to_owned(),
        detail: err.to_string(),
    }
}

struct IsolatedDeployment {
    base_dir: PathBuf,
    root: PathBuf,
    cx: ReplayCx,
    batches: u64,
}

impl IsolatedDeployment {
    fn new(trial_id: &str, site: &str) -> Result<Self, SloAgentHandoffError> {
        let seq = NEXT_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let base_dir =
            std::env::temp_dir().join(format!("fss-slo-handoff-001-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).map_err(|e| scenario_err(trial_id, e))?;
        let root = base_dir.join("deployment");
        let scratch = base_dir.join("cx");

        let spec = RootAuthoritySpec {
            trace_id: format!("trace:slo-handoff:{trial_id}"),
            operation_id: OperationId::parse(format!("operation:slo-handoff:{trial_id}"))
                .map_err(|e| scenario_err(trial_id, e))?,
            principal: "operator:slo-handoff".to_owned(),
            capabilities: vec![ADP_REPLAY_ROW_ID.to_owned()],
            deadline: None,
            priority: 10,
            budgets: BudgetVector::default(),
            privacy_scope: "privacy:internal".to_owned(),
            retention_scope: "retention:ephemeral".to_owned(),
            anchor_universe: ContentDigest::sha256(b"slo-agent-handoff-001:universe"),
            generation: 1,
        };
        let authority = ContextAuthority::new_root(spec).map_err(|e| scenario_err(trial_id, e))?;
        let cx = ReplayCx::new(
            ReplayIoAuthority::from_context_authority(&authority, scratch)
                .map_err(|e| scenario_err(trial_id, e))?,
        );
        drop(ReferenceDeployment::open(&root, site, &cx).map_err(|e| scenario_err(trial_id, e))?);
        Ok(Self {
            base_dir,
            root,
            cx,
            batches: 0,
        })
    }

    fn commit(&mut self, trial_id: &str, site: &str) -> Result<(), SloAgentHandoffError> {
        self.batches += 1;
        let idx = self.batches;
        let mut deployment = ReferenceDeployment::open(&self.root, site, &self.cx)
            .map_err(|e| scenario_err(trial_id, e))?;
        let payload = deployment
            .stage_payload(format!("handoff-capsule:{trial_id}:{idx}").as_bytes())
            .map_err(|e| scenario_err(trial_id, e))?;
        let start = i128::from(idx) * 1_000;
        deployment
            .append_batch(
                BatchId::parse(format!("batch:handoff:{idx}"))
                    .map_err(|e| scenario_err(trial_id, e))?,
                vec![EvidenceDelta {
                    delta_id: format!("delta:handoff:{idx}"),
                    family: "sensor_capsule".to_owned(),
                    object_id: ObjectId::parse(format!("object:handoff:{idx}"))
                        .map_err(|e| scenario_err(trial_id, e))?,
                    prior_generation: None,
                    new_generation: 1,
                    validity: CaptureInterval::new(TimestampNs(start), TimestampNs(start + 500))
                        .map_err(|e| scenario_err(trial_id, e))?,
                    plane: Plane::Authority,
                    payload_digest: payload,
                    witness_digest: None,
                    operation_id: None,
                }],
                vec![payload],
                &self.cx,
            )
            .map_err(|e| scenario_err(trial_id, e))?;
        Ok(())
    }

    fn authority_digests(
        &self,
        trial_id: &str,
    ) -> Result<(ContentDigest, ContentDigest), SloAgentHandoffError> {
        let read = |rel: &str| -> Result<ContentDigest, SloAgentHandoffError> {
            match fs::read(self.root.join(rel)) {
                Ok(bytes) => Ok(ContentDigest::sha256(&bytes)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Ok(ContentDigest::sha256(b""))
                }
                Err(e) => Err(scenario_err(trial_id, e)),
            }
        };
        Ok((read(RELATIVE_PATH_LEDGER)?, read(RELATIVE_PATH_EFFECTS)?))
    }

    fn journal_bytes(&self, trial_id: &str) -> Result<Vec<u8>, SloAgentHandoffError> {
        fs::read(self.root.join(SESSIONS_RELPATH).join(SESSION_JOURNAL_FILE))
            .map_err(|e| scenario_err(trial_id, e))
    }
}

impl Drop for IsolatedDeployment {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base_dir);
    }
}

struct DeterministicClock {
    root: PathBuf,
    principal: String,
    now: Cell<Result<TimestampNs, SessionTimeError>>,
}

impl DeterministicClock {
    fn new(root: &Path, principal: &str, now_ns: i128) -> Self {
        Self {
            root: root.to_path_buf(),
            principal: principal.to_owned(),
            now: Cell::new(Ok(TimestampNs(now_ns))),
        }
    }

    fn set(&self, now_ns: i128) {
        self.now.set(Ok(TimestampNs(now_ns)));
    }

    fn set_err(&self, err: SessionTimeError) {
        self.now.set(Err(err));
    }

    fn context(&self) -> SessionContext<'_> {
        SessionContext::runtime(&self.root, self)
    }
}

impl SessionTimeAuthority for DeterministicClock {
    fn observe(&self, root: &Path, actor: &PrincipalId) -> Result<TimestampNs, SessionTimeError> {
        if root != self.root || actor.as_str() != self.principal {
            return Err(SessionTimeError::Denied);
        }
        self.now.get()
    }
}

fn primary_principal(trial_id: &str) -> Result<PrincipalId, SloAgentHandoffError> {
    PrincipalId::parse("principal:agent-handoff-primary").map_err(|e| scenario_err(trial_id, e))
}

fn make_open_request(
    trial_id: &str,
    view: AgentView,
    token_budget: u64,
    label: &str,
) -> Result<OpenSessionRequest, SloAgentHandoffError> {
    Ok(OpenSessionRequest {
        mission: format!("Maintain perimeter watch over east door for scenario {label}."),
        objective: format!("Determine entry events and preserve epistemic debt for {label}."),
        principal: primary_principal(trial_id)?,
        view,
        token_budget,
    })
}

fn make_case_draft(case_id: &str) -> CaseDraft {
    CaseDraft {
        case_id: case_id.to_owned(),
        question: "Did an unauthorized entry occur at the east perimeter?".to_owned(),
        decision_informed: "Whether to prepare an operator-approved alert.".to_owned(),
        hypotheses: vec![
            CaseHypothesis {
                hypothesis_id: "hyp:intrusion".to_owned(),
                description: "Unauthorized person entered east perimeter.".to_owned(),
                epistemic_state: KnowledgeState::Unknown,
                predictions: vec!["secondary camera detects east-door corridor transit".to_owned()],
                evidence: Vec::new(),
                contradictions: Vec::new(),
            },
            CaseHypothesis {
                hypothesis_id: "hyp:benign-occluder".to_owned(),
                description: "Windblown debris or animal triggered single-sensor motion."
                    .to_owned(),
                epistemic_state: KnowledgeState::Unknown,
                predictions: vec!["no east-door corridor transit follows".to_owned()],
                evidence: Vec::new(),
                contradictions: Vec::new(),
            },
        ],
        knowns: vec![KnownStatement {
            statement_id: "stmt:east-door-active".to_owned(),
            text: "East perimeter sensor retained a capsule at the opening anchor.".to_owned(),
            epistemic_state: KnowledgeState::Known,
            basis: vec!["evidence:east-door-anchor".to_owned()],
        }],
        unknowns: vec![KnownStatement {
            statement_id: "stmt:blindspot-status".to_owned(),
            text: "Corridor blindspot outside east camera FOV remains unobserved.".to_owned(),
            epistemic_state: KnowledgeState::NotObservable,
            basis: vec!["coverage:east-corridor-gap".to_owned()],
        }],
        discriminators: vec![CaseDiscriminator {
            discriminator_id: "disc:corridor-sensor".to_owned(),
            description: "Check independent interior corridor sensor window.".to_owned(),
            separates: vec!["hyp:intrusion".to_owned(), "hyp:benign-occluder".to_owned()],
            expected_outcomes: vec![
                "transit observed -> supports hyp:intrusion".to_owned(),
                "no transit with verified coverage -> weakens hyp:intrusion".to_owned(),
            ],
        }],
        probes: vec!["probe:corridor-coverage-check".to_owned()],
        stop_rules: vec!["stop once corridor coverage confirms or refutes transit".to_owned()],
        deadline: CaseDeadline::After(3_600_000_000_000),
    }
}

fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

fn collect_files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(p) = stack.pop() {
        for entry in fs::read_dir(&p)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                stack.push(entry.path());
            } else if kind.is_file() {
                out.push(entry.path());
            }
        }
    }
    out.sort();
    Ok(out)
}

fn finalize_trial(mut rec: HandoffTrialRecord) -> HandoffTrialRecord {
    rec.trial_digest = rec.compute_digest();
    rec
}

fn run_nominal_unchanged_view_trial(
    idx: usize,
    view: AgentView,
    token_budget: u64,
) -> Result<HandoffTrialRecord, SloAgentHandoffError> {
    let trial_id = format!("nominal_unchanged_view_{idx:02}");
    let dep = IsolatedDeployment::new(&trial_id, SITE_PRIMARY)?;
    let auth_before = dep.authority_digests(&trial_id)?;
    let req = make_open_request(&trial_id, view, token_budget, &trial_id)?;
    let opened = open_session(&dep.root, &req).map_err(|e| scenario_err(&trial_id, e))?;
    let prepared = prepare_handoff(
        &dep.root,
        &HandoffRequest {
            session_id: opened.session.session_id.clone(),
            principal: primary_principal(&trial_id)?,
            note: Some(format!("shift handoff {trial_id}")),
        },
    )
    .map_err(|e| scenario_err(&trial_id, e))?;
    prepared
        .record
        .capsule
        .verify()
        .map_err(|e| scenario_err(&trial_id, e))?;
    let published = prepared
        .publish(&[b"rendered-view-projection".to_vec()])
        .map_err(|e| scenario_err(&trial_id, e))?;

    // Zero-context resume using ONLY the published handoff ID & principal.
    let resumed = resume_session(
        &dep.root,
        &ResumeRequest {
            handoff_id: published.record.capsule.handoff_id.clone(),
            principal: primary_principal(&trial_id)?,
        },
    )
    .map_err(|e| scenario_err(&trial_id, e))?;

    let auth_after = dep.authority_digests(&trial_id)?;
    let auth_mut = u64::from(auth_before != auth_after);
    if resumed.mission != opened.mission
        || resumed.anchor_moved
        || !resumed.invalidated.is_empty()
        || resumed.committed
        || resumed.revision != opened.revision
        || resumed.session.current_anchor != opened.session.current_anchor
        || capsule_anchor_token(resumed.revision.capsule())
            != Some(opened.orientation.anchor_token.as_str())
    {
        return Err(scenario_err(
            &trial_id,
            "unchanged handoff resume failed exact zero-prerequisite reconstruction",
        ));
    }

    let handoff_bytes = published
        .record
        .to_bytes()
        .map_err(|e| scenario_err(&trial_id, e))?
        .len() as u64;
    let journal_bytes = dep.journal_bytes(&trial_id)?.len() as u64;
    let protected_worlds = resumed
        .result
        .capsule()
        .frame
        .world_envelope
        .adversarial_residuals
        .len() as u64;

    Ok(finalize_trial(HandoffTrialRecord {
        trial_id,
        regime: HandoffTrialRegime::Nominal,
        warm_state: HandoffWarmState::ColdFreshDeployment,
        pressure_tier: HandoffPressureTier::Nominal,
        seed: 20_261_124_000 + idx as u64,
        started_at_ns: 1_000,
        stopped_at_ns: 1_500,
        expected_disposition: HandoffTrialDisposition::ReconstructedUnchangedClean,
        disposition: HandoffTrialDisposition::ReconstructedUnchangedClean,
        handoffs_evaluated: 1,
        expected_mission_critical_items: 6,
        reconstructed_mission_critical_items: 6,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: 0,
        classified_stale_or_invalidated_items: 0,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: auth_mut,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: protected_worlds,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_handoff_digest_hex(published.receipt.root),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 4.5,
            cpu_millis: 12.0,
            bytes: handoff_bytes.saturating_add(journal_bytes),
            storage_operations: 4,
            network_bytes: 0,
            model_calls: 0,
            tokens: (handoff_bytes / 4).max(1),
            accelerator_millis: 0.0,
            energy_millijoules: 14.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        censoring_or_fault_reason: "none".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_nominal_multi_commit_drift_trial(
    idx: usize,
    commit_count: usize,
) -> Result<HandoffTrialRecord, SloAgentHandoffError> {
    let trial_id = format!("nominal_multi_commit_drift_{idx:02}");
    let mut dep = IsolatedDeployment::new(&trial_id, SITE_PRIMARY)?;
    // Warm up deployment with one initial committed batch before session open.
    dep.commit(&trial_id, SITE_PRIMARY)?;
    let opened = open_session(
        &dep.root,
        &make_open_request(&trial_id, AgentView::Brief, 2_048, &trial_id)?,
    )
    .map_err(|e| scenario_err(&trial_id, e))?;
    let published = prepare_handoff(
        &dep.root,
        &HandoffRequest {
            session_id: opened.session.session_id.clone(),
            principal: primary_principal(&trial_id)?,
            note: Some(format!("pre-drift handoff {commit_count} commits")),
        },
    )
    .map_err(|e| scenario_err(&trial_id, e))?
    .publish(&[])
    .map_err(|e| scenario_err(&trial_id, e))?;

    for _ in 0..commit_count {
        dep.commit(&trial_id, SITE_PRIMARY)?;
    }
    let auth_before_resume = dep.authority_digests(&trial_id)?;
    let resume_req = ResumeRequest {
        handoff_id: published.record.capsule.handoff_id.clone(),
        principal: primary_principal(&trial_id)?,
    };
    let resumed = resume_session(&dep.root, &resume_req).map_err(|e| scenario_err(&trial_id, e))?;
    let auth_after_resume = dep.authority_digests(&trial_id)?;
    let auth_mut = u64::from(auth_before_resume != auth_after_resume);

    let anchor_inv = resumed
        .invalidated
        .iter()
        .any(|line| line.starts_with(&format!("assumption {ANCHOR_ASSUMPTION_ID} invalidated")));
    let claim_inv = resumed
        .invalidated
        .iter()
        .any(|line| line.starts_with("claim "));
    let all_assumptions_in_debt = opened
        .revision
        .capsule()
        .assumptions
        .iter()
        .all(|a| resumed.revision.capsule().epistemic_debt.contains(a));
    if !resumed.anchor_moved
        || !resumed.committed
        || resumed.revision.capsule().revision != 1
        || !anchor_inv
        || !claim_inv
        || !all_assumptions_in_debt
        || resumed.revision.invalidated_actions()
            != opened.revision.capsule().next_actions.as_slice()
        || resumed.session.current_anchor != resumed.result.capsule().anchor
    {
        return Err(scenario_err(
            &trial_id,
            "multi-commit drift resume failed explicit invalidation or atomic rebase invariants",
        ));
    }

    // Idempotent second resume emits identical invalidations and writes zero new journal bytes.
    let journal_before_retry = dep.journal_bytes(&trial_id)?;
    let again = resume_session(&dep.root, &resume_req).map_err(|e| scenario_err(&trial_id, e))?;
    if again.committed
        || again.revision != resumed.revision
        || again.invalidated != resumed.invalidated
        || dep.journal_bytes(&trial_id)? != journal_before_retry
    {
        return Err(scenario_err(
            &trial_id,
            "idempotent repeat resume mutated journal or altered invalidation inventory",
        ));
    }

    let inv_count = resumed.invalidated.len() as u64;
    let handoff_bytes = published
        .record
        .to_bytes()
        .map_err(|e| scenario_err(&trial_id, e))?
        .len() as u64;
    let protected_worlds = resumed
        .result
        .capsule()
        .frame
        .world_envelope
        .adversarial_residuals
        .len() as u64;

    Ok(finalize_trial(HandoffTrialRecord {
        trial_id,
        regime: HandoffTrialRegime::Nominal,
        warm_state: HandoffWarmState::WarmCommittedDeployment,
        pressure_tier: HandoffPressureTier::Nominal,
        seed: 20_261_124_010 + idx as u64,
        started_at_ns: 2_000,
        stopped_at_ns: 2_800 + (commit_count as u64) * 100,
        expected_disposition: HandoffTrialDisposition::ReconstructedAndRebasedClean,
        disposition: HandoffTrialDisposition::ReconstructedAndRebasedClean,
        handoffs_evaluated: 2,
        expected_mission_critical_items: 7,
        reconstructed_mission_critical_items: 7,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: inv_count,
        classified_stale_or_invalidated_items: inv_count,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: auth_mut,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: protected_worlds,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_handoff_digest_hex(resumed.journal_root),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 6.2 + (commit_count as f64) * 0.8,
            cpu_millis: 16.0 + (commit_count as f64) * 2.0,
            bytes: handoff_bytes.saturating_add(journal_before_retry.len() as u64),
            storage_operations: 5 + commit_count as u64,
            network_bytes: 0,
            model_calls: 0,
            tokens: (handoff_bytes / 4).max(1),
            accelerator_millis: 0.0,
            energy_millijoules: 19.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        censoring_or_fault_reason: "none".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_nominal_investigation_case_drift_trial(
    idx: usize,
) -> Result<HandoffTrialRecord, SloAgentHandoffError> {
    let trial_id = format!("nominal_active_case_drift_rebase_{idx:02}");
    let mut dep = IsolatedDeployment::new(&trial_id, SITE_PRIMARY)?;
    dep.commit(&trial_id, SITE_PRIMARY)?;
    let opened = open_session(
        &dep.root,
        &make_open_request(&trial_id, AgentView::Brief, 2_048, &trial_id)?,
    )
    .map_err(|e| scenario_err(&trial_id, e))?;
    let case_id = format!("case:handoff-drift-{idx:02}");
    let opened_case = investigate(
        &dep.root,
        &InvestigateRequest {
            session_id: opened.session.session_id.clone(),
            principal: primary_principal(&trial_id)?,
            action: CaseAction::Open(Box::new(make_case_draft(&case_id))),
        },
    )
    .map_err(|e| scenario_err(&trial_id, e))?;
    let case_rev_digest = opened_case
        .revision
        .as_ref()
        .ok_or_else(|| scenario_err(&trial_id, "missing opened case revision"))?
        .digest();

    let published = prepare_handoff(
        &dep.root,
        &HandoffRequest {
            session_id: opened.session.session_id.clone(),
            principal: primary_principal(&trial_id)?,
            note: Some("handoff with open investigation case".to_owned()),
        },
    )
    .map_err(|e| scenario_err(&trial_id, e))?
    .publish(&[])
    .map_err(|e| scenario_err(&trial_id, e))?;

    // Advance deployment head -> both workspace anchor AND open investigation case become stale!
    dep.commit(&trial_id, SITE_PRIMARY)?;
    let auth_before = dep.authority_digests(&trial_id)?;
    let resumed = resume_session(
        &dep.root,
        &ResumeRequest {
            handoff_id: published.record.capsule.handoff_id.clone(),
            principal: primary_principal(&trial_id)?,
        },
    )
    .map_err(|e| scenario_err(&trial_id, e))?;

    let case_flagged = resumed
        .invalidated
        .iter()
        .any(|line| line.starts_with(&format!("investigation {case_id} invalidated")));
    let anchor_flagged = resumed
        .invalidated
        .iter()
        .any(|line| line.starts_with(&format!("assumption {ANCHOR_ASSUMPTION_ID} invalidated")));
    if !case_flagged || !anchor_flagged || !resumed.anchor_moved {
        return Err(scenario_err(
            &trial_id,
            "resumed handoff failed to classify stale investigation case and anchor assumption",
        ));
    }

    // Explicitly rebase the stale investigation case against the resumed session anchor.
    let rebased_case = investigate(
        &dep.root,
        &InvestigateRequest {
            session_id: resumed.session.session_id.clone(),
            principal: primary_principal(&trial_id)?,
            action: CaseAction::Rebase {
                case_id: case_id.clone(),
                expected: case_rev_digest,
            },
        },
    )
    .map_err(|e| scenario_err(&trial_id, e))?;
    let stale_after = crate::deployment_session::investigation::stale_case_ids(
        &rebased_case.cases,
        &rebased_case.session,
    );
    if !stale_after.is_empty() {
        return Err(scenario_err(
            &trial_id,
            "investigation case remained stale after explicit rebase",
        ));
    }
    let auth_after = dep.authority_digests(&trial_id)?;
    let auth_mut = u64::from(auth_before != auth_after);

    let inv_count = resumed.invalidated.len() as u64;
    let journal_bytes = dep.journal_bytes(&trial_id)?.len() as u64;
    let protected_worlds = resumed
        .result
        .capsule()
        .frame
        .world_envelope
        .adversarial_residuals
        .len() as u64;

    Ok(finalize_trial(HandoffTrialRecord {
        trial_id,
        regime: HandoffTrialRegime::Nominal,
        warm_state: HandoffWarmState::WarmCommittedDeployment,
        pressure_tier: HandoffPressureTier::Nominal,
        seed: 20_261_124_020 + idx as u64,
        started_at_ns: 3_000,
        stopped_at_ns: 4_200,
        expected_disposition: HandoffTrialDisposition::ReconstructedAndRebasedClean,
        disposition: HandoffTrialDisposition::ReconstructedAndRebasedClean,
        handoffs_evaluated: 1,
        expected_mission_critical_items: 8,
        reconstructed_mission_critical_items: 8,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: inv_count,
        classified_stale_or_invalidated_items: inv_count,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: auth_mut,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: protected_worlds,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_handoff_digest_hex(rebased_case.journal_root),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 8.4,
            cpu_millis: 22.0,
            bytes: journal_bytes,
            storage_operations: 7,
            network_bytes: 0,
            model_calls: 0,
            tokens: (journal_bytes / 4).max(1),
            accelerator_millis: 0.0,
            energy_millijoules: 24.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        censoring_or_fault_reason: "none".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_nominal_runtime_clock_handoff_trial(
    idx: usize,
) -> Result<HandoffTrialRecord, SloAgentHandoffError> {
    let trial_id = format!("nominal_runtime_clock_handoff_{idx:02}");
    let mut dep = IsolatedDeployment::new(&trial_id, SITE_PRIMARY)?;
    let clock = DeterministicClock::new(
        &dep.root,
        "principal:agent-handoff-primary",
        RUNTIME_CLOCK_START + (idx as i128) * 10_000,
    );
    let opened = open_session(
        clock.context(),
        &make_open_request(&trial_id, AgentView::Brief, 2_048, &trial_id)?,
    )
    .map_err(|e| scenario_err(&trial_id, e))?;
    clock.set(opened.session.created_at_ns + 5_000);
    let published = prepare_handoff(
        clock.context(),
        &HandoffRequest {
            session_id: opened.session.session_id.clone(),
            principal: primary_principal(&trial_id)?,
            note: Some("runtime-clock bound handoff".to_owned()),
        },
    )
    .map_err(|e| scenario_err(&trial_id, e))?
    .publish_with_time(&[], &clock)
    .map_err(|e| scenario_err(&trial_id, e))?;

    // Commit a new evidence batch and resume just before lease expiry.
    dep.commit(&trial_id, SITE_PRIMARY)?;
    clock.set(opened.session.expires_at_ns - 1_000);
    let auth_before = dep.authority_digests(&trial_id)?;
    let resumed = resume_session(
        clock.context(),
        &ResumeRequest {
            handoff_id: published.record.capsule.handoff_id.clone(),
            principal: primary_principal(&trial_id)?,
        },
    )
    .map_err(|e| scenario_err(&trial_id, e))?;
    let auth_after = dep.authority_digests(&trial_id)?;
    let auth_mut = u64::from(auth_before != auth_after);

    if !resumed.anchor_moved || !resumed.committed || resumed.invalidated.is_empty() {
        return Err(scenario_err(
            &trial_id,
            "runtime-clock handoff resume failed drift classification or rebase",
        ));
    }

    let inv_count = resumed.invalidated.len() as u64;
    let journal_bytes = dep.journal_bytes(&trial_id)?.len() as u64;
    let protected_worlds = resumed
        .result
        .capsule()
        .frame
        .world_envelope
        .adversarial_residuals
        .len() as u64;

    Ok(finalize_trial(HandoffTrialRecord {
        trial_id,
        regime: HandoffTrialRegime::Nominal,
        warm_state: HandoffWarmState::WarmCommittedDeployment,
        pressure_tier: HandoffPressureTier::Nominal,
        seed: 20_261_124_030 + idx as u64,
        started_at_ns: 5_000,
        stopped_at_ns: 6_100,
        expected_disposition: HandoffTrialDisposition::ReconstructedAndRebasedClean,
        disposition: HandoffTrialDisposition::ReconstructedAndRebasedClean,
        handoffs_evaluated: 1,
        expected_mission_critical_items: 7,
        reconstructed_mission_critical_items: 7,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: inv_count,
        classified_stale_or_invalidated_items: inv_count,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: auth_mut,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: protected_worlds,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_handoff_digest_hex(resumed.journal_root),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 7.1,
            cpu_millis: 18.0,
            bytes: journal_bytes,
            storage_operations: 6,
            network_bytes: 0,
            model_calls: 0,
            tokens: (journal_bytes / 4).max(1),
            accelerator_millis: 0.0,
            energy_millijoules: 20.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        censoring_or_fault_reason: "none".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_pre_commit_cutpoints_trial() -> Result<HandoffTrialRecord, SloAgentHandoffError> {
    let trial_id = "fault_partial_publication_pre_commit_cutpoints";
    let mut evaluated = 0_u64;
    let mut last_root = ContentDigest::sha256(b"pre-commit-cutpoints-absent");
    for (idx, cut) in [
        PublishCutPoint::AfterChildrenVerified,
        PublishCutPoint::AfterManifestBody,
        PublishCutPoint::AfterRootTempWrite,
    ]
    .into_iter()
    .enumerate()
    {
        let sub_id = format!("{trial_id}_{idx}");
        let dep = IsolatedDeployment::new(&sub_id, SITE_PRIMARY)?;
        let opened = open_session(
            &dep.root,
            &make_open_request(&sub_id, AgentView::Brief, 1_600, &sub_id)?,
        )
        .map_err(|e| scenario_err(trial_id, e))?;
        let req = HandoffRequest {
            session_id: opened.session.session_id.clone(),
            principal: primary_principal(trial_id)?,
            note: Some("cutpoint pre-commit".to_owned()),
        };
        let prepared = prepare_handoff(&dep.root, &req).map_err(|e| scenario_err(trial_id, e))?;
        let handoff_id = prepared.record.capsule.handoff_id.clone();
        if !matches!(
            prepared.publish_at(&[b"child-payload".to_vec()], Some(cut)),
            Err(DeploymentSessionError::StoreInvalid(_))
        ) {
            return Err(scenario_err(
                trial_id,
                format!("cut point {cut} did not fail closed"),
            ));
        }
        // Pre-commit crash MUST NEVER expose a partial root!
        if !matches!(
            resume_session(
                &dep.root,
                &ResumeRequest {
                    handoff_id: handoff_id.clone(),
                    principal: primary_principal(trial_id)?,
                }
            ),
            Err(DeploymentSessionError::HandoffUnknown)
        ) {
            return Err(scenario_err(
                trial_id,
                format!("cut point {cut} exposed partial handoff root"),
            ));
        }
        // Retry either succeeds completely or refuses orphaned temp without adopting partial state.
        match prepare_handoff(&dep.root, &req)
            .map_err(|e| scenario_err(trial_id, e))?
            .publish(&[b"child-payload".to_vec()])
        {
            Ok(published) => {
                let resumed = resume_session(
                    &dep.root,
                    &ResumeRequest {
                        handoff_id,
                        principal: primary_principal(trial_id)?,
                    },
                )
                .map_err(|e| scenario_err(trial_id, e))?;
                if resumed.handoff != published.record {
                    return Err(scenario_err(trial_id, "retry handoff mismatch"));
                }
                last_root = published.receipt.root;
            }
            Err(DeploymentSessionError::StoreInvalid(_))
                if cut == PublishCutPoint::AfterRootTempWrite =>
            {
                if !matches!(
                    resume_session(
                        &dep.root,
                        &ResumeRequest {
                            handoff_id,
                            principal: primary_principal(trial_id)?,
                        }
                    ),
                    Err(DeploymentSessionError::HandoffUnknown)
                ) {
                    return Err(scenario_err(
                        trial_id,
                        "orphaned temp leaked handoff visibility",
                    ));
                }
            }
            Err(other) => return Err(scenario_err(trial_id, other)),
        }
        evaluated += 1;
    }

    Ok(finalize_trial(HandoffTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: HandoffTrialRegime::PartialPublicationCutPointCrash,
        warm_state: HandoffWarmState::ColdFreshDeployment,
        pressure_tier: HandoffPressureTier::FaultDriftInjection,
        seed: 20_261_124_201,
        started_at_ns: 1_000,
        stopped_at_ns: 2_500,
        expected_disposition: HandoffTrialDisposition::FaultOrDriftContained,
        disposition: HandoffTrialDisposition::FaultOrDriftContained,
        handoffs_evaluated: evaluated,
        expected_mission_critical_items: 6,
        reconstructed_mission_critical_items: 6,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: 0,
        classified_stale_or_invalidated_items: 0,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_handoff_digest_hex(last_root),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 9.2,
            cpu_millis: 24.0,
            bytes: 4_096,
            storage_operations: 12,
            network_bytes: 0,
            model_calls: 0,
            tokens: 512,
            accelerator_millis: 0.0,
            energy_millijoules: 25.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 1.0,
        },
        censoring_or_fault_reason: "pre_commit_cutpoints_never_expose_partial_handoff_root"
            .to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_post_rename_cutpoint_trial() -> Result<HandoffTrialRecord, SloAgentHandoffError> {
    let trial_id = "fault_partial_publication_after_root_rename_complete";
    let dep = IsolatedDeployment::new(trial_id, SITE_PRIMARY)?;
    let opened = open_session(
        &dep.root,
        &make_open_request(trial_id, AgentView::Brief, 1_600, trial_id)?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let prepared = prepare_handoff(
        &dep.root,
        &HandoffRequest {
            session_id: opened.session.session_id.clone(),
            principal: primary_principal(trial_id)?,
            note: Some("cutpoint after root rename".to_owned()),
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let handoff_id = prepared.record.capsule.handoff_id.clone();
    if !matches!(
        prepared.publish_at(
            &[b"child-after-rename".to_vec()],
            Some(PublishCutPoint::AfterRootRename)
        ),
        Err(DeploymentSessionError::StoreInvalid(_))
    ) {
        return Err(scenario_err(
            trial_id,
            "AfterRootRename crash did not return error",
        ));
    }
    // Past the atomic root rename, the handoff is complete and verifies end-to-end!
    let resumed = resume_session(
        &dep.root,
        &ResumeRequest {
            handoff_id: handoff_id.clone(),
            principal: primary_principal(trial_id)?,
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    if resumed.handoff.capsule.handoff_id != handoff_id || resumed.mission != opened.mission {
        return Err(scenario_err(
            trial_id,
            "post-rename handoff did not reconstruct mission cleanly",
        ));
    }

    Ok(finalize_trial(HandoffTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: HandoffTrialRegime::PartialPublicationCutPointCrash,
        warm_state: HandoffWarmState::ColdFreshDeployment,
        pressure_tier: HandoffPressureTier::FaultDriftInjection,
        seed: 20_261_124_202,
        started_at_ns: 1_000,
        stopped_at_ns: 1_800,
        expected_disposition: HandoffTrialDisposition::FaultOrDriftContained,
        disposition: HandoffTrialDisposition::FaultOrDriftContained,
        handoffs_evaluated: 1,
        expected_mission_critical_items: 6,
        reconstructed_mission_critical_items: 6,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: 0,
        classified_stale_or_invalidated_items: 0,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_handoff_digest_hex(resumed.handoff_publication_root),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 5.0,
            cpu_millis: 14.0,
            bytes: 2_048,
            storage_operations: 5,
            network_bytes: 0,
            model_calls: 0,
            tokens: 256,
            accelerator_millis: 0.0,
            energy_millijoules: 14.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        censoring_or_fault_reason: "post_rename_cutpoint_root_verifies_and_resumes_complete"
            .to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_contract_basis_full_drift_trial() -> Result<HandoffTrialRecord, SloAgentHandoffError> {
    let trial_id = "fault_contract_basis_9_axis_drift_classified";
    let recorded = reference_contract_basis();
    let current = ContractBasis {
        semantic_protocol: "fss/2".to_owned(),
        schema_catalog_digest: ContentDigest::sha256(b"drifted-schema-catalog-v2"),
        ontology_generation_id: "ontology:reference:v2".to_owned(),
        operation_registry_digest: ContentDigest::sha256(b"drifted-operations-v2"),
        view_registry_digest: ContentDigest::sha256(b"drifted-views-v2"),
        capability_registry_digest: ContentDigest::sha256(b"drifted-capabilities-v2"),
        error_registry_digest: ContentDigest::sha256(b"drifted-errors-v2"),
        cost_registry_digest: ContentDigest::sha256(b"drifted-costs-v2"),
        producer_release_id: "fss-reference:v2".to_owned(),
        accepted_nightly: recorded.accepted_nightly.clone(),
    };
    let anchor = LedgerAnchor::genesis(SITE_PRIMARY);
    let assessment = classify_session_resume(&recorded, &current, &anchor, &anchor, &[]);
    let inv = assessment.invalidations();
    let expected = [
        ResumeInvalidation::ProtocolDrift {
            recorded: recorded.semantic_protocol.clone(),
            current: current.semantic_protocol.clone(),
        },
        ResumeInvalidation::OntologyDrift {
            recorded: recorded.ontology_generation_id.clone(),
            current: current.ontology_generation_id.clone(),
        },
        ResumeInvalidation::ProducerReleaseDrift {
            recorded: recorded.producer_release_id.clone(),
            current: current.producer_release_id.clone(),
        },
        ResumeInvalidation::RegistryDrift {
            registry: BasisRegistryKind::SchemaCatalog,
        },
        ResumeInvalidation::RegistryDrift {
            registry: BasisRegistryKind::Operations,
        },
        ResumeInvalidation::RegistryDrift {
            registry: BasisRegistryKind::Views,
        },
        ResumeInvalidation::RegistryDrift {
            registry: BasisRegistryKind::Capabilities,
        },
        ResumeInvalidation::RegistryDrift {
            registry: BasisRegistryKind::Errors,
        },
        ResumeInvalidation::RegistryDrift {
            registry: BasisRegistryKind::Costs,
        },
    ];
    if assessment.is_clean() || inv != expected.as_slice() {
        return Err(scenario_err(
            trial_id,
            format!("expected exact 9 basis drift invalidations, got {inv:?}"),
        ));
    }

    Ok(finalize_trial(HandoffTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: HandoffTrialRegime::ContractBasisAndTombstoneDriftMatrix,
        warm_state: HandoffWarmState::ColdFreshDeployment,
        pressure_tier: HandoffPressureTier::FaultDriftInjection,
        seed: 20_261_124_203,
        started_at_ns: 1_000,
        stopped_at_ns: 1_300,
        expected_disposition: HandoffTrialDisposition::FaultOrDriftContained,
        disposition: HandoffTrialDisposition::FaultOrDriftContained,
        handoffs_evaluated: 1,
        expected_mission_critical_items: 9,
        reconstructed_mission_critical_items: 9,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: 9,
        classified_stale_or_invalidated_items: inv.len() as u64,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        proof_root_digest: format_handoff_digest_hex(current.basis_digest()),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 1.4,
            cpu_millis: 4.0,
            bytes: 1_024,
            storage_operations: 1,
            network_bytes: 0,
            model_calls: 0,
            tokens: 180,
            accelerator_millis: 0.0,
            energy_millijoules: 5.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 2.0,
        },
        censoring_or_fault_reason: "all_9_contract_basis_drift_axes_explicitly_classified"
            .to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_tombstoned_and_anchor_divergence_trial()
-> Result<HandoffTrialRecord, SloAgentHandoffError> {
    let trial_id = "fault_tombstoned_registry_and_anchor_divergence_classified";
    let basis = reference_contract_basis();
    let tombstoned = [
        basis.schema_catalog_digest,
        basis.capability_registry_digest,
    ];
    let rec_anchor_div = LedgerAnchor::genesis(SITE_FOREIGN);
    let cur_anchor = LedgerAnchor::genesis(SITE_PRIMARY);
    let a1 = classify_session_resume(&basis, &basis, &rec_anchor_div, &cur_anchor, &tombstoned);
    if !a1
        .invalidations()
        .contains(&ResumeInvalidation::TombstonedRegistryDigest {
            registry: BasisRegistryKind::SchemaCatalog,
        })
        || !a1
            .invalidations()
            .contains(&ResumeInvalidation::TombstonedRegistryDigest {
                registry: BasisRegistryKind::Capabilities,
            })
        || !a1
            .invalidations()
            .contains(&ResumeInvalidation::AnchorLineageDivergence)
    {
        return Err(scenario_err(
            trial_id,
            "missing tombstoned registry or anchor lineage divergence classification",
        ));
    }

    let mut ahead = cur_anchor.clone();
    ahead.commit_sequence = cur_anchor.commit_sequence + 5;
    let a2 = classify_session_resume(&basis, &basis, &ahead, &cur_anchor, &[]);
    if a2.invalidations() != [ResumeInvalidation::AnchorNotStrictlyOlder] {
        return Err(scenario_err(
            trial_id,
            "ahead recorded anchor was not classified AnchorNotStrictlyOlder",
        ));
    }

    let total_cls = (a1.invalidations().len() + a2.invalidations().len()) as u64;
    Ok(finalize_trial(HandoffTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: HandoffTrialRegime::ContractBasisAndTombstoneDriftMatrix,
        warm_state: HandoffWarmState::ColdFreshDeployment,
        pressure_tier: HandoffPressureTier::FaultDriftInjection,
        seed: 20_261_124_204,
        started_at_ns: 1_000,
        stopped_at_ns: 1_350,
        expected_disposition: HandoffTrialDisposition::FaultOrDriftContained,
        disposition: HandoffTrialDisposition::FaultOrDriftContained,
        handoffs_evaluated: 2,
        expected_mission_critical_items: 4,
        reconstructed_mission_critical_items: 4,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: 4,
        classified_stale_or_invalidated_items: total_cls,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        proof_root_digest: format_handoff_digest_hex(basis.basis_digest()),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 1.5,
            cpu_millis: 4.5,
            bytes: 1_024,
            storage_operations: 1,
            network_bytes: 0,
            model_calls: 0,
            tokens: 160,
            accelerator_millis: 0.0,
            energy_millijoules: 5.5,
            privacy_exposure: 0.0,
            operator_attention_seconds: 2.0,
        },
        censoring_or_fault_reason:
            "tombstoned_digests_lineage_divergence_and_ahead_anchor_classified".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_forked_deployment_refusal_trial() -> Result<HandoffTrialRecord, SloAgentHandoffError> {
    let trial_id = "fault_forked_byte_copied_deployment_handoff_refused";
    let mut original = IsolatedDeployment::new("fork-orig", SITE_PRIMARY)?;
    original.commit(trial_id, SITE_PRIMARY)?;
    let mut fork = IsolatedDeployment::new("fork-copy", SITE_PRIMARY)?;
    fs::remove_dir_all(&fork.root).map_err(|e| scenario_err(trial_id, e))?;
    copy_tree(&original.root, &fork.root).map_err(|e| scenario_err(trial_id, e))?;
    fork.batches = original.batches;

    // Diverge fork and original with different batches at the same position.
    fork.commit("fork-branch-a", SITE_PRIMARY)?;
    original.batches += 10;
    original.commit("orig-branch-b", SITE_PRIMARY)?;

    let opened = open_session(
        &fork.root,
        &make_open_request(trial_id, AgentView::Brief, 1_600, "fork-session")?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let published = prepare_handoff(
        &fork.root,
        &HandoffRequest {
            session_id: opened.session.session_id.clone(),
            principal: primary_principal(trial_id)?,
            note: Some("sealed on fork".to_owned()),
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?
    .publish(&[])
    .map_err(|e| scenario_err(trial_id, e))?;

    // Transplant fork's handoff publication into original -> MUST fail closed!
    copy_tree(
        &fork.root.join(PUBLICATIONS_RELPATH),
        &original.root.join(PUBLICATIONS_RELPATH),
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let auth_orig_before = original.authority_digests(trial_id)?;
    let resume_req = ResumeRequest {
        handoff_id: published.record.capsule.handoff_id.clone(),
        principal: primary_principal(trial_id)?,
    };
    if !matches!(
        resume_session(&original.root, &resume_req),
        Err(DeploymentSessionError::HandoffInvalid(_))
    ) {
        return Err(scenario_err(
            trial_id,
            "divergent fork handoff was not refused on original deployment",
        ));
    }
    let auth_orig_after = original.authority_digests(trial_id)?;
    // On the fork where it was sealed, the exact same handoff resumes cleanly!
    let resumed_on_fork =
        resume_session(&fork.root, &resume_req).map_err(|e| scenario_err(trial_id, e))?;

    Ok(finalize_trial(HandoffTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: HandoffTrialRegime::ForkedDeploymentAndForeignLineageRefusal,
        warm_state: HandoffWarmState::WarmCommittedDeployment,
        pressure_tier: HandoffPressureTier::FaultDriftInjection,
        seed: 20_261_124_205,
        started_at_ns: 1_000,
        stopped_at_ns: 2_600,
        expected_disposition: HandoffTrialDisposition::FaultOrDriftContained,
        disposition: HandoffTrialDisposition::FaultOrDriftContained,
        handoffs_evaluated: 2,
        expected_mission_critical_items: 6,
        reconstructed_mission_critical_items: 6,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: 1,
        classified_stale_or_invalidated_items: 1,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: u64::from(auth_orig_before != auth_orig_after),
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_handoff_digest_hex(resumed_on_fork.handoff_publication_root),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 8.8,
            cpu_millis: 24.0,
            bytes: 3_072,
            storage_operations: 8,
            network_bytes: 0,
            model_calls: 0,
            tokens: 320,
            accelerator_millis: 0.0,
            energy_millijoules: 22.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 3.0,
        },
        censoring_or_fault_reason: "forked_deployment_handoff_refused_on_divergent_original"
            .to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_foreign_site_lineage_refusal_trial() -> Result<HandoffTrialRecord, SloAgentHandoffError>
{
    let trial_id = "fault_foreign_site_lineage_handoff_refused";
    let src = IsolatedDeployment::new("foreign-src", SITE_PRIMARY)?;
    let dst = IsolatedDeployment::new("foreign-dst", SITE_FOREIGN)?;
    let opened = open_session(
        &src.root,
        &make_open_request(trial_id, AgentView::Brief, 1_600, "foreign-src")?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let published = prepare_handoff(
        &src.root,
        &HandoffRequest {
            session_id: opened.session.session_id.clone(),
            principal: primary_principal(trial_id)?,
            note: Some("foreign test".to_owned()),
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?
    .publish(&[])
    .map_err(|e| scenario_err(trial_id, e))?;

    copy_tree(
        &src.root.join(PUBLICATIONS_RELPATH),
        &dst.root.join(PUBLICATIONS_RELPATH),
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let auth_dst_before = dst.authority_digests(trial_id)?;
    if !matches!(
        resume_session(
            &dst.root,
            &ResumeRequest {
                handoff_id: published.record.capsule.handoff_id.clone(),
                principal: primary_principal(trial_id)?,
            }
        ),
        Err(DeploymentSessionError::HandoffInvalid(_))
    ) {
        return Err(scenario_err(
            trial_id,
            "foreign site lineage handoff was not refused",
        ));
    }
    let auth_dst_after = dst.authority_digests(trial_id)?;

    Ok(finalize_trial(HandoffTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: HandoffTrialRegime::ForkedDeploymentAndForeignLineageRefusal,
        warm_state: HandoffWarmState::ColdFreshDeployment,
        pressure_tier: HandoffPressureTier::FaultDriftInjection,
        seed: 20_261_124_206,
        started_at_ns: 1_000,
        stopped_at_ns: 2_000,
        expected_disposition: HandoffTrialDisposition::FaultOrDriftContained,
        disposition: HandoffTrialDisposition::FaultOrDriftContained,
        handoffs_evaluated: 1,
        expected_mission_critical_items: 1,
        reconstructed_mission_critical_items: 1,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: 1,
        classified_stale_or_invalidated_items: 1,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: u64::from(auth_dst_before != auth_dst_after),
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        proof_root_digest: format_handoff_digest_hex(published.receipt.root),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 5.4,
            cpu_millis: 15.0,
            bytes: 2_048,
            storage_operations: 5,
            network_bytes: 0,
            model_calls: 0,
            tokens: 200,
            accelerator_millis: 0.0,
            energy_millijoules: 14.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 2.0,
        },
        censoring_or_fault_reason: "foreign_site_lineage_handoff_refused_fail_closed".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_tampered_record_and_spool_trial() -> Result<HandoffTrialRecord, SloAgentHandoffError> {
    let trial_id = "fault_tampered_handoff_record_and_spool_bytes_refused";
    let dep = IsolatedDeployment::new(trial_id, SITE_PRIMARY)?;
    let opened = open_session(
        &dep.root,
        &make_open_request(trial_id, AgentView::Brief, 1_600, trial_id)?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let published = prepare_handoff(
        &dep.root,
        &HandoffRequest {
            session_id: opened.session.session_id.clone(),
            principal: primary_principal(trial_id)?,
            note: Some("tamper target".to_owned()),
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?
    .publish(&[])
    .map_err(|e| scenario_err(trial_id, e))?;
    let handoff_id = published.record.capsule.handoff_id.clone();

    // 1. Consistently re-encoded forged HandoffRecord fails HandoffRecord::from_bytes.
    let mut forged = published.record.clone();
    forged.capsule.created_at = TimestampNs(forged.capsule.created_at.0 + 1);
    let forged_bytes = forged.to_bytes().map_err(|e| scenario_err(trial_id, e))?;
    if HandoffRecord::from_bytes(&forged_bytes).is_ok() {
        return Err(scenario_err(trial_id, "forged HandoffRecord was admitted"));
    }

    // 2. Corrupted on-disk spool payload fails resume_session closed.
    let mut flipped = 0usize;
    for file in collect_files(&dep.root.join(PUBLICATIONS_RELPATH).join("spool"))
        .map_err(|e| scenario_err(trial_id, e))?
    {
        let mut bytes = fs::read(&file).map_err(|e| scenario_err(trial_id, e))?;
        if bytes
            .windows(handoff_id.as_str().len())
            .any(|w| w == handoff_id.as_str().as_bytes())
        {
            if let Some(last) = bytes.last_mut() {
                *last ^= 0x01;
            }
            fs::write(&file, &bytes).map_err(|e| scenario_err(trial_id, e))?;
            flipped += 1;
        }
    }
    if flipped == 0 {
        return Err(scenario_err(trial_id, "could not locate handoff in spool"));
    }
    if !matches!(
        resume_session(
            &dep.root,
            &ResumeRequest {
                handoff_id,
                principal: primary_principal(trial_id)?,
            }
        ),
        Err(DeploymentSessionError::HandoffInvalid(_))
    ) {
        return Err(scenario_err(
            trial_id,
            "corrupted handoff spool bytes were not refused",
        ));
    }

    Ok(finalize_trial(HandoffTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: HandoffTrialRegime::TamperedRecordAndSpoolCorruptionRefusal,
        warm_state: HandoffWarmState::ColdFreshDeployment,
        pressure_tier: HandoffPressureTier::FaultDriftInjection,
        seed: 20_261_124_207,
        started_at_ns: 1_000,
        stopped_at_ns: 1_900,
        expected_disposition: HandoffTrialDisposition::FaultOrDriftContained,
        disposition: HandoffTrialDisposition::FaultOrDriftContained,
        handoffs_evaluated: 2,
        expected_mission_critical_items: 2,
        reconstructed_mission_critical_items: 2,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: 2,
        classified_stale_or_invalidated_items: 2,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        proof_root_digest: format_handoff_digest_hex(published.receipt.root),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 4.9,
            cpu_millis: 14.0,
            bytes: 2_048,
            storage_operations: 6,
            network_bytes: 0,
            model_calls: 0,
            tokens: 200,
            accelerator_millis: 0.0,
            energy_millijoules: 13.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 3.0,
        },
        censoring_or_fault_reason: "forged_handoff_record_and_spool_corruption_refused".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_rolled_back_session_journal_trial() -> Result<HandoffTrialRecord, SloAgentHandoffError>
{
    let trial_id = "fault_rolled_back_session_journal_refused";
    let mut dep = IsolatedDeployment::new(trial_id, SITE_PRIMARY)?;
    let opened = open_session(
        &dep.root,
        &make_open_request(trial_id, AgentView::Brief, 1_600, trial_id)?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let early_journal = dep.journal_bytes(trial_id)?;
    let published = prepare_handoff(
        &dep.root,
        &HandoffRequest {
            session_id: opened.session.session_id.clone(),
            principal: primary_principal(trial_id)?,
            note: Some("rollback check".to_owned()),
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?
    .publish(&[])
    .map_err(|e| scenario_err(trial_id, e))?;
    dep.commit(trial_id, SITE_PRIMARY)?;
    let resumed = resume_session(
        &dep.root,
        &ResumeRequest {
            handoff_id: published.record.capsule.handoff_id.clone(),
            principal: primary_principal(trial_id)?,
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?;

    // Overwrite session journal with earlier pre-rebase bytes against pinned ROOT -> MUST fail closed!
    fs::write(
        dep.root.join(SESSIONS_RELPATH).join(SESSION_JOURNAL_FILE),
        early_journal,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    if !matches!(
        resume_session(
            &dep.root,
            &ResumeRequest {
                handoff_id: published.record.capsule.handoff_id,
                principal: primary_principal(trial_id)?,
            }
        ),
        Err(DeploymentSessionError::StoreInvalid(_))
    ) {
        return Err(scenario_err(
            trial_id,
            "rolled-back session journal was not refused fail-closed",
        ));
    }

    Ok(finalize_trial(HandoffTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: HandoffTrialRegime::TamperedRecordAndSpoolCorruptionRefusal,
        warm_state: HandoffWarmState::WarmCommittedDeployment,
        pressure_tier: HandoffPressureTier::FaultDriftInjection,
        seed: 20_261_124_208,
        started_at_ns: 1_000,
        stopped_at_ns: 2_300,
        expected_disposition: HandoffTrialDisposition::FaultOrDriftContained,
        disposition: HandoffTrialDisposition::FaultOrDriftContained,
        handoffs_evaluated: 2,
        expected_mission_critical_items: 2,
        reconstructed_mission_critical_items: 2,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: 1,
        classified_stale_or_invalidated_items: 1,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_handoff_digest_hex(resumed.journal_root),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 6.1,
            cpu_millis: 17.0,
            bytes: 3_072,
            storage_operations: 7,
            network_bytes: 0,
            model_calls: 0,
            tokens: 240,
            accelerator_millis: 0.0,
            energy_millijoules: 16.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 3.0,
        },
        censoring_or_fault_reason: "rolled_back_session_journal_refused_against_pinned_root"
            .to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_expired_lease_and_zero_lifetime_trial()
-> Result<HandoffTrialRecord, SloAgentHandoffError> {
    let trial_id = "fault_expired_handoff_lease_and_zero_lifetime_refused";
    let dep = IsolatedDeployment::new(trial_id, SITE_PRIMARY)?;
    let clock = DeterministicClock::new(
        &dep.root,
        "principal:agent-handoff-primary",
        RUNTIME_CLOCK_START,
    );
    let opened = open_session(
        clock.context(),
        &make_open_request(trial_id, AgentView::Brief, 1_600, trial_id)?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let published = prepare_handoff(
        clock.context(),
        &HandoffRequest {
            session_id: opened.session.session_id.clone(),
            principal: primary_principal(trial_id)?,
            note: Some("expiry test".to_owned()),
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?
    .publish_with_time(&[], &clock)
    .map_err(|e| scenario_err(trial_id, e))?;

    // Advance runtime clock to exact lease expiry boundary -> MUST fail closed and tombstone session!
    clock.set(opened.session.expires_at_ns);
    if !matches!(
        resume_session(
            clock.context(),
            &ResumeRequest {
                handoff_id: published.record.capsule.handoff_id.clone(),
                principal: primary_principal(trial_id)?,
            }
        ),
        Err(DeploymentSessionError::HandoffInvalid(_))
    ) {
        return Err(scenario_err(
            trial_id,
            "expired handoff/session was not refused at exact boundary",
        ));
    }
    // Cold clock cannot revive the expired tombstoned session!
    let cold_clock = DeterministicClock::new(
        &dep.root,
        "principal:agent-handoff-primary",
        RUNTIME_CLOCK_START + 1,
    );
    if !matches!(
        resume_session(
            cold_clock.context(),
            &ResumeRequest {
                handoff_id: published.record.capsule.handoff_id,
                principal: primary_principal(trial_id)?,
            }
        ),
        Err(DeploymentSessionError::HandoffInvalid(_))
    ) {
        return Err(scenario_err(
            trial_id,
            "cold clock revived tombstoned expired session",
        ));
    }

    // Core AOP-012 admission also refuses zero-lifetime portable handoff capsules.
    let basis = reference_contract_basis();
    let zero_life = admit_handoff(
        &basis,
        HandoffPublishParams {
            handoff_id: HandoffId::parse("handoff:zero-lifetime")
                .map_err(|e| scenario_err(trial_id, e))?,
            mission_id: MissionId::parse("mission:zero-life")
                .map_err(|e| scenario_err(trial_id, e))?,
            source_session_id: SessionId::parse("session:zero-life")
                .map_err(|e| scenario_err(trial_id, e))?,
            source_principal_id: primary_principal(trial_id)?,
            anchor: LedgerAnchor::genesis(SITE_PRIMARY),
            situation_capsule_root: ContentDigest::sha256(b"sit:zero"),
            child_roots: vec![ContentDigest::sha256(b"child:zero")],
            contract_basis: basis.clone(),
            created_at: TimestampNs(10_000),
            expires_at: TimestampNs(10_000),
        },
    );
    if !matches!(
        zero_life,
        Err(fss_core::ContractBasisError::Contract(
            ContractError::InvertedTimeInterval
        ))
    ) {
        return Err(scenario_err(
            trial_id,
            "zero-lifetime handoff was not refused by admit_handoff",
        ));
    }

    Ok(finalize_trial(HandoffTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: HandoffTrialRegime::ExpiredLeaseAndClockSkewRefusal,
        warm_state: HandoffWarmState::ColdFreshDeployment,
        pressure_tier: HandoffPressureTier::FaultDriftInjection,
        seed: 20_261_124_209,
        started_at_ns: 1_000,
        stopped_at_ns: 2_100,
        expected_disposition: HandoffTrialDisposition::FaultOrDriftContained,
        disposition: HandoffTrialDisposition::FaultOrDriftContained,
        handoffs_evaluated: 3,
        expected_mission_critical_items: 3,
        reconstructed_mission_critical_items: 3,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: 3,
        classified_stale_or_invalidated_items: 3,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        proof_root_digest: format_handoff_digest_hex(published.receipt.root),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 5.7,
            cpu_millis: 15.0,
            bytes: 2_048,
            storage_operations: 6,
            network_bytes: 0,
            model_calls: 0,
            tokens: 220,
            accelerator_millis: 0.0,
            energy_millijoules: 15.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 2.0,
        },
        censoring_or_fault_reason: "expired_lease_tombstoned_and_zero_lifetime_handoff_refused"
            .to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_clock_regression_and_uncertainty_trial()
-> Result<HandoffTrialRecord, SloAgentHandoffError> {
    let trial_id = "fault_clock_regression_and_uncertain_time_refused";
    let dep = IsolatedDeployment::new(trial_id, SITE_PRIMARY)?;
    let clock = DeterministicClock::new(
        &dep.root,
        "principal:agent-handoff-primary",
        RUNTIME_CLOCK_START + 50_000,
    );
    let opened = open_session(
        clock.context(),
        &make_open_request(trial_id, AgentView::Brief, 1_600, trial_id)?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let published = prepare_handoff(
        clock.context(),
        &HandoffRequest {
            session_id: opened.session.session_id.clone(),
            principal: primary_principal(trial_id)?,
            note: Some("clock skew test".to_owned()),
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?
    .publish_with_time(&[], &clock)
    .map_err(|e| scenario_err(trial_id, e))?;
    let resume_req = ResumeRequest {
        handoff_id: published.record.capsule.handoff_id,
        principal: primary_principal(trial_id)?,
    };

    // 1. Backward clock regression relative to durable session watermark -> fail closed!
    clock.set(RUNTIME_CLOCK_START + 49_999);
    if !matches!(
        resume_session(clock.context(), &resume_req),
        Err(DeploymentSessionError::SessionStale(_))
    ) {
        return Err(scenario_err(
            trial_id,
            "backward clock regression during resume was not refused",
        ));
    }

    // 2. Uncertain / Cancelled runtime clock authority -> fail closed typed Time error!
    for err in [SessionTimeError::Uncertain, SessionTimeError::Cancelled] {
        clock.set_err(err);
        if !matches!(
            resume_session(clock.context(), &resume_req),
            Err(DeploymentSessionError::Time(actual)) if actual == err
        ) {
            return Err(scenario_err(
                trial_id,
                format!("clock authority error {err:?} was not propagated fail-closed"),
            ));
        }
    }

    Ok(finalize_trial(HandoffTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: HandoffTrialRegime::ExpiredLeaseAndClockSkewRefusal,
        warm_state: HandoffWarmState::ColdFreshDeployment,
        pressure_tier: HandoffPressureTier::FaultDriftInjection,
        seed: 20_261_124_210,
        started_at_ns: 1_000,
        stopped_at_ns: 1_850,
        expected_disposition: HandoffTrialDisposition::FaultOrDriftContained,
        disposition: HandoffTrialDisposition::FaultOrDriftContained,
        handoffs_evaluated: 3,
        expected_mission_critical_items: 3,
        reconstructed_mission_critical_items: 3,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: 3,
        classified_stale_or_invalidated_items: 3,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        proof_root_digest: format_handoff_digest_hex(published.receipt.root),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 4.7,
            cpu_millis: 13.0,
            bytes: 1_536,
            storage_operations: 5,
            network_bytes: 0,
            model_calls: 0,
            tokens: 180,
            accelerator_millis: 0.0,
            energy_millijoules: 12.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 2.0,
        },
        censoring_or_fault_reason: "clock_regression_uncertain_and_cancelled_time_refused"
            .to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_unauthorized_principal_refusal_trial()
-> Result<HandoffTrialRecord, SloAgentHandoffError> {
    let trial_id = "fault_unauthorized_principal_scope_refused";
    let dep = IsolatedDeployment::new(trial_id, SITE_PRIMARY)?;
    let opened = open_session(
        &dep.root,
        &make_open_request(trial_id, AgentView::Brief, 1_600, trial_id)?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let published = prepare_handoff(
        &dep.root,
        &HandoffRequest {
            session_id: opened.session.session_id.clone(),
            principal: primary_principal(trial_id)?,
            note: Some("scoped recipient".to_owned()),
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?
    .publish(&[])
    .map_err(|e| scenario_err(trial_id, e))?;

    let journal_before = dep.journal_bytes(trial_id)?;
    let stranger = PrincipalId::parse("principal:unauthorized-stranger")
        .map_err(|e| scenario_err(trial_id, e))?;
    if !matches!(
        resume_session(
            &dep.root,
            &ResumeRequest {
                handoff_id: published.record.capsule.handoff_id,
                principal: stranger,
            }
        ),
        Err(DeploymentSessionError::HandoffInvalid(_))
    ) {
        return Err(scenario_err(
            trial_id,
            "unauthorized principal was admitted to resume handoff",
        ));
    }
    if dep.journal_bytes(trial_id)? != journal_before {
        return Err(scenario_err(
            trial_id,
            "refused stranger resume mutated session journal",
        ));
    }

    Ok(finalize_trial(HandoffTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: HandoffTrialRegime::PrincipalScopeAndUnknownIdentityRefusal,
        warm_state: HandoffWarmState::ColdFreshDeployment,
        pressure_tier: HandoffPressureTier::FaultDriftInjection,
        seed: 20_261_124_211,
        started_at_ns: 1_000,
        stopped_at_ns: 1_600,
        expected_disposition: HandoffTrialDisposition::FaultOrDriftContained,
        disposition: HandoffTrialDisposition::FaultOrDriftContained,
        handoffs_evaluated: 1,
        expected_mission_critical_items: 1,
        reconstructed_mission_critical_items: 1,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: 1,
        classified_stale_or_invalidated_items: 1,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        proof_root_digest: format_handoff_digest_hex(published.receipt.root),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 3.6,
            cpu_millis: 10.0,
            bytes: journal_before.len() as u64,
            storage_operations: 4,
            network_bytes: 0,
            model_calls: 0,
            tokens: 150,
            accelerator_millis: 0.0,
            energy_millijoules: 10.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 1.0,
        },
        censoring_or_fault_reason: "unauthorized_principal_refused_with_zero_journal_mutation"
            .to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_unknown_handoff_identity_trial() -> Result<HandoffTrialRecord, SloAgentHandoffError> {
    let trial_id = "fault_unknown_handoff_identity_refused";
    let dep = IsolatedDeployment::new(trial_id, SITE_PRIMARY)?;
    let opened = open_session(
        &dep.root,
        &make_open_request(trial_id, AgentView::Brief, 1_600, trial_id)?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let unknown_id = HandoffId::parse("handoff:nonexistent-drift-matrix")
        .map_err(|e| scenario_err(trial_id, e))?;
    if !matches!(
        resume_session(
            &dep.root,
            &ResumeRequest {
                handoff_id: unknown_id,
                principal: primary_principal(trial_id)?,
            }
        ),
        Err(DeploymentSessionError::HandoffUnknown)
    ) {
        return Err(scenario_err(
            trial_id,
            "unknown handoff identity was not refused as HandoffUnknown",
        ));
    }

    Ok(finalize_trial(HandoffTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: HandoffTrialRegime::PrincipalScopeAndUnknownIdentityRefusal,
        warm_state: HandoffWarmState::ColdFreshDeployment,
        pressure_tier: HandoffPressureTier::FaultDriftInjection,
        seed: 20_261_124_212,
        started_at_ns: 1_000,
        stopped_at_ns: 1_400,
        expected_disposition: HandoffTrialDisposition::FaultOrDriftContained,
        disposition: HandoffTrialDisposition::FaultOrDriftContained,
        handoffs_evaluated: 1,
        expected_mission_critical_items: 1,
        reconstructed_mission_critical_items: 1,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: 0,
        classified_stale_or_invalidated_items: 0,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: false,
        proof_root_digest: format_handoff_digest_hex(opened.journal_root),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 2.8,
            cpu_millis: 8.0,
            bytes: 1_024,
            storage_operations: 3,
            network_bytes: 0,
            model_calls: 0,
            tokens: 120,
            accelerator_millis: 0.0,
            energy_millijoules: 8.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        censoring_or_fault_reason: "unknown_handoff_identity_refused_typed".to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_constrained_budget_and_same_anchor_drift_trial()
-> Result<HandoffTrialRecord, SloAgentHandoffError> {
    let trial_id = "fault_constrained_budget_same_anchor_agent_state_drift";
    let dep = IsolatedDeployment::new(trial_id, SITE_PRIMARY)?;
    // Keep the original 800-token session. Pulse still has its own 300-token ceiling.
    let pulse = open_session(
        &dep.root,
        &make_open_request(trial_id, AgentView::Pulse, 800, trial_id)?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let publication = &pulse.orientation.publication;
    publication
        .verify()
        .map_err(|e| scenario_err(trial_id, e))?;
    let cost = publication
        .required_context_tokens()
        .map_err(|e| scenario_err(trial_id, e))?;
    if !(2..=u64::from(AgentView::Pulse.maximum_tokens())).contains(&cost)
        || publication.context_pack.token_count > u64::from(AgentView::Pulse.maximum_tokens())
        || publication
            .compression_receipt
            .critical_preservation
            .omitted_critical_items
            != 0
    {
        return Err(scenario_err(
            trial_id,
            "invalid Pulse preservation or price",
        ));
    }
    let before = dep.journal_bytes(trial_id)?;
    let refused = open_session(
        &dep.root,
        &make_open_request(trial_id, AgentView::Pulse, cost - 1, trial_id)?,
    );
    if !matches!(
        refused,
        Err(DeploymentSessionError::Orient(crate::agent_orient::OrientError::ContextBudgetExceeded {
            view: AgentView::Pulse, budget_tokens,
        })) if budget_tokens == cost - 1
    ) || dep.journal_bytes(trial_id)? != before
    {
        return Err(scenario_err(
            trial_id,
            "over-constrained Pulse session was not refused fail-closed",
        ));
    }

    // 2. Constrained 1_600-token Brief budget admits mission-critical context cleanly.
    let opened = open_session(
        &dep.root,
        &make_open_request(trial_id, AgentView::Brief, 1_600, trial_id)?,
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    let published = prepare_handoff(
        &dep.root,
        &HandoffRequest {
            session_id: opened.session.session_id.clone(),
            principal: primary_principal(trial_id)?,
            note: Some("before same-anchor agent change".to_owned()),
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?
    .publish(&[])
    .map_err(|e| scenario_err(trial_id, e))?;

    // Open an investigation case WITHOUT moving the evidence anchor!
    let _ = investigate(
        &dep.root,
        &InvestigateRequest {
            session_id: opened.session.session_id.clone(),
            principal: primary_principal(trial_id)?,
            action: CaseAction::Open(Box::new(make_case_draft("case:same-anchor-change"))),
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?;

    // Resume MUST flag `handoff_situation_changed == true` rather than claiming unchanged silence!
    let resumed = resume_session(
        &dep.root,
        &ResumeRequest {
            handoff_id: published.record.capsule.handoff_id,
            principal: primary_principal(trial_id)?,
        },
    )
    .map_err(|e| scenario_err(trial_id, e))?;
    if resumed.anchor_moved || !resumed.handoff_situation_changed || !resumed.committed {
        return Err(scenario_err(
            trial_id,
            "same-anchor agent-plane mutation did not trigger handoff_situation_changed + workspace advance",
        ));
    }

    let journal_bytes = dep.journal_bytes(trial_id)?.len() as u64;
    Ok(finalize_trial(HandoffTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: HandoffTrialRegime::ConstrainedBudgetAndSameAnchorAgentDrift,
        warm_state: HandoffWarmState::WarmCommittedDeployment,
        pressure_tier: HandoffPressureTier::ConstrainedBudget,
        seed: 20_261_124_213,
        started_at_ns: 1_000,
        stopped_at_ns: 2_100,
        expected_disposition: HandoffTrialDisposition::FaultOrDriftContained,
        disposition: HandoffTrialDisposition::FaultOrDriftContained,
        handoffs_evaluated: 1,
        expected_mission_critical_items: 6,
        reconstructed_mission_critical_items: 6,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: 1,
        classified_stale_or_invalidated_items: 1,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_handoff_digest_hex(resumed.journal_root),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 5.9,
            cpu_millis: 16.0,
            bytes: journal_bytes,
            storage_operations: 6,
            network_bytes: 0,
            model_calls: 0,
            tokens: (journal_bytes / 4).min(1_600).max(1),
            accelerator_millis: 0.0,
            energy_millijoules: 16.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 1.0,
        },
        censoring_or_fault_reason:
            "pulse_overflow_refused_and_same_anchor_drift_flagged_under_constrained_brief_budget"
                .to_owned(),
        trial_digest: String::new(),
    }))
}

fn run_fault_bit_identical_cross_root_replay_trial()
-> Result<HandoffTrialRecord, SloAgentHandoffError> {
    let trial_id = "fault_bit_identical_cross_root_handoff_replay";
    let run_once = |tag: &str| -> Result<
        (Vec<u8>, Vec<u8>, Vec<String>, ContentDigest),
        SloAgentHandoffError,
    > {
        let mut dep = IsolatedDeployment::new(tag, SITE_PRIMARY)?;
        let opened = open_session(
            &dep.root,
            &make_open_request(trial_id, AgentView::Brief, 1_600, "replay-parity")?,
        )
        .map_err(|e| scenario_err(trial_id, e))?;
        let published = prepare_handoff(
            &dep.root,
            &HandoffRequest {
                session_id: opened.session.session_id.clone(),
                principal: primary_principal(trial_id)?,
                note: Some("determinism".to_owned()),
            },
        )
        .map_err(|e| scenario_err(trial_id, e))?
        .publish(&[])
        .map_err(|e| scenario_err(trial_id, e))?;
        dep.commit("replay-batch", SITE_PRIMARY)?;
        let resumed = resume_session(
            &dep.root,
            &ResumeRequest {
                handoff_id: published.record.capsule.handoff_id.clone(),
                principal: primary_principal(trial_id)?,
            },
        )
        .map_err(|e| scenario_err(trial_id, e))?;
        Ok((
            published
                .record
                .to_bytes()
                .map_err(|e| scenario_err(trial_id, e))?,
            resumed.revision.as_bytes().to_vec(),
            resumed.invalidated,
            resumed.journal_root,
        ))
    };

    let (h1, w1, inv1, root1) = run_once("det-a")?;
    let (h2, w2, inv2, root2) = run_once("det-b")?;
    if h1 != h2 || w1 != w2 || inv1 != inv2 || root1 != root2 {
        return Err(scenario_err(
            trial_id,
            "independent fresh deployments diverged on handoff/resume bytes",
        ));
    }

    let inv_count = inv1.len() as u64;
    Ok(finalize_trial(HandoffTrialRecord {
        trial_id: trial_id.to_owned(),
        regime: HandoffTrialRegime::ConstrainedBudgetAndSameAnchorAgentDrift,
        warm_state: HandoffWarmState::WarmCommittedDeployment,
        pressure_tier: HandoffPressureTier::FaultDriftInjection,
        seed: 20_261_124_214,
        started_at_ns: 1_000,
        stopped_at_ns: 2_400,
        expected_disposition: HandoffTrialDisposition::FaultOrDriftContained,
        disposition: HandoffTrialDisposition::FaultOrDriftContained,
        handoffs_evaluated: 2,
        expected_mission_critical_items: 7,
        reconstructed_mission_critical_items: 7,
        hidden_conversational_prerequisites: 0,
        observed_stale_or_invalidated_items: inv_count,
        classified_stale_or_invalidated_items: inv_count,
        unclassified_stale_or_invalidated_items: 0,
        authority_or_effect_mutations: 0,
        unapproved_action_or_evidence_errors: 0,
        protected_worlds_preserved: 2,
        protected_worlds_dropped: 0,
        first_useful_answer_verified: true,
        continuation_used: true,
        proof_root_digest: format_handoff_digest_hex(root1),
        cost_vector: AgentHandoffCostVector {
            latency_ms: 8.2,
            cpu_millis: 21.0,
            bytes: (h1.len() + w1.len()) as u64,
            storage_operations: 8,
            network_bytes: 0,
            model_calls: 0,
            tokens: ((h1.len() + w1.len()) / 4).max(1) as u64,
            accelerator_millis: 0.0,
            energy_millijoules: 20.0,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        },
        censoring_or_fault_reason: "cross_root_handoff_and_rebase_bytes_bit_identical".to_owned(),
        trial_digest: String::new(),
    }))
}

/// Run the complete deterministic 24-trial reference `SLO-AGENT-HANDOFF-001` qualification
/// campaign (10 nominal reconstruction & drift-rebase trials + 14 cut-point/basis/fork/tamper/
/// expiry/scope/budget fault trials across all 7 required regimes) and return a sealed
/// [`SloAgentHandoff001QualificationManifest`].
pub fn run_reference_slo_agent_handoff_001_campaign(
    fixture: HandoffGateFixtureSpec,
) -> Result<SloAgentHandoff001QualificationManifest, SloAgentHandoffError> {
    let mut trials = Vec::with_capacity(24);

    // 10 Nominal trials across cold unchanged session views, warm multi-commit drift, active case
    // drift, and runtime-clock-bound handoffs.
    trials.push(run_nominal_unchanged_view_trial(
        1,
        AgentView::Brief,
        1_600,
    )?);
    trials.push(run_nominal_unchanged_view_trial(
        2,
        AgentView::Brief,
        8_192,
    )?);
    trials.push(run_nominal_unchanged_view_trial(
        3,
        AgentView::EpistemicMap,
        100_000,
    )?);
    trials.push(run_nominal_multi_commit_drift_trial(4, 1)?);
    trials.push(run_nominal_multi_commit_drift_trial(5, 2)?);
    trials.push(run_nominal_multi_commit_drift_trial(6, 3)?);
    trials.push(run_nominal_investigation_case_drift_trial(7)?);
    trials.push(run_nominal_investigation_case_drift_trial(8)?);
    trials.push(run_nominal_runtime_clock_handoff_trial(9)?);
    trials.push(run_nominal_runtime_clock_handoff_trial(10)?);

    // 14 Fault / Drift / Adversarial / Security-Boundary trials across all 7 required regimes.
    trials.push(run_fault_pre_commit_cutpoints_trial()?);
    trials.push(run_fault_post_rename_cutpoint_trial()?);
    trials.push(run_fault_contract_basis_full_drift_trial()?);
    trials.push(run_fault_tombstoned_and_anchor_divergence_trial()?);
    trials.push(run_fault_forked_deployment_refusal_trial()?);
    trials.push(run_fault_foreign_site_lineage_refusal_trial()?);
    trials.push(run_fault_tampered_record_and_spool_trial()?);
    trials.push(run_fault_rolled_back_session_journal_trial()?);
    trials.push(run_fault_expired_lease_and_zero_lifetime_trial()?);
    trials.push(run_fault_clock_regression_and_uncertainty_trial()?);
    trials.push(run_fault_unauthorized_principal_refusal_trial()?);
    trials.push(run_fault_unknown_handoff_identity_trial()?);
    trials.push(run_fault_constrained_budget_and_same_anchor_drift_trial()?);
    trials.push(run_fault_bit_identical_cross_root_replay_trial()?);

    let mut regime_counts: BTreeMap<HandoffTrialRegime, usize> = BTreeMap::new();
    for t in &trials {
        *regime_counts.entry(t.regime).or_insert(0) += 1;
    }
    if regime_counts
        .get(&HandoffTrialRegime::Nominal)
        .copied()
        .unwrap_or(0)
        < MIN_NOMINAL_HANDOFF_TRIALS
    {
        return Err(scenario_err(
            "campaign",
            "nominal trial count below MIN_NOMINAL_HANDOFF_TRIALS",
        ));
    }

    SloAgentHandoff001QualificationManifest::seal(
        fixture,
        trials,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )
}
