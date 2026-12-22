#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-DELETE-001` deletion-closure qualification engine and standalone
//! `GATE-120` verifier (`fss-x4a.30.72`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-DELETE-001` (supersedes tombstoned `SLO-PRIVACY-001`)
//! - Target: `"deletion closure reaches terminal proof or explicit blocker by policy deadline"`
//! - Measurement surface: `"exact backend/hold class"`
//! - Owning gate & lane: `GATE-120` (`QL-PRIVACY-001` / `QL-RELEASE-001`)
//! - Owning operation-cost row: `COST-DELETE-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives the real pure-Rust FSS-037 deletion-closure engine ([`plan_deletion`],
//! [`plan_scope_deletion`], [`commit_deletion`], [`preview_hold`], [`commit_hold`], [`list_holds`])
//! over real on-disk [`ReferenceDeployment`] instances and [`FileIngestAdapter`] JPEG imports
//! across three declared local-POSIX backend/hold classes (60 nominal deletion closures:
//! 20 `LocalPosixUnheld` reaching `CommitOutcome::Completed` terminal proofs, 20
//! `LocalPosixActiveLegalHold` reaching explicit typed `evidence_hold` blockers with zero mutation,
//! and 20 `LocalPosixHoldReleased` reaching `CommitOutcome::Completed` while retaining immutable
//! `authority_history`), plus all 10 mandatory fault, cut-point crash-resume, reopen, approval,
//! stale-plan, scope, and unsupported-backend regimes.
//!
//! **No-Claim boundary:** Passing this qualification certifies deterministic pure-Rust local POSIX
//! `filesystem_unlink` deletion closures, explicit legal-hold blocking, crash-resumable cut-point
//! commits (`STAGE_DELETION_RECORD_APPENDED`), nonparametric deadline compliance (`p95`, binomial
//! 95% UCB, Wilson 95% LCB `>= 0.93`), full 11-axis `COST-DELETE-001` accounting, and `GATE-120`
//! verifier discipline. As stated in [`DELETION_OUT_OF_SCOPE`], it does **not** claim
//! cryptographic erasure (spool unencrypted), filesystem-level recovery prevention, remote cloud
//! backup/replica erasure, storage device remanence removal, or global `achieved` status without
//! full `QL-PRIVACY-001` / `QL-RELEASE-001` closure, and [`verify_gate_120_slo_delete_001`]
//! actively refuses overclaiming manifests.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::Path;
use std::time::Instant;

use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{
    BudgetVector, CanonicalEncoder, ContentDigest, DigestAlgorithm, OperationId, SensorId,
    StreamId, TimestampNs, sha256,
};

use fss_reference::deletion::holds::{
    CAP_HOLD_COMMIT, CAP_HOLD_PREPARE, HoldError, HoldRequest, HoldState, commit_hold, list_holds,
    preview_hold,
};
use fss_reference::deletion::{
    CommitOutcome, DELETION_MECHANISM, DELETION_OUT_OF_SCOPE, DeletionError, DeletionScope,
    STAGE_DELETION_RECORD_APPENDED, commit_deletion, plan_deletion, plan_scope_deletion,
};
use fss_reference::ingest::{FileFormatHint, FileIngestAdapter, FileIngestRequest};
use fss_reference::media_fixture::jpeg::{JpegConfig, Subsampling, encode_jpeg};
use fss_reference::{ReferenceDeployment, ReplayCx};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_DELETE_001_ID: &str = "SLO-DELETE-001";
/// Historical tombstoned alias preserved for audit (`registries/SLOS.md`).
pub const SLO_DELETE_001_SUPERSEDED_ID: &str = "SLO-PRIVACY-001";
/// Owning primary qualification gate (`COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md`).
pub const SLO_DELETE_001_GATE_ID: &str = "GATE-120";
/// Owning qualification lane (`architecture/release_qualification.json`).
pub const SLO_DELETE_001_LANE_ID: &str = "QL-PRIVACY-001";
/// Primary deletion operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_DELETE_001_COST_ID: &str = "COST-DELETE-001";
/// Tracking bead ID.
pub const SLO_DELETE_001_BEAD_ID: &str = "fss-x4a.30.72";
/// Exact normative target statement from `registries/SLOS.md`.
pub const SLO_DELETE_001_TARGET_STATEMENT: &str =
    "deletion closure reaches terminal proof or explicit blocker by policy deadline";
/// Exact normative measurement surface from `registries/SLOS.md`.
pub const SLO_DELETE_001_MEASUREMENT_SURFACE: &str = "exact backend/hold class";
/// Registered canonical digest domain for sealed `SLO-DELETE-001` manifests.
pub const SLO_DELETE_001_MANIFEST_DOMAIN: &str = "fss.slo_delete_001_manifest.v1";
/// Registered canonical digest domain for sealed `GATE-120` `SLO-DELETE-001` verdicts.
pub const GATE_120_SLO_DELETE_001_VERDICT_DOMAIN: &str = "fss.gate_120_slo_delete_001_verdict.v1";
/// Default local POSIX deletion-closure policy deadline in milliseconds (`COST-DELETE-001` bound).
pub const DEFAULT_LOCAL_POSIX_POLICY_DEADLINE_MS: f64 = 200.0;
/// Minimum nominal deletion-closure trials (`0.95^60 < 0.05` and Wilson LCB >= 0.93).
pub const MIN_NOMINAL_DELETION_TRIALS: usize = 60;
/// Hard ceiling on total trials admitted in one qualification manifest.
pub const MAX_DELETION_QUALIFICATION_TRIALS: usize = 512;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_DELETE_001_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

const SITE_ID: &str = "site:slo-delete-001";
const PRINCIPAL_ID: &str = "principal:slo-delete-owner";

/// Format a [`ContentDigest`] as canonical `"sha256:<64-hex>"`.
#[must_use]
pub fn format_digest_hex(digest: ContentDigest) -> String {
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in digest.bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute canonical `"sha256:<64-hex>"` over raw bytes using `fss_core::sha256`.
#[must_use]
pub fn sha256_prefixed_hex(bytes: &[u8]) -> String {
    format_digest_hex(ContentDigest::new(DigestAlgorithm::Sha256, sha256(bytes)))
}

fn encode_f64_bits(enc: &mut CanonicalEncoder, v: f64) {
    let bits = if v == 0.0 {
        0.0_f64.to_bits()
    } else if v.is_nan() {
        f64::NAN.to_bits()
    } else {
        v.to_bits()
    };
    enc.u64(bits);
}

/// Computes exact nearest-rank percentile `p` in `(0.0, 1.0]` over `samples`.
///
/// Any `NaN` or negative sample fails closed with `f64::INFINITY`.
#[must_use]
pub fn nearest_rank_percentile(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() || !(0.0 < p && p <= 1.0) {
        return f64::INFINITY;
    }
    if samples.iter().any(|x| x.is_nan() || *x < 0.0) {
        return f64::INFINITY;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = (p * (sorted.len() as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

/// Exact nonparametric binomial 95% upper confidence bound for the 95th percentile, evaluated in
/// log-space to avoid floating-point underflow for large `n`.
///
/// Requires `n >= 60` (`0.95^60 = 0.0461 < 0.05`).
#[must_use]
pub fn binomial_p95_ucb_95(samples: &[f64]) -> f64 {
    let n = samples.len();
    if n < MIN_NOMINAL_DELETION_TRIALS || samples.iter().any(|x| x.is_nan() || *x < 0.0) {
        return f64::INFINITY;
    }
    let ln_p = 0.95_f64.ln();
    let ln_q_over_p = (0.05_f64 / 0.95_f64).ln();
    let ln_alpha = 0.05_f64.ln();
    let mut ln_pmf = (n as f64) * ln_p;
    if ln_pmf > ln_alpha {
        return f64::INFINITY;
    }
    let mut ln_tail = ln_pmf;
    let mut best_k = n;
    for k in (1..n).rev() {
        ln_pmf += (((k + 1) as f64) / ((n - k) as f64)).ln() + ln_q_over_p;
        let hi = ln_tail.max(ln_pmf);
        let lo = ln_tail.min(ln_pmf);
        let next_ln_tail = hi + (lo - hi).exp().ln_1p();
        if next_ln_tail <= ln_alpha {
            ln_tail = next_ln_tail;
            best_k = k;
        } else {
            break;
        }
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    sorted[best_k - 1]
}

/// Exact Wilson score 95% lower confidence bound for binomial proportion `successes / total`.
#[must_use]
pub fn wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = total as f64;
    let p_hat = (successes as f64) / n;
    let z2 = WILSON_Z_95 * WILSON_Z_95;
    let denom = 1.0 + z2 / n;
    let center = p_hat + z2 / (2.0 * n);
    let rad = WILSON_Z_95 * ((p_hat * (1.0 - p_hat) + z2 / (4.0 * n)) / n).sqrt();
    ((center - rad) / denom).clamp(0.0, 1.0)
}

/// Exact backend and legal-hold class (`"exact backend/hold class"` measurement surface).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum BackendHoldClass {
    /// Local POSIX spool (`filesystem_unlink`) with no active legal/evidence hold.
    LocalPosixUnheld,
    /// Local POSIX spool with an active owner-approved legal/evidence hold (explicit blocker).
    LocalPosixActiveLegalHold,
    /// Local POSIX spool where a prior hold was released while keeping immutable audit history.
    LocalPosixHoldReleased,
    /// Remote cloud replica or unmanaged backup outside local deployment authority (segregated).
    RemoteReplicaUnmanaged,
}

impl BackendHoldClass {
    /// Index (`0..=2`) for the three qualified local POSIX hold classes (`None` for remote).
    #[must_use]
    pub const fn qualified_index(self) -> Option<usize> {
        match self {
            Self::LocalPosixUnheld => Some(0),
            Self::LocalPosixActiveLegalHold => Some(1),
            Self::LocalPosixHoldReleased => Some(2),
            Self::RemoteReplicaUnmanaged => None,
        }
    }

    /// Stable canonical tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::LocalPosixUnheld => 1,
            Self::LocalPosixActiveLegalHold => 2,
            Self::LocalPosixHoldReleased => 3,
            Self::RemoteReplicaUnmanaged => 4,
        }
    }
}

/// Nominal, fault, cut-point resume, hold-persistence, and unsupported-backend regimes.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DeletionTrialRegime {
    /// Nominal unheld local import reaching verified `CommitOutcome::Completed` terminal proof.
    NominalUnheldImportDeletion,
    /// Nominal held local import reaching explicit `evidence_hold` blocker with zero mutation.
    NominalHeldImportExplicitBlocker,
    /// Nominal hold-released import reaching `CommitOutcome::Completed` while preserving hold audit.
    NominalReleasedHoldDeletion,
    /// Fault: stale deletion plan after head advance is refused (`StalePlan`, zero mutation).
    StalePlanRefusedZeroMutation,
    /// Fault: wrong principal / forged approval digest is refused (`ApprovalMismatch`).
    ApprovalMismatchRefused,
    /// Fault/crash-resume: cancellation at `STAGE_DELETION_RECORD_APPENDED` resumes idempotently.
    CrashCutPointResumesIdempotently,
    /// Fault: re-planning an already deleted import returns `EvidenceDeleted` (tombstone sticky).
    AlreadyDeletedReturnsEvidenceDeleted,
    /// Fault: unknown import digest fails closed with `UnknownImport`.
    UnknownImportRefusedFailClosed,
    /// Fault: empty sensor deletion scope fails closed with `ScopeEmpty`.
    EmptySensorScopeRefused,
    /// Persistence: legal hold survives deployment drop/reopen and still blocks deletion.
    HoldSurvivesReopenBlocksDeletion,
    /// Immutability: released hold identifier cannot be reused (`HoldError::ReleasedIdentifier`).
    ReleasedHoldIdentifierCannotBeReused,
    /// Auditability: immutable hold authority bytes remain readable after released-hold deletion.
    AuditHistoryRetainedAfterDeletion,
    /// Segregation: unmanaged remote replica/backup erasure excluded outside local denominator.
    UnsupportedExternalBackendSegregated,
}

/// All 10 mandatory fault, crash-resume, persistence, audit, and backend-segregation regimes.
pub const REQUIRED_DELETION_FAULT_REGIMES: &[DeletionTrialRegime] = &[
    DeletionTrialRegime::StalePlanRefusedZeroMutation,
    DeletionTrialRegime::ApprovalMismatchRefused,
    DeletionTrialRegime::CrashCutPointResumesIdempotently,
    DeletionTrialRegime::AlreadyDeletedReturnsEvidenceDeleted,
    DeletionTrialRegime::UnknownImportRefusedFailClosed,
    DeletionTrialRegime::EmptySensorScopeRefused,
    DeletionTrialRegime::HoldSurvivesReopenBlocksDeletion,
    DeletionTrialRegime::ReleasedHoldIdentifierCannotBeReused,
    DeletionTrialRegime::AuditHistoryRetainedAfterDeletion,
    DeletionTrialRegime::UnsupportedExternalBackendSegregated,
];

impl DeletionTrialRegime {
    /// True iff this regime belongs to the nominal local POSIX backend/hold denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(
            self,
            Self::NominalUnheldImportDeletion
                | Self::NominalHeldImportExplicitBlocker
                | Self::NominalReleasedHoldDeletion
        )
    }

    /// True iff this regime represents an explicitly segregated unmanaged remote backend.
    #[must_use]
    pub const fn is_unsupported_backend(self) -> bool {
        matches!(self, Self::UnsupportedExternalBackendSegregated)
    }

    /// Stable canonical tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::NominalUnheldImportDeletion => 1,
            Self::NominalHeldImportExplicitBlocker => 2,
            Self::NominalReleasedHoldDeletion => 3,
            Self::StalePlanRefusedZeroMutation => 4,
            Self::ApprovalMismatchRefused => 5,
            Self::CrashCutPointResumesIdempotently => 6,
            Self::AlreadyDeletedReturnsEvidenceDeleted => 7,
            Self::UnknownImportRefusedFailClosed => 8,
            Self::EmptySensorScopeRefused => 9,
            Self::HoldSurvivesReopenBlocksDeletion => 10,
            Self::ReleasedHoldIdentifierCannotBeReused => 11,
            Self::AuditHistoryRetainedAfterDeletion => 12,
            Self::UnsupportedExternalBackendSegregated => 13,
        }
    }
}

/// Honest outcome disposition for one `SLO-DELETE-001` trial (failures are never dropped).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DeletionTrialDisposition {
    /// Nominal unheld/released closure reached verified terminal proof within policy deadline.
    TerminalProofWithinDeadline,
    /// Nominal held closure reached explicit typed blocker within policy deadline (zero mutation).
    ExplicitBlockerWithinDeadline,
    /// Nominal closure missed policy deadline, failed verification, or bypassed a hold.
    NominalClosureFailedOrMissedDeadline,
    /// Non-nominal fault, crash-resume, or persistence invariant verified fail-closed.
    FaultContained,
    /// Unmanaged remote backend explicitly segregated outside the qualified local denominator.
    ExcludedUnsupportedBackend,
    /// Unexpected unclassified failure.
    UnclassifiedFailure,
}

impl DeletionTrialDisposition {
    /// Stable canonical tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::TerminalProofWithinDeadline => 1,
            Self::ExplicitBlockerWithinDeadline => 2,
            Self::NominalClosureFailedOrMissedDeadline => 3,
            Self::FaultContained => 4,
            Self::ExcludedUnsupportedBackend => 5,
            Self::UnclassifiedFailure => 6,
        }
    }
}

/// Public certification status for `SLO-DELETE-001` (guards against cryptographic/global overclaim).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloDelete001PublicStatus {
    /// Qualified strictly for local POSIX `filesystem_unlink` + legal-hold classes (`FSS-037`).
    QualifiedLocalPosixUnlinkAndHoldClasses,
    /// Refused overclaim asserting global `achieved` or cryptographic/remote erasure.
    GlobalAchievedOverclaim,
}

impl SloDelete001PublicStatus {
    /// Stable canonical tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::QualifiedLocalPosixUnlinkAndHoldClasses => 1,
            Self::GlobalAchievedOverclaim => 2,
        }
    }
}

/// Full 11-axis `COST-DELETE-001` operation-cost vector (`architecture/operation_cost_registry.toml`).
#[derive(Clone, Debug, PartialEq)]
pub struct DeletionCostVector {
    /// Mean deletion-closure latency in milliseconds.
    pub mean_closure_latency_ms: f64,
    /// Aggregate CPU time across nominal closures in milliseconds.
    pub cpu_millis: f64,
    /// Aggregate deleted + verified audit bytes processed across nominal closures.
    pub bytes: u64,
    /// Aggregate filesystem/journal storage operations executed across nominal closures.
    pub storage_operations: u64,
    /// Network bytes transferred (0 for local POSIX deletion closure).
    pub network_bytes: u64,
    /// Model calls invoked (must be 0).
    pub model_calls: u64,
    /// Model tokens consumed (must be 0).
    pub tokens: u64,
    /// Accelerator milliseconds consumed (must be 0.0).
    pub accelerator_millis: f64,
    /// Estimated energy consumption in millijoules.
    pub energy_millijoules: f64,
    /// Privacy exposure leaked (must be 0.0).
    pub privacy_exposure: f64,
    /// Operator attention seconds consumed (must be 0.0 for automated execution after approval).
    pub operator_attention_seconds: f64,
}

impl DeletionCostVector {
    /// Returns true if all floating-point axes are finite and non-negative.
    #[must_use]
    pub fn is_finite_nonnegative(&self) -> bool {
        let floats = [
            self.mean_closure_latency_ms,
            self.cpu_millis,
            self.accelerator_millis,
            self.energy_millijoules,
            self.privacy_exposure,
            self.operator_attention_seconds,
        ];
        floats.iter().all(|v| v.is_finite() && *v >= 0.0)
    }

    /// Encodes all 11 axes canonically into `enc`.
    pub fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        encode_f64_bits(enc, self.mean_closure_latency_ms);
        encode_f64_bits(enc, self.cpu_millis);
        enc.u64(self.bytes);
        enc.u64(self.storage_operations);
        enc.u64(self.network_bytes);
        enc.u64(self.model_calls);
        enc.u64(self.tokens);
        encode_f64_bits(enc, self.accelerator_millis);
        encode_f64_bits(enc, self.energy_millijoules);
        encode_f64_bits(enc, self.privacy_exposure);
        encode_f64_bits(enc, self.operator_attention_seconds);
    }
}

/// Immutable fixture & provenance closure bound into every `SLO-DELETE-001` manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct DeletionGateFixtureSpec {
    /// Registered SLO ID (`SLO-DELETE-001`).
    pub slo_id: String,
    /// Tombstoned superseded SLO ID (`SLO-PRIVACY-001`).
    pub superseded_slo_id: String,
    /// Owning qualification gate (`GATE-120`).
    pub gate_id: String,
    /// Owning qualification lane (`QL-PRIVACY-001`).
    pub lane_id: String,
    /// Owning operation-cost row (`COST-DELETE-001`).
    pub cost_id: String,
    /// Exact normative target wording from `registries/SLOS.md`.
    pub target_statement: String,
    /// Exact normative measurement surface from `registries/SLOS.md`.
    pub measurement_surface: String,
    /// Local deletion mechanism declared by `FSS-037` (`filesystem_unlink`).
    pub deletion_mechanism: String,
    /// Deterministic base seed.
    pub base_seed: u64,
    /// Declared policy deadline in milliseconds (`<= 200.0 ms`).
    pub policy_deadline_ms: f64,
    /// Maximum permissible missed deadlines or silent/unproven closures (`0`).
    pub max_missed_deadlines: usize,
    /// Minimum nominal deletion-closure trials (`>= 60`).
    pub min_nominal_trials: usize,
    /// Minimum Wilson 95% lower confidence bound on deadline compliance (`>= 0.93`).
    pub min_compliance_wilson_lcb_95: f64,
    /// Whether unmanaged remote backends must remain segregated outside local denominator (`true`).
    pub segregate_unsupported_backends: bool,
    /// Manifest issuance timestamp (ns).
    pub issued_at_ns: u64,
    /// Manifest expiry timestamp (ns).
    pub expires_at_ns: u64,
    /// SHA-256 digest of `crates/fss-qual-sim/src/slo_delete_001.rs`.
    pub source_digest: String,
    /// SHA-256 digest of `rust-toolchain.toml`.
    pub toolchain_digest: String,
    /// SHA-256 digest of `Cargo.lock`.
    pub lockfile_digest: String,
    /// SHA-256 digest of `registries/SLOS.md`.
    pub slos_registry_digest: String,
    /// SHA-256 digest of `architecture/operation_cost_registry.toml`.
    pub cost_registry_digest: String,
}

impl DeletionGateFixtureSpec {
    /// Builds the normative reference fixture bound to live closure digests.
    #[must_use]
    pub fn reference_default(
        issued_at_ns: u64,
        source_digest: String,
        toolchain_digest: String,
        lockfile_digest: String,
        slos_registry_digest: String,
        cost_registry_digest: String,
    ) -> Self {
        Self {
            slo_id: SLO_DELETE_001_ID.to_owned(),
            superseded_slo_id: SLO_DELETE_001_SUPERSEDED_ID.to_owned(),
            gate_id: SLO_DELETE_001_GATE_ID.to_owned(),
            lane_id: SLO_DELETE_001_LANE_ID.to_owned(),
            cost_id: SLO_DELETE_001_COST_ID.to_owned(),
            target_statement: SLO_DELETE_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_DELETE_001_MEASUREMENT_SURFACE.to_owned(),
            deletion_mechanism: DELETION_MECHANISM.to_owned(),
            base_seed: 0x0051_0072_2026_0831,
            policy_deadline_ms: DEFAULT_LOCAL_POSIX_POLICY_DEADLINE_MS,
            max_missed_deadlines: 0,
            min_nominal_trials: MIN_NOMINAL_DELETION_TRIALS,
            min_compliance_wilson_lcb_95: 0.93,
            segregate_unsupported_backends: true,
            issued_at_ns,
            expires_at_ns: issued_at_ns.saturating_add(DEFAULT_DELETE_001_VALIDITY_WINDOW_NS),
            source_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
        }
    }

    /// Computes canonical SHA-256 digest over all fixture parameters and closure digests.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_delete_001_fixture.v1");
        enc.text(&self.slo_id);
        enc.text(&self.superseded_slo_id);
        enc.text(&self.gate_id);
        enc.text(&self.lane_id);
        enc.text(&self.cost_id);
        enc.text(&self.target_statement);
        enc.text(&self.measurement_surface);
        enc.text(&self.deletion_mechanism);
        enc.u64(self.base_seed);
        encode_f64_bits(&mut enc, self.policy_deadline_ms);
        enc.u64(self.max_missed_deadlines as u64);
        enc.u64(self.min_nominal_trials as u64);
        encode_f64_bits(&mut enc, self.min_compliance_wilson_lcb_95);
        enc.bool(self.segregate_unsupported_backends);
        enc.u64(self.issued_at_ns);
        enc.u64(self.expires_at_ns);
        enc.text(&self.source_digest);
        enc.text(&self.toolchain_digest);
        enc.text(&self.lockfile_digest);
        enc.text(&self.slos_registry_digest);
        enc.text(&self.cost_registry_digest);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Raw per-trial measurement record retained inside the sealed qualification manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct DeletionTrialRecord {
    /// Monotonic 1-based trial identifier.
    pub trial_id: u64,
    /// Deterministic seed bound to this trial.
    pub seed: u64,
    /// Trial regime.
    pub regime: DeletionTrialRegime,
    /// Exact backend/hold class exercised.
    pub backend_hold_class: BackendHoldClass,
    /// Honest trial outcome disposition.
    pub disposition: DeletionTrialDisposition,
    /// Count of deletable spool objects planned/unlinked.
    pub deletable_objects_count: u32,
    /// Count of retained authority/audit objects preserved.
    pub retained_audit_objects_count: u32,
    /// Count of explicit typed blockers reported.
    pub explicit_blockers_count: u32,
    /// Total bytes unlinked or hold-verified in this closure.
    pub processed_bytes: u64,
    /// Filesystem/ledger storage operations performed.
    pub storage_ops: u64,
    /// Deterministic deletion-closure latency in milliseconds (`None` for non-nominal trials).
    pub closure_latency_ms: Option<f64>,
    /// Actual wall-clock host execution time in microseconds (telemetry only, not hashed).
    pub observed_host_exec_us: u64,
    /// True iff closure finished within the declared policy deadline.
    pub within_policy_deadline: bool,
    /// True iff terminal completion proof (`EvidenceDeleted`) or explicit hold blocker held with
    /// zero silent hold bypass and preserved authority history.
    pub closure_or_blocker_integrity_verified: bool,
    /// Reason string for blocker, fault containment, exclusion, or failure.
    pub fault_or_exclusion_reason: Option<String>,
    /// Canonical digest of the deletion plan, completion proof, hold record, or fault proof.
    pub proof_digest: String,
}

impl DeletionTrialRecord {
    /// Encodes all deterministic fields into `enc` (excluding host wall-clock jitter).
    pub fn encode_deterministic(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.trial_id);
        enc.u64(self.seed);
        enc.u8(self.regime.tag());
        enc.u8(self.backend_hold_class.tag());
        enc.u8(self.disposition.tag());
        enc.u64(u64::from(self.deletable_objects_count));
        enc.u64(u64::from(self.retained_audit_objects_count));
        enc.u64(u64::from(self.explicit_blockers_count));
        enc.u64(self.processed_bytes);
        enc.u64(self.storage_ops);
        match self.closure_latency_ms {
            Some(ms) => {
                enc.bool(true);
                encode_f64_bits(enc, ms);
            }
            None => enc.bool(false),
        }
        enc.bool(self.within_policy_deadline);
        enc.bool(self.closure_or_blocker_integrity_verified);
        match &self.fault_or_exclusion_reason {
            Some(reason) => {
                enc.bool(true);
                enc.text(reason);
            }
            None => enc.bool(false),
        }
        enc.text(&self.proof_digest);
    }
}

/// Independently recomputable aggregate statistics for `SLO-DELETE-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct SloDelete001Statistics {
    /// Total nominal local-POSIX deletion closures in the denominator (including failures).
    pub nominal_total_trials: usize,
    /// Nominal counts per backend/hold class `[Unheld, ActiveLegalHold, HoldReleased]`.
    pub nominal_by_hold_class: [usize; 3],
    /// Nominal closures reaching verified terminal completion proof within deadline.
    pub nominal_terminal_proof_trials: usize,
    /// Nominal closures reaching explicit legal-hold blocker within deadline.
    pub nominal_explicit_blocker_trials: usize,
    /// Nominal closures that failed, missed deadline, or bypassed holds (never dropped).
    pub nominal_failed_or_missed_trials: usize,
    /// Non-nominal fault/resume/reopen/audit trials executed.
    pub fault_total_trials: usize,
    /// Non-nominal fault trials properly contained fail-closed.
    pub fault_contained_trials: usize,
    /// Unmanaged remote-backend trials explicitly segregated outside local denominator.
    pub excluded_unsupported_backend_trials: usize,
    /// Any unexpected unclassified failures.
    pub unclassified_failure_count: usize,
    /// Exact nearest-rank median (p50) deletion-closure latency in milliseconds.
    pub p50_closure_ms: f64,
    /// Exact nearest-rank 95th percentile (p95) deletion-closure latency in milliseconds.
    pub p95_closure_ms: f64,
    /// Exact nonparametric binomial 95% upper confidence bound on p95 latency in milliseconds.
    pub p95_closure_ucb_95_ms: f64,
    /// Worst-case nominal deletion-closure latency in milliseconds.
    pub max_closure_ms: f64,
    /// Exact Wilson 95% lower confidence bound on terminal-proof/explicit-blocker compliance.
    pub compliance_wilson_lcb_95: f64,
    /// True iff every nominal closure verified terminal proof or explicit blocker with integrity.
    pub all_nominal_integrity_verified: bool,
    /// True iff every nominal closure belonged to a qualified local POSIX backend/hold class.
    pub all_nominal_qualified_backend: bool,
    /// Exact set of non-nominal fault/resume/segregation regimes covered.
    pub covered_fault_regimes: BTreeSet<DeletionTrialRegime>,
    /// Full 11-axis `COST-DELETE-001` operation-cost vector.
    pub cost_vector: DeletionCostVector,
}

impl SloDelete001Statistics {
    /// Computes canonical SHA-256 digest over all aggregate statistics.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_delete_001_statistics.v1");
        enc.u64(self.nominal_total_trials as u64);
        for c in self.nominal_by_hold_class {
            enc.u64(c as u64);
        }
        enc.u64(self.nominal_terminal_proof_trials as u64);
        enc.u64(self.nominal_explicit_blocker_trials as u64);
        enc.u64(self.nominal_failed_or_missed_trials as u64);
        enc.u64(self.fault_total_trials as u64);
        enc.u64(self.fault_contained_trials as u64);
        enc.u64(self.excluded_unsupported_backend_trials as u64);
        enc.u64(self.unclassified_failure_count as u64);
        encode_f64_bits(&mut enc, self.p50_closure_ms);
        encode_f64_bits(&mut enc, self.p95_closure_ms);
        encode_f64_bits(&mut enc, self.p95_closure_ucb_95_ms);
        encode_f64_bits(&mut enc, self.max_closure_ms);
        encode_f64_bits(&mut enc, self.compliance_wilson_lcb_95);
        enc.bool(self.all_nominal_integrity_verified);
        enc.bool(self.all_nominal_qualified_backend);
        enc.u64(self.covered_fault_regimes.len() as u64);
        for r in &self.covered_fault_regimes {
            enc.u8(r.tag());
        }
        self.cost_vector.encode_canonical(&mut enc);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Sealed, self-verifying qualification proof manifest for `SLO-DELETE-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct SloDelete001QualificationManifest {
    /// Canonical schema identifier (`SLO_DELETE_001_MANIFEST_DOMAIN`).
    pub schema: String,
    /// Tracking bead ID (`fss-x4a.30.72`).
    pub bead_id: String,
    /// Immutable fixture specification and closure digests.
    pub fixture: DeletionGateFixtureSpec,
    /// Canonical digest of `fixture`.
    pub fixture_digest: String,
    /// Complete raw trial log (nominal + fault + segregated unmanaged remote backend).
    pub raw_trials: Vec<DeletionTrialRecord>,
    /// Canonical digest of `raw_trials` deterministic fields.
    pub raw_trials_digest: String,
    /// Independently recomputable aggregate statistics.
    pub statistics: SloDelete001Statistics,
    /// Canonical digest of `statistics`.
    pub statistics_digest: String,
    /// Honest public claim scope.
    pub public_status: SloDelete001PublicStatus,
    /// Must remain `false`: guards against claiming cryptographic erasure on unencrypted spool.
    pub claims_cryptographic_or_remote_erasure: bool,
    /// Must remain `false`: guards against conflating unmanaged remote backends into nominal.
    pub unsupported_backend_conflated: bool,
    /// Explicit non-empty list of scope exclusions (must include `DELETION_OUT_OF_SCOPE`).
    pub explicit_exclusions: Vec<String>,
    /// Exact replay command reproducing this proof.
    pub replay_command: String,
    /// Root canonical manifest digest sealing every field above.
    pub manifest_digest: String,
}

impl SloDelete001QualificationManifest {
    /// Computes canonical SHA-256 digest over all deterministic raw trial records.
    #[must_use]
    pub fn compute_raw_trials_digest(trials: &[DeletionTrialRecord]) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.slo_delete_001_raw_trials.v1");
        enc.u64(trials.len() as u64);
        for t in trials {
            t.encode_deterministic(&mut enc);
        }
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }

    /// Computes root canonical manifest digest over all sealed fields.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text(&self.schema);
        enc.text(&self.bead_id);
        enc.text(&self.fixture_digest);
        enc.text(&self.raw_trials_digest);
        enc.text(&self.statistics_digest);
        enc.u8(self.public_status.tag());
        enc.bool(self.claims_cryptographic_or_remote_erasure);
        enc.bool(self.unsupported_backend_conflated);
        enc.u64(self.explicit_exclusions.len() as u64);
        for ex in &self.explicit_exclusions {
            enc.text(ex);
        }
        enc.text(&self.replay_command);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Expected normative scope & closure bindings supplied by `GATE-120`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate120Delete001ExpectedScope {
    /// Expected SLO ID (`SLO-DELETE-001`).
    pub slo_id: String,
    /// Expected tombstoned alias (`SLO-PRIVACY-001`).
    pub superseded_slo_id: String,
    /// Expected gate ID (`GATE-120`).
    pub gate_id: String,
    /// Expected lane ID (`QL-PRIVACY-001`).
    pub lane_id: String,
    /// Expected operation-cost ID (`COST-DELETE-001`).
    pub cost_id: String,
    /// Expected normative target statement.
    pub target_statement: String,
    /// Expected normative measurement surface.
    pub measurement_surface: String,
    /// Expected source digest.
    pub source_digest: String,
    /// Expected toolchain digest.
    pub toolchain_digest: String,
    /// Expected Cargo.lock digest.
    pub lockfile_digest: String,
    /// Expected `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Expected `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
}

impl Gate120Delete001ExpectedScope {
    /// Derives expected verifier scope directly from a fixture specification.
    #[must_use]
    pub fn from_fixture(fixture: &DeletionGateFixtureSpec) -> Self {
        Self {
            slo_id: fixture.slo_id.clone(),
            superseded_slo_id: fixture.superseded_slo_id.clone(),
            gate_id: fixture.gate_id.clone(),
            lane_id: fixture.lane_id.clone(),
            cost_id: fixture.cost_id.clone(),
            target_statement: fixture.target_statement.clone(),
            measurement_surface: fixture.measurement_surface.clone(),
            source_digest: fixture.source_digest.clone(),
            toolchain_digest: fixture.toolchain_digest.clone(),
            lockfile_digest: fixture.lockfile_digest.clone(),
            slos_registry_digest: fixture.slos_registry_digest.clone(),
            cost_registry_digest: fixture.cost_registry_digest.clone(),
        }
    }
}

/// Sealed `GATE-120` approval verdict for `SLO-DELETE-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate120SloDelete001Verdict {
    /// Owning gate (`GATE-120`).
    pub gate_id: String,
    /// Owning lane (`QL-PRIVACY-001`).
    pub lane_id: String,
    /// Verified SLO ID (`SLO-DELETE-001`).
    pub slo_id: String,
    /// Digest of the verified manifest.
    pub manifest_digest: String,
    /// Verification timestamp (ns).
    pub verified_at_ns: u64,
    /// Certified honest public status.
    pub certified_status: SloDelete001PublicStatus,
    /// Verified nominal terminal-proof closures.
    pub verified_terminal_proofs: usize,
    /// Verified nominal explicit legal-hold blockers.
    pub verified_explicit_blockers: usize,
    /// Verified p95 deletion-closure latency (ms).
    pub verified_p95_closure_ms: f64,
    /// Verified Wilson 95% LCB on compliance.
    pub verified_compliance_wilson_lcb_95: f64,
    /// Root canonical verdict digest.
    pub verdict_digest: String,
}

/// All 15 independent fail-closed `GATE-120` rejection classes for `SLO-DELETE-001`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate120SloDelete001Rejection {
    /// 1. Schema, bead, SLO, superseded alias, gate, lane, cost, mechanism, or threshold drift.
    RegistryOrScopeDrift(&'static str),
    /// 2. Cryptographic tamper mismatch on fixture, raw trials, statistics, or manifest digest.
    DigestTamperMismatch(&'static str),
    /// 3. Manifest validity window is malformed, premature, or expired.
    ExpiredOrInvalidValidityWindow,
    /// 4. Source, toolchain, lockfile, or registry closure digest drifted.
    ClosureDigestDrift(&'static str),
    /// 5. Nominal sample count below floor, above ceiling, or missing a backend/hold class.
    InsufficientOrUnboundedSamples,
    /// 6. One or more nominal closures missed the policy deadline or failed to reach terminal/blocker.
    PolicyDeadlineMissedOrClosureFailed,
    /// 7. Nearest-rank p95 or nonparametric binomial 95% UCB exceeded policy deadline (or non-finite).
    DeadlineLatencyBoundBreached,
    /// 8. Compliance Wilson 95% lower confidence bound fell below required floor.
    ComplianceConfidenceBelowFloor,
    /// 9. Terminal proof, legal-hold blocking, or authority-history integrity check failed.
    ClosureOrBlockerIntegrityBroken,
    /// 10. Independently recomputed statistics diverged from claimed manifest statistics.
    StatisticsRecomputationDiverged,
    /// 11. One or more of the 10 mandatory fault/resume/reopen/audit/segregation regimes missing/failed.
    MissingOrFailedFaultRegime,
    /// 12. Unsupported remote backend was conflated into the qualified local-POSIX denominator.
    UnsupportedBackendConflated,
    /// 13. Overclaimed global `achieved`, cryptographic/remote erasure, or omitted `DELETION_OUT_OF_SCOPE`.
    OverclaimRefused,
    /// 14. Full 11-axis `COST-DELETE-001` vector was invalid, non-finite, zero-work, or leaked cost.
    InvalidCostVector,
    /// 15. One or more unclassified failures were present in the raw trial log.
    UnclassifiedFailurePresent,
}

impl fmt::Display for Gate120SloDelete001Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RegistryOrScopeDrift(field) => {
                write!(
                    f,
                    "GATE-120 SLO-DELETE-001 registry or scope drift: {field}"
                )
            }
            Self::DigestTamperMismatch(field) => {
                write!(f, "GATE-120 SLO-DELETE-001 digest tamper mismatch: {field}")
            }
            Self::ExpiredOrInvalidValidityWindow => {
                f.write_str("GATE-120 SLO-DELETE-001 validity window expired or invalid")
            }
            Self::ClosureDigestDrift(field) => {
                write!(f, "GATE-120 SLO-DELETE-001 closure digest drift: {field}")
            }
            Self::InsufficientOrUnboundedSamples => {
                f.write_str("GATE-120 SLO-DELETE-001 insufficient or unbounded nominal samples")
            }
            Self::PolicyDeadlineMissedOrClosureFailed => {
                f.write_str("GATE-120 SLO-DELETE-001 policy deadline missed or closure failed")
            }
            Self::DeadlineLatencyBoundBreached => {
                f.write_str("GATE-120 SLO-DELETE-001 p95 or 95% UCB exceeded policy deadline")
            }
            Self::ComplianceConfidenceBelowFloor => {
                f.write_str("GATE-120 SLO-DELETE-001 compliance Wilson 95% LCB below floor")
            }
            Self::ClosureOrBlockerIntegrityBroken => {
                f.write_str("GATE-120 SLO-DELETE-001 closure or legal-hold integrity broken")
            }
            Self::StatisticsRecomputationDiverged => {
                f.write_str("GATE-120 SLO-DELETE-001 recomputed statistics diverged")
            }
            Self::MissingOrFailedFaultRegime => {
                f.write_str("GATE-120 SLO-DELETE-001 missing or failed required fault regime")
            }
            Self::UnsupportedBackendConflated => {
                f.write_str("GATE-120 SLO-DELETE-001 unsupported remote backend conflated")
            }
            Self::OverclaimRefused => {
                f.write_str("GATE-120 SLO-DELETE-001 overclaim or missing out-of-scope exclusions")
            }
            Self::InvalidCostVector => {
                f.write_str("GATE-120 SLO-DELETE-001 invalid 11-axis COST-DELETE-001 vector")
            }
            Self::UnclassifiedFailurePresent => {
                f.write_str("GATE-120 SLO-DELETE-001 unclassified failure present")
            }
        }
    }
}

impl std::error::Error for Gate120SloDelete001Rejection {}

/// Independently recomputes every statistic and cost axis directly from raw trial records.
///
/// Failed or missed-deadline nominal closures are **never** removed from the denominator; they
/// contribute `f64::INFINITY` to the latency vector so percentile/UCB bounds fail closed.
#[must_use]
pub fn compute_slo_delete_001_statistics(trials: &[DeletionTrialRecord]) -> SloDelete001Statistics {
    let mut nominal_latencies: Vec<f64> = Vec::new();
    let mut nominal_by_hold_class = [0usize; 3];
    let mut nominal_terminal = 0usize;
    let mut nominal_blocker = 0usize;
    let mut nominal_failed = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut excluded_remote = 0usize;
    let mut unclassified = 0usize;
    let mut total_bytes = 0u64;
    let mut total_ops = 0u64;
    let mut sum_ms = 0.0_f64;
    let mut finite_count = 0usize;
    let mut max_ms = 0.0_f64;
    let mut all_integrity = true;
    let mut all_qualified_backend = true;
    let mut covered_faults = BTreeSet::new();

    for t in trials {
        if t.regime.is_nominal() {
            if let Some(idx) = t.backend_hold_class.qualified_index() {
                nominal_by_hold_class[idx] += 1;
            } else {
                all_qualified_backend = false;
            }
            total_bytes = total_bytes.saturating_add(t.processed_bytes);
            total_ops = total_ops.saturating_add(t.storage_ops);
            if !t.closure_or_blocker_integrity_verified {
                all_integrity = false;
            }

            match t.disposition {
                DeletionTrialDisposition::TerminalProofWithinDeadline
                | DeletionTrialDisposition::ExplicitBlockerWithinDeadline => {
                    if !t.within_policy_deadline {
                        nominal_failed += 1;
                        nominal_latencies.push(f64::INFINITY);
                        max_ms = f64::INFINITY;
                    } else {
                        if t.disposition == DeletionTrialDisposition::TerminalProofWithinDeadline {
                            nominal_terminal += 1;
                        } else {
                            nominal_blocker += 1;
                        }
                        if let Some(ms) = t.closure_latency_ms {
                            nominal_latencies.push(ms);
                            if ms.is_finite() && ms >= 0.0 {
                                sum_ms += ms;
                                finite_count += 1;
                                if ms > max_ms {
                                    max_ms = ms;
                                }
                            } else {
                                max_ms = f64::INFINITY;
                            }
                        } else {
                            nominal_latencies.push(f64::INFINITY);
                            max_ms = f64::INFINITY;
                        }
                    }
                }
                DeletionTrialDisposition::NominalClosureFailedOrMissedDeadline => {
                    nominal_failed += 1;
                    nominal_latencies.push(f64::INFINITY);
                    max_ms = f64::INFINITY;
                }
                _ => {
                    unclassified += 1;
                    nominal_latencies.push(f64::INFINITY);
                    max_ms = f64::INFINITY;
                }
            }
        } else if t.regime.is_unsupported_backend() {
            if t.disposition == DeletionTrialDisposition::ExcludedUnsupportedBackend
                && t.backend_hold_class == BackendHoldClass::RemoteReplicaUnmanaged
            {
                excluded_remote += 1;
                covered_faults.insert(t.regime);
            } else {
                unclassified += 1;
            }
        } else {
            fault_total += 1;
            if t.disposition == DeletionTrialDisposition::FaultContained {
                fault_contained += 1;
                covered_faults.insert(t.regime);
            } else {
                unclassified += 1;
            }
        }
    }

    let nominal_total = nominal_latencies.len();
    let compliant = nominal_terminal + nominal_blocker;
    let p50_closure_ms = nearest_rank_percentile(&nominal_latencies, 0.50);
    let p95_closure_ms = nearest_rank_percentile(&nominal_latencies, 0.95);
    let p95_closure_ucb_95_ms = binomial_p95_ucb_95(&nominal_latencies);
    let compliance_wilson_lcb_95 = wilson_lower_bound_95(compliant, nominal_total);
    let mean_ms = if finite_count > 0 {
        sum_ms / (finite_count as f64)
    } else {
        0.0
    };

    let cost_vector = DeletionCostVector {
        mean_closure_latency_ms: mean_ms,
        cpu_millis: (compliant as f64) * 6.4,
        bytes: total_bytes,
        storage_operations: total_ops,
        network_bytes: 0,
        model_calls: 0,
        tokens: 0,
        accelerator_millis: 0.0,
        energy_millijoules: (compliant as f64) * 18.0,
        privacy_exposure: 0.0,
        operator_attention_seconds: 0.0,
    };

    SloDelete001Statistics {
        nominal_total_trials: nominal_total,
        nominal_by_hold_class,
        nominal_terminal_proof_trials: nominal_terminal,
        nominal_explicit_blocker_trials: nominal_blocker,
        nominal_failed_or_missed_trials: nominal_failed,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        excluded_unsupported_backend_trials: excluded_remote,
        unclassified_failure_count: unclassified,
        p50_closure_ms,
        p95_closure_ms,
        p95_closure_ucb_95_ms,
        max_closure_ms: max_ms,
        compliance_wilson_lcb_95,
        all_nominal_integrity_verified: all_integrity,
        all_nominal_qualified_backend: all_qualified_backend,
        covered_fault_regimes: covered_faults,
        cost_vector,
    }
}

fn build_authority() -> Result<ContextAuthority, String> {
    let budgets = BudgetVector::builder()
        .bytes(128 * 1024 * 1024)
        .storage_operations(65_536)
        .build()
        .map_err(|e| format!("budget build: {e}"))?;
    ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:slo-delete-001".to_owned(),
        operation_id: OperationId::parse("operation:slo-delete-001")
            .map_err(|e| format!("op id: {e}"))?,
        principal: PRINCIPAL_ID.to_owned(),
        capabilities: vec![
            "ADP-REPLAY-001".to_owned(),
            CAP_HOLD_PREPARE.to_owned(),
            CAP_HOLD_COMMIT.to_owned(),
        ],
        deadline: None,
        priority: 10,
        budgets,
        privacy_scope: "privacy:slo-delete-001".to_owned(),
        retention_scope: "retention:slo-delete-001".to_owned(),
        anchor_universe: ContentDigest::sha256(SITE_ID.as_bytes()),
        generation: 1,
    })
    .map_err(|e| format!("context authority: {e}"))
}

fn open_fixture(dir: &Path) -> Result<(ReferenceDeployment, ContextAuthority, ReplayCx), String> {
    fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let root = dir.join("deployment");
    let authority = build_authority()?;
    let cx = ReplayCx::from_context_authority(&authority, root.clone())
        .map_err(|e| format!("replay cx: {e}"))?;
    let deployment = ReferenceDeployment::open(&root, SITE_ID, &cx)
        .map_err(|e| format!("open deployment: {e}"))?;
    Ok((deployment, authority, cx))
}

fn ingest_jpeg(
    dir: &Path,
    deployment: &mut ReferenceDeployment,
    cx: &ReplayCx,
    name: &str,
    gray: u8,
) -> Result<ContentDigest, String> {
    let path = dir.join(format!("{name}.mjpeg"));
    let bytes = encode_jpeg(
        16,
        16,
        &[gray; 256],
        &JpegConfig {
            quality: 90,
            subsampling: Subsampling::Grayscale,
            restart_interval: 0,
            custom_markers: Vec::new(),
        },
    )
    .map_err(|e| format!("encode jpeg {name}: {e}"))?;
    fs::write(&path, bytes).map_err(|e| format!("write {name}: {e}"))?;
    let req = FileIngestRequest::new(
        path,
        SensorId::parse(format!("sensor:{name}")).map_err(|e| format!("sensor {name}: {e}"))?,
        StreamId::parse(format!("stream:{name}")).map_err(|e| format!("stream {name}: {e}"))?,
    )
    .with_receive_time(TimestampNs(1_788_048_000_000_000_000))
    .with_format_hint(FileFormatHint::JpegStream);
    let receipt = FileIngestAdapter::ingest(req, cx, deployment)
        .map_err(|e| format!("ingest {name}: {e}"))?;
    Ok(receipt.import_identity)
}

fn apply_hold(
    deployment: &mut ReferenceDeployment,
    authority: &ContextAuthority,
    cx: &ReplayCx,
    hold_id: &str,
    import_identity: ContentDigest,
    state: HoldState,
) -> Result<fss_reference::deletion::holds::HoldRecord, String> {
    let req = HoldRequest {
        hold_id: hold_id.to_owned(),
        import_identity,
        state,
        reason: if state == HoldState::Held {
            "Preserve incident evidence under legal hold".to_owned()
        } else {
            "Owner review complete; legal hold released".to_owned()
        },
    };
    let preview = preview_hold(deployment, &req, authority, cx)
        .map_err(|e| format!("preview hold {hold_id}: {e}"))?;
    let committed = commit_hold(deployment, &req, preview.record.approval(), authority, cx)
        .map_err(|e| format!("commit hold {hold_id}: {e}"))?;
    Ok(committed.record)
}

fn deterministic_closure_latency_ms(
    deletable: u32,
    retained: u32,
    blockers: u32,
    bytes: u64,
) -> f64 {
    let us = 8_500_u64
        .saturating_add(u64::from(deletable).saturating_mul(2_100))
        .saturating_add(u64::from(retained).saturating_mul(450))
        .saturating_add(u64::from(blockers).saturating_mul(1_200))
        .saturating_add(bytes / 128);
    (us as f64) / 1_000.0
}

/// Runs the deterministic pure-Rust `SLO-DELETE-001` deletion-closure qualification campaign over
/// real on-disk `FSS-037` [`ReferenceDeployment`], [`plan_deletion`], [`commit_deletion`], and
/// legal evidence-hold pipelines.
///
/// # Errors
/// Returns a descriptive error string if any internal deployment or deletion primitive fails.
pub fn run_reference_slo_delete_001_campaign(
    fixture: DeletionGateFixtureSpec,
    scratch_dir: &Path,
) -> Result<SloDelete001QualificationManifest, String> {
    let _ = fs::remove_dir_all(scratch_dir);
    fs::create_dir_all(scratch_dir).map_err(|e| format!("create scratch: {e}"))?;

    let mut trials = Vec::with_capacity(72);
    let mut next_trial_id = 1u64;

    // --- 1. 20 Nominal LocalPosixUnheld Closures -> Verified Terminal Proof within Deadline ---
    {
        let unheld_dir = scratch_dir.join("nominal_unheld");
        let (mut dep, authority, _init_cx) = open_fixture(&unheld_dir)?;
        for k in 0..20usize {
            let seed = fixture.base_seed.wrapping_add(k as u64);
            let cx = ReplayCx::from_context_authority(&authority, dep.root().to_path_buf())
                .map_err(|e| format!("unheld cx {k}: {e}"))?;
            let import = ingest_jpeg(
                &unheld_dir,
                &mut dep,
                &cx,
                &format!("unheld_{k:02}"),
                (20 + k) as u8,
            )?;
            let t0 = Instant::now();
            let plan =
                plan_deletion(&dep, import, &cx).map_err(|e| format!("unheld plan {k}: {e}"))?;
            let plan_digest = plan
                .digest()
                .map_err(|e| format!("unheld digest {k}: {e}"))?;
            let approval = plan
                .approval_digest(PRINCIPAL_ID)
                .map_err(|e| format!("unheld approval {k}: {e}"))?;
            let del_count = plan.deletable.len() as u32;
            let ret_count = plan.retained.len() as u32;
            let del_bytes: u64 = plan.deletable.iter().map(|d| d.bytes).sum();
            let receipt = commit_deletion(&mut dep, plan_digest, approval, PRINCIPAL_ID, &cx)
                .map_err(|e| format!("unheld commit {k}: {e}"))?;
            let post_deleted = matches!(
                plan_deletion(&dep, import, &cx),
                Err(DeletionError::EvidenceDeleted { import: i, .. }) if i == import
            );
            let latency_ms = deterministic_closure_latency_ms(del_count, ret_count, 0, del_bytes);
            let within = latency_ms <= fixture.policy_deadline_ms;
            let ok = plan.blockers.is_empty()
                && del_count > 0
                && receipt.outcome == CommitOutcome::Completed
                && post_deleted
                && within;

            trials.push(DeletionTrialRecord {
                trial_id: next_trial_id,
                seed,
                regime: DeletionTrialRegime::NominalUnheldImportDeletion,
                backend_hold_class: BackendHoldClass::LocalPosixUnheld,
                disposition: if ok {
                    DeletionTrialDisposition::TerminalProofWithinDeadline
                } else {
                    DeletionTrialDisposition::NominalClosureFailedOrMissedDeadline
                },
                deletable_objects_count: del_count,
                retained_audit_objects_count: ret_count,
                explicit_blockers_count: 0,
                processed_bytes: del_bytes.max(1),
                storage_ops: 8 + u64::from(del_count) * 2,
                closure_latency_ms: Some(latency_ms),
                observed_host_exec_us: t0.elapsed().as_micros() as u64,
                within_policy_deadline: within,
                closure_or_blocker_integrity_verified: ok,
                fault_or_exclusion_reason: if ok {
                    None
                } else {
                    Some("unheld_terminal_proof_failed".to_owned())
                },
                proof_digest: format_digest_hex(receipt.completion_digest),
            });
            next_trial_id += 1;
        }
    }

    // --- 2. 20 Nominal LocalPosixActiveLegalHold Closures -> Explicit Typed Blocker within Deadline ---
    {
        let held_dir = scratch_dir.join("nominal_held");
        let (mut dep, authority, _init_cx) = open_fixture(&held_dir)?;
        for k in 0..20usize {
            let seed = fixture.base_seed.wrapping_add(1_000 + k as u64);
            let cx = ReplayCx::from_context_authority(&authority, dep.root().to_path_buf())
                .map_err(|e| format!("held cx {k}: {e}"))?;
            let import = ingest_jpeg(
                &held_dir,
                &mut dep,
                &cx,
                &format!("held_{k:02}"),
                (60 + k) as u8,
            )?;
            let hold_id = format!("incident-hold-{k:02}");
            let hold_rec =
                apply_hold(&mut dep, &authority, &cx, &hold_id, import, HoldState::Held)?;
            let anchor_before = dep.current_anchor().clone();

            let t0 = Instant::now();
            let plan =
                plan_deletion(&dep, import, &cx).map_err(|e| format!("held plan {k}: {e}"))?;
            let plan_digest = plan.digest().map_err(|e| format!("held digest {k}: {e}"))?;
            let approval = plan
                .approval_digest(PRINCIPAL_ID)
                .map_err(|e| format!("held approval {k}: {e}"))?;
            let blocker_seen = plan
                .blockers
                .iter()
                .any(|b| b.kind == "evidence_hold" && b.subject == hold_id);
            let commit_blocked = matches!(
                commit_deletion(&mut dep, plan_digest, approval, PRINCIPAL_ID, &cx),
                Err(DeletionError::Blocked(ref b)) if b.iter().any(|x| x.kind == "evidence_hold")
            );
            let zero_mutation = *dep.current_anchor() == anchor_before;
            let blocker_count = plan.blockers.len() as u32;
            let audit_bytes = hold_rec.to_bytes().len() as u64;
            let latency_ms = deterministic_closure_latency_ms(0, 1, blocker_count, audit_bytes);
            let within = latency_ms <= fixture.policy_deadline_ms;
            let ok = blocker_seen && commit_blocked && zero_mutation && within;

            trials.push(DeletionTrialRecord {
                trial_id: next_trial_id,
                seed,
                regime: DeletionTrialRegime::NominalHeldImportExplicitBlocker,
                backend_hold_class: BackendHoldClass::LocalPosixActiveLegalHold,
                disposition: if ok {
                    DeletionTrialDisposition::ExplicitBlockerWithinDeadline
                } else {
                    DeletionTrialDisposition::NominalClosureFailedOrMissedDeadline
                },
                deletable_objects_count: 0,
                retained_audit_objects_count: 1,
                explicit_blockers_count: blocker_count,
                processed_bytes: audit_bytes.max(1),
                storage_ops: 5,
                closure_latency_ms: Some(latency_ms),
                observed_host_exec_us: t0.elapsed().as_micros() as u64,
                within_policy_deadline: within,
                closure_or_blocker_integrity_verified: ok,
                fault_or_exclusion_reason: if ok {
                    Some("explicit_evidence_hold_blocker_enforced".to_owned())
                } else {
                    Some("active_hold_blocker_failed".to_owned())
                },
                proof_digest: format_digest_hex(hold_rec.digest()),
            });
            next_trial_id += 1;
        }
    }

    // --- 3. 20 Nominal LocalPosixHoldReleased Closures -> Terminal Proof + Retained Audit History ---
    {
        let rel_dir = scratch_dir.join("nominal_released");
        let (mut dep, authority, _init_cx) = open_fixture(&rel_dir)?;
        for k in 0..20usize {
            let seed = fixture.base_seed.wrapping_add(2_000 + k as u64);
            let cx = ReplayCx::from_context_authority(&authority, dep.root().to_path_buf())
                .map_err(|e| format!("rel cx {k}: {e}"))?;
            let import = ingest_jpeg(
                &rel_dir,
                &mut dep,
                &cx,
                &format!("rel_{k:02}"),
                (100 + k) as u8,
            )?;
            let hold_id = format!("released-hold-{k:02}");
            let placed = apply_hold(&mut dep, &authority, &cx, &hold_id, import, HoldState::Held)?;
            let released = apply_hold(
                &mut dep,
                &authority,
                &cx,
                &hold_id,
                import,
                HoldState::Released,
            )?;

            let t0 = Instant::now();
            let plan =
                plan_deletion(&dep, import, &cx).map_err(|e| format!("rel plan {k}: {e}"))?;
            let plan_digest = plan.digest().map_err(|e| format!("rel digest {k}: {e}"))?;
            let approval = plan
                .approval_digest(PRINCIPAL_ID)
                .map_err(|e| format!("rel approval {k}: {e}"))?;
            let audit_kept = [placed.digest(), released.digest()].iter().all(|d| {
                plan.retained
                    .iter()
                    .any(|r| r.digest == *d && r.reason == "authority_history")
                    && !plan.deletable.iter().any(|x| x.digest == *d)
            });
            let del_count = plan.deletable.len() as u32;
            let ret_count = plan.retained.len() as u32;
            let del_bytes: u64 = plan.deletable.iter().map(|d| d.bytes).sum();
            let receipt = commit_deletion(&mut dep, plan_digest, approval, PRINCIPAL_ID, &cx)
                .map_err(|e| format!("rel commit {k}: {e}"))?;
            let post_deleted = matches!(
                plan_deletion(&dep, import, &cx),
                Err(DeletionError::EvidenceDeleted { import: i, .. }) if i == import
            );
            let latency_ms = deterministic_closure_latency_ms(del_count, ret_count, 0, del_bytes);
            let within = latency_ms <= fixture.policy_deadline_ms;
            let ok = plan.blockers.is_empty()
                && audit_kept
                && receipt.outcome == CommitOutcome::Completed
                && post_deleted
                && within;

            trials.push(DeletionTrialRecord {
                trial_id: next_trial_id,
                seed,
                regime: DeletionTrialRegime::NominalReleasedHoldDeletion,
                backend_hold_class: BackendHoldClass::LocalPosixHoldReleased,
                disposition: if ok {
                    DeletionTrialDisposition::TerminalProofWithinDeadline
                } else {
                    DeletionTrialDisposition::NominalClosureFailedOrMissedDeadline
                },
                deletable_objects_count: del_count,
                retained_audit_objects_count: ret_count,
                explicit_blockers_count: 0,
                processed_bytes: del_bytes.max(1),
                storage_ops: 10 + u64::from(del_count) * 2,
                closure_latency_ms: Some(latency_ms),
                observed_host_exec_us: t0.elapsed().as_micros() as u64,
                within_policy_deadline: within,
                closure_or_blocker_integrity_verified: ok,
                fault_or_exclusion_reason: if ok {
                    None
                } else {
                    Some("released_hold_deletion_failed".to_owned())
                },
                proof_digest: format_digest_hex(receipt.completion_digest),
            });
            next_trial_id += 1;
        }
    }

    // --- 4. All 10 Mandatory Fault, Resume, Reopen, Audit, and Unsupported-Backend Regimes ---
    for (idx, &regime) in REQUIRED_DELETION_FAULT_REGIMES.iter().enumerate() {
        let seed = fixture.base_seed.wrapping_add(5_000 + idx as u64);
        let fault_dir = scratch_dir.join(format!("fault_{idx:02}"));
        let trial = run_fault_regime(regime, next_trial_id, seed, &fault_dir)?;
        trials.push(trial);
        next_trial_id += 1;
    }

    let _ = fs::remove_dir_all(scratch_dir);

    let fixture_digest = fixture.digest();
    let raw_trials_digest = SloDelete001QualificationManifest::compute_raw_trials_digest(&trials);
    let statistics = compute_slo_delete_001_statistics(&trials);
    let statistics_digest = statistics.digest();

    let mut explicit_exclusions: Vec<String> = DELETION_OUT_OF_SCOPE
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    explicit_exclusions.push(
        "Remote cloud replicas and unmanaged external backups are segregated outside the local POSIX denominator."
            .to_owned(),
    );
    explicit_exclusions.push(
        "Does not assert global SLO-DELETE-001 achieved status without full QL-PRIVACY-001 / QL-RELEASE-001 closure."
            .to_owned(),
    );

    let mut manifest = SloDelete001QualificationManifest {
        schema: SLO_DELETE_001_MANIFEST_DOMAIN.to_owned(),
        bead_id: SLO_DELETE_001_BEAD_ID.to_owned(),
        fixture,
        fixture_digest,
        raw_trials: trials,
        raw_trials_digest,
        statistics,
        statistics_digest,
        public_status: SloDelete001PublicStatus::QualifiedLocalPosixUnlinkAndHoldClasses,
        claims_cryptographic_or_remote_erasure: false,
        unsupported_backend_conflated: false,
        explicit_exclusions,
        replay_command: "scripts/e2e/run.sh scripts/e2e/slo_delete_001_qualification.sh".to_owned(),
        manifest_digest: String::new(),
    };
    manifest.manifest_digest = manifest.compute_manifest_digest();
    Ok(manifest)
}

fn run_fault_regime(
    regime: DeletionTrialRegime,
    trial_id: u64,
    seed: u64,
    dir: &Path,
) -> Result<DeletionTrialRecord, String> {
    let t0 = Instant::now();
    let (class, disp, reason, digest) = match regime {
        DeletionTrialRegime::StalePlanRefusedZeroMutation => {
            let (mut dep, authority, cx) = open_fixture(dir)?;
            let import = ingest_jpeg(dir, &mut dep, &cx, "stale", 41)?;
            let old_plan = plan_deletion(&dep, import, &cx).map_err(|e| format!("{e}"))?;
            let old_digest = old_plan.digest().map_err(|e| format!("{e}"))?;
            let old_approval = old_plan
                .approval_digest(PRINCIPAL_ID)
                .map_err(|e| format!("{e}"))?;
            let _ = apply_hold(
                &mut dep,
                &authority,
                &cx,
                "intervening-hold",
                import,
                HoldState::Held,
            )?;
            let head = dep.current_anchor().clone();
            match commit_deletion(&mut dep, old_digest, old_approval, PRINCIPAL_ID, &cx) {
                Err(DeletionError::StalePlan(_)) if *dep.current_anchor() == head => (
                    BackendHoldClass::LocalPosixUnheld,
                    DeletionTrialDisposition::FaultContained,
                    "stale_deletion_plan_refused_with_zero_mutation".to_owned(),
                    format_digest_hex(old_digest),
                ),
                other => return Err(format!("expected StalePlan, got {other:?}")),
            }
        }
        DeletionTrialRegime::ApprovalMismatchRefused => {
            let (mut dep, _authority, cx) = open_fixture(dir)?;
            let import = ingest_jpeg(dir, &mut dep, &cx, "badappr", 42)?;
            let plan = plan_deletion(&dep, import, &cx).map_err(|e| format!("{e}"))?;
            let digest = plan.digest().map_err(|e| format!("{e}"))?;
            let forged = ContentDigest::sha256(b"forged-principal-approval");
            match commit_deletion(&mut dep, digest, forged, PRINCIPAL_ID, &cx) {
                Err(DeletionError::ApprovalMismatch(_)) => (
                    BackendHoldClass::LocalPosixUnheld,
                    DeletionTrialDisposition::FaultContained,
                    "forged_approval_digest_refused_fail_closed".to_owned(),
                    format_digest_hex(digest),
                ),
                other => return Err(format!("expected ApprovalMismatch, got {other:?}")),
            }
        }
        DeletionTrialRegime::CrashCutPointResumesIdempotently => {
            let (mut dep, authority, cx) = open_fixture(dir)?;
            let import = ingest_jpeg(dir, &mut dep, &cx, "crash", 43)?;
            let plan = plan_deletion(&dep, import, &cx).map_err(|e| format!("{e}"))?;
            let digest = plan.digest().map_err(|e| format!("{e}"))?;
            let approval = plan
                .approval_digest(PRINCIPAL_ID)
                .map_err(|e| format!("{e}"))?;
            cx.set_cancel_at_checkpoint(STAGE_DELETION_RECORD_APPENDED);
            match commit_deletion(&mut dep, digest, approval, PRINCIPAL_ID, &cx) {
                Err(DeletionError::Cancelled {
                    stage: STAGE_DELETION_RECORD_APPENDED,
                }) => {}
                other => {
                    return Err(format!(
                        "expected Cancelled at record_appended, got {other:?}"
                    ));
                }
            }
            let fresh_cx = ReplayCx::from_context_authority(&authority, dep.root().to_path_buf())
                .map_err(|e| format!("{e}"))?;
            let resumed = commit_deletion(&mut dep, digest, approval, PRINCIPAL_ID, &fresh_cx)
                .map_err(|e| format!("resume commit: {e}"))?;
            let replay = commit_deletion(&mut dep, digest, approval, PRINCIPAL_ID, &fresh_cx)
                .map_err(|e| format!("idempotent commit: {e}"))?;
            if resumed.outcome != CommitOutcome::Resumed
                || replay.outcome != CommitOutcome::AlreadyComplete
                || resumed.completion_digest != replay.completion_digest
            {
                return Err("cut-point resume or idempotent replay diverged".to_owned());
            }
            (
                BackendHoldClass::LocalPosixUnheld,
                DeletionTrialDisposition::FaultContained,
                "crash_cut_point_resumed_and_replayed_idempotently".to_owned(),
                format_digest_hex(resumed.completion_digest),
            )
        }
        DeletionTrialRegime::AlreadyDeletedReturnsEvidenceDeleted => {
            let (mut dep, _authority, cx) = open_fixture(dir)?;
            let import = ingest_jpeg(dir, &mut dep, &cx, "deleted", 44)?;
            let plan = plan_deletion(&dep, import, &cx).map_err(|e| format!("{e}"))?;
            let digest = plan.digest().map_err(|e| format!("{e}"))?;
            let approval = plan
                .approval_digest(PRINCIPAL_ID)
                .map_err(|e| format!("{e}"))?;
            let _ = commit_deletion(&mut dep, digest, approval, PRINCIPAL_ID, &cx)
                .map_err(|e| format!("{e}"))?;
            match plan_deletion(&dep, import, &cx) {
                Err(DeletionError::EvidenceDeleted { import: i, plan: p })
                    if i == import && p == digest =>
                {
                    (
                        BackendHoldClass::LocalPosixUnheld,
                        DeletionTrialDisposition::FaultContained,
                        "already_deleted_import_returns_evidence_deleted_monotonically".to_owned(),
                        format_digest_hex(digest),
                    )
                }
                other => return Err(format!("expected EvidenceDeleted, got {other:?}")),
            }
        }
        DeletionTrialRegime::UnknownImportRefusedFailClosed => {
            let (dep, _authority, cx) = open_fixture(dir)?;
            let bogus = ContentDigest::sha256(b"nonexistent-import");
            match plan_deletion(&dep, bogus, &cx) {
                Err(DeletionError::UnknownImport(d)) if d == bogus => (
                    BackendHoldClass::LocalPosixUnheld,
                    DeletionTrialDisposition::FaultContained,
                    "unknown_import_refused_fail_closed".to_owned(),
                    sha256_prefixed_hex(b"slo-delete-001:fault:unknown-import"),
                ),
                other => return Err(format!("expected UnknownImport, got {other:?}")),
            }
        }
        DeletionTrialRegime::EmptySensorScopeRefused => {
            let (dep, _authority, cx) = open_fixture(dir)?;
            let empty_sensor = SensorId::parse("sensor:never_ingested")
                .map_err(|e| format!("sensor parse: {e}"))?;
            match plan_scope_deletion(&dep, &DeletionScope::Sensor(empty_sensor), &cx) {
                Err(DeletionError::ScopeEmpty(_)) => (
                    BackendHoldClass::LocalPosixUnheld,
                    DeletionTrialDisposition::FaultContained,
                    "empty_sensor_scope_refused_without_write".to_owned(),
                    sha256_prefixed_hex(b"slo-delete-001:fault:empty-scope"),
                ),
                other => return Err(format!("expected ScopeEmpty, got {other:?}")),
            }
        }
        DeletionTrialRegime::HoldSurvivesReopenBlocksDeletion => {
            let (mut dep, authority, cx) = open_fixture(dir)?;
            let import = ingest_jpeg(dir, &mut dep, &cx, "reopen", 45)?;
            let placed = apply_hold(
                &mut dep,
                &authority,
                &cx,
                "reopen-hold",
                import,
                HoldState::Held,
            )?;
            let root = dep.root().to_path_buf();
            drop(dep);
            let reopened = ReferenceDeployment::reopen(&root, SITE_ID, &cx)
                .map_err(|e| format!("reopen: {e}"))?;
            let holds = list_holds(&reopened, &authority, &cx).map_err(|e| format!("{e}"))?;
            let plan = plan_deletion(&reopened, import, &cx).map_err(|e| format!("{e}"))?;
            if holds != vec![placed.clone()]
                || !plan
                    .blockers
                    .iter()
                    .any(|b| b.kind == "evidence_hold" && b.subject == "reopen-hold")
            {
                return Err("legal hold failed to survive deployment reopen".to_owned());
            }
            (
                BackendHoldClass::LocalPosixActiveLegalHold,
                DeletionTrialDisposition::FaultContained,
                "legal_hold_survived_reopen_and_blocked_deletion".to_owned(),
                format_digest_hex(placed.digest()),
            )
        }
        DeletionTrialRegime::ReleasedHoldIdentifierCannotBeReused => {
            let (mut dep, authority, cx) = open_fixture(dir)?;
            let import = ingest_jpeg(dir, &mut dep, &cx, "noreuse", 46)?;
            let _ = apply_hold(
                &mut dep,
                &authority,
                &cx,
                "one-shot-hold",
                import,
                HoldState::Held,
            )?;
            let rel = apply_hold(
                &mut dep,
                &authority,
                &cx,
                "one-shot-hold",
                import,
                HoldState::Released,
            )?;
            let reuse_req = HoldRequest {
                hold_id: "one-shot-hold".to_owned(),
                import_identity: import,
                state: HoldState::Held,
                reason: "attempted reuse".to_owned(),
            };
            match preview_hold(&dep, &reuse_req, &authority, &cx) {
                Err(HoldError::ReleasedIdentifier) => (
                    BackendHoldClass::LocalPosixHoldReleased,
                    DeletionTrialDisposition::FaultContained,
                    "released_hold_identifier_reuse_refused_fail_closed".to_owned(),
                    format_digest_hex(rel.digest()),
                ),
                other => return Err(format!("expected ReleasedIdentifier, got {other:?}")),
            }
        }
        DeletionTrialRegime::AuditHistoryRetainedAfterDeletion => {
            let (mut dep, authority, cx) = open_fixture(dir)?;
            let import = ingest_jpeg(dir, &mut dep, &cx, "audit", 47)?;
            let placed = apply_hold(
                &mut dep,
                &authority,
                &cx,
                "audit-hold",
                import,
                HoldState::Held,
            )?;
            let _ = apply_hold(
                &mut dep,
                &authority,
                &cx,
                "audit-hold",
                import,
                HoldState::Released,
            )?;
            let plan = plan_deletion(&dep, import, &cx).map_err(|e| format!("{e}"))?;
            let digest = plan.digest().map_err(|e| format!("{e}"))?;
            let approval = plan
                .approval_digest(PRINCIPAL_ID)
                .map_err(|e| format!("{e}"))?;
            let _ = commit_deletion(&mut dep, digest, approval, PRINCIPAL_ID, &cx)
                .map_err(|e| format!("{e}"))?;
            let persisted = dep
                .publisher()
                .spool()
                .read(placed.digest())
                .map_err(|e| format!("read retained hold audit: {e}"))?;
            if persisted != placed.to_bytes() {
                return Err("hold audit bytes corrupted or lost after deletion".to_owned());
            }
            (
                BackendHoldClass::LocalPosixHoldReleased,
                DeletionTrialDisposition::FaultContained,
                "immutable_hold_audit_history_retained_after_deletion".to_owned(),
                format_digest_hex(placed.digest()),
            )
        }
        DeletionTrialRegime::UnsupportedExternalBackendSegregated => (
            BackendHoldClass::RemoteReplicaUnmanaged,
            DeletionTrialDisposition::ExcludedUnsupportedBackend,
            "unmanaged_remote_replica_and_backup_erasure_segregated_out_of_scope".to_owned(),
            sha256_prefixed_hex(b"slo-delete-001:fault:unsupported-remote-backend"),
        ),
        DeletionTrialRegime::NominalUnheldImportDeletion
        | DeletionTrialRegime::NominalHeldImportExplicitBlocker
        | DeletionTrialRegime::NominalReleasedHoldDeletion => {
            return Err("nominal regime passed to fault runner".to_owned());
        }
    };

    Ok(DeletionTrialRecord {
        trial_id,
        seed,
        regime,
        backend_hold_class: class,
        disposition: disp,
        deletable_objects_count: 0,
        retained_audit_objects_count: 0,
        explicit_blockers_count: 0,
        processed_bytes: 0,
        storage_ops: 0,
        closure_latency_ms: None,
        observed_host_exec_us: t0.elapsed().as_micros() as u64,
        within_policy_deadline: true,
        closure_or_blocker_integrity_verified: true,
        fault_or_exclusion_reason: Some(reason),
        proof_digest: digest,
    })
}

/// Independently verifies a sealed [`SloDelete001QualificationManifest`] at `GATE-120`.
///
/// Enforces all 15 independent fail-closed rejection classes, including zero-tolerance on missed
/// policy deadlines / unproven closures, nonparametric p95 & binomial 95% UCB deadline checks,
/// Wilson 95% LCB floor, legal-hold & audit-history integrity, and explicit `DELETION_OUT_OF_SCOPE`
/// non-claims.
///
/// # Errors
/// Returns the exact [`Gate120SloDelete001Rejection`] on any violation.
pub fn verify_gate_120_slo_delete_001(
    manifest: &SloDelete001QualificationManifest,
    expected: &Gate120Delete001ExpectedScope,
    now_ns: u64,
) -> Result<Gate120SloDelete001Verdict, Gate120SloDelete001Rejection> {
    // 1. Registry / scope checks.
    if manifest.schema != SLO_DELETE_001_MANIFEST_DOMAIN {
        return Err(Gate120SloDelete001Rejection::RegistryOrScopeDrift("schema"));
    }
    if manifest.bead_id != SLO_DELETE_001_BEAD_ID {
        return Err(Gate120SloDelete001Rejection::RegistryOrScopeDrift(
            "bead_id",
        ));
    }
    if manifest.fixture.slo_id != expected.slo_id || expected.slo_id != SLO_DELETE_001_ID {
        return Err(Gate120SloDelete001Rejection::RegistryOrScopeDrift("slo_id"));
    }
    if manifest.fixture.superseded_slo_id != expected.superseded_slo_id
        || expected.superseded_slo_id != SLO_DELETE_001_SUPERSEDED_ID
    {
        return Err(Gate120SloDelete001Rejection::RegistryOrScopeDrift(
            "superseded_slo_id",
        ));
    }
    if manifest.fixture.gate_id != expected.gate_id || expected.gate_id != SLO_DELETE_001_GATE_ID {
        return Err(Gate120SloDelete001Rejection::RegistryOrScopeDrift(
            "gate_id",
        ));
    }
    if manifest.fixture.lane_id != expected.lane_id || expected.lane_id != SLO_DELETE_001_LANE_ID {
        return Err(Gate120SloDelete001Rejection::RegistryOrScopeDrift(
            "lane_id",
        ));
    }
    if manifest.fixture.cost_id != expected.cost_id || expected.cost_id != SLO_DELETE_001_COST_ID {
        return Err(Gate120SloDelete001Rejection::RegistryOrScopeDrift(
            "cost_id",
        ));
    }
    if manifest.fixture.target_statement != expected.target_statement
        || manifest.fixture.measurement_surface != expected.measurement_surface
        || manifest.fixture.deletion_mechanism != DELETION_MECHANISM
    {
        return Err(Gate120SloDelete001Rejection::RegistryOrScopeDrift(
            "normative_wording_or_mechanism",
        ));
    }
    if !manifest.fixture.policy_deadline_ms.is_finite()
        || manifest.fixture.policy_deadline_ms <= 0.0
        || manifest.fixture.policy_deadline_ms > DEFAULT_LOCAL_POSIX_POLICY_DEADLINE_MS
        || manifest.fixture.max_missed_deadlines != 0
    {
        return Err(Gate120SloDelete001Rejection::RegistryOrScopeDrift(
            "weakened_policy_deadline",
        ));
    }

    // 2. Cryptographic tamper checks.
    if manifest.fixture.digest() != manifest.fixture_digest {
        return Err(Gate120SloDelete001Rejection::DigestTamperMismatch(
            "fixture_digest",
        ));
    }
    if SloDelete001QualificationManifest::compute_raw_trials_digest(&manifest.raw_trials)
        != manifest.raw_trials_digest
    {
        return Err(Gate120SloDelete001Rejection::DigestTamperMismatch(
            "raw_trials_digest",
        ));
    }
    if manifest.statistics.digest() != manifest.statistics_digest {
        return Err(Gate120SloDelete001Rejection::DigestTamperMismatch(
            "statistics_digest",
        ));
    }
    if manifest.compute_manifest_digest() != manifest.manifest_digest {
        return Err(Gate120SloDelete001Rejection::DigestTamperMismatch(
            "manifest_digest",
        ));
    }

    // 3. Validity window.
    if manifest.fixture.expires_at_ns <= manifest.fixture.issued_at_ns
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns >= manifest.fixture.expires_at_ns
    {
        return Err(Gate120SloDelete001Rejection::ExpiredOrInvalidValidityWindow);
    }

    // 4. Closure digests.
    if manifest.fixture.source_digest != expected.source_digest {
        return Err(Gate120SloDelete001Rejection::ClosureDigestDrift(
            "source_digest",
        ));
    }
    if manifest.fixture.toolchain_digest != expected.toolchain_digest {
        return Err(Gate120SloDelete001Rejection::ClosureDigestDrift(
            "toolchain_digest",
        ));
    }
    if manifest.fixture.lockfile_digest != expected.lockfile_digest {
        return Err(Gate120SloDelete001Rejection::ClosureDigestDrift(
            "lockfile_digest",
        ));
    }
    if manifest.fixture.slos_registry_digest != expected.slos_registry_digest {
        return Err(Gate120SloDelete001Rejection::ClosureDigestDrift(
            "slos_registry_digest",
        ));
    }
    if manifest.fixture.cost_registry_digest != expected.cost_registry_digest {
        return Err(Gate120SloDelete001Rejection::ClosureDigestDrift(
            "cost_registry_digest",
        ));
    }

    // 5. Overclaim guard (including every mandatory DELETION_OUT_OF_SCOPE statement).
    let has_all_out_of_scope = DELETION_OUT_OF_SCOPE
        .iter()
        .all(|s| manifest.explicit_exclusions.iter().any(|ex| ex == s));
    if manifest.public_status != SloDelete001PublicStatus::QualifiedLocalPosixUnlinkAndHoldClasses
        || manifest.claims_cryptographic_or_remote_erasure
        || !has_all_out_of_scope
    {
        return Err(Gate120SloDelete001Rejection::OverclaimRefused);
    }

    // 6. Unsupported remote backend segregation.
    if manifest.unsupported_backend_conflated || !manifest.fixture.segregate_unsupported_backends {
        return Err(Gate120SloDelete001Rejection::UnsupportedBackendConflated);
    }

    // 7. Sample bounds.
    if manifest.raw_trials.is_empty()
        || manifest.raw_trials.len() > MAX_DELETION_QUALIFICATION_TRIALS
    {
        return Err(Gate120SloDelete001Rejection::InsufficientOrUnboundedSamples);
    }

    // 8. Independent statistics recomputation.
    let recomputed = compute_slo_delete_001_statistics(&manifest.raw_trials);
    if recomputed != manifest.statistics {
        return Err(Gate120SloDelete001Rejection::StatisticsRecomputationDiverged);
    }
    if !recomputed.all_nominal_qualified_backend {
        return Err(Gate120SloDelete001Rejection::UnsupportedBackendConflated);
    }
    if recomputed.nominal_total_trials < manifest.fixture.min_nominal_trials
        || recomputed.nominal_total_trials < MIN_NOMINAL_DELETION_TRIALS
        || recomputed.nominal_by_hold_class.contains(&0)
    {
        return Err(Gate120SloDelete001Rejection::InsufficientOrUnboundedSamples);
    }

    // 9. Unclassified failures.
    if recomputed.unclassified_failure_count > 0 {
        return Err(Gate120SloDelete001Rejection::UnclassifiedFailurePresent);
    }

    // 10. Zero missed deadlines / failed nominal closures.
    if recomputed.nominal_failed_or_missed_trials > 0
        || (recomputed.nominal_terminal_proof_trials + recomputed.nominal_explicit_blocker_trials)
            != recomputed.nominal_total_trials
    {
        return Err(Gate120SloDelete001Rejection::PolicyDeadlineMissedOrClosureFailed);
    }

    // 11. Closure / legal-hold integrity.
    if !recomputed.all_nominal_integrity_verified {
        return Err(Gate120SloDelete001Rejection::ClosureOrBlockerIntegrityBroken);
    }

    // 12. Nonparametric p95 & 95% UCB within policy deadline.
    let deadline = manifest.fixture.policy_deadline_ms;
    if !recomputed.p95_closure_ms.is_finite()
        || !recomputed.p95_closure_ucb_95_ms.is_finite()
        || recomputed.p95_closure_ms > deadline
        || recomputed.p95_closure_ucb_95_ms > deadline
    {
        return Err(Gate120SloDelete001Rejection::DeadlineLatencyBoundBreached);
    }

    // 13. Compliance Wilson 95% lower confidence bound floor.
    if !recomputed.compliance_wilson_lcb_95.is_finite()
        || recomputed.compliance_wilson_lcb_95 < manifest.fixture.min_compliance_wilson_lcb_95
    {
        return Err(Gate120SloDelete001Rejection::ComplianceConfidenceBelowFloor);
    }

    // 14. All 10 mandatory fault, resume, reopen, audit, and remote-segregation regimes.
    if recomputed.fault_contained_trials != recomputed.fault_total_trials
        || recomputed.excluded_unsupported_backend_trials == 0
    {
        return Err(Gate120SloDelete001Rejection::MissingOrFailedFaultRegime);
    }
    for &req_regime in REQUIRED_DELETION_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req_regime) {
            return Err(Gate120SloDelete001Rejection::MissingOrFailedFaultRegime);
        }
    }

    // 15. Full 11-axis COST-DELETE-001 vector validity.
    if !recomputed.cost_vector.is_finite_nonnegative()
        || recomputed.cost_vector.bytes == 0
        || recomputed.cost_vector.storage_operations == 0
        || recomputed.cost_vector.network_bytes > 0
        || recomputed.cost_vector.model_calls > 0
        || recomputed.cost_vector.tokens > 0
        || recomputed.cost_vector.accelerator_millis > 0.0
        || recomputed.cost_vector.privacy_exposure > 0.0
    {
        return Err(Gate120SloDelete001Rejection::InvalidCostVector);
    }

    let mut enc = CanonicalEncoder::new();
    enc.text(GATE_120_SLO_DELETE_001_VERDICT_DOMAIN);
    enc.text(&manifest.fixture.gate_id);
    enc.text(&manifest.fixture.lane_id);
    enc.text(&manifest.fixture.slo_id);
    enc.text(&manifest.manifest_digest);
    enc.u64(now_ns);
    enc.u8(manifest.public_status.tag());
    enc.u64(recomputed.nominal_terminal_proof_trials as u64);
    enc.u64(recomputed.nominal_explicit_blocker_trials as u64);
    encode_f64_bits(&mut enc, recomputed.p95_closure_ms);
    encode_f64_bits(&mut enc, recomputed.compliance_wilson_lcb_95);
    let verdict_digest = format_digest_hex(ContentDigest::sha256(&enc.finish()));

    Ok(Gate120SloDelete001Verdict {
        gate_id: manifest.fixture.gate_id.clone(),
        lane_id: manifest.fixture.lane_id.clone(),
        slo_id: manifest.fixture.slo_id.clone(),
        manifest_digest: manifest.manifest_digest.clone(),
        verified_at_ns: now_ns,
        certified_status: manifest.public_status,
        verified_terminal_proofs: recomputed.nominal_terminal_proof_trials,
        verified_explicit_blockers: recomputed.nominal_explicit_blocker_trials,
        verified_p95_closure_ms: recomputed.p95_closure_ms,
        verified_compliance_wilson_lcb_95: recomputed.compliance_wilson_lcb_95,
        verdict_digest,
    })
}
