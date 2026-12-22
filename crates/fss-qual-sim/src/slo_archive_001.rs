#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-ARCHIVE-001` scheduled restore-sample qualification engine and
//! standalone `GATE-040` verifier (`fss-x4a.30.65`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-ARCHIVE-001`
//! - Target: `"every published event root passes scheduled restore sample"`
//! - Measurement surface: `"declared sample cadence and backend availability"`
//! - Owning gate & lane: `GATE-040` (`QL-ARCHIVE-001` / `QL-RELEASE-001`)
//! - Owning operation-cost rows: `COST-ARCHIVE-001`, `COST-RETRIEVE-001`
//!   (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module drives the real pure-Rust [`fss_publication::LocalRootPublisher`],
//! [`fss_publication::custody_audit::audit_local_roots`], [`fss_publication::read_verified`], and [`fss_publication::inspect`]
//! implementations against real on-disk root-last publication directories across 60 nominal
//! scheduled restore samples (20 `ImmediatePostPublish`, 20 `HourlyCadenceSample`, and 20
//! `DailyDeepClosureSample`, exercising both cold-reopen and warm-verified states with full
//! byte-for-byte restoration of manifest and child payloads), plus all 10 mandatory
//! fault-conditioned and adversarial regimes (`MissingLeafObjectDetected`,
//! `CorruptLeafPayloadDetected`, `UnreadableNestedManifestDetected`,
//! `CutPointCancellationZeroOrphanRoot`, `DeletionAuthorityDominatesBytes`,
//! `OpaqueManifestBoundaryPreserved`, `UnrelatedStagedDamageIsolated`,
//! `SlotOverwriteConflictRefused`, `AuditReadBudgetCapEnforced`, and
//! `BackendUnavailableSegregated`).
//!
//! **No-Claim boundary:** Passing this qualification certifies deterministic pure-Rust root-last
//! publication, targeted custody closure auditing, byte-for-byte restore sampling, zero-tolerance
//! restore failure accounting, Wilson 95% confidence bounds, fault/corruption/deletion
//! containment, full 11-axis `COST-ARCHIVE-001` / `COST-RETRIEVE-001` accounting, and `GATE-040`
//! verifier discipline over local POSIX reference storage. It does **not** certify remote cloud
//! object-store network availability, physical disk bit-rot scrubbing, or global `achieved` status
//! without full `QL-ARCHIVE-001` / `QL-RELEASE-001` closure, and [`verify_gate_040_slo_archive_001`]
//! actively refuses overclaiming manifests.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use fss_core::{CanonicalEncode, CanonicalEncoder, ContentDigest, DigestAlgorithm, sha256};
use fss_object::{HostSpoolIo, ObjectManifest, SPOOL_OBJECTS_DIR, SpoolLimits};

use fss_publication::custody_audit::{
    CustodyAuditError, CustodyAuditLimits, CustodyObjectState, audit_local_roots,
};
use fss_publication::{
    LOCAL_SPOOL_DIR, LocalPublicationError, LocalPublicationLimits, LocalRootPublisher,
    PublishCancellation, PublishCutPoint, SlotName, inspect, read_verified,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_ARCHIVE_001_ID: &str = "SLO-ARCHIVE-001";
/// Owning primary qualification gate (`COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md`).
pub const SLO_ARCHIVE_001_GATE_ID: &str = "GATE-040";
/// Owning qualification lane (`architecture/release_qualification.json`).
pub const SLO_ARCHIVE_001_LANE_ID: &str = "QL-ARCHIVE-001";
/// Primary archive publication operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_ARCHIVE_001_COST_ID: &str = "COST-ARCHIVE-001";
/// Secondary retrievability challenge operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_ARCHIVE_001_RETRIEVE_COST_ID: &str = "COST-RETRIEVE-001";
/// Tracking bead ID.
pub const SLO_ARCHIVE_001_BEAD_ID: &str = "fss-x4a.30.65";
/// Exact normative target statement from `registries/SLOS.md`.
pub const SLO_ARCHIVE_001_TARGET_STATEMENT: &str =
    "every published event root passes scheduled restore sample";
/// Exact normative measurement surface from `registries/SLOS.md`.
pub const SLO_ARCHIVE_001_MEASUREMENT_SURFACE: &str =
    "declared sample cadence and backend availability";
/// Registered canonical digest domain for sealed `SLO-ARCHIVE-001` manifests.
pub const SLO_ARCHIVE_001_MANIFEST_DOMAIN: &str = "fss.slo_archive_001_manifest.v1";
/// Registered canonical digest domain for sealed `GATE-040` `SLO-ARCHIVE-001` verdicts.
pub const GATE_040_SLO_ARCHIVE_001_VERDICT_DOMAIN: &str = "fss.gate_040_slo_archive_001_verdict.v1";
/// Minimum nominal scheduled restore samples required (`0.95^60 < 0.05` and Wilson LCB >= 0.93).
pub const MIN_NOMINAL_RESTORE_TRIALS: usize = 60;
/// Hard ceiling on total trials admitted in one qualification manifest.
pub const MAX_ARCHIVE_RESTORE_QUALIFICATION_TRIALS: usize = 512;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_ARCHIVE_001_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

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

/// Declared restore-sample schedule cadence covered by `SLO-ARCHIVE-001`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RestoreSampleCadence {
    /// Immediate post-publish verification sample right after root-last commit.
    ImmediatePostPublish,
    /// Scheduled hourly cadence sample across retained event roots.
    HourlyCadenceSample,
    /// Scheduled daily deep closure sample verifying nested multi-object graphs.
    DailyDeepClosureSample,
}

impl RestoreSampleCadence {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ImmediatePostPublish => "immediate_post_publish",
            Self::HourlyCadenceSample => "hourly_cadence_sample",
            Self::DailyDeepClosureSample => "daily_deep_closure_sample",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::ImmediatePostPublish => 1,
            Self::HourlyCadenceSample => 2,
            Self::DailyDeepClosureSample => 3,
        }
    }
}

/// Declared backend availability state per trial.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ArchiveBackendAvailability {
    /// Local POSIX root-last storage backend available and readable.
    LocalPosixAvailable,
    /// Backend directory/spool missing or unavailable (explicitly classified, never silently skipped).
    BackendUnavailable,
}

impl ArchiveBackendAvailability {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalPosixAvailable => "local_posix_available",
            Self::BackendUnavailable => "backend_unavailable",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::LocalPosixAvailable => 1,
            Self::BackendUnavailable => 2,
        }
    }
}

/// Exact nominal or fault-conditioned measurement regime for `SLO-ARCHIVE-001`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ArchiveRestoreTrialRegime {
    /// Nominal immediate post-publish scheduled restore sample (flat 2-segment + metadata root).
    NominalImmediateRestore,
    /// Nominal hourly cadence restore sample after publisher close & cold reopen.
    NominalHourlyRestore,
    /// Nominal daily deep closure restore sample over nested child-manifest DAGs.
    NominalDailyDeepRestore,
    /// Missing leaf spool object detected fail-closed as `CustodyObjectState::Missing`.
    MissingLeafObjectDetected,
    /// Bit-flipped corrupt leaf payload detected fail-closed as `CustodyObjectState::Corrupt`.
    CorruptLeafPayloadDetected,
    /// Unreadable nested manifest detected fail-closed with `!manifest_expansion_complete()`.
    UnreadableNestedManifestDetected,
    /// Cut-point cancellation at `AfterRootTempWrite` leaves zero visible orphan root.
    CutPointCancellationZeroOrphanRoot,
    /// Verified deletion authority dominates existing bytes and stops manifest expansion (`Deleted`).
    DeletionAuthorityDominatesBytes,
    /// Unregistered manifest-shaped opaque leaf never authorizes transitive reads.
    OpaqueManifestBoundaryPreserved,
    /// Unrelated damaged staging object does not corrupt or block targeted published-root restores.
    UnrelatedStagedDamageIsolated,
    /// Conflicting overwrite of an already-published slot refused fail-closed (`SlotConflict`).
    SlotOverwriteConflictRefused,
    /// Bounded custody audit byte/object ceiling fails closed (`OverBudget`).
    AuditReadBudgetCapEnforced,
    /// Unavailable backend directory/spool fails closed (`InvalidLayout`) and is segregated cleanly.
    BackendUnavailableSegregated,
}

impl ArchiveRestoreTrialRegime {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalImmediateRestore => "nominal_immediate_restore",
            Self::NominalHourlyRestore => "nominal_hourly_restore",
            Self::NominalDailyDeepRestore => "nominal_daily_deep_restore",
            Self::MissingLeafObjectDetected => "missing_leaf_object_detected",
            Self::CorruptLeafPayloadDetected => "corrupt_leaf_payload_detected",
            Self::UnreadableNestedManifestDetected => "unreadable_nested_manifest_detected",
            Self::CutPointCancellationZeroOrphanRoot => "cut_point_cancellation_zero_orphan_root",
            Self::DeletionAuthorityDominatesBytes => "deletion_authority_dominates_bytes",
            Self::OpaqueManifestBoundaryPreserved => "opaque_manifest_boundary_preserved",
            Self::UnrelatedStagedDamageIsolated => "unrelated_staged_damage_isolated",
            Self::SlotOverwriteConflictRefused => "slot_overwrite_conflict_refused",
            Self::AuditReadBudgetCapEnforced => "audit_read_budget_cap_enforced",
            Self::BackendUnavailableSegregated => "backend_unavailable_segregated",
        }
    }

    /// True for nominal scheduled restore sample trials in the primary denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(
            self,
            Self::NominalImmediateRestore
                | Self::NominalHourlyRestore
                | Self::NominalDailyDeepRestore
        )
    }

    /// True for backend-unavailable trials segregated outside available-backend denominator.
    #[must_use]
    pub const fn is_backend_unavailable(self) -> bool {
        matches!(self, Self::BackendUnavailableSegregated)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NominalImmediateRestore => 1,
            Self::NominalHourlyRestore => 2,
            Self::NominalDailyDeepRestore => 3,
            Self::MissingLeafObjectDetected => 4,
            Self::CorruptLeafPayloadDetected => 5,
            Self::UnreadableNestedManifestDetected => 6,
            Self::CutPointCancellationZeroOrphanRoot => 7,
            Self::DeletionAuthorityDominatesBytes => 8,
            Self::OpaqueManifestBoundaryPreserved => 9,
            Self::UnrelatedStagedDamageIsolated => 10,
            Self::SlotOverwriteConflictRefused => 11,
            Self::AuditReadBudgetCapEnforced => 12,
            Self::BackendUnavailableSegregated => 13,
        }
    }
}

/// Complete mandatory fault-conditioned and availability regimes required by `GATE-040`.
pub const REQUIRED_ARCHIVE_RESTORE_FAULT_REGIMES: &[ArchiveRestoreTrialRegime] = &[
    ArchiveRestoreTrialRegime::MissingLeafObjectDetected,
    ArchiveRestoreTrialRegime::CorruptLeafPayloadDetected,
    ArchiveRestoreTrialRegime::UnreadableNestedManifestDetected,
    ArchiveRestoreTrialRegime::CutPointCancellationZeroOrphanRoot,
    ArchiveRestoreTrialRegime::DeletionAuthorityDominatesBytes,
    ArchiveRestoreTrialRegime::OpaqueManifestBoundaryPreserved,
    ArchiveRestoreTrialRegime::UnrelatedStagedDamageIsolated,
    ArchiveRestoreTrialRegime::SlotOverwriteConflictRefused,
    ArchiveRestoreTrialRegime::AuditReadBudgetCapEnforced,
    ArchiveRestoreTrialRegime::BackendUnavailableSegregated,
];

/// Non-collapsed outcome disposition of one `SLO-ARCHIVE-001` trial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveRestoreTrialDisposition {
    /// Published event root passed full custody audit and byte-for-byte restore verification.
    RestoreSampleVerified,
    /// Nominal published event root failed restore sampling (ZERO-TOLERANCE target breach!).
    NominalRestoreSampleFailed,
    /// Fault-conditioned or adversarial regime contained fail-closed with exact classification.
    FaultContained,
    /// Unavailable backend explicitly classified outside available-backend denominator.
    ExcludedBackendUnavailable,
    /// Unclassified failure violating root-last publication or custody invariants.
    UnclassifiedFailure,
}

impl ArchiveRestoreTrialDisposition {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RestoreSampleVerified => "restore_sample_verified",
            Self::NominalRestoreSampleFailed => "nominal_restore_sample_failed",
            Self::FaultContained => "fault_contained",
            Self::ExcludedBackendUnavailable => "excluded_backend_unavailable",
            Self::UnclassifiedFailure => "unclassified_failure",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::RestoreSampleVerified => 1,
            Self::NominalRestoreSampleFailed => 2,
            Self::FaultContained => 3,
            Self::ExcludedBackendUnavailable => 4,
            Self::UnclassifiedFailure => 5,
        }
    }
}

/// Bounded public readiness status tier enforced by [`verify_gate_040_slo_archive_001`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloArchive001PublicStatus {
    /// Qualified strictly for local POSIX root-last storage and declared restore-sample cadences.
    QualifiedLocalPosixRestoreProfile,
    /// Restore failed, statistically insufficient, expired, tampered, or scope-drifted.
    NotQualified,
    /// Forbidden overclaim label retained as a typed variant for explicit negative verification.
    GlobalAchievedOverclaim,
}

impl SloArchive001PublicStatus {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedLocalPosixRestoreProfile => "qualified_local_posix_restore_profile",
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::QualifiedLocalPosixRestoreProfile => 1,
            Self::NotQualified => 2,
            Self::GlobalAchievedOverclaim => 3,
        }
    }
}

/// Full 11-axis `COST-ARCHIVE-001` / `COST-RETRIEVE-001` multidimensional operation-cost vector.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ArchiveRestoreCostVector {
    /// Mean deterministic restore-sample challenge latency (ms).
    pub mean_restore_latency_ms: f64,
    /// Total deterministic CPU time estimate across restore challenges (ms).
    pub cpu_millis: f64,
    /// Total verified payload + manifest bytes restored across trials.
    pub bytes: u64,
    /// Total local storage read/verify/publish operations across trials.
    pub storage_operations: u64,
    /// External network bytes (0 for local POSIX reference archive profile).
    pub network_bytes: u64,
    /// Model calls incurred by restore sampling (must remain 0).
    pub model_calls: u64,
    /// Tokens incurred by restore sampling (must remain 0).
    pub tokens: u64,
    /// Accelerator milliseconds (0.0 for pure-Rust CPU SHA-256 restore audit).
    pub accelerator_millis: f64,
    /// Bounded energy estimate (mJ).
    pub energy_millijoules: f64,
    /// Privacy exposure score (must remain 0.0; restore verifies digests without secret egress).
    pub privacy_exposure: f64,
    /// Unplanned operator attention burden in seconds (0.0 for autonomous restore verification).
    pub operator_attention_seconds: f64,
}

impl ArchiveRestoreCostVector {
    /// Verifies every floating-point component is finite and nonnegative.
    #[must_use]
    pub fn is_finite_nonnegative(&self) -> bool {
        let vals = [
            self.mean_restore_latency_ms,
            self.cpu_millis,
            self.accelerator_millis,
            self.energy_millijoules,
            self.privacy_exposure,
            self.operator_attention_seconds,
        ];
        vals.iter().all(|v| v.is_finite() && *v >= 0.0)
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        encode_f64_bits(enc, self.mean_restore_latency_ms);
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

/// One raw per-trial scheduled restore-sample record retained inside the `SLO-ARCHIVE-001` manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct ArchiveRestoreTrialRecord {
    /// 1-based monotonic trial ordinal.
    pub trial_id: u64,
    /// Deterministic workload seed.
    pub seed: u64,
    /// Nominal or fault-conditioned regime.
    pub regime: ArchiveRestoreTrialRegime,
    /// Declared restore-sample schedule cadence.
    pub cadence: RestoreSampleCadence,
    /// Declared backend availability state.
    pub backend_availability: ArchiveBackendAvailability,
    /// Non-collapsed outcome disposition.
    pub disposition: ArchiveRestoreTrialDisposition,
    /// Number of objects in the root's audited closure.
    pub closure_objects_verified: u32,
    /// Number of manifest-to-child edges traversed by `audit_local_roots`.
    pub closure_edges_traversed: u32,
    /// Total bytes restored and verified bit-identical against staged inputs.
    pub restored_verified_bytes: u64,
    /// Deterministic restore-challenge latency estimate (ms; `None` if unavailable/fault).
    pub restore_latency_ms: Option<f64>,
    /// Actual wall-clock execution microseconds measured via `Instant::now()` (excluded from canonical digest).
    pub observed_host_exec_us: u64,
    /// True iff `audit_local_roots` verified 100% of closure objects with complete manifest expansion.
    pub custody_closure_complete: bool,
    /// True iff `inspect` confirmed zero broken roots and root-last integrity held.
    pub root_last_integrity_verified: bool,
    /// True iff byte-for-byte `read_verified` restoration matched original payloads.
    pub byte_for_byte_restored: bool,
    /// Explicit fault, censoring, or unavailability reason (`None` for nominal verified trials).
    pub fault_or_exclusion_reason: Option<String>,
    /// Canonical SHA-256 digest of the published event root or fault containment receipt.
    pub root_or_receipt_digest: String,
}

impl ArchiveRestoreTrialRecord {
    fn encode_canonical_into(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.trial_id);
        enc.u64(self.seed);
        enc.u8(self.regime.tag());
        enc.u8(self.cadence.tag());
        enc.u8(self.backend_availability.tag());
        enc.u8(self.disposition.tag());
        enc.u32(self.closure_objects_verified);
        enc.u32(self.closure_edges_traversed);
        enc.u64(self.restored_verified_bytes);
        match self.restore_latency_ms {
            Some(ms) => {
                enc.bool(true);
                encode_f64_bits(enc, ms);
            }
            None => enc.bool(false),
        }
        // NOTE: observed_host_exec_us is wall-clock host telemetry and deliberately excluded
        // from the canonical digest so independent clean-snapshot runs remain bit-for-bit identical.
        enc.bool(self.custody_closure_complete);
        enc.bool(self.root_last_integrity_verified);
        enc.bool(self.byte_for_byte_restored);
        match &self.fault_or_exclusion_reason {
            Some(r) => {
                enc.bool(true);
                enc.text(r);
            }
            None => enc.bool(false),
        }
        enc.text(&self.root_or_receipt_digest);
    }
}

/// Immutable qualification fixture specification pinning closure, cadence, bounds, and scope.
#[derive(Clone, Debug, PartialEq)]
pub struct ArchiveRestoreGateFixtureSpec {
    /// Registered SLO ID (`SLO-ARCHIVE-001`).
    pub slo_id: String,
    /// Owning gate ID (`GATE-040`).
    pub gate_id: String,
    /// Owning lane ID (`QL-ARCHIVE-001`).
    pub lane_id: String,
    /// Primary archive cost row ID (`COST-ARCHIVE-001`).
    pub cost_id: String,
    /// Secondary retrievability cost row ID (`COST-RETRIEVE-001`).
    pub retrieve_cost_id: String,
    /// Exact normative target statement.
    pub target_statement: String,
    /// Exact normative measurement surface.
    pub measurement_surface: String,
    /// Qualification issued-at timestamp (ns).
    pub issued_at_ns: u64,
    /// Exclusive validity expiry timestamp (ns).
    pub expires_at_ns: u64,
    /// Maximum allowed nominal restore-sample failures (normatively ALWAYS `0`!).
    pub max_nominal_restore_failures: u64,
    /// Minimum required nominal restore samples (`>= 60`).
    pub min_nominal_trials: usize,
    /// Minimum required Wilson 95% lower confidence bound on restore-sample success (`0.93`).
    pub min_restore_wilson_lcb_95: f64,
    /// Explicit flag confirming unavailable-backend trials are segregated from available denominator.
    pub segregate_unavailable_backend: bool,
    /// Pinned source closure digest (`crates/fss-qual-sim/src/slo_archive_001.rs`).
    pub source_digest: String,
    /// Pinned toolchain manifest digest (`rust-toolchain.toml`).
    pub toolchain_digest: String,
    /// Pinned dependency lockfile digest (`Cargo.lock`).
    pub lockfile_digest: String,
    /// Pinned `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Pinned `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
    /// Base deterministic seed.
    pub base_seed: u64,
}

impl ArchiveRestoreGateFixtureSpec {
    /// Construct the canonical reference fixture bound to live repository closure digests.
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
            slo_id: SLO_ARCHIVE_001_ID.to_owned(),
            gate_id: SLO_ARCHIVE_001_GATE_ID.to_owned(),
            lane_id: SLO_ARCHIVE_001_LANE_ID.to_owned(),
            cost_id: SLO_ARCHIVE_001_COST_ID.to_owned(),
            retrieve_cost_id: SLO_ARCHIVE_001_RETRIEVE_COST_ID.to_owned(),
            target_statement: SLO_ARCHIVE_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_ARCHIVE_001_MEASUREMENT_SURFACE.to_owned(),
            issued_at_ns,
            expires_at_ns: issued_at_ns.saturating_add(DEFAULT_ARCHIVE_001_VALIDITY_WINDOW_NS),
            max_nominal_restore_failures: 0,
            min_nominal_trials: MIN_NOMINAL_RESTORE_TRIALS,
            min_restore_wilson_lcb_95: 0.93,
            segregate_unavailable_backend: true,
            source_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            base_seed: 20_260_831,
        }
    }

    /// Canonical SHA-256 digest of this frozen fixture specification.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("slo_archive_001.fixture.v1");
        enc.text(&self.slo_id);
        enc.text(&self.gate_id);
        enc.text(&self.lane_id);
        enc.text(&self.cost_id);
        enc.text(&self.retrieve_cost_id);
        enc.text(&self.target_statement);
        enc.text(&self.measurement_surface);
        enc.u64(self.issued_at_ns);
        enc.u64(self.expires_at_ns);
        enc.u64(self.max_nominal_restore_failures);
        enc.u64(self.min_nominal_trials as u64);
        encode_f64_bits(&mut enc, self.min_restore_wilson_lcb_95);
        enc.bool(self.segregate_unavailable_backend);
        enc.text(&self.source_digest);
        enc.text(&self.toolchain_digest);
        enc.text(&self.lockfile_digest);
        enc.text(&self.slos_registry_digest);
        enc.text(&self.cost_registry_digest);
        enc.u64(self.base_seed);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Independently recomputable statistical summary over raw `SLO-ARCHIVE-001` trial records.
#[derive(Clone, Debug, PartialEq)]
pub struct SloArchive001Statistics {
    /// Total nominal scheduled restore samples (INCLUDING any nominal failures!).
    pub nominal_total_trials: usize,
    /// Nominal samples per cadence: `[immediate, hourly, daily_deep]`.
    pub nominal_by_cadence: [usize; 3],
    /// Nominal samples passing full custody audit & byte-for-byte restore verification.
    pub nominal_verified_trials: usize,
    /// Nominal samples failing restore verification (ZERO-TOLERANCE -> must be 0!).
    pub nominal_failed_trials: usize,
    /// Fault-conditioned and adversarial trials executed (excluding backend-unavailable).
    pub fault_total_trials: usize,
    /// Fault-conditioned and adversarial trials contained fail-closed.
    pub fault_contained_trials: usize,
    /// Segregated backend-unavailable trials explicitly classified outside available denominator.
    pub excluded_backend_unavailable_trials: usize,
    /// Unclassified failures (must be 0).
    pub unclassified_failure_count: usize,
    /// Total unique closure objects verified across all nominal samples.
    pub total_closure_objects_verified: u64,
    /// Total bytes restored and verified bit-identical across all nominal samples.
    pub total_restored_verified_bytes: u64,
    /// Exact nearest-rank p50 restore-sample challenge latency (ms).
    pub p50_restore_ms: f64,
    /// Exact nearest-rank p95 restore-sample challenge latency (ms).
    pub p95_restore_ms: f64,
    /// Exact nonparametric binomial 95% UCB on p95 restore-sample latency (ms).
    pub p95_restore_ucb_95_ms: f64,
    /// Exact Wilson 95% lower confidence bound on nominal restore-sample verification rate.
    pub restore_wilson_lcb_95: f64,
    /// True iff every nominal trial verified custody closure, root-last integrity, and byte parity.
    pub all_nominal_integrity_verified: bool,
    /// True iff zero backend-unavailable trials were conflated into nominal available scope.
    pub all_nominal_backend_available: bool,
    /// Distinct fault-conditioned and availability regimes covered.
    pub covered_fault_regimes: BTreeSet<ArchiveRestoreTrialRegime>,
    /// Full 11-axis `COST-ARCHIVE-001` / `COST-RETRIEVE-001` operation-cost vector.
    pub cost_vector: ArchiveRestoreCostVector,
}

impl SloArchive001Statistics {
    /// Canonical SHA-256 digest of this statistical summary.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("slo_archive_001.stats.v1");
        enc.u64(self.nominal_total_trials as u64);
        for c in self.nominal_by_cadence {
            enc.u64(c as u64);
        }
        enc.u64(self.nominal_verified_trials as u64);
        enc.u64(self.nominal_failed_trials as u64);
        enc.u64(self.fault_total_trials as u64);
        enc.u64(self.fault_contained_trials as u64);
        enc.u64(self.excluded_backend_unavailable_trials as u64);
        enc.u64(self.unclassified_failure_count as u64);
        enc.u64(self.total_closure_objects_verified);
        enc.u64(self.total_restored_verified_bytes);
        encode_f64_bits(&mut enc, self.p50_restore_ms);
        encode_f64_bits(&mut enc, self.p95_restore_ms);
        encode_f64_bits(&mut enc, self.p95_restore_ucb_95_ms);
        encode_f64_bits(&mut enc, self.restore_wilson_lcb_95);
        enc.bool(self.all_nominal_integrity_verified);
        enc.bool(self.all_nominal_backend_available);
        enc.u32(self.covered_fault_regimes.len() as u32);
        for r in &self.covered_fault_regimes {
            enc.u8(r.tag());
        }
        self.cost_vector.encode_into(&mut enc);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Complete sealed `SLO-ARCHIVE-001` qualification proof manifest consumed by `GATE-040`.
#[derive(Clone, Debug, PartialEq)]
pub struct SloArchive001QualificationManifest {
    /// Registered manifest schema (`SLO_ARCHIVE_001_MANIFEST_DOMAIN`).
    pub schema: String,
    /// Tracking bead ID (`fss-x4a.30.65`).
    pub bead_id: String,
    /// Pinned fixture specification.
    pub fixture: ArchiveRestoreGateFixtureSpec,
    /// Canonical fixture digest.
    pub fixture_digest: String,
    /// Complete retained raw trial records (NEVER stripped of failures or exclusions!).
    pub raw_trials: Vec<ArchiveRestoreTrialRecord>,
    /// Canonical SHA-256 digest of all retained raw trials.
    pub raw_trials_digest: String,
    /// Independently recomputable statistical summary.
    pub statistics: SloArchive001Statistics,
    /// Canonical SHA-256 digest of `statistics`.
    pub statistics_digest: String,
    /// Explicit honest public status tier.
    pub public_status: SloArchive001PublicStatus,
    /// Explicit guard: must be `false` for local POSIX reference archive qualification!
    pub claims_remote_cloud_object_store_soak: bool,
    /// Explicit guard: must be `false` so unavailable backends are never conflated into nominal scope!
    pub unavailable_backend_conflated_in_nominal: bool,
    /// Explicit No-Claim limitations published alongside the proof root.
    pub explicit_exclusions: Vec<String>,
    /// Exact replay command.
    pub replay_command: String,
    /// Canonical root-last manifest seal digest (`SLO_ARCHIVE_001_MANIFEST_DOMAIN`).
    pub manifest_digest: String,
}

impl SloArchive001QualificationManifest {
    /// Compute canonical digest over `raw_trials`.
    #[must_use]
    pub fn compute_raw_trials_digest(trials: &[ArchiveRestoreTrialRecord]) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text("slo_archive_001.trials.v1");
        enc.u32(trials.len() as u32);
        for t in trials {
            t.encode_canonical_into(&mut enc);
        }
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }

    /// Compute canonical root-last seal digest over all manifest fields.
    #[must_use]
    pub fn compute_manifest_digest(&self) -> String {
        let mut enc = CanonicalEncoder::new();
        enc.text(SLO_ARCHIVE_001_MANIFEST_DOMAIN);
        enc.text(&self.schema);
        enc.text(&self.bead_id);
        enc.text(&self.fixture_digest);
        enc.text(&self.raw_trials_digest);
        enc.text(&self.statistics_digest);
        enc.u8(self.public_status.tag());
        enc.bool(self.claims_remote_cloud_object_store_soak);
        enc.bool(self.unavailable_backend_conflated_in_nominal);
        enc.u32(self.explicit_exclusions.len() as u32);
        for ex in &self.explicit_exclusions {
            enc.text(ex);
        }
        enc.text(&self.replay_command);
        format_digest_hex(ContentDigest::sha256(&enc.finish()))
    }
}

/// Exact expected scope & closure tuple supplied independently to `GATE-040`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate040Archive001ExpectedScope {
    /// Expected SLO ID (`SLO-ARCHIVE-001`).
    pub slo_id: String,
    /// Expected gate ID (`GATE-040`).
    pub gate_id: String,
    /// Expected lane ID (`QL-ARCHIVE-001`).
    pub lane_id: String,
    /// Expected primary archive cost row ID (`COST-ARCHIVE-001`).
    pub cost_id: String,
    /// Expected retrievability cost row ID (`COST-RETRIEVE-001`).
    pub retrieve_cost_id: String,
    /// Expected normative target statement.
    pub target_statement: String,
    /// Expected normative measurement surface.
    pub measurement_surface: String,
    /// Expected source digest.
    pub source_digest: String,
    /// Expected toolchain digest.
    pub toolchain_digest: String,
    /// Expected lockfile digest.
    pub lockfile_digest: String,
    /// Expected `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Expected `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
}

impl Gate040Archive001ExpectedScope {
    /// Build an expected gate scope from a verified fixture specification.
    #[must_use]
    pub fn from_fixture(spec: &ArchiveRestoreGateFixtureSpec) -> Self {
        Self {
            slo_id: spec.slo_id.clone(),
            gate_id: spec.gate_id.clone(),
            lane_id: spec.lane_id.clone(),
            cost_id: spec.cost_id.clone(),
            retrieve_cost_id: spec.retrieve_cost_id.clone(),
            target_statement: spec.target_statement.clone(),
            measurement_surface: spec.measurement_surface.clone(),
            source_digest: spec.source_digest.clone(),
            toolchain_digest: spec.toolchain_digest.clone(),
            lockfile_digest: spec.lockfile_digest.clone(),
            slos_registry_digest: spec.slos_registry_digest.clone(),
            cost_registry_digest: spec.cost_registry_digest.clone(),
        }
    }
}

/// All 15 independent fail-closed rejection classes enforced by [`verify_gate_040_slo_archive_001`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate040SloArchive001Rejection {
    /// 1. Schema, SLO ID, gate ID, lane ID, cost ID, or normative wording drifted from registry.
    RegistryOrScopeDrift(&'static str),
    /// 2. Manifest, fixture, raw-trials, or statistics canonical digest mismatch (tamper).
    DigestTamperMismatch(&'static str),
    /// 3. Proof manifest expired or verification timestamp precedes issuance.
    ExpiredOrInvalidValidityWindow,
    /// 4. Source, toolchain, lockfile, or registry closure digest drifted.
    ClosureDigestDrift(&'static str),
    /// 5. Nominal sample count below statistical floor (`< 60`) or above manifest ceiling.
    InsufficientOrUnboundedSamples,
    /// 6. ZERO-TOLERANCE breach: one or more nominal published event roots failed restore sample!
    PublishedRootRestoreSampleFailed,
    /// 7. Nominal restore-sample Wilson 95% lower confidence bound fell below floor.
    RestoreConfidenceBelowFloor,
    /// 8. Custody closure, root-last integrity, or byte-for-byte parity incomplete on nominal trial.
    RestoreIntegrityIncomplete,
    /// 9. Recorded statistics disagree with independent recomputation over raw trials.
    StatisticsRecomputationDiverged,
    /// 10. One or more mandatory fault-conditioned or availability regimes omitted or uncontained.
    MissingOrFailedFaultRegime,
    /// 11. Backend-unavailable trial conflated into available-backend nominal scope.
    BackendAvailabilityConflated,
    /// 12. Overclaim refusal: remote cloud soak claim or global `Achieved` status on local proof.
    OverclaimRefused,
    /// 13. Non-finite, negative, zero-work, non-zero-model-calls, or non-zero-privacy cost vector.
    InvalidCostVector,
    /// 14. One or more unclassified failures present in retained raw trials.
    UnclassifiedFailurePresent,
    /// 15. One or more nominal restore latency bounds are non-finite.
    NonFiniteRestoreLatency,
}

impl fmt::Display for Gate040SloArchive001Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Gate040SloArchive001Rejection {}

/// Sealed `GATE-040` qualification verdict emitted by [`verify_gate_040_slo_archive_001`].
#[derive(Clone, Debug, PartialEq)]
pub struct Gate040SloArchive001Verdict {
    /// Owning gate ID (`GATE-040`).
    pub gate_id: String,
    /// Owning lane ID (`QL-ARCHIVE-001`).
    pub lane_id: String,
    /// Qualified SLO ID (`SLO-ARCHIVE-001`).
    pub slo_id: String,
    /// Verified manifest root digest.
    pub manifest_digest: String,
    /// Verification timestamp (ns).
    pub verified_at_ns: u64,
    /// Scoped public status certified by this verdict.
    pub certified_status: SloArchive001PublicStatus,
    /// Independently verified nominal restore samples count.
    pub verified_nominal_roots: usize,
    /// Independently verified restore Wilson 95% lower confidence bound.
    pub verified_restore_wilson_lcb_95: f64,
    /// Independently verified p95 restore challenge latency (ms).
    pub verified_p95_restore_ms: f64,
    /// Canonical verdict seal digest (`GATE_040_SLO_ARCHIVE_001_VERDICT_DOMAIN`).
    pub verdict_digest: String,
}

/// Computes exact Wilson 95% lower confidence bound for `successes / total`.
#[must_use]
pub fn wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = total as f64;
    let p = (successes as f64) / n;
    let z2 = WILSON_Z_95 * WILSON_Z_95;
    let denom = 1.0 + z2 / n;
    let center = p + z2 / (2.0 * n);
    let margin = WILSON_Z_95 * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).sqrt();
    ((center - margin) / denom).clamp(0.0, 1.0)
}

/// Computes exact nearest-rank percentile (`ceil(p * n)` in 1-based sorted order).
#[must_use]
pub fn nearest_rank_percentile(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty()
        || !(0.0..=1.0).contains(&p)
        || !p.is_finite()
        || samples.iter().any(|x| x.is_nan() || *x < 0.0)
    {
        return f64::INFINITY;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = ((p * (sorted.len() as f64)).ceil() as usize).clamp(1, sorted.len());
    sorted[rank - 1]
}

/// Computes exact distribution-free 95% upper confidence bound on the 95th percentile (`n >= 59`),
/// evaluated in log-space to avoid floating-point underflow for large `n`.
#[must_use]
pub fn binomial_p95_ucb_95(samples: &[f64]) -> f64 {
    let n = samples.len();
    if n == 0 || samples.iter().any(|x| x.is_nan() || *x < 0.0) {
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

/// Independently recomputes all `SLO-ARCHIVE-001` statistics from raw retained trial records.
#[must_use]
pub fn compute_slo_archive_001_statistics(
    trials: &[ArchiveRestoreTrialRecord],
) -> SloArchive001Statistics {
    let mut nominal_latencies = Vec::new();
    let mut nominal_by_cadence = [0usize; 3];
    let mut nominal_verified = 0usize;
    let mut nominal_failed = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut excluded_unavail = 0usize;
    let mut unclassified = 0usize;
    let mut total_objects = 0u64;
    let mut total_bytes = 0u64;
    let mut all_integrity = true;
    let mut all_avail = true;
    let mut covered_faults = BTreeSet::new();
    let mut sum_ms = 0.0_f64;
    let mut finite_count = 0usize;
    let mut total_storage_ops = 0u64;

    for t in trials {
        if t.regime.is_nominal() {
            if t.backend_availability != ArchiveBackendAvailability::LocalPosixAvailable {
                all_avail = false;
            }
            match t.cadence {
                RestoreSampleCadence::ImmediatePostPublish => nominal_by_cadence[0] += 1,
                RestoreSampleCadence::HourlyCadenceSample => nominal_by_cadence[1] += 1,
                RestoreSampleCadence::DailyDeepClosureSample => nominal_by_cadence[2] += 1,
            }
            all_integrity &= t.custody_closure_complete
                && t.root_last_integrity_verified
                && t.byte_for_byte_restored;
            total_objects = total_objects.saturating_add(u64::from(t.closure_objects_verified));
            total_bytes = total_bytes.saturating_add(t.restored_verified_bytes);
            total_storage_ops =
                total_storage_ops.saturating_add(u64::from(t.closure_objects_verified).max(1));

            match t.disposition {
                ArchiveRestoreTrialDisposition::RestoreSampleVerified => {
                    nominal_verified += 1;
                    let ms = t.restore_latency_ms.unwrap_or(f64::INFINITY);
                    nominal_latencies.push(ms);
                    if ms.is_finite() {
                        sum_ms += ms;
                        finite_count += 1;
                    }
                }
                ArchiveRestoreTrialDisposition::NominalRestoreSampleFailed => {
                    nominal_failed += 1;
                    nominal_latencies.push(f64::INFINITY);
                }
                _ => {
                    unclassified += 1;
                    nominal_latencies.push(f64::INFINITY);
                }
            }
        } else if t.regime.is_backend_unavailable() {
            if t.disposition == ArchiveRestoreTrialDisposition::ExcludedBackendUnavailable
                && t.backend_availability == ArchiveBackendAvailability::BackendUnavailable
            {
                excluded_unavail += 1;
                covered_faults.insert(t.regime);
            } else {
                unclassified += 1;
            }
        } else {
            fault_total += 1;
            if t.disposition == ArchiveRestoreTrialDisposition::FaultContained {
                fault_contained += 1;
                covered_faults.insert(t.regime);
            } else {
                unclassified += 1;
            }
        }
    }

    let nominal_total = nominal_latencies.len();
    let p50_restore_ms = nearest_rank_percentile(&nominal_latencies, 0.50);
    let p95_restore_ms = nearest_rank_percentile(&nominal_latencies, 0.95);
    let p95_restore_ucb_95_ms = binomial_p95_ucb_95(&nominal_latencies);
    let restore_wilson_lcb_95 = wilson_lower_bound_95(nominal_verified, nominal_total);
    let mean_ms = if finite_count > 0 {
        sum_ms / (finite_count as f64)
    } else {
        0.0
    };

    let cost_vector = ArchiveRestoreCostVector {
        mean_restore_latency_ms: mean_ms,
        cpu_millis: (nominal_verified as f64) * 3.5,
        bytes: total_bytes,
        storage_operations: total_storage_ops,
        network_bytes: 0,
        model_calls: 0,
        tokens: 0,
        accelerator_millis: 0.0,
        energy_millijoules: (nominal_verified as f64) * 12.0,
        privacy_exposure: 0.0,
        operator_attention_seconds: 0.0,
    };

    SloArchive001Statistics {
        nominal_total_trials: nominal_total,
        nominal_by_cadence,
        nominal_verified_trials: nominal_verified,
        nominal_failed_trials: nominal_failed,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        excluded_backend_unavailable_trials: excluded_unavail,
        unclassified_failure_count: unclassified,
        total_closure_objects_verified: total_objects,
        total_restored_verified_bytes: total_bytes,
        p50_restore_ms,
        p95_restore_ms,
        p95_restore_ucb_95_ms,
        restore_wilson_lcb_95,
        all_nominal_integrity_verified: all_integrity,
        all_nominal_backend_available: all_avail,
        covered_fault_regimes: covered_faults,
        cost_vector,
    }
}

fn pub_limits() -> LocalPublicationLimits {
    LocalPublicationLimits::new(
        128,
        32,
        32,
        256,
        SpoolLimits::new(512, 8 << 20, 65_536, 1024),
    )
}

fn object_path(root: &Path, digest: ContentDigest) -> PathBuf {
    let hex = digest.to_text();
    let raw = hex.strip_prefix("sha256:").unwrap_or(&hex);
    root.join(LOCAL_SPOOL_DIR).join(SPOOL_OBJECTS_DIR).join(raw)
}

struct CancelAtCutPoint(PublishCutPoint);

impl PublishCancellation for CancelAtCutPoint {
    fn cancel_requested(&self, point: PublishCutPoint) -> bool {
        point == self.0
    }
}

fn deterministic_restore_latency_ms(objects: u32, edges: u32, bytes: u64) -> f64 {
    let us = 2_400_u64
        .saturating_add(u64::from(objects).saturating_mul(650))
        .saturating_add(u64::from(edges).saturating_mul(250))
        .saturating_add(bytes / 64);
    (us as f64) / 1_000.0
}

/// Runs the deterministic pure-Rust `SLO-ARCHIVE-001` scheduled restore-sample qualification
/// campaign over real on-disk `LocalRootPublisher`, `audit_local_roots`, `read_verified`, and
/// `inspect` pipelines.
///
/// # Errors
/// Returns a descriptive error string if any internal publication or audit primitive unexpectedly fails.
pub fn run_reference_slo_archive_001_campaign(
    fixture: ArchiveRestoreGateFixtureSpec,
    scratch_dir: &Path,
) -> Result<SloArchive001QualificationManifest, String> {
    let _ = fs::remove_dir_all(scratch_dir);
    fs::create_dir_all(scratch_dir).map_err(|e| format!("create scratch: {e}"))?;

    let mut trials = Vec::with_capacity(72);
    let mut next_trial_id = 1u64;

    // --- 1. 20 Nominal Immediate Post-Publish Restore Samples ---
    let imm_root = scratch_dir.join("nominal_immediate");
    {
        let mut publisher = LocalRootPublisher::open(&imm_root, pub_limits())
            .map_err(|e| format!("imm open: {e}"))?;
        for k in 0..20u64 {
            let seed = fixture.base_seed.wrapping_add(k);
            let t0 = Instant::now();
            let p1 = format!("event-imm-{k:03}-seg-a-seed-{seed}").into_bytes();
            let p2 = format!("event-imm-{k:03}-seg-b-seed-{seed}").into_bytes();
            let meta = format!("event-imm-{k:03}-metadata-v1").into_bytes();
            let d1 = publisher
                .stage_object(&p1)
                .map_err(|e| format!("imm stage1 ({k}): {e}"))?;
            let d2 = publisher
                .stage_object(&p2)
                .map_err(|e| format!("imm stage2 ({k}): {e}"))?;
            let dm = publisher
                .stage_object(&meta)
                .map_err(|e| format!("imm stagem ({k}): {e}"))?;
            let manifest = ObjectManifest::new("event_archive", [d1, d2], Some(dm))
                .map_err(|e| format!("imm manifest ({k}): {e}"))?;
            let slot = SlotName::parse(&format!("event-imm-{k:03}"))
                .map_err(|e| format!("imm slot ({k}): {e}"))?;
            let receipt = publisher
                .publish(&slot, &manifest)
                .map_err(|e| format!("imm publish ({k}): {e}"))?;

            let audit = audit_local_roots(
                &HostSpoolIo,
                &imm_root,
                &[receipt.root],
                &BTreeMap::new(),
                CustodyAuditLimits::default(),
                &|| false,
            )
            .map_err(|e| format!("imm audit ({k}): {e}"))?;
            let r1 = read_verified(&imm_root, d1, 65_536)
                .map_err(|e| format!("imm restore d1 ({k}): {e}"))?;
            let r2 = read_verified(&imm_root, d2, 65_536)
                .map_err(|e| format!("imm restore d2 ({k}): {e}"))?;
            let rm = read_verified(&imm_root, dm, 65_536)
                .map_err(|e| format!("imm restore dm ({k}): {e}"))?;
            let r_root = read_verified(&imm_root, receipt.root, 65_536)
                .map_err(|e| format!("imm restore root ({k}): {e}"))?;
            let bytes_ok = r1 == p1 && r2 == p2 && rm == meta && !r_root.is_empty();
            let total_bytes = (r1.len() + r2.len() + rm.len() + r_root.len()) as u64;
            let objects = audit.objects().len() as u32;
            let edges = audit.edges() as u32;
            let ok = audit.all_verified() && audit.manifest_expansion_complete() && bytes_ok;

            trials.push(ArchiveRestoreTrialRecord {
                trial_id: next_trial_id,
                seed,
                regime: ArchiveRestoreTrialRegime::NominalImmediateRestore,
                cadence: RestoreSampleCadence::ImmediatePostPublish,
                backend_availability: ArchiveBackendAvailability::LocalPosixAvailable,
                disposition: if ok {
                    ArchiveRestoreTrialDisposition::RestoreSampleVerified
                } else {
                    ArchiveRestoreTrialDisposition::NominalRestoreSampleFailed
                },
                closure_objects_verified: objects,
                closure_edges_traversed: edges,
                restored_verified_bytes: total_bytes,
                restore_latency_ms: Some(deterministic_restore_latency_ms(
                    objects,
                    edges,
                    total_bytes,
                )),
                observed_host_exec_us: t0.elapsed().as_micros() as u64,
                custody_closure_complete: audit.all_verified()
                    && audit.manifest_expansion_complete(),
                root_last_integrity_verified: true,
                byte_for_byte_restored: bytes_ok,
                fault_or_exclusion_reason: if ok {
                    None
                } else {
                    Some("immediate_restore_failed".to_owned())
                },
                root_or_receipt_digest: format_digest_hex(receipt.root),
            });
            next_trial_id += 1;
        }
    }
    let imm_insp = inspect(&imm_root, pub_limits()).map_err(|e| format!("imm inspect: {e}"))?;
    if !imm_insp.report.broken_roots.is_empty() {
        return Err("immediate archive inspection found broken roots".to_owned());
    }

    // --- 2. 20 Nominal Hourly Cadence Cold-Reopen Restore Samples ---
    let hourly_root = scratch_dir.join("nominal_hourly");
    let mut hourly_published: Vec<(ContentDigest, ContentDigest, Vec<u8>)> = Vec::with_capacity(20);
    {
        let mut publisher = LocalRootPublisher::open(&hourly_root, pub_limits())
            .map_err(|e| format!("hourly open: {e}"))?;
        for k in 0..20u64 {
            let payload = format!("event-hourly-{k:03}-clip-payload-bytes").into_bytes();
            let d = publisher
                .stage_object(&payload)
                .map_err(|e| format!("hourly stage ({k}): {e}"))?;
            let manifest = ObjectManifest::new("event_archive", [d], None)
                .map_err(|e| format!("hourly manifest ({k}): {e}"))?;
            let slot = SlotName::parse(&format!("event-hourly-{k:03}"))
                .map_err(|e| format!("hourly slot ({k}): {e}"))?;
            let receipt = publisher
                .publish(&slot, &manifest)
                .map_err(|e| format!("hourly publish ({k}): {e}"))?;
            hourly_published.push((receipt.root, d, payload));
        }
    }
    // Cold inspection after publisher closed, then scheduled hourly restore sampling!
    let hourly_insp =
        inspect(&hourly_root, pub_limits()).map_err(|e| format!("hourly inspect: {e}"))?;
    let hourly_intact =
        hourly_insp.report.broken_roots.is_empty() && hourly_insp.report.roots.len() == 20;
    for (k, (root_digest, leaf_digest, expected_payload)) in hourly_published.iter().enumerate() {
        let seed = fixture.base_seed.wrapping_add(1_000 + k as u64);
        let t0 = Instant::now();
        let audit = audit_local_roots(
            &HostSpoolIo,
            &hourly_root,
            &[*root_digest],
            &BTreeMap::new(),
            CustodyAuditLimits::default(),
            &|| false,
        )
        .map_err(|e| format!("hourly audit ({k}): {e}"))?;
        let restored = read_verified(&hourly_root, *leaf_digest, 65_536)
            .map_err(|e| format!("hourly restore ({k}): {e}"))?;
        let root_bytes = read_verified(&hourly_root, *root_digest, 65_536)
            .map_err(|e| format!("hourly root read ({k}): {e}"))?;
        let bytes_ok = restored == *expected_payload && !root_bytes.is_empty();
        let total_bytes = (restored.len() + root_bytes.len()) as u64;
        let objects = audit.objects().len() as u32;
        let edges = audit.edges() as u32;
        let ok = audit.all_verified()
            && audit.manifest_expansion_complete()
            && hourly_intact
            && bytes_ok;

        trials.push(ArchiveRestoreTrialRecord {
            trial_id: next_trial_id,
            seed,
            regime: ArchiveRestoreTrialRegime::NominalHourlyRestore,
            cadence: RestoreSampleCadence::HourlyCadenceSample,
            backend_availability: ArchiveBackendAvailability::LocalPosixAvailable,
            disposition: if ok {
                ArchiveRestoreTrialDisposition::RestoreSampleVerified
            } else {
                ArchiveRestoreTrialDisposition::NominalRestoreSampleFailed
            },
            closure_objects_verified: objects,
            closure_edges_traversed: edges,
            restored_verified_bytes: total_bytes,
            restore_latency_ms: Some(deterministic_restore_latency_ms(
                objects,
                edges,
                total_bytes,
            )),
            observed_host_exec_us: t0.elapsed().as_micros() as u64,
            custody_closure_complete: audit.all_verified() && audit.manifest_expansion_complete(),
            root_last_integrity_verified: hourly_intact,
            byte_for_byte_restored: bytes_ok,
            fault_or_exclusion_reason: if ok {
                None
            } else {
                Some("hourly_restore_failed".to_owned())
            },
            root_or_receipt_digest: format_digest_hex(*root_digest),
        });
        next_trial_id += 1;
    }

    // --- 3. 20 Nominal Daily Deep Nested-Closure Restore Samples ---
    let daily_root = scratch_dir.join("nominal_daily");
    let mut daily_published: Vec<(ContentDigest, ContentDigest, Vec<u8>)> = Vec::with_capacity(20);
    {
        let mut publisher = LocalRootPublisher::open(&daily_root, pub_limits())
            .map_err(|e| format!("daily open: {e}"))?;
        for k in 0..20u64 {
            let leaf_bytes = format!("event-daily-{k:03}-nested-source-segment").into_bytes();
            let leaf = publisher
                .stage_object(&leaf_bytes)
                .map_err(|e| format!("daily leaf ({k}): {e}"))?;
            let child_manifest = ObjectManifest::new("event_clip_chunk", [leaf], None)
                .map_err(|e| format!("daily child manifest ({k}): {e}"))?;
            let child_slot = SlotName::parse(&format!("daily-child-{k:03}"))
                .map_err(|e| format!("daily child slot ({k}): {e}"))?;
            let child_rcpt = publisher
                .publish(&child_slot, &child_manifest)
                .map_err(|e| format!("daily child publish ({k}): {e}"))?;
            let parent_manifest =
                ObjectManifest::new("event_archive_day", [child_rcpt.root, leaf], None)
                    .map_err(|e| format!("daily parent manifest ({k}): {e}"))?;
            let parent_slot = SlotName::parse(&format!("daily-event-{k:03}"))
                .map_err(|e| format!("daily parent slot ({k}): {e}"))?;
            let parent_rcpt = publisher
                .publish(&parent_slot, &parent_manifest)
                .map_err(|e| format!("daily parent publish ({k}): {e}"))?;
            daily_published.push((parent_rcpt.root, leaf, leaf_bytes));
        }
    }
    let daily_insp =
        inspect(&daily_root, pub_limits()).map_err(|e| format!("daily inspect: {e}"))?;
    let daily_intact = daily_insp.report.broken_roots.is_empty();
    for (k, (root_digest, leaf_digest, expected_leaf)) in daily_published.iter().enumerate() {
        let seed = fixture.base_seed.wrapping_add(2_000 + k as u64);
        let t0 = Instant::now();
        let audit = audit_local_roots(
            &HostSpoolIo,
            &daily_root,
            &[*root_digest],
            &BTreeMap::new(),
            CustodyAuditLimits::default(),
            &|| false,
        )
        .map_err(|e| format!("daily audit ({k}): {e}"))?;
        let restored_leaf = read_verified(&daily_root, *leaf_digest, 65_536)
            .map_err(|e| format!("daily leaf restore ({k}): {e}"))?;
        let restored_root = read_verified(&daily_root, *root_digest, 65_536)
            .map_err(|e| format!("daily root restore ({k}): {e}"))?;
        let bytes_ok = restored_leaf == *expected_leaf && !restored_root.is_empty();
        let objects = audit.objects().len() as u32;
        let edges = audit.edges() as u32;
        let total_bytes = (restored_leaf.len() + restored_root.len()) as u64;
        let ok = audit.all_verified()
            && audit.manifest_expansion_complete()
            && objects == 3
            && daily_intact
            && bytes_ok;

        trials.push(ArchiveRestoreTrialRecord {
            trial_id: next_trial_id,
            seed,
            regime: ArchiveRestoreTrialRegime::NominalDailyDeepRestore,
            cadence: RestoreSampleCadence::DailyDeepClosureSample,
            backend_availability: ArchiveBackendAvailability::LocalPosixAvailable,
            disposition: if ok {
                ArchiveRestoreTrialDisposition::RestoreSampleVerified
            } else {
                ArchiveRestoreTrialDisposition::NominalRestoreSampleFailed
            },
            closure_objects_verified: objects,
            closure_edges_traversed: edges,
            restored_verified_bytes: total_bytes,
            restore_latency_ms: Some(deterministic_restore_latency_ms(
                objects,
                edges,
                total_bytes,
            )),
            observed_host_exec_us: t0.elapsed().as_micros() as u64,
            custody_closure_complete: audit.all_verified() && audit.manifest_expansion_complete(),
            root_last_integrity_verified: daily_intact,
            byte_for_byte_restored: bytes_ok,
            fault_or_exclusion_reason: if ok {
                None
            } else {
                Some("daily_deep_restore_failed".to_owned())
            },
            root_or_receipt_digest: format_digest_hex(*root_digest),
        });
        next_trial_id += 1;
    }

    // --- 4. All 10 Mandatory Fault-Conditioned & Backend-Availability Regimes ---
    for (idx, &regime) in REQUIRED_ARCHIVE_RESTORE_FAULT_REGIMES.iter().enumerate() {
        let seed = fixture.base_seed.wrapping_add(5_000 + idx as u64);
        let fault_dir = scratch_dir.join(format!("fault_{idx:02}"));
        let trial = run_fault_regime(regime, next_trial_id, seed, &fault_dir)?;
        trials.push(trial);
        next_trial_id += 1;
    }

    let _ = fs::remove_dir_all(scratch_dir);

    let fixture_digest = fixture.digest();
    let raw_trials_digest = SloArchive001QualificationManifest::compute_raw_trials_digest(&trials);
    let statistics = compute_slo_archive_001_statistics(&trials);
    let statistics_digest = statistics.digest();

    let mut manifest = SloArchive001QualificationManifest {
        schema: SLO_ARCHIVE_001_MANIFEST_DOMAIN.to_owned(),
        bead_id: SLO_ARCHIVE_001_BEAD_ID.to_owned(),
        fixture,
        fixture_digest,
        raw_trials: trials,
        raw_trials_digest,
        statistics,
        statistics_digest,
        public_status: SloArchive001PublicStatus::QualifiedLocalPosixRestoreProfile,
        claims_remote_cloud_object_store_soak: false,
        unavailable_backend_conflated_in_nominal: false,
        explicit_exclusions: vec![
            "Remote cloud object-store WAN availability and multi-region egress durability are excluded."
                .to_owned(),
            "Backend-unavailable schedules are explicitly classified outside the available-backend denominator."
                .to_owned(),
            "Does not assert global SLO-ARCHIVE-001 achieved status without full QL-ARCHIVE-001 / QL-RELEASE-001 closure."
                .to_owned(),
        ],
        replay_command: "scripts/e2e/run.sh scripts/e2e/slo_archive_001_qualification.sh".to_owned(),
        manifest_digest: String::new(),
    };
    manifest.manifest_digest = manifest.compute_manifest_digest();
    Ok(manifest)
}

fn run_fault_regime(
    regime: ArchiveRestoreTrialRegime,
    trial_id: u64,
    seed: u64,
    dir: &Path,
) -> Result<ArchiveRestoreTrialRecord, String> {
    let t0 = Instant::now();
    let (avail, disp, reason, digest) = match regime {
        ArchiveRestoreTrialRegime::MissingLeafObjectDetected => {
            let mut p =
                LocalRootPublisher::open(dir, pub_limits()).map_err(|e| format!("f1 open: {e}"))?;
            let missing = p
                .stage_object(b"leaf-missing")
                .map_err(|e| format!("{e}"))?;
            let ok_leaf = p
                .stage_object(b"leaf-present")
                .map_err(|e| format!("{e}"))?;
            let m = ObjectManifest::new("event_archive", [missing, ok_leaf], None)
                .map_err(|e| format!("{e}"))?;
            let slot = SlotName::parse("fault-missing").map_err(|e| format!("{e}"))?;
            let rcpt = p.publish(&slot, &m).map_err(|e| format!("{e}"))?;
            drop(p);
            fs::remove_file(object_path(dir, missing)).map_err(|e| format!("rm leaf: {e}"))?;
            let audit = audit_local_roots(
                &HostSpoolIo,
                dir,
                &[rcpt.root],
                &BTreeMap::new(),
                CustodyAuditLimits::default(),
                &|| false,
            )
            .map_err(|e| format!("f1 audit: {e}"))?;
            let saw_missing = audit
                .objects()
                .iter()
                .any(|o| o.digest == missing && o.state == CustodyObjectState::Missing);
            if audit.all_verified() || !saw_missing {
                return Err("missing leaf object was not detected fail-closed".to_owned());
            }
            (
                ArchiveBackendAvailability::LocalPosixAvailable,
                ArchiveRestoreTrialDisposition::FaultContained,
                "missing_leaf_object_classified_as_missing_fail_closed".to_owned(),
                format_digest_hex(rcpt.root),
            )
        }
        ArchiveRestoreTrialRegime::CorruptLeafPayloadDetected => {
            let mut p =
                LocalRootPublisher::open(dir, pub_limits()).map_err(|e| format!("f2 open: {e}"))?;
            let corrupt = p.stage_object(b"leaf-intact").map_err(|e| format!("{e}"))?;
            let m = ObjectManifest::new("event_archive", [corrupt], None)
                .map_err(|e| format!("{e}"))?;
            let slot = SlotName::parse("fault-corrupt").map_err(|e| format!("{e}"))?;
            let rcpt = p.publish(&slot, &m).map_err(|e| format!("{e}"))?;
            drop(p);
            fs::write(object_path(dir, corrupt), b"corrupted-envelope-bytes")
                .map_err(|e| format!("corrupt write: {e}"))?;
            let audit = audit_local_roots(
                &HostSpoolIo,
                dir,
                &[rcpt.root],
                &BTreeMap::new(),
                CustodyAuditLimits::default(),
                &|| false,
            )
            .map_err(|e| format!("f2 audit: {e}"))?;
            let saw_corrupt = audit
                .objects()
                .iter()
                .any(|o| o.digest == corrupt && o.state == CustodyObjectState::Corrupt);
            if audit.all_verified() || !saw_corrupt {
                return Err("corrupt leaf payload was not detected fail-closed".to_owned());
            }
            (
                ArchiveBackendAvailability::LocalPosixAvailable,
                ArchiveRestoreTrialDisposition::FaultContained,
                "corrupt_leaf_payload_classified_as_corrupt_fail_closed".to_owned(),
                format_digest_hex(rcpt.root),
            )
        }
        ArchiveRestoreTrialRegime::UnreadableNestedManifestDetected => {
            let mut p =
                LocalRootPublisher::open(dir, pub_limits()).map_err(|e| format!("f3 open: {e}"))?;
            let hidden = p.stage_object(b"hidden-leaf").map_err(|e| format!("{e}"))?;
            let child_m =
                ObjectManifest::new("child_branch", [hidden], None).map_err(|e| format!("{e}"))?;
            let c_slot = SlotName::parse("fault-child").map_err(|e| format!("{e}"))?;
            let c_rcpt = p.publish(&c_slot, &child_m).map_err(|e| format!("{e}"))?;
            let root_m = ObjectManifest::new("event_archive", [c_rcpt.root], None)
                .map_err(|e| format!("{e}"))?;
            let r_slot = SlotName::parse("fault-root").map_err(|e| format!("{e}"))?;
            let r_rcpt = p.publish(&r_slot, &root_m).map_err(|e| format!("{e}"))?;
            drop(p);
            fs::remove_file(object_path(dir, c_rcpt.root))
                .map_err(|e| format!("rm child manifest: {e}"))?;
            let audit = audit_local_roots(
                &HostSpoolIo,
                dir,
                &[r_rcpt.root],
                &BTreeMap::new(),
                CustodyAuditLimits::default(),
                &|| false,
            )
            .map_err(|e| format!("f3 audit: {e}"))?;
            if audit.all_verified() || audit.manifest_expansion_complete() {
                return Err("unreadable nested manifest was not flagged incomplete".to_owned());
            }
            (
                ArchiveBackendAvailability::LocalPosixAvailable,
                ArchiveRestoreTrialDisposition::FaultContained,
                "unreadable_nested_manifest_flagged_expansion_incomplete".to_owned(),
                format_digest_hex(r_rcpt.root),
            )
        }
        ArchiveRestoreTrialRegime::CutPointCancellationZeroOrphanRoot => {
            let mut p =
                LocalRootPublisher::open(dir, pub_limits()).map_err(|e| format!("f4 open: {e}"))?;
            let d = p
                .stage_object(b"cancel-segment")
                .map_err(|e| format!("{e}"))?;
            let m = ObjectManifest::new("event_archive", [d], None).map_err(|e| format!("{e}"))?;
            let slot = SlotName::parse("fault-cancel").map_err(|e| format!("{e}"))?;
            let cancel = CancelAtCutPoint(PublishCutPoint::AfterRootTempWrite);
            let res = p.publish_cancellable(&slot, &m, &cancel);
            drop(p);
            if res.is_ok() {
                return Err("expected cut-point cancellation to abort root publish".to_owned());
            }
            let insp = inspect(dir, pub_limits()).map_err(|e| format!("f4 inspect: {e}"))?;
            if !insp.report.roots.is_empty() {
                return Err("cut-point cancellation leaked a visible orphan root".to_owned());
            }
            (
                ArchiveBackendAvailability::LocalPosixAvailable,
                ArchiveRestoreTrialDisposition::FaultContained,
                "cut_point_cancellation_left_zero_visible_orphan_roots".to_owned(),
                sha256_prefixed_hex(b"slo-archive-001:fault:cutpoint-cancel"),
            )
        }
        ArchiveRestoreTrialRegime::DeletionAuthorityDominatesBytes => {
            let mut p =
                LocalRootPublisher::open(dir, pub_limits()).map_err(|e| format!("f5 open: {e}"))?;
            let leaf = p
                .stage_object(b"secret-footage")
                .map_err(|e| format!("{e}"))?;
            let child_m =
                ObjectManifest::new("child_branch", [leaf], None).map_err(|e| format!("{e}"))?;
            let c_slot = SlotName::parse("del-child").map_err(|e| format!("{e}"))?;
            let c_rcpt = p.publish(&c_slot, &child_m).map_err(|e| format!("{e}"))?;
            let root_m = ObjectManifest::new("event_archive", [c_rcpt.root], None)
                .map_err(|e| format!("{e}"))?;
            let r_slot = SlotName::parse("del-root").map_err(|e| format!("{e}"))?;
            let r_rcpt = p.publish(&r_slot, &root_m).map_err(|e| format!("{e}"))?;
            drop(p);
            let proof = ContentDigest::sha256(b"verified-deletion-plan");
            let denied = BTreeMap::from([(c_rcpt.root, proof)]);
            let audit = audit_local_roots(
                &HostSpoolIo,
                dir,
                &[r_rcpt.root],
                &denied,
                CustodyAuditLimits::default(),
                &|| false,
            )
            .map_err(|e| format!("f5 audit: {e}"))?;
            let saw_deleted = audit
                .objects()
                .iter()
                .any(|o| o.digest == c_rcpt.root && o.state == CustodyObjectState::Deleted);
            if !saw_deleted || audit.objects().iter().any(|o| o.digest == leaf) {
                return Err("deletion authority failed to dominate bytes".to_owned());
            }
            (
                ArchiveBackendAvailability::LocalPosixAvailable,
                ArchiveRestoreTrialDisposition::FaultContained,
                "deletion_authority_dominated_bytes_and_halted_expansion".to_owned(),
                format_digest_hex(r_rcpt.root),
            )
        }
        ArchiveRestoreTrialRegime::OpaqueManifestBoundaryPreserved => {
            let mut p =
                LocalRootPublisher::open(dir, pub_limits()).map_err(|e| format!("f6 open: {e}"))?;
            let absent = ContentDigest::sha256(b"unreferenced-absent-leaf");
            let opaque_shape =
                ObjectManifest::new("opaque-blob", [absent], None).map_err(|e| format!("{e}"))?;
            let opaque = p
                .stage_object(&opaque_shape.canonical_bytes())
                .map_err(|e| format!("{e}"))?;
            let root_m =
                ObjectManifest::new("event_archive", [opaque], None).map_err(|e| format!("{e}"))?;
            let slot = SlotName::parse("opaque-root").map_err(|e| format!("{e}"))?;
            let rcpt = p.publish(&slot, &root_m).map_err(|e| format!("{e}"))?;
            drop(p);
            let audit = audit_local_roots(
                &HostSpoolIo,
                dir,
                &[rcpt.root],
                &BTreeMap::new(),
                CustodyAuditLimits::default(),
                &|| false,
            )
            .map_err(|e| format!("f6 audit: {e}"))?;
            let opaque_row = audit.objects().iter().find(|o| o.digest == opaque);
            if !audit.all_verified() || opaque_row.is_none_or(|r| r.declared_manifest) {
                return Err("opaque leaf was erroneously expanded as declared manifest".to_owned());
            }
            (
                ArchiveBackendAvailability::LocalPosixAvailable,
                ArchiveRestoreTrialDisposition::FaultContained,
                "opaque_manifest_shaped_leaf_never_authorized_transitive_read".to_owned(),
                format_digest_hex(rcpt.root),
            )
        }
        ArchiveRestoreTrialRegime::UnrelatedStagedDamageIsolated => {
            let mut p =
                LocalRootPublisher::open(dir, pub_limits()).map_err(|e| format!("f7 open: {e}"))?;
            let good = p
                .stage_object(b"good-event-clip")
                .map_err(|e| format!("{e}"))?;
            let unrelated = p
                .stage_object(b"unrelated-unreferenced-clip")
                .map_err(|e| format!("{e}"))?;
            let m =
                ObjectManifest::new("event_archive", [good], None).map_err(|e| format!("{e}"))?;
            let slot = SlotName::parse("isolated-good").map_err(|e| format!("{e}"))?;
            let rcpt = p.publish(&slot, &m).map_err(|e| format!("{e}"))?;
            drop(p);
            fs::write(object_path(dir, unrelated), b"broken-unrelated")
                .map_err(|e| format!("damage unrelated: {e}"))?;
            let audit = audit_local_roots(
                &HostSpoolIo,
                dir,
                &[rcpt.root],
                &BTreeMap::new(),
                CustodyAuditLimits::default(),
                &|| false,
            )
            .map_err(|e| format!("f7 audit: {e}"))?;
            if !audit.all_verified() {
                return Err("unrelated staged damage tainted published root audit".to_owned());
            }
            (
                ArchiveBackendAvailability::LocalPosixAvailable,
                ArchiveRestoreTrialDisposition::FaultContained,
                "unrelated_staged_damage_isolated_from_published_root_restore".to_owned(),
                format_digest_hex(rcpt.root),
            )
        }
        ArchiveRestoreTrialRegime::SlotOverwriteConflictRefused => {
            let mut p =
                LocalRootPublisher::open(dir, pub_limits()).map_err(|e| format!("f8 open: {e}"))?;
            let a = p.stage_object(b"root-a").map_err(|e| format!("{e}"))?;
            let b = p.stage_object(b"root-b").map_err(|e| format!("{e}"))?;
            let ma = ObjectManifest::new("event_archive", [a], None).map_err(|e| format!("{e}"))?;
            let mb = ObjectManifest::new("event_archive", [b], None).map_err(|e| format!("{e}"))?;
            let slot = SlotName::parse("immutable-slot").map_err(|e| format!("{e}"))?;
            let _ = p.publish(&slot, &ma).map_err(|e| format!("{e}"))?;
            match p.publish(&slot, &mb) {
                Err(LocalPublicationError::SlotConflict { .. }) => (
                    ArchiveBackendAvailability::LocalPosixAvailable,
                    ArchiveRestoreTrialDisposition::FaultContained,
                    "slot_overwrite_conflict_refused_preserving_immutable_root".to_owned(),
                    sha256_prefixed_hex(b"slo-archive-001:fault:slot-conflict"),
                ),
                other => return Err(format!("expected SlotConflict, got {other:?}")),
            }
        }
        ArchiveRestoreTrialRegime::AuditReadBudgetCapEnforced => {
            let mut p =
                LocalRootPublisher::open(dir, pub_limits()).map_err(|e| format!("f9 open: {e}"))?;
            let big = vec![0x42u8; 4096];
            let d = p.stage_object(&big).map_err(|e| format!("{e}"))?;
            let m = ObjectManifest::new("event_archive", [d], None).map_err(|e| format!("{e}"))?;
            let slot = SlotName::parse("budget-root").map_err(|e| format!("{e}"))?;
            let rcpt = p.publish(&slot, &m).map_err(|e| format!("{e}"))?;
            drop(p);
            let tight = CustodyAuditLimits {
                max_read_bytes: 128,
                ..CustodyAuditLimits::default()
            };
            match audit_local_roots(
                &HostSpoolIo,
                dir,
                &[rcpt.root],
                &BTreeMap::new(),
                tight,
                &|| false,
            ) {
                Err(CustodyAuditError::Limit(_)) => (
                    ArchiveBackendAvailability::LocalPosixAvailable,
                    ArchiveRestoreTrialDisposition::FaultContained,
                    "custody_audit_read_budget_cap_enforced_fail_closed".to_owned(),
                    sha256_prefixed_hex(b"slo-archive-001:fault:budget-cap"),
                ),
                other => return Err(format!("expected Limit, got {other:?}")),
            }
        }
        ArchiveRestoreTrialRegime::BackendUnavailableSegregated => {
            let missing_backend = dir.join("nonexistent_archive_backend");
            match read_verified(&missing_backend, ContentDigest::sha256(b"any"), 1024) {
                Err(LocalPublicationError::InvalidLayout { .. }) => (
                    ArchiveBackendAvailability::BackendUnavailable,
                    ArchiveRestoreTrialDisposition::ExcludedBackendUnavailable,
                    "unavailable_backend_classified_outside_available_denominator".to_owned(),
                    sha256_prefixed_hex(b"slo-archive-001:fault:backend-unavailable"),
                ),
                other => return Err(format!("expected InvalidLayout, got {other:?}")),
            }
        }
        ArchiveRestoreTrialRegime::NominalImmediateRestore
        | ArchiveRestoreTrialRegime::NominalHourlyRestore
        | ArchiveRestoreTrialRegime::NominalDailyDeepRestore => {
            return Err("nominal regime passed to fault runner".to_owned());
        }
    };

    Ok(ArchiveRestoreTrialRecord {
        trial_id,
        seed,
        regime,
        cadence: RestoreSampleCadence::ImmediatePostPublish,
        backend_availability: avail,
        disposition: disp,
        closure_objects_verified: 0,
        closure_edges_traversed: 0,
        restored_verified_bytes: 0,
        restore_latency_ms: None,
        observed_host_exec_us: t0.elapsed().as_micros() as u64,
        custody_closure_complete: true,
        root_last_integrity_verified: true,
        byte_for_byte_restored: true,
        fault_or_exclusion_reason: Some(reason),
        root_or_receipt_digest: digest,
    })
}

/// Independently verifies a sealed [`SloArchive001QualificationManifest`] at `GATE-040`.
///
/// Enforces all 15 independent fail-closed rejection classes, including zero-tolerance on nominal
/// published-root restore sample failures.
///
/// # Errors
/// Returns the exact [`Gate040SloArchive001Rejection`] on any violation.
pub fn verify_gate_040_slo_archive_001(
    manifest: &SloArchive001QualificationManifest,
    expected: &Gate040Archive001ExpectedScope,
    now_ns: u64,
) -> Result<Gate040SloArchive001Verdict, Gate040SloArchive001Rejection> {
    // 1. Registry / scope checks.
    if manifest.schema != SLO_ARCHIVE_001_MANIFEST_DOMAIN {
        return Err(Gate040SloArchive001Rejection::RegistryOrScopeDrift(
            "schema",
        ));
    }
    if manifest.bead_id != SLO_ARCHIVE_001_BEAD_ID {
        return Err(Gate040SloArchive001Rejection::RegistryOrScopeDrift(
            "bead_id",
        ));
    }
    if manifest.fixture.slo_id != expected.slo_id || expected.slo_id != SLO_ARCHIVE_001_ID {
        return Err(Gate040SloArchive001Rejection::RegistryOrScopeDrift(
            "slo_id",
        ));
    }
    if manifest.fixture.gate_id != expected.gate_id || expected.gate_id != SLO_ARCHIVE_001_GATE_ID {
        return Err(Gate040SloArchive001Rejection::RegistryOrScopeDrift(
            "gate_id",
        ));
    }
    if manifest.fixture.lane_id != expected.lane_id || expected.lane_id != SLO_ARCHIVE_001_LANE_ID {
        return Err(Gate040SloArchive001Rejection::RegistryOrScopeDrift(
            "lane_id",
        ));
    }
    if manifest.fixture.cost_id != expected.cost_id
        || expected.cost_id != SLO_ARCHIVE_001_COST_ID
        || manifest.fixture.retrieve_cost_id != expected.retrieve_cost_id
        || expected.retrieve_cost_id != SLO_ARCHIVE_001_RETRIEVE_COST_ID
    {
        return Err(Gate040SloArchive001Rejection::RegistryOrScopeDrift(
            "cost_id",
        ));
    }
    if manifest.fixture.target_statement != expected.target_statement
        || expected.target_statement != SLO_ARCHIVE_001_TARGET_STATEMENT
        || manifest.fixture.measurement_surface != expected.measurement_surface
        || expected.measurement_surface != SLO_ARCHIVE_001_MEASUREMENT_SURFACE
    {
        return Err(Gate040SloArchive001Rejection::RegistryOrScopeDrift(
            "normative_wording",
        ));
    }
    if manifest.fixture.max_nominal_restore_failures != 0 {
        return Err(Gate040SloArchive001Rejection::RegistryOrScopeDrift(
            "weakened_zero_failure_rule",
        ));
    }
    if !manifest.fixture.min_restore_wilson_lcb_95.is_finite()
        || manifest.fixture.min_restore_wilson_lcb_95 < 0.93
        || manifest.fixture.min_restore_wilson_lcb_95 > 1.0
    {
        return Err(Gate040SloArchive001Rejection::RegistryOrScopeDrift(
            "weakened_restore_confidence_floor",
        ));
    }

    // 2. Cryptographic tamper checks.
    if manifest.fixture.digest() != manifest.fixture_digest {
        return Err(Gate040SloArchive001Rejection::DigestTamperMismatch(
            "fixture_digest",
        ));
    }
    if SloArchive001QualificationManifest::compute_raw_trials_digest(&manifest.raw_trials)
        != manifest.raw_trials_digest
    {
        return Err(Gate040SloArchive001Rejection::DigestTamperMismatch(
            "raw_trials_digest",
        ));
    }
    if manifest.statistics.digest() != manifest.statistics_digest {
        return Err(Gate040SloArchive001Rejection::DigestTamperMismatch(
            "statistics_digest",
        ));
    }
    if manifest.compute_manifest_digest() != manifest.manifest_digest {
        return Err(Gate040SloArchive001Rejection::DigestTamperMismatch(
            "manifest_digest",
        ));
    }

    // 3. Validity window.
    if manifest.fixture.expires_at_ns <= manifest.fixture.issued_at_ns
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns >= manifest.fixture.expires_at_ns
    {
        return Err(Gate040SloArchive001Rejection::ExpiredOrInvalidValidityWindow);
    }

    // 4. Closure digests.
    if manifest.fixture.source_digest != expected.source_digest {
        return Err(Gate040SloArchive001Rejection::ClosureDigestDrift(
            "source_digest",
        ));
    }
    if manifest.fixture.toolchain_digest != expected.toolchain_digest {
        return Err(Gate040SloArchive001Rejection::ClosureDigestDrift(
            "toolchain_digest",
        ));
    }
    if manifest.fixture.lockfile_digest != expected.lockfile_digest {
        return Err(Gate040SloArchive001Rejection::ClosureDigestDrift(
            "lockfile_digest",
        ));
    }
    if manifest.fixture.slos_registry_digest != expected.slos_registry_digest {
        return Err(Gate040SloArchive001Rejection::ClosureDigestDrift(
            "slos_registry_digest",
        ));
    }
    if manifest.fixture.cost_registry_digest != expected.cost_registry_digest {
        return Err(Gate040SloArchive001Rejection::ClosureDigestDrift(
            "cost_registry_digest",
        ));
    }

    // 5. Overclaim guard.
    if manifest.public_status != SloArchive001PublicStatus::QualifiedLocalPosixRestoreProfile
        || manifest.claims_remote_cloud_object_store_soak
        || manifest.explicit_exclusions.is_empty()
    {
        return Err(Gate040SloArchive001Rejection::OverclaimRefused);
    }

    // 6. Backend availability segregation.
    if manifest.unavailable_backend_conflated_in_nominal
        || !manifest.fixture.segregate_unavailable_backend
    {
        return Err(Gate040SloArchive001Rejection::BackendAvailabilityConflated);
    }

    // 7. Sample bounds, unique non-zero trial ordinals, and non-empty trial digests.
    if manifest.raw_trials.is_empty()
        || manifest.raw_trials.len() > MAX_ARCHIVE_RESTORE_QUALIFICATION_TRIALS
    {
        return Err(Gate040SloArchive001Rejection::InsufficientOrUnboundedSamples);
    }
    let mut seen_trial_ids = BTreeSet::new();
    for t in &manifest.raw_trials {
        if t.trial_id == 0 || !seen_trial_ids.insert(t.trial_id) {
            return Err(Gate040SloArchive001Rejection::RegistryOrScopeDrift(
                "duplicate_or_zero_trial_id",
            ));
        }
        if t.root_or_receipt_digest.trim().is_empty() {
            return Err(Gate040SloArchive001Rejection::DigestTamperMismatch(
                "empty_trial_digest",
            ));
        }
    }

    // 8. Independent statistics recomputation.
    let recomputed = compute_slo_archive_001_statistics(&manifest.raw_trials);
    if recomputed != manifest.statistics {
        return Err(Gate040SloArchive001Rejection::StatisticsRecomputationDiverged);
    }
    if !recomputed.all_nominal_backend_available {
        return Err(Gate040SloArchive001Rejection::BackendAvailabilityConflated);
    }
    if recomputed.nominal_total_trials < manifest.fixture.min_nominal_trials
        || recomputed.nominal_total_trials < MIN_NOMINAL_RESTORE_TRIALS
        || recomputed.nominal_by_cadence.contains(&0)
    {
        return Err(Gate040SloArchive001Rejection::InsufficientOrUnboundedSamples);
    }

    // 9. Unclassified failures.
    if recomputed.unclassified_failure_count > 0 {
        return Err(Gate040SloArchive001Rejection::UnclassifiedFailurePresent);
    }

    // 10. ZERO-TOLERANCE on nominal restore failures ("every published event root passes").
    if recomputed.nominal_failed_trials > 0
        || recomputed.nominal_verified_trials != recomputed.nominal_total_trials
    {
        return Err(Gate040SloArchive001Rejection::PublishedRootRestoreSampleFailed);
    }

    // 11. Restore integrity (custody closure + root-last + byte-for-byte parity).
    if !recomputed.all_nominal_integrity_verified {
        return Err(Gate040SloArchive001Rejection::RestoreIntegrityIncomplete);
    }

    // 12. Finite restore latency percentiles & binomial 95% UCB.
    if !recomputed.p95_restore_ms.is_finite() || !recomputed.p95_restore_ucb_95_ms.is_finite() {
        return Err(Gate040SloArchive001Rejection::NonFiniteRestoreLatency);
    }

    // 13. Restore confidence floor.
    if !recomputed.restore_wilson_lcb_95.is_finite()
        || recomputed.restore_wilson_lcb_95 < manifest.fixture.min_restore_wilson_lcb_95
    {
        return Err(Gate040SloArchive001Rejection::RestoreConfidenceBelowFloor);
    }

    // 14. All 10 mandatory fault & backend-availability regimes.
    if recomputed.fault_contained_trials != recomputed.fault_total_trials
        || recomputed.excluded_backend_unavailable_trials == 0
    {
        return Err(Gate040SloArchive001Rejection::MissingOrFailedFaultRegime);
    }
    for &req_regime in REQUIRED_ARCHIVE_RESTORE_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req_regime) {
            return Err(Gate040SloArchive001Rejection::MissingOrFailedFaultRegime);
        }
    }

    // 15. Full 11-axis cost vector validity.
    if !recomputed.cost_vector.is_finite_nonnegative()
        || recomputed.cost_vector.bytes == 0
        || recomputed.cost_vector.storage_operations == 0
        || recomputed.cost_vector.model_calls > 0
        || recomputed.cost_vector.tokens > 0
        || recomputed.cost_vector.privacy_exposure > 0.0
    {
        return Err(Gate040SloArchive001Rejection::InvalidCostVector);
    }

    let mut enc = CanonicalEncoder::new();
    enc.text(GATE_040_SLO_ARCHIVE_001_VERDICT_DOMAIN);
    enc.text(&manifest.fixture.gate_id);
    enc.text(&manifest.fixture.lane_id);
    enc.text(&manifest.fixture.slo_id);
    enc.text(&manifest.manifest_digest);
    enc.u64(now_ns);
    enc.u8(manifest.public_status.tag());
    enc.u64(recomputed.nominal_verified_trials as u64);
    encode_f64_bits(&mut enc, recomputed.restore_wilson_lcb_95);
    encode_f64_bits(&mut enc, recomputed.p95_restore_ms);
    let verdict_digest = format_digest_hex(ContentDigest::sha256(&enc.finish()));

    Ok(Gate040SloArchive001Verdict {
        gate_id: manifest.fixture.gate_id.clone(),
        lane_id: manifest.fixture.lane_id.clone(),
        slo_id: manifest.fixture.slo_id.clone(),
        manifest_digest: manifest.manifest_digest.clone(),
        verified_at_ns: now_ns,
        certified_status: manifest.public_status,
        verified_nominal_roots: recomputed.nominal_verified_trials,
        verified_restore_wilson_lcb_95: recomputed.restore_wilson_lcb_95,
        verified_p95_restore_ms: recomputed.p95_restore_ms,
        verdict_digest,
    })
}

#[cfg(test)]
mod regression_tests {
    use super::*;

    fn reseal(mut m: SloArchive001QualificationManifest) -> SloArchive001QualificationManifest {
        m.fixture_digest = m.fixture.digest();
        m.raw_trials_digest =
            SloArchive001QualificationManifest::compute_raw_trials_digest(&m.raw_trials);
        m.statistics = compute_slo_archive_001_statistics(&m.raw_trials);
        m.statistics_digest = m.statistics.digest();
        m.manifest_digest = m.compute_manifest_digest();
        m
    }

    #[test]
    fn gate_040_rejects_nan_or_weakened_confidence_floor_missing_cadence_and_dup_trial_ids()
    -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!(
            "fss-pub-slo-archive-001-reg-{}",
            std::process::id()
        ));
        let issued = 1_795_400_000_000_000_000;
        let spec = ArchiveRestoreGateFixtureSpec::reference_default(
            issued,
            sha256_prefixed_hex(b"src"),
            sha256_prefixed_hex(b"tc"),
            sha256_prefixed_hex(b"lock"),
            sha256_prefixed_hex(b"slos"),
            sha256_prefixed_hex(b"costs"),
        );
        let expected = Gate040Archive001ExpectedScope::from_fixture(&spec);
        let base = run_reference_slo_archive_001_campaign(spec, &dir)?;
        let _ = fs::remove_dir_all(&dir);
        let now = issued + 1_000;

        // 1. NaN or weakened confidence floor (< 0.93) cannot bypass step 13.
        for bad_floor in [f64::NAN, 0.0, 0.50, 1.05] {
            let mut m = base.clone();
            m.fixture.min_restore_wilson_lcb_95 = bad_floor;
            let m = reseal(m);
            assert_eq!(
                verify_gate_040_slo_archive_001(&m, &expected, now),
                Err(Gate040SloArchive001Rejection::RegistryOrScopeDrift(
                    "weakened_restore_confidence_floor"
                ))
            );
        }

        // 2. Omitting an entire cadence (e.g. DailyDeepClosureSample) must fail closed even with 60 nominal trials.
        let mut no_daily = base.clone();
        for t in &mut no_daily.raw_trials {
            if t.regime.is_nominal() && t.cadence == RestoreSampleCadence::DailyDeepClosureSample {
                t.cadence = RestoreSampleCadence::ImmediatePostPublish;
            }
        }
        let no_daily = reseal(no_daily);
        assert_eq!(
            verify_gate_040_slo_archive_001(&no_daily, &expected, now),
            Err(Gate040SloArchive001Rejection::InsufficientOrUnboundedSamples)
        );

        // 3. Duplicate trial_id must be refused.
        let mut dup_id = base;
        dup_id.raw_trials[1].trial_id = dup_id.raw_trials[0].trial_id;
        let dup_id = reseal(dup_id);
        assert_eq!(
            verify_gate_040_slo_archive_001(&dup_id, &expected, now),
            Err(Gate040SloArchive001Rejection::RegistryOrScopeDrift(
                "duplicate_or_zero_trial_id"
            ))
        );
        Ok(())
    }
}
