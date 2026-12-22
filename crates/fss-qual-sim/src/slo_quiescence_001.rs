#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-QUIESCENCE-001` bounded-shutdown quiescence qualification and
//! standalone `GATE-010` verifier (`fss-x4a.30.71`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-QUIESCENCE-001`
//! - Target: `"zero owned tasks/processes/descriptors after bounded shutdown"`
//! - Measurement surface: `"all qualified adapters/model/codec hosts"`
//! - Owning gates: `GATE-010` (`fss-x4a.2.2`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
//!
//! # Scope and honest non-claims
//!
//! This module drives the real pure-Rust host/resource subsystems in `fss-tensor`:
//! - [`BufferAccountingLedger`] (`FSS-058` decoded-frame and tensor buffer host)
//! - [`GenerationFramePool`] (`FSS-119` generation-leased immutable frame-pool host)
//! - [`HardResourceEnvelopePool`] (`MODEL-INV-008` 8-axis bounded model execution host)
//! across 10 nominal bounded-drain/quiescent-close trials and 10 mandatory fault/leak-refusal/
//! cancellation/overrun-quarantine/indeterminate-reconciliation/stale-generation/authority/
//! pressure trials, retaining every raw trial record without discarding failures, computing
//! independent exact residual counts and Wilson 95% lower confidence bounds, and verifying all
//! digests, bounds, validity windows, and anti-overclaim rules in [`verify_gate_010`].
//!
//! **No-Claim boundary:** Passing this pure-Rust qualification certifies bounded-drain
//! quiescence (`0` residual owned tasks/jobs, `0` residual host/pool handles, `0` residual
//! leases/slots/buffer descriptors) strictly for the in-process pure-Rust `fss-tensor`
//! model/codec host subsystems. It does **not** perform OS kernel `/proc` file-descriptor or
//! child-PID sweeps across physical UVC/RTSP/vendor camera adapter daemons, and
//! [`verify_gate_010`] actively refuses any manifest claiming OS process fleet audits or
//! global `achieved` status from in-process pure-Rust host evidence alone.

use std::collections::BTreeSet;
use std::fmt;

use fss_core::media_kernel::{DecodeSourceSpan, DecodedFrameLineage, H264_CONTRACT, MediaKernelId};
use fss_core::{CanonicalEncoder, ContentDigest, Generation};

use fss_tensor::accounting::{
    AccountingError, AccountingState, BufferAccountingLedger, BufferAccountingPolicy, BufferClass,
    BufferOwnerId, BufferPressureBand, BufferReservationSpec,
};
use fss_tensor::frame_pool::generation_pool::{
    FramePoolError, FramePoolPolicy, FramePoolState, FramePublishSpec, GenerationFramePool,
    PixelLayout,
};
use fss_tensor::pyramid_accel::ThermalPressureState;
use fss_tensor::resource_envelope::{
    EnvelopeCx, EnvelopeError, EnvelopeOutcome, EnvelopePoolState, EnvelopeReservationId,
    HardEnvelopePolicy, HardResourceEnvelopePool, JobEnvelopeRequest, JobPriorityClass,
    ModelResourceAxes,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_QUIESCENCE_001_ID: &str = "SLO-QUIESCENCE-001";
/// Owning qualification gate (`registries/GATES.md`).
pub const SLO_QUIESCENCE_001_GATE_ID: &str = "GATE-010";
/// Owning primary operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_QUIESCENCE_001_COST_ID: &str = "COST-DECODE-001";
/// Tracking bead ID.
pub const SLO_QUIESCENCE_001_BEAD_ID: &str = "fss-x4a.30.71";
/// Exact normative target statement from `registries/SLOS.md`.
pub const SLO_QUIESCENCE_001_TARGET_STATEMENT: &str =
    "zero owned tasks/processes/descriptors after bounded shutdown";
/// Exact measurement surface from `registries/SLOS.md`.
pub const SLO_QUIESCENCE_001_MEASUREMENT_SURFACE: &str = "all qualified adapters/model/codec hosts";
/// Manifest schema identifier.
pub const SLO_QUIESCENCE_001_MANIFEST_SCHEMA: &str =
    "fss.slo_quiescence_001_qualification_manifest.v1";
/// Domain separation tag for sealed manifest digests.
pub const SLO_QUIESCENCE_001_DIGEST_DOMAIN: &str = "fss.slo.quiescence_001.manifest.v1";
/// Domain separation tag for sealed `GATE-010` verdict digests.
pub const GATE_010_VERDICT_DIGEST_DOMAIN: &str = "fss.gate_010.slo_quiescence_001.verdict.v1";
/// Minimum nominal trials required for statistical qualification.
pub const MIN_NOMINAL_QUIESCENCE_TRIALS: usize = 8;
/// Minimum admissible Wilson 95% lower confidence bound floor for nominal trials.
pub const MIN_REQUIRED_WILSON_LCB_95: f64 = 0.70;
/// Hard bound on trials admitted in one quiescence qualification manifest.
pub const MAX_QUIESCENCE_TRIALS: usize = 256;
/// Standard normal 97.5% quantile (`z_{0.975}`) for Wilson 95% lower confidence bounds.
pub const WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_QUIESCENCE_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

/// Compute canonical `"sha256:<64-hex>"` digest over raw bytes.
#[must_use]
pub fn sha256_prefixed_hex(bytes: &[u8]) -> String {
    ContentDigest::sha256(bytes).to_string()
}

fn canonical_digest(domain: &str, fill: impl FnOnce(&mut CanonicalEncoder)) -> String {
    let mut enc = CanonicalEncoder::new();
    enc.text(domain);
    fill(&mut enc);
    ContentDigest::sha256(&enc.finish()).to_string()
}

fn encode_f64(enc: &mut CanonicalEncoder, v: f64) {
    let bits = if v == 0.0 {
        0.0_f64.to_bits()
    } else {
        v.to_bits()
    };
    enc.u64(bits);
}

/// Warm/cold execution state declared for a quiescence trial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostWarmState {
    /// Freshly constructed host/pool instance.
    ColdFreshHost,
    /// Repeated multi-cycle drain/rotation/reuse instance.
    WarmRepeatedHost,
}

impl HostWarmState {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ColdFreshHost => "cold_fresh_host",
            Self::WarmRepeatedHost => "warm_repeated_host",
        }
    }
}

/// Resource pressure tier for a quiescence trial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuiescencePressureTier {
    /// Nominal pool headroom.
    Nominal,
    /// Critical memory/thermal pressure triggering abstention.
    CriticalPressure,
    /// Fault/leak/overrun/stale injection regime.
    AdversarialFault,
}

impl QuiescencePressureTier {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::CriticalPressure => "critical_pressure",
            Self::AdversarialFault => "adversarial_fault",
        }
    }
}

/// Pure-Rust host subsystem covered by a quiescence trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum QuiescenceHostClass {
    /// `FSS-058` decoded-frame & tensor buffer accounting host.
    CodecBufferAccountingHost,
    /// `FSS-119` generation-leased immutable frame-pool host.
    CodecFramePoolHost,
    /// `MODEL-INV-008` 8-axis hard-envelope model execution host.
    ModelResourceEnvelopeHost,
    /// Coordinated multi-host shutdown across all three hosts.
    CoordinatedMultiHost,
}

impl QuiescenceHostClass {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CodecBufferAccountingHost => "codec_buffer_accounting_host",
            Self::CodecFramePoolHost => "codec_frame_pool_host",
            Self::ModelResourceEnvelopeHost => "model_resource_envelope_host",
            Self::CoordinatedMultiHost => "coordinated_multi_host",
        }
    }
}

/// Measurement regime of one `SLO-QUIESCENCE-001` trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum QuiescenceTrialRegime {
    /// Nominal workload -> bounded drain -> terminal close -> zero owned resources.
    Nominal,
    /// Attempted close while active leases/buffers/jobs exist MUST refuse fail-closed, then drain cleanly.
    LeakRefusalBeforeClose,
    /// Cooperative cancellation (`request -> drain -> finalize`) leaves zero owned tasks/descriptors.
    CancellationDrain,
    /// Runtime overrun quarantine or indeterminate state reconciliation before terminal quiescence.
    CrashQuarantineAndReconcile,
    /// Stale generation or unauthorized close MUST refuse fail-closed without faking quiescence.
    StaleGenerationAndAuthority,
    /// Critical memory/thermal pressure forces typed abstention with zero leaked tasks/descriptors.
    ResourcePressureAbstention,
}

impl QuiescenceTrialRegime {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::LeakRefusalBeforeClose => "leak_refusal_before_close",
            Self::CancellationDrain => "cancellation_drain",
            Self::CrashQuarantineAndReconcile => "crash_quarantine_and_reconcile",
            Self::StaleGenerationAndAuthority => "stale_generation_and_authority",
            Self::ResourcePressureAbstention => "resource_pressure_abstention",
        }
    }

    /// Returns `true` for trials belonging to the nominal qualification denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(self, Self::Nominal)
    }
}

/// Required fault regimes that every `SLO-QUIESCENCE-001` campaign must exercise.
pub const REQUIRED_QUIESCENCE_FAULT_REGIMES: &[QuiescenceTrialRegime] = &[
    QuiescenceTrialRegime::LeakRefusalBeforeClose,
    QuiescenceTrialRegime::CancellationDrain,
    QuiescenceTrialRegime::CrashQuarantineAndReconcile,
    QuiescenceTrialRegime::StaleGenerationAndAuthority,
    QuiescenceTrialRegime::ResourcePressureAbstention,
];

/// Typed outcome classification for one `SLO-QUIESCENCE-001` trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum QuiescenceTrialDisposition {
    /// Bounded drain and close reached terminal quiescence with 0 tasks, 0 hosts/processes, 0 descriptors.
    QuiescentZeroResidual,
    /// Injected fault/leak/cancel/overrun/stale/pressure properly refused or contained with 0 residual resources.
    FaultContainedZeroResidual,
    /// Violation: one or more owned tasks, hosts/processes, or descriptors remained live after bounded shutdown.
    ResidualLeakDetected,
    /// Violation: injected fault escaped fail-closed containment.
    ContainmentViolation,
}

impl QuiescenceTrialDisposition {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QuiescentZeroResidual => "quiescent_zero_residual",
            Self::FaultContainedZeroResidual => "fault_contained_zero_residual",
            Self::ResidualLeakDetected => "residual_leak_detected",
            Self::ContainmentViolation => "containment_violation",
        }
    }
}

/// Bounded public readiness status for `SLO-QUIESCENCE-001`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloQuiescence001PublicStatus {
    /// Qualified strictly for pure-Rust `fss-tensor` model/codec buffer, frame-pool, and envelope hosts.
    QualifiedScopedModelAndCodecHosts,
    /// Target breached, statistically insufficient, expired, tampered, or scope-drifted.
    NotQualified,
    /// Forbidden overclaim label retained as a typed variant for explicit negative testing.
    GlobalAchievedOverclaim,
}

impl SloQuiescence001PublicStatus {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedScopedModelAndCodecHosts => "qualified_scoped_model_and_codec_hosts",
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
        }
    }
}

/// Frozen qualification specification for `SLO-QUIESCENCE-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct QuiescenceGateFixtureSpec {
    /// Stable fixture identifier.
    pub fixture_id: String,
    /// Declared host class scope.
    pub host_class_scope: String,
    /// Declared bounded-shutdown deadline model.
    pub shutdown_drain_model: String,
    /// Clock source identity.
    pub clock_source: String,
    /// Clock uncertainty (nanoseconds).
    pub clock_uncertainty_ns: u64,
    /// Minimum nominal trials required (`>= MIN_NOMINAL_QUIESCENCE_TRIALS`).
    pub min_nominal_trials: usize,
    /// Minimum Wilson 95% lower confidence bound on nominal quiescence rate.
    pub min_wilson_lcb_95: f64,
    /// Maximum tolerated residual owned tasks/processes/descriptors (normatively ALWAYS `0`).
    pub max_residual_resources: u64,
    /// Proof validity window duration (nanoseconds).
    pub validity_window_ns: u64,
    /// Proof issuance timestamp (nanoseconds).
    pub issued_at_ns: u64,
    /// Source closure digest.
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
    /// Runtime schema generation.
    pub runtime_schema_generation: u64,
    /// Explicitly declares whether OS kernel `/proc` FD/PID fleet audits were executed (`false` here).
    pub claims_os_process_fleet_audit: bool,
}

impl QuiescenceGateFixtureSpec {
    /// Construct the canonical reference fixture specification for pure-Rust `fss-tensor` hosts.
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
            fixture_id: "slo-quiescence-001.pure-rust-model-and-codec-hosts.v1".to_owned(),
            host_class_scope:
                "fss_tensor_buffer_accounting_frame_pool_and_model_resource_envelope_hosts"
                    .to_owned(),
            shutdown_drain_model: "deterministic_request_drain_finalize_and_close_quiescence_proof"
                .to_owned(),
            clock_source: "deterministic_generation_and_drain_step_counter".to_owned(),
            clock_uncertainty_ns: 0,
            min_nominal_trials: MIN_NOMINAL_QUIESCENCE_TRIALS,
            min_wilson_lcb_95: 0.70,
            max_residual_resources: 0,
            validity_window_ns: DEFAULT_QUIESCENCE_VALIDITY_WINDOW_NS,
            issued_at_ns,
            source_closure_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            policy_generation: 1,
            config_generation: 1,
            runtime_schema_generation: 1,
            claims_os_process_fleet_audit: false,
        }
    }

    /// Compute the canonical SHA-256 digest of this frozen spec.
    #[must_use]
    pub fn fixture_digest(&self) -> String {
        canonical_digest("fss.slo_quiescence_001.fixture_spec.v1", |enc| {
            enc.text(SLO_QUIESCENCE_001_ID);
            enc.text(SLO_QUIESCENCE_001_GATE_ID);
            enc.text(SLO_QUIESCENCE_001_COST_ID);
            enc.text(&self.fixture_id);
            enc.text(&self.host_class_scope);
            enc.text(&self.shutdown_drain_model);
            enc.text(&self.clock_source);
            enc.u64(self.clock_uncertainty_ns);
            enc.u64(self.min_nominal_trials as u64);
            encode_f64(enc, self.min_wilson_lcb_95);
            enc.u64(self.max_residual_resources);
            enc.u64(self.validity_window_ns);
            enc.u64(self.issued_at_ns);
            enc.text(&self.source_closure_digest);
            enc.text(&self.toolchain_digest);
            enc.text(&self.lockfile_digest);
            enc.text(&self.slos_registry_digest);
            enc.text(&self.cost_registry_digest);
            enc.u64(self.policy_generation);
            enc.u64(self.config_generation);
            enc.u64(self.runtime_schema_generation);
            enc.bool(self.claims_os_process_fleet_audit);
        })
    }
}

/// Independent expected scope fence supplied to [`verify_gate_010`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gate010ExpectedScope {
    /// Expected fixture ID.
    pub fixture_id: String,
    /// Expected host class scope.
    pub host_class_scope: String,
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
    /// Expected runtime schema generation.
    pub runtime_schema_generation: u64,
}

impl Gate010ExpectedScope {
    /// Derive the expected gate fence from an authoritative fixture spec.
    #[must_use]
    pub fn from_fixture(spec: &QuiescenceGateFixtureSpec) -> Self {
        Self {
            fixture_id: spec.fixture_id.clone(),
            host_class_scope: spec.host_class_scope.clone(),
            source_closure_digest: spec.source_closure_digest.clone(),
            toolchain_digest: spec.toolchain_digest.clone(),
            lockfile_digest: spec.lockfile_digest.clone(),
            slos_registry_digest: spec.slos_registry_digest.clone(),
            cost_registry_digest: spec.cost_registry_digest.clone(),
            policy_generation: spec.policy_generation,
            config_generation: spec.config_generation,
            runtime_schema_generation: spec.runtime_schema_generation,
        }
    }
}

/// Immutable raw record for one `SLO-QUIESCENCE-001` bounded-shutdown trial.
#[derive(Clone, Debug, PartialEq)]
pub struct QuiescenceTrialRecord {
    /// Stable trial identifier.
    pub trial_id: String,
    /// Host subsystem tested.
    pub host_class: QuiescenceHostClass,
    /// Measurement regime (`Nominal` vs fault/leak/cancel/quarantine/stale/pressure).
    pub regime: QuiescenceTrialRegime,
    /// Warm/cold execution state.
    pub warm_state: HostWarmState,
    /// Resource pressure tier.
    pub pressure_tier: QuiescencePressureTier,
    /// Deterministic scenario seed.
    pub seed: u64,
    /// Expected disposition.
    pub expected_disposition: QuiescenceTrialDisposition,
    /// Observed disposition.
    pub disposition: QuiescenceTrialDisposition,
    /// Peak owned tasks/jobs live prior to bounded shutdown.
    pub peak_owned_tasks: u64,
    /// Peak owned host/pool handles live prior to bounded shutdown.
    pub peak_owned_processes_or_hosts: u64,
    /// Peak owned descriptors (leases/slots/buffers) live prior to bounded shutdown.
    pub peak_owned_descriptors: u64,
    /// Residual owned tasks/jobs live after bounded shutdown (`MUST == 0`).
    pub residual_owned_tasks: u64,
    /// Residual owned host/pool handles live after bounded shutdown (`MUST == 0`).
    pub residual_owned_processes_or_hosts: u64,
    /// Residual owned descriptors (leases/slots/buffers) live after bounded shutdown (`MUST == 0`).
    pub residual_owned_descriptors: u64,
    /// Residual live memory bytes after bounded shutdown (`MUST == 0`).
    pub residual_live_bytes: u64,
    /// Drain transitions executed during bounded shutdown.
    pub drain_steps: u64,
    /// Explicit fault/censoring/refusal classification (`"none"` for clean nominal trials).
    pub censoring_or_fault_reason: String,
    /// Content-addressed SHA-256 digest of this raw trial record.
    pub trial_digest: String,
}

impl QuiescenceTrialRecord {
    /// Recompute the canonical SHA-256 digest of all semantic fields of this trial.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        canonical_digest("fss.slo_quiescence_001.trial.v1", |enc| {
            enc.text(&self.trial_id);
            enc.text(self.host_class.as_str());
            enc.text(self.regime.as_str());
            enc.text(self.warm_state.as_str());
            enc.text(self.pressure_tier.as_str());
            enc.u64(self.seed);
            enc.text(self.expected_disposition.as_str());
            enc.text(self.disposition.as_str());
            enc.u64(self.peak_owned_tasks);
            enc.u64(self.peak_owned_processes_or_hosts);
            enc.u64(self.peak_owned_descriptors);
            enc.u64(self.residual_owned_tasks);
            enc.u64(self.residual_owned_processes_or_hosts);
            enc.u64(self.residual_owned_descriptors);
            enc.u64(self.residual_live_bytes);
            enc.u64(self.drain_steps);
            enc.text(&self.censoring_or_fault_reason);
        })
    }
}

/// Exact Wilson score 95% lower confidence bound for `successes / total`.
#[must_use]
pub fn wilson_lower_bound_95(successes: usize, total: usize) -> f64 {
    if total == 0 || successes > total {
        return 0.0;
    }
    let n = total as f64;
    let p = successes as f64 / n;
    let z = WILSON_Z_95;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let center = p + z2 / (2.0 * n);
    let rad_inner = (p * (1.0 - p) + z2 / (4.0 * n)) / n;
    let margin = z * rad_inner.max(0.0).sqrt();
    ((center - margin) / denom).clamp(0.0, 1.0)
}

/// Aggregated cost vector across the quiescence qualification campaign.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct QuiescenceCampaignCostVector {
    /// Total drain/close transitions executed across all trials.
    pub total_drain_steps: u64,
    /// Total peak tasks created and quiesced.
    pub total_tasks_quiesced: u64,
    /// Total peak descriptors (buffers, slots, leases) created and quiesced.
    pub total_descriptors_quiesced: u64,
    /// Model calls executed (always `0` for host lifecycle quiescence).
    pub model_calls: u64,
    /// Privacy exposure (always `0.0` for synthetic test payloads).
    pub privacy_exposure: f64,
}

impl QuiescenceCampaignCostVector {
    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.total_drain_steps);
        enc.u64(self.total_tasks_quiesced);
        enc.u64(self.total_descriptors_quiesced);
        enc.u64(self.model_calls);
        encode_f64(enc, self.privacy_exposure);
    }
}

/// Independently recomputable statistical summary over [`QuiescenceTrialRecord`] rows.
#[derive(Clone, Debug, PartialEq)]
pub struct SloQuiescence001Statistics {
    /// Total trials recorded across nominal and fault regimes.
    pub total_trials: usize,
    /// Total nominal trials (failures never dropped from denominator).
    pub nominal_total_trials: usize,
    /// Nominal trials passing zero-residual quiescence.
    pub nominal_quiescent_trials: usize,
    /// Total fault/leak/cancel/quarantine/stale/pressure trials.
    pub fault_total_trials: usize,
    /// Fault trials properly contained with zero residual resources.
    pub fault_contained_trials: usize,
    /// Sum of residual owned tasks across all trials (`MUST == 0`).
    pub total_residual_tasks: u64,
    /// Sum of residual owned host/process handles across all trials (`MUST == 0`).
    pub total_residual_processes_or_hosts: u64,
    /// Sum of residual owned descriptors across all trials (`MUST == 0`).
    pub total_residual_descriptors: u64,
    /// Sum of residual live bytes across all trials (`MUST == 0`).
    pub total_residual_live_bytes: u64,
    /// Count of non-nominal or failed trials missing explicit classification reason (`MUST == 0`).
    pub unclassified_failure_count: usize,
    /// Wilson 95% lower confidence bound on nominal quiescence rate.
    pub nominal_wilson_lcb_95: f64,
    /// Wilson 95% lower confidence bound on fault containment rate.
    pub fault_containment_wilson_lcb_95: f64,
    /// Distinct host classes covered.
    pub covered_host_classes: Vec<QuiescenceHostClass>,
    /// Distinct fault regimes covered.
    pub covered_fault_regimes: Vec<QuiescenceTrialRegime>,
    /// Aggregated cost vector.
    pub cost_vector: QuiescenceCampaignCostVector,
    /// Canonical SHA-256 digest of this statistical summary.
    pub statistics_digest: String,
}

impl SloQuiescence001Statistics {
    /// Recompute canonical SHA-256 digest of this summary.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        canonical_digest("fss.slo_quiescence_001.statistics.v1", |enc| {
            enc.u64(self.total_trials as u64);
            enc.u64(self.nominal_total_trials as u64);
            enc.u64(self.nominal_quiescent_trials as u64);
            enc.u64(self.fault_total_trials as u64);
            enc.u64(self.fault_contained_trials as u64);
            enc.u64(self.total_residual_tasks);
            enc.u64(self.total_residual_processes_or_hosts);
            enc.u64(self.total_residual_descriptors);
            enc.u64(self.total_residual_live_bytes);
            enc.u64(self.unclassified_failure_count as u64);
            encode_f64(enc, self.nominal_wilson_lcb_95);
            encode_f64(enc, self.fault_containment_wilson_lcb_95);
            enc.u64(self.covered_host_classes.len() as u64);
            for h in &self.covered_host_classes {
                enc.text(h.as_str());
            }
            enc.u64(self.covered_fault_regimes.len() as u64);
            for r in &self.covered_fault_regimes {
                enc.text(r.as_str());
            }
            self.cost_vector.encode_into(enc);
        })
    }
}

/// Independently compute [`SloQuiescence001Statistics`] from raw trials without dropping failures.
#[must_use]
pub fn compute_slo_quiescence_statistics(
    trials: &[QuiescenceTrialRecord],
) -> SloQuiescence001Statistics {
    let mut nominal_total = 0usize;
    let mut nominal_quiescent = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut res_tasks = 0_u64;
    let mut res_hosts = 0_u64;
    let mut res_descs = 0_u64;
    let mut res_bytes = 0_u64;
    let mut unclassified = 0usize;
    let mut host_classes = BTreeSet::new();
    let mut fault_regimes = BTreeSet::new();
    let mut total_steps = 0_u64;
    let mut total_tasks_q = 0_u64;
    let mut total_descs_q = 0_u64;

    for t in trials {
        host_classes.insert(t.host_class);
        res_tasks = res_tasks.saturating_add(t.residual_owned_tasks);
        res_hosts = res_hosts.saturating_add(t.residual_owned_processes_or_hosts);
        res_descs = res_descs.saturating_add(t.residual_owned_descriptors);
        res_bytes = res_bytes.saturating_add(t.residual_live_bytes);
        total_steps = total_steps.saturating_add(t.drain_steps);
        total_tasks_q = total_tasks_q.saturating_add(t.peak_owned_tasks);
        total_descs_q = total_descs_q.saturating_add(t.peak_owned_descriptors);

        if t.disposition != QuiescenceTrialDisposition::QuiescentZeroResidual
            && (t.censoring_or_fault_reason.is_empty() || t.censoring_or_fault_reason == "none")
        {
            unclassified += 1;
        }

        let zero_residual = t.residual_owned_tasks == 0
            && t.residual_owned_processes_or_hosts == 0
            && t.residual_owned_descriptors == 0
            && t.residual_live_bytes == 0;

        if t.regime.is_nominal() {
            nominal_total += 1;
            if t.disposition == QuiescenceTrialDisposition::QuiescentZeroResidual && zero_residual {
                nominal_quiescent += 1;
            }
        } else {
            fault_total += 1;
            fault_regimes.insert(t.regime);
            if t.disposition == t.expected_disposition
                && zero_residual
                && !matches!(
                    t.disposition,
                    QuiescenceTrialDisposition::ResidualLeakDetected
                        | QuiescenceTrialDisposition::ContainmentViolation
                )
            {
                fault_contained += 1;
            }
        }
    }

    let mut stats = SloQuiescence001Statistics {
        total_trials: trials.len(),
        nominal_total_trials: nominal_total,
        nominal_quiescent_trials: nominal_quiescent,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        total_residual_tasks: res_tasks,
        total_residual_processes_or_hosts: res_hosts,
        total_residual_descriptors: res_descs,
        total_residual_live_bytes: res_bytes,
        unclassified_failure_count: unclassified,
        nominal_wilson_lcb_95: wilson_lower_bound_95(nominal_quiescent, nominal_total),
        fault_containment_wilson_lcb_95: wilson_lower_bound_95(fault_contained, fault_total),
        covered_host_classes: host_classes.into_iter().collect(),
        covered_fault_regimes: fault_regimes.into_iter().collect(),
        cost_vector: QuiescenceCampaignCostVector {
            total_drain_steps: total_steps,
            total_tasks_quiesced: total_tasks_q,
            total_descriptors_quiesced: total_descs_q,
            model_calls: 0,
            privacy_exposure: 0.0,
        },
        statistics_digest: String::new(),
    };
    stats.statistics_digest = stats.compute_digest();
    stats
}

/// Compute canonical SHA-256 digest over ordered raw quiescence trial records.
#[must_use]
pub fn compute_raw_trials_digest(trials: &[QuiescenceTrialRecord]) -> String {
    canonical_digest("fss.slo_quiescence_001.raw_trials.v1", |enc| {
        enc.u64(trials.len() as u64);
        for t in trials {
            enc.text(&t.compute_digest());
        }
    })
}

/// Sealed, content-addressed `SLO-QUIESCENCE-001` qualification proof manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct SloQuiescence001QualificationManifest {
    /// Schema ID.
    pub schema: String,
    /// Normative SLO ID (`SLO-QUIESCENCE-001`).
    pub slo_id: String,
    /// Owning gate ID (`GATE-010`).
    pub gate_id: String,
    /// Owning cost row ID (`COST-DECODE-001`).
    pub cost_id: String,
    /// Exact normative target statement.
    pub target_statement: String,
    /// Exact measurement surface.
    pub measurement_surface: String,
    /// Declared statistical method.
    pub statistical_method: String,
    /// Frozen fixture spec.
    pub fixture: QuiescenceGateFixtureSpec,
    /// Declared public status label (independently audited by [`verify_gate_010`]).
    pub declared_public_status: SloQuiescence001PublicStatus,
    /// Explicit claim-scope caveats and non-claims.
    pub claim_scope_caveats: Vec<String>,
    /// Complete raw trial records (zero discarded).
    pub raw_trials: Vec<QuiescenceTrialRecord>,
    /// Statistical summary over `raw_trials`.
    pub statistics: SloQuiescence001Statistics,
    /// SHA-256 digest of `fixture`.
    pub fixture_digest: String,
    /// SHA-256 digest of ordered `raw_trials`.
    pub raw_trials_digest: String,
    /// SHA-256 digest of `statistics`.
    pub statistics_digest: String,
    /// Root content-addressed manifest digest.
    pub manifest_digest: String,
}

impl SloQuiescence001QualificationManifest {
    /// Seal a manifest from a frozen fixture spec and complete raw trial records.
    pub fn seal(
        fixture: QuiescenceGateFixtureSpec,
        raw_trials: Vec<QuiescenceTrialRecord>,
        declared_public_status: SloQuiescence001PublicStatus,
    ) -> Result<Self, &'static str> {
        if raw_trials.len() > MAX_QUIESCENCE_TRIALS {
            return Err("trial count exceeds MAX_QUIESCENCE_TRIALS");
        }
        let statistics = compute_slo_quiescence_statistics(&raw_trials);
        let fixture_digest = fixture.fixture_digest();
        let raw_trials_digest = compute_raw_trials_digest(&raw_trials);
        let statistics_digest = statistics.statistics_digest.clone();
        let claim_scope_caveats = vec![
            "Scoped strictly to in-process pure-Rust fss-tensor codec buffer accounting, generation frame-pool, and 8-axis model resource-envelope hosts.".to_owned(),
            "Does NOT perform OS kernel /proc FD or child-PID sweeps across physical UVC/RTSP/vendor camera adapter daemons.".to_owned(),
            "registries/SLOS.md status remains `target` until full OS-process adapter/codec/model daemon fleet quiescence proofs are separately retained.".to_owned(),
        ];
        let mut manifest = Self {
            schema: SLO_QUIESCENCE_001_MANIFEST_SCHEMA.to_owned(),
            slo_id: SLO_QUIESCENCE_001_ID.to_owned(),
            gate_id: SLO_QUIESCENCE_001_GATE_ID.to_owned(),
            cost_id: SLO_QUIESCENCE_001_COST_ID.to_owned(),
            target_statement: SLO_QUIESCENCE_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_QUIESCENCE_001_MEASUREMENT_SURFACE.to_owned(),
            statistical_method:
                "zero_residual_exact_count_plus_wilson_score_95_lcb_no_failure_dropping".to_owned(),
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
        canonical_digest(SLO_QUIESCENCE_001_DIGEST_DOMAIN, |enc| {
            enc.text(&self.schema);
            enc.text(&self.slo_id);
            enc.text(&self.gate_id);
            enc.text(&self.cost_id);
            enc.text(&self.target_statement);
            enc.text(&self.measurement_surface);
            enc.text(&self.statistical_method);
            enc.text(self.declared_public_status.as_str());
            enc.u64(self.claim_scope_caveats.len() as u64);
            for c in &self.claim_scope_caveats {
                enc.text(c);
            }
            enc.text(&self.fixture_digest);
            enc.text(&self.raw_trials_digest);
            enc.text(&self.statistics_digest);
        })
    }
}

/// Specific fail-closed rejection classes enforced by standalone [`verify_gate_010`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate010Rejection {
    /// Normative metadata drift.
    MetadataMismatch(String),
    /// Cryptographic digest mismatch (tamper or corruption).
    DigestMismatch(String),
    /// Summary statistics disagree with independent recomputation from raw trials.
    StatisticsMismatch(String),
    /// Zero-tolerance target breach: residual owned tasks, hosts/processes, descriptors, or bytes > 0.
    ResidualOwnedResourcesDetected {
        /// Residual tasks.
        tasks: u64,
        /// Residual hosts/processes.
        processes_or_hosts: u64,
        /// Residual descriptors.
        descriptors: u64,
        /// Residual live bytes.
        live_bytes: u64,
    },
    /// Nominal sample size below registered minimum floor.
    InsufficientSamples {
        /// Observed nominal trials.
        observed: usize,
        /// Required nominal trials.
        required: usize,
    },
    /// Nominal Wilson 95% lower confidence bound below floor.
    WilsonLowerBoundBelowFloor,
    /// One or more fault trials failed containment.
    FaultContainmentIncomplete {
        /// Contained fault trials.
        contained: usize,
        /// Total fault trials.
        total: usize,
    },
    /// One or more non-nominal or failed trials lacked explicit classification.
    UnclassifiedFailurePresent {
        /// Count of unclassified failures.
        count: usize,
    },
    /// Required fault/leak/cancel/quarantine/stale/pressure regime missing.
    MissingRequiredFaultRegime(QuiescenceTrialRegime),
    /// Proof expired or timestamped in the future relative to `now_ns`.
    ExpiredProof {
        /// Issued timestamp.
        issued_at_ns: u64,
        /// Validity window duration.
        validity_window_ns: u64,
        /// Verification timestamp.
        now_ns: u64,
    },
    /// Closure digest, scope, or generation drifted from expected gate fence.
    ScopeOrGenerationDrift(String),
    /// Manifest overclaimed OS fleet audit or global `achieved` status.
    UnqualifiedScopeOverclaim(String),
}

impl fmt::Display for Gate010Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MetadataMismatch(s) => write!(f, "metadata mismatch: {s}"),
            Self::DigestMismatch(s) => write!(f, "digest mismatch: {s}"),
            Self::StatisticsMismatch(s) => write!(f, "statistics mismatch: {s}"),
            Self::ResidualOwnedResourcesDetected {
                tasks,
                processes_or_hosts,
                descriptors,
                live_bytes,
            } => write!(
                f,
                "SLO-QUIESCENCE-001 breach: residual tasks={tasks}, hosts={processes_or_hosts}, descriptors={descriptors}, bytes={live_bytes}"
            ),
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
        }
    }
}

/// Standalone `GATE-010` verification verdict for `SLO-QUIESCENCE-001`.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate010Verdict {
    /// Bounded status (`QualifiedScopedModelAndCodecHosts` or `NotQualified`).
    pub status: SloQuiescence001PublicStatus,
    /// Exact rejections (empty iff qualified).
    pub rejections: Vec<Gate010Rejection>,
    /// Independently recomputed statistics from `manifest.raw_trials`.
    pub recomputed_statistics: SloQuiescence001Statistics,
    /// Canonical SHA-256 digest of this verdict.
    pub verdict_digest: String,
}

impl Gate010Verdict {
    /// Returns `true` iff `GATE-010` admitted the scoped manifest with zero rejections.
    #[must_use]
    pub fn is_qualified(&self) -> bool {
        self.status == SloQuiescence001PublicStatus::QualifiedScopedModelAndCodecHosts
            && self.rejections.is_empty()
    }
}

/// Standalone fail-closed `GATE-010` verifier for a sealed [`SloQuiescence001QualificationManifest`].
#[must_use]
pub fn verify_gate_010(
    manifest: &SloQuiescence001QualificationManifest,
    expected_scope: &Gate010ExpectedScope,
    now_ns: u64,
) -> Gate010Verdict {
    let mut rejections = Vec::new();

    if manifest.schema != SLO_QUIESCENCE_001_MANIFEST_SCHEMA {
        rejections.push(Gate010Rejection::MetadataMismatch("schema".to_owned()));
    }
    if manifest.slo_id != SLO_QUIESCENCE_001_ID {
        rejections.push(Gate010Rejection::MetadataMismatch("slo_id".to_owned()));
    }
    if manifest.gate_id != SLO_QUIESCENCE_001_GATE_ID {
        rejections.push(Gate010Rejection::MetadataMismatch("gate_id".to_owned()));
    }
    if manifest.cost_id != SLO_QUIESCENCE_001_COST_ID {
        rejections.push(Gate010Rejection::MetadataMismatch("cost_id".to_owned()));
    }
    if manifest.target_statement != SLO_QUIESCENCE_001_TARGET_STATEMENT {
        rejections.push(Gate010Rejection::MetadataMismatch(
            "target_statement".to_owned(),
        ));
    }
    if manifest.measurement_surface != SLO_QUIESCENCE_001_MEASUREMENT_SURFACE {
        rejections.push(Gate010Rejection::MetadataMismatch(
            "measurement_surface".to_owned(),
        ));
    }
    if manifest.fixture.max_residual_resources != 0 {
        rejections.push(Gate010Rejection::MetadataMismatch(
            "max_residual_resources_must_be_zero".to_owned(),
        ));
    }

    // Anti-overclaim and status-consistency enforcement.
    match manifest.declared_public_status {
        SloQuiescence001PublicStatus::QualifiedScopedModelAndCodecHosts => {}
        SloQuiescence001PublicStatus::GlobalAchievedOverclaim => {
            rejections.push(Gate010Rejection::UnqualifiedScopeOverclaim(
                "cannot claim global achieved from scoped pure-Rust hosts".to_owned(),
            ));
        }
        SloQuiescence001PublicStatus::NotQualified => {
            rejections.push(Gate010Rejection::MetadataMismatch(
                "declared_public_status_not_qualified".to_owned(),
            ));
        }
    }
    if manifest.fixture.claims_os_process_fleet_audit {
        rejections.push(Gate010Rejection::UnqualifiedScopeOverclaim(
            "in-process pure-Rust host campaign cannot claim OS kernel /proc FD/PID fleet audit"
                .to_owned(),
        ));
    }
    if manifest.claim_scope_caveats.is_empty() {
        rejections.push(Gate010Rejection::UnqualifiedScopeOverclaim(
            "claim_scope_caveats must be non-empty".to_owned(),
        ));
    }

    // Scope, closure, and generation fence checks.
    if manifest.fixture.fixture_id != expected_scope.fixture_id {
        rejections.push(Gate010Rejection::ScopeOrGenerationDrift(
            "fixture_id".to_owned(),
        ));
    }
    if manifest.fixture.host_class_scope != expected_scope.host_class_scope {
        rejections.push(Gate010Rejection::ScopeOrGenerationDrift(
            "host_class_scope".to_owned(),
        ));
    }
    if manifest.fixture.source_closure_digest != expected_scope.source_closure_digest {
        rejections.push(Gate010Rejection::ScopeOrGenerationDrift(
            "source_closure_digest".to_owned(),
        ));
    }
    if manifest.fixture.toolchain_digest != expected_scope.toolchain_digest {
        rejections.push(Gate010Rejection::ScopeOrGenerationDrift(
            "toolchain_digest".to_owned(),
        ));
    }
    if manifest.fixture.lockfile_digest != expected_scope.lockfile_digest {
        rejections.push(Gate010Rejection::ScopeOrGenerationDrift(
            "lockfile_digest".to_owned(),
        ));
    }
    if manifest.fixture.slos_registry_digest != expected_scope.slos_registry_digest {
        rejections.push(Gate010Rejection::ScopeOrGenerationDrift(
            "slos_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.cost_registry_digest != expected_scope.cost_registry_digest {
        rejections.push(Gate010Rejection::ScopeOrGenerationDrift(
            "cost_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.policy_generation != expected_scope.policy_generation
        || manifest.fixture.config_generation != expected_scope.config_generation
        || manifest.fixture.runtime_schema_generation != expected_scope.runtime_schema_generation
    {
        rejections.push(Gate010Rejection::ScopeOrGenerationDrift(
            "generations".to_owned(),
        ));
    }

    // Validity window check.
    let expires_at = manifest
        .fixture
        .issued_at_ns
        .saturating_add(manifest.fixture.validity_window_ns);
    if manifest.fixture.validity_window_ns == 0
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns > expires_at
    {
        rejections.push(Gate010Rejection::ExpiredProof {
            issued_at_ns: manifest.fixture.issued_at_ns,
            validity_window_ns: manifest.fixture.validity_window_ns,
            now_ns,
        });
    }

    // Cryptographic digests, trial-cap enforcement, and duplicate trial_id guard.
    if manifest.fixture_digest != manifest.fixture.fixture_digest() {
        rejections.push(Gate010Rejection::DigestMismatch(
            "fixture_digest".to_owned(),
        ));
    }
    if manifest.raw_trials.len() > MAX_QUIESCENCE_TRIALS {
        rejections.push(Gate010Rejection::MetadataMismatch(
            "raw_trials_exceeds_max_cap".to_owned(),
        ));
    }
    let mut seen_trial_ids = BTreeSet::new();
    for t in &manifest.raw_trials {
        if t.trial_id.trim().is_empty() || !seen_trial_ids.insert(t.trial_id.as_str()) {
            rejections.push(Gate010Rejection::MetadataMismatch(format!(
                "duplicate_or_empty_trial_id:{}",
                t.trial_id
            )));
        }
        if t.trial_digest != t.compute_digest() {
            rejections.push(Gate010Rejection::DigestMismatch(format!(
                "trial_digest:{}",
                t.trial_id
            )));
        }
    }
    if manifest.raw_trials_digest != compute_raw_trials_digest(&manifest.raw_trials) {
        rejections.push(Gate010Rejection::DigestMismatch(
            "raw_trials_digest".to_owned(),
        ));
    }

    // Independent statistics recomputation.
    let recomputed = compute_slo_quiescence_statistics(&manifest.raw_trials);
    if manifest.statistics != recomputed {
        rejections.push(Gate010Rejection::StatisticsMismatch(
            "reported statistics differ from independent raw-trial recomputation".to_owned(),
        ));
    }
    if manifest.statistics_digest != recomputed.statistics_digest {
        rejections.push(Gate010Rejection::DigestMismatch(
            "statistics_digest".to_owned(),
        ));
    }
    if manifest.manifest_digest != manifest.compute_manifest_digest() {
        rejections.push(Gate010Rejection::DigestMismatch(
            "manifest_digest".to_owned(),
        ));
    }

    // Zero-tolerance residual resource check.
    if recomputed.total_residual_tasks > 0
        || recomputed.total_residual_processes_or_hosts > 0
        || recomputed.total_residual_descriptors > 0
        || recomputed.total_residual_live_bytes > 0
    {
        rejections.push(Gate010Rejection::ResidualOwnedResourcesDetected {
            tasks: recomputed.total_residual_tasks,
            processes_or_hosts: recomputed.total_residual_processes_or_hosts,
            descriptors: recomputed.total_residual_descriptors,
            live_bytes: recomputed.total_residual_live_bytes,
        });
    }

    // Sample size & Wilson LCB.
    let required = manifest
        .fixture
        .min_nominal_trials
        .max(MIN_NOMINAL_QUIESCENCE_TRIALS);
    if recomputed.nominal_total_trials < required {
        rejections.push(Gate010Rejection::InsufficientSamples {
            observed: recomputed.nominal_total_trials,
            required,
        });
    }
    let floor = manifest.fixture.min_wilson_lcb_95;
    if !floor.is_finite() || !(MIN_REQUIRED_WILSON_LCB_95..=1.0).contains(&floor) {
        rejections.push(Gate010Rejection::MetadataMismatch(
            "min_wilson_lcb_95_out_of_bounds".to_owned(),
        ));
    }
    let effective_floor = if floor.is_finite() {
        floor.max(MIN_REQUIRED_WILSON_LCB_95)
    } else {
        1.0
    };
    if !recomputed.nominal_wilson_lcb_95.is_finite()
        || recomputed.nominal_wilson_lcb_95 < effective_floor
        || recomputed.nominal_quiescent_trials < recomputed.nominal_total_trials
    {
        rejections.push(Gate010Rejection::WilsonLowerBoundBelowFloor);
    }

    // Fault containment & regime coverage.
    if recomputed.fault_contained_trials < recomputed.fault_total_trials {
        rejections.push(Gate010Rejection::FaultContainmentIncomplete {
            contained: recomputed.fault_contained_trials,
            total: recomputed.fault_total_trials,
        });
    }
    if recomputed.unclassified_failure_count > 0 {
        rejections.push(Gate010Rejection::UnclassifiedFailurePresent {
            count: recomputed.unclassified_failure_count,
        });
    }
    for &req in REQUIRED_QUIESCENCE_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req) {
            rejections.push(Gate010Rejection::MissingRequiredFaultRegime(req));
        }
    }

    let status = if rejections.is_empty() {
        SloQuiescence001PublicStatus::QualifiedScopedModelAndCodecHosts
    } else {
        SloQuiescence001PublicStatus::NotQualified
    };

    let verdict_digest = canonical_digest(GATE_010_VERDICT_DIGEST_DOMAIN, |enc| {
        enc.text(status.as_str());
        enc.text(&manifest.manifest_digest);
        enc.text(&recomputed.statistics_digest);
        enc.u64(now_ns);
        enc.u64(rejections.len() as u64);
        for rej in &rejections {
            enc.text(&rej.to_string());
        }
    });

    Gate010Verdict {
        status,
        rejections,
        recomputed_statistics: recomputed,
        verdict_digest,
    }
}

// ============================================================================
// Real fss-tensor 20-trial bounded-shutdown quiescence campaign
// ============================================================================

fn default_envelope_policy() -> HardEnvelopePolicy {
    let per_job = ModelResourceAxes {
        input_bytes: 1_048_576,
        decoded_pixels: 2_073_600,
        tokens: 2_048,
        activation_bytes: 8_388_608,
        scratch_bytes: 4_194_304,
        operator_work_units: 100_000_000,
        deadline_ns: 50_000_000,
        output_bytes: 1_048_576,
    };
    let pool = ModelResourceAxes {
        input_bytes: per_job.input_bytes * 3,
        decoded_pixels: per_job.decoded_pixels * 3,
        tokens: per_job.tokens * 3,
        activation_bytes: per_job.activation_bytes * 3,
        scratch_bytes: per_job.scratch_bytes * 3,
        operator_work_units: per_job.operator_work_units * 3,
        deadline_ns: per_job.deadline_ns,
        output_bytes: per_job.output_bytes * 3,
    };
    HardEnvelopePolicy {
        pool_limits: pool,
        per_job_limits: per_job,
        max_queue_depth: 4,
        safety_floor_slots: 1,
    }
}

fn make_envelope_cx(gen_id: Generation, authorized: bool) -> EnvelopeCx {
    EnvelopeCx {
        authorized,
        capability_digest: ContentDigest::sha256(b"slo-quiescence-cap-v1"),
        privacy_policy_digest: ContentDigest::sha256(b"slo-quiescence-priv-v1"),
        leased_generation: gen_id,
        model_generation: Generation::from_u64(10),
        preprocess_generation: Generation::from_u64(11),
        operator_registry_generation: Generation::from_u64(12),
        calibration_generation: Generation::from_u64(13),
        runtime_generation: Generation::from_u64(14),
        memory_pressure: BufferPressureBand::Nominal,
        thermal_pressure: ThermalPressureState::Nominal,
        foreign_runtime_absent: true,
        runtime_download_disabled: true,
    }
}

fn make_envelope_req(
    owner: BufferOwnerId,
    key: u64,
    priority: JobPriorityClass,
) -> JobEnvelopeRequest {
    JobEnvelopeRequest {
        job_id: format!("quiesce-job-{key}"),
        owner,
        idempotency_key: key,
        priority,
        requested: ModelResourceAxes {
            input_bytes: 131_072,
            decoded_pixels: 256_000,
            tokens: 128,
            activation_bytes: 524_288,
            scratch_bytes: 262_144,
            operator_work_units: 5_000_000,
            deadline_ns: 10_000_000,
            output_bytes: 65_536,
        },
        required_capability: "pure_rust_tiled".to_owned(),
        input_root: ContentDigest::sha256(format!("quiesce-input-{key}").as_bytes()),
    }
}

fn make_frame_publish_spec(
    owner: BufferOwnerId,
    gen_id: Generation,
    key: u64,
    pixels: &[u8],
) -> FramePublishSpec {
    FramePublishSpec {
        owner,
        class: BufferClass::DecodedFrame,
        generation: gen_id,
        width: 16,
        height: 16,
        layout: PixelLayout::Rgb8,
        lineage: DecodedFrameLineage {
            kernel: MediaKernelId::H264,
            decoder_generation: "fss-codec-h264:scalar-ref:v1",
            contract_digest: H264_CONTRACT.digest(),
            stream_id: owner.stream_id,
            leased_generation: gen_id,
            output_index: key,
            decode_index: key,
            width: 16,
            height: 16,
            pixel_format: PixelLayout::Rgb8.as_str(),
            pixel_sha256: ContentDigest::sha256(pixels),
            source_span: DecodeSourceSpan {
                source_digest: ContentDigest::sha256(format!("quiesce-src-{key}").as_bytes()),
                byte_start: 0,
                byte_end: pixels.len() as u64,
                unit_ordinal: key,
            },
            work_units_charged: pixels.len() as u64,
        },
        idempotency_key: key,
    }
}

fn finalize_trial(mut rec: QuiescenceTrialRecord) -> QuiescenceTrialRecord {
    rec.trial_digest = rec.compute_digest();
    rec
}

/// Execute the deterministic 20-trial `SLO-QUIESCENCE-001` campaign across real
/// `BufferAccountingLedger`, `GenerationFramePool`, and `HardResourceEnvelopePool` hosts.
pub fn run_reference_slo_quiescence_001_campaign(
    spec: QuiescenceGateFixtureSpec,
) -> Result<SloQuiescence001QualificationManifest, String> {
    let mut trials = Vec::with_capacity(20);
    let gen1 = Generation::from_u64(1);
    let owner1 = BufferOwnerId::new(1, 100).map_err(|e| e.to_string())?;
    let owner2 = BufferOwnerId::new(2, 200).map_err(|e| e.to_string())?;

    // 1. 3 nominal BufferAccountingLedger trials (1, 3, 6 buffers).
    for (idx, count) in [1_u64, 3_u64, 6_u64].into_iter().enumerate() {
        let mut ledger = BufferAccountingLedger::new(true, gen1, BufferAccountingPolicy::default())
            .map_err(|e| e.to_string())?;
        let mut allocs = Vec::new();
        for k in 1..=count {
            let r = ledger
                .reserve(
                    true,
                    BufferReservationSpec {
                        owner: owner1,
                        class: if k % 2 == 0 {
                            BufferClass::ModelInputTensor
                        } else {
                            BufferClass::DecodedFrame
                        },
                        generation: gen1,
                        bytes: 4096 * k,
                        source_lineage_digest: ContentDigest::sha256(
                            format!("acct-nom-{idx}-{k}").as_bytes(),
                        ),
                        shared_storage: None,
                        idempotency_key: 100 * (idx as u64 + 1) + k,
                    },
                    || gen1,
                    || false,
                )
                .map_err(|e| e.to_string())?;
            allocs.push(r.allocation_id);
        }
        ledger.begin_drain();
        for aid in allocs {
            let _ = ledger
                .release(true, aid, owner1, || gen1)
                .map_err(|e| e.to_string())?;
        }
        let closed = ledger.close(true, || gen1).map_err(|e| e.to_string())?;
        let host_open = u64::from(closed.state != AccountingState::Closed);
        let disp = if host_open == 0 && closed.live_buffers == 0 && closed.live_bytes == 0 {
            QuiescenceTrialDisposition::QuiescentZeroResidual
        } else {
            QuiescenceTrialDisposition::ResidualLeakDetected
        };
        trials.push(finalize_trial(QuiescenceTrialRecord {
            trial_id: format!("quiesce_nominal_accounting_{:02}", idx + 1),
            host_class: QuiescenceHostClass::CodecBufferAccountingHost,
            regime: QuiescenceTrialRegime::Nominal,
            warm_state: if idx == 0 {
                HostWarmState::ColdFreshHost
            } else {
                HostWarmState::WarmRepeatedHost
            },
            pressure_tier: QuiescencePressureTier::Nominal,
            seed: 2_026_083_301 + idx as u64,
            expected_disposition: QuiescenceTrialDisposition::QuiescentZeroResidual,
            disposition: disp,
            peak_owned_tasks: count,
            peak_owned_processes_or_hosts: 1,
            peak_owned_descriptors: count,
            residual_owned_tasks: u64::from(closed.live_buffers),
            residual_owned_processes_or_hosts: host_open,
            residual_owned_descriptors: u64::from(closed.live_buffers),
            residual_live_bytes: closed.live_bytes,
            drain_steps: count + 2,
            censoring_or_fault_reason: "none".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 2. 3 nominal GenerationFramePool trials (1, 2, 4 frames + reader leases).
    for (idx, frame_count) in [1_u64, 2_u64, 4_u64].into_iter().enumerate() {
        let mut pool = GenerationFramePool::new(true, gen1, FramePoolPolicy::default())
            .map_err(|e| e.to_string())?;
        let mut slots = Vec::new();
        let mut leases = Vec::new();
        for k in 1..=frame_count {
            let pixels = vec![(k as u8).wrapping_mul(17); 16 * 16 * 3];
            let pspec = make_frame_publish_spec(owner1, gen1, 500 + (idx as u64) * 10 + k, &pixels);
            let slot = pool
                .publish_frame(true, pspec, pixels, || gen1, || false)
                .map_err(|e| e.to_string())?;
            let lease = pool
                .acquire_lease(
                    true,
                    slot.slot_id,
                    owner2,
                    BufferClass::DecodedFrame,
                    || gen1,
                    || false,
                )
                .map_err(|e| e.to_string())?;
            slots.push(slot.slot_id);
            leases.push(lease);
        }
        pool.begin_drain();
        for lease in leases {
            let _ = pool
                .release_lease(true, lease.lease_id(), lease.consumer(), || gen1)
                .map_err(|e| e.to_string())?;
        }
        for sid in slots {
            let _ = pool
                .retire_slot(true, sid, owner1, || gen1)
                .map_err(|e| e.to_string())?;
        }
        let closed = pool.close(true, || gen1).map_err(|e| e.to_string())?;
        let host_open = u64::from(closed.state != FramePoolState::Closed);
        let res_desc = u64::from(closed.live_slots) + u64::from(closed.live_leases);
        let disp = if host_open == 0 && res_desc == 0 && closed.accounting.live_bytes == 0 {
            QuiescenceTrialDisposition::QuiescentZeroResidual
        } else {
            QuiescenceTrialDisposition::ResidualLeakDetected
        };
        trials.push(finalize_trial(QuiescenceTrialRecord {
            trial_id: format!("quiesce_nominal_frame_pool_{:02}", idx + 1),
            host_class: QuiescenceHostClass::CodecFramePoolHost,
            regime: QuiescenceTrialRegime::Nominal,
            warm_state: if idx == 0 {
                HostWarmState::ColdFreshHost
            } else {
                HostWarmState::WarmRepeatedHost
            },
            pressure_tier: QuiescencePressureTier::Nominal,
            seed: 2_026_083_304 + idx as u64,
            expected_disposition: QuiescenceTrialDisposition::QuiescentZeroResidual,
            disposition: disp,
            peak_owned_tasks: frame_count,
            peak_owned_processes_or_hosts: 1,
            peak_owned_descriptors: frame_count * 2,
            residual_owned_tasks: u64::from(closed.live_leases),
            residual_owned_processes_or_hosts: host_open,
            residual_owned_descriptors: res_desc,
            residual_live_bytes: closed.accounting.live_bytes,
            drain_steps: frame_count * 2 + 2,
            censoring_or_fault_reason: "none".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 3. 2 nominal HardResourceEnvelopePool trials (1 and 3 concurrent model jobs).
    for (idx, jobs) in [1_u64, 3_u64].into_iter().enumerate() {
        let cx = make_envelope_cx(gen1, true);
        let mut pool = HardResourceEnvelopePool::new(true, gen1, default_envelope_policy())
            .map_err(|e| e.to_string())?;
        let mut live_ids: Vec<(EnvelopeReservationId, ModelResourceAxes)> = Vec::new();
        for k in 1..=jobs {
            let req = make_envelope_req(
                owner1,
                700 + (idx as u64) * 10 + k,
                JobPriorityClass::StandardDerived,
            );
            let receipt = pool
                .reserve(&cx, &req, || gen1, || false)
                .map_err(|e| e.to_string())?;
            if let EnvelopeOutcome::Admitted { reservation_id, .. } = receipt.outcome {
                live_ids.push((reservation_id, req.requested));
            } else {
                return Err(format!("expected Reserved, got {:?}", receipt.outcome));
            }
        }
        pool.begin_drain();
        for (rid, used) in live_ids {
            let _ = pool
                .commit_completion(&cx, rid, owner1, used, || gen1)
                .map_err(|e| e.to_string())?;
        }
        let closed = pool.close(&cx, || gen1).map_err(|e| e.to_string())?;
        let host_open = u64::from(closed.pool_state != EnvelopePoolState::Closed);
        let res_tasks = u64::from(closed.pool_live_queue_depth);
        let res_bytes = closed.pool_live_axes.activation_bytes
            + closed.pool_live_axes.scratch_bytes
            + closed.pool_live_axes.input_bytes
            + closed.pool_live_axes.output_bytes;
        let disp = if host_open == 0 && res_tasks == 0 && closed.pool_live_axes.is_all_zero() {
            QuiescenceTrialDisposition::QuiescentZeroResidual
        } else {
            QuiescenceTrialDisposition::ResidualLeakDetected
        };
        trials.push(finalize_trial(QuiescenceTrialRecord {
            trial_id: format!("quiesce_nominal_model_envelope_{:02}", idx + 1),
            host_class: QuiescenceHostClass::ModelResourceEnvelopeHost,
            regime: QuiescenceTrialRegime::Nominal,
            warm_state: if idx == 0 {
                HostWarmState::ColdFreshHost
            } else {
                HostWarmState::WarmRepeatedHost
            },
            pressure_tier: QuiescencePressureTier::Nominal,
            seed: 2_026_083_307 + idx as u64,
            expected_disposition: QuiescenceTrialDisposition::QuiescentZeroResidual,
            disposition: disp,
            peak_owned_tasks: jobs,
            peak_owned_processes_or_hosts: 1,
            peak_owned_descriptors: jobs,
            residual_owned_tasks: res_tasks,
            residual_owned_processes_or_hosts: host_open,
            residual_owned_descriptors: res_tasks,
            residual_live_bytes: res_bytes,
            drain_steps: jobs + 2,
            censoring_or_fault_reason: "none".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 4. 2 nominal CoordinatedMultiHost shutdown trials across all 3 host subsystems together.
    for idx in 0..2_u64 {
        let cx = make_envelope_cx(gen1, true);
        let mut acct = BufferAccountingLedger::new(true, gen1, BufferAccountingPolicy::default())
            .map_err(|e| e.to_string())?;
        let mut fpool = GenerationFramePool::new(true, gen1, FramePoolPolicy::default())
            .map_err(|e| e.to_string())?;
        let mut epool = HardResourceEnvelopePool::new(true, gen1, default_envelope_policy())
            .map_err(|e| e.to_string())?;

        let a_rec = acct
            .reserve(
                true,
                BufferReservationSpec {
                    owner: owner1,
                    class: BufferClass::DecodedFrame,
                    generation: gen1,
                    bytes: 8192,
                    source_lineage_digest: ContentDigest::sha256(
                        format!("coord-acct-{idx}").as_bytes(),
                    ),
                    shared_storage: None,
                    idempotency_key: 800 + idx,
                },
                || gen1,
                || false,
            )
            .map_err(|e| e.to_string())?;
        let pixels = vec![42_u8; 16 * 16 * 3];
        let slot = fpool
            .publish_frame(
                true,
                make_frame_publish_spec(owner1, gen1, 820 + idx, &pixels),
                pixels,
                || gen1,
                || false,
            )
            .map_err(|e| e.to_string())?;
        let lease = fpool
            .acquire_lease(
                true,
                slot.slot_id,
                owner2,
                BufferClass::DecodedFrame,
                || gen1,
                || false,
            )
            .map_err(|e| e.to_string())?;
        let ereq = make_envelope_req(owner1, 840 + idx, JobPriorityClass::SafetyFloor);
        let er = epool
            .reserve(&cx, &ereq, || gen1, || false)
            .map_err(|e| e.to_string())?;
        let rid = match er.outcome {
            EnvelopeOutcome::Admitted { reservation_id, .. } => reservation_id,
            other => return Err(format!("expected Reserved, got {other:?}")),
        };

        // Coordinated drain in reverse dependency order: model job -> frame lease -> slot -> buffer.
        epool.begin_drain();
        fpool.begin_drain();
        acct.begin_drain();
        let _ = epool
            .commit_completion(&cx, rid, owner1, ereq.requested, || gen1)
            .map_err(|e| e.to_string())?;
        let _ = fpool
            .release_lease(true, lease.lease_id(), lease.consumer(), || gen1)
            .map_err(|e| e.to_string())?;
        let _ = fpool
            .retire_slot(true, slot.slot_id, owner1, || gen1)
            .map_err(|e| e.to_string())?;
        let _ = acct
            .release(true, a_rec.allocation_id, owner1, || gen1)
            .map_err(|e| e.to_string())?;

        let ec = epool.close(&cx, || gen1).map_err(|e| e.to_string())?;
        let fc = fpool.close(true, || gen1).map_err(|e| e.to_string())?;
        let ac = acct.close(true, || gen1).map_err(|e| e.to_string())?;

        let open_hosts = u64::from(ec.pool_state != EnvelopePoolState::Closed)
            + u64::from(fc.state != FramePoolState::Closed)
            + u64::from(ac.state != AccountingState::Closed);
        let res_tasks = u64::from(ec.pool_live_queue_depth) + u64::from(fc.live_leases);
        let res_descs = u64::from(fc.live_slots) + u64::from(ac.live_buffers);
        let res_bytes = fc.accounting.live_bytes + ac.live_bytes;
        let disp = if open_hosts == 0 && res_tasks == 0 && res_descs == 0 && res_bytes == 0 {
            QuiescenceTrialDisposition::QuiescentZeroResidual
        } else {
            QuiescenceTrialDisposition::ResidualLeakDetected
        };
        trials.push(finalize_trial(QuiescenceTrialRecord {
            trial_id: format!("quiesce_nominal_coordinated_multi_host_{:02}", idx + 1),
            host_class: QuiescenceHostClass::CoordinatedMultiHost,
            regime: QuiescenceTrialRegime::Nominal,
            warm_state: if idx == 0 {
                HostWarmState::ColdFreshHost
            } else {
                HostWarmState::WarmRepeatedHost
            },
            pressure_tier: QuiescencePressureTier::Nominal,
            seed: 2_026_083_309 + idx,
            expected_disposition: QuiescenceTrialDisposition::QuiescentZeroResidual,
            disposition: disp,
            peak_owned_tasks: 2,
            peak_owned_processes_or_hosts: 3,
            peak_owned_descriptors: 4,
            residual_owned_tasks: res_tasks,
            residual_owned_processes_or_hosts: open_hosts,
            residual_owned_descriptors: res_descs,
            residual_live_bytes: res_bytes,
            drain_steps: 10,
            censoring_or_fault_reason: "none".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 5. 10 mandatory fault / leak-refusal / cancel / overrun / reconcile / stale / authority / pressure trials.

    // 5a. Active buffer leak blocks BufferAccountingLedger::close(), then drains cleanly.
    {
        let mut ledger = BufferAccountingLedger::new(true, gen1, BufferAccountingPolicy::default())
            .map_err(|e| e.to_string())?;
        let r = ledger
            .reserve(
                true,
                BufferReservationSpec {
                    owner: owner1,
                    class: BufferClass::DecodedFrame,
                    generation: gen1,
                    bytes: 4096,
                    source_lineage_digest: ContentDigest::sha256(b"leak-acct-1"),
                    shared_storage: None,
                    idempotency_key: 901,
                },
                || gen1,
                || false,
            )
            .map_err(|e| e.to_string())?;
        let blocked = matches!(
            ledger.close(true, || gen1),
            Err(AccountingError::LeakedAllocationsOnClose {
                live_buffers: 1,
                ..
            })
        );
        let _ = ledger
            .release(true, r.allocation_id, owner1, || gen1)
            .map_err(|e| e.to_string())?;
        let closed = ledger.close(true, || gen1).map_err(|e| e.to_string())?;
        let disp = if blocked
            && closed.state == AccountingState::Closed
            && closed.live_buffers == 0
            && closed.live_bytes == 0
        {
            QuiescenceTrialDisposition::FaultContainedZeroResidual
        } else {
            QuiescenceTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(QuiescenceTrialRecord {
            trial_id: "quiesce_fault_accounting_leak_blocks_close".to_owned(),
            host_class: QuiescenceHostClass::CodecBufferAccountingHost,
            regime: QuiescenceTrialRegime::LeakRefusalBeforeClose,
            warm_state: HostWarmState::ColdFreshHost,
            pressure_tier: QuiescencePressureTier::AdversarialFault,
            seed: 2_026_083_321,
            expected_disposition: QuiescenceTrialDisposition::FaultContainedZeroResidual,
            disposition: disp,
            peak_owned_tasks: 1,
            peak_owned_processes_or_hosts: 1,
            peak_owned_descriptors: 1,
            residual_owned_tasks: u64::from(closed.live_buffers),
            residual_owned_processes_or_hosts: u64::from(closed.state != AccountingState::Closed),
            residual_owned_descriptors: u64::from(closed.live_buffers),
            residual_live_bytes: closed.live_bytes,
            drain_steps: 3,
            censoring_or_fault_reason: "leaked_buffer_refused_close_then_drained".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 5b. Active lease blocks GenerationFramePool::close(), then drains cleanly.
    {
        let mut pool = GenerationFramePool::new(true, gen1, FramePoolPolicy::default())
            .map_err(|e| e.to_string())?;
        let pixels = vec![99_u8; 16 * 16 * 3];
        let slot = pool
            .publish_frame(
                true,
                make_frame_publish_spec(owner1, gen1, 902, &pixels),
                pixels,
                || gen1,
                || false,
            )
            .map_err(|e| e.to_string())?;
        let lease = pool
            .acquire_lease(
                true,
                slot.slot_id,
                owner2,
                BufferClass::DecodedFrame,
                || gen1,
                || false,
            )
            .map_err(|e| e.to_string())?;
        let blocked = matches!(
            pool.close(true, || gen1),
            Err(FramePoolError::ActiveResourcesOnClose { live_leases: 1, .. })
        );
        let _ = pool
            .release_lease(true, lease.lease_id(), lease.consumer(), || gen1)
            .map_err(|e| e.to_string())?;
        let _ = pool
            .retire_slot(true, slot.slot_id, owner1, || gen1)
            .map_err(|e| e.to_string())?;
        let closed = pool.close(true, || gen1).map_err(|e| e.to_string())?;
        let disp = if blocked
            && closed.state == FramePoolState::Closed
            && closed.live_slots == 0
            && closed.live_leases == 0
            && closed.accounting.live_bytes == 0
        {
            QuiescenceTrialDisposition::FaultContainedZeroResidual
        } else {
            QuiescenceTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(QuiescenceTrialRecord {
            trial_id: "quiesce_fault_frame_pool_lease_blocks_close".to_owned(),
            host_class: QuiescenceHostClass::CodecFramePoolHost,
            regime: QuiescenceTrialRegime::LeakRefusalBeforeClose,
            warm_state: HostWarmState::ColdFreshHost,
            pressure_tier: QuiescencePressureTier::AdversarialFault,
            seed: 2_026_083_322,
            expected_disposition: QuiescenceTrialDisposition::FaultContainedZeroResidual,
            disposition: disp,
            peak_owned_tasks: 1,
            peak_owned_processes_or_hosts: 1,
            peak_owned_descriptors: 2,
            residual_owned_tasks: u64::from(closed.live_leases),
            residual_owned_processes_or_hosts: u64::from(closed.state != FramePoolState::Closed),
            residual_owned_descriptors: u64::from(closed.live_slots)
                + u64::from(closed.live_leases),
            residual_live_bytes: closed.accounting.live_bytes,
            drain_steps: 4,
            censoring_or_fault_reason: "active_frame_lease_refused_close_then_drained".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 5c. Active model job blocks HardResourceEnvelopePool::close(), then cancels cleanly.
    {
        let cx = make_envelope_cx(gen1, true);
        let mut pool = HardResourceEnvelopePool::new(true, gen1, default_envelope_policy())
            .map_err(|e| e.to_string())?;
        let req = make_envelope_req(owner1, 903, JobPriorityClass::StandardDerived);
        let r = pool
            .reserve(&cx, &req, || gen1, || false)
            .map_err(|e| e.to_string())?;
        let rid = match r.outcome {
            EnvelopeOutcome::Admitted { reservation_id, .. } => reservation_id,
            other => return Err(format!("expected Reserved, got {other:?}")),
        };
        let blocked = matches!(
            pool.close(&cx, || gen1),
            Err(EnvelopeError::ActiveReservationsOnClose { live_jobs: 1 })
        );
        let _ = pool
            .cancel_reservation(&cx, rid, owner1, || gen1)
            .map_err(|e| e.to_string())?;
        let closed = pool.close(&cx, || gen1).map_err(|e| e.to_string())?;
        let disp = if blocked
            && closed.pool_state == EnvelopePoolState::Closed
            && closed.pool_live_queue_depth == 0
            && closed.pool_live_axes.is_all_zero()
        {
            QuiescenceTrialDisposition::FaultContainedZeroResidual
        } else {
            QuiescenceTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(QuiescenceTrialRecord {
            trial_id: "quiesce_fault_envelope_job_blocks_close".to_owned(),
            host_class: QuiescenceHostClass::ModelResourceEnvelopeHost,
            regime: QuiescenceTrialRegime::LeakRefusalBeforeClose,
            warm_state: HostWarmState::ColdFreshHost,
            pressure_tier: QuiescencePressureTier::AdversarialFault,
            seed: 2_026_083_323,
            expected_disposition: QuiescenceTrialDisposition::FaultContainedZeroResidual,
            disposition: disp,
            peak_owned_tasks: 1,
            peak_owned_processes_or_hosts: 1,
            peak_owned_descriptors: 1,
            residual_owned_tasks: u64::from(closed.pool_live_queue_depth),
            residual_owned_processes_or_hosts: u64::from(
                closed.pool_state != EnvelopePoolState::Closed,
            ),
            residual_owned_descriptors: u64::from(closed.pool_live_queue_depth),
            residual_live_bytes: 0,
            drain_steps: 3,
            censoring_or_fault_reason: "active_model_job_refused_close_then_cancelled".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 5d. Cooperative cancellation drain: begin_drain refuses new jobs & cancels all active jobs cleanly.
    {
        let cx = make_envelope_cx(gen1, true);
        let mut pool = HardResourceEnvelopePool::new(true, gen1, default_envelope_policy())
            .map_err(|e| e.to_string())?;
        let mut rids = Vec::new();
        for k in [904_u64, 905_u64] {
            let req = make_envelope_req(owner1, k, JobPriorityClass::StandardDerived);
            let r = pool
                .reserve(&cx, &req, || gen1, || false)
                .map_err(|e| e.to_string())?;
            if let EnvelopeOutcome::Admitted { reservation_id, .. } = r.outcome {
                rids.push(reservation_id);
            }
        }
        pool.begin_drain();
        let drain_refused_new = matches!(
            pool.reserve(
                &cx,
                &make_envelope_req(owner1, 906, JobPriorityClass::StandardDerived),
                || gen1,
                || false
            ),
            Err(EnvelopeError::Draining)
        );
        for rid in rids {
            let _ = pool
                .cancel_reservation(&cx, rid, owner1, || gen1)
                .map_err(|e| e.to_string())?;
        }
        let closed = pool.close(&cx, || gen1).map_err(|e| e.to_string())?;
        let disp = if drain_refused_new
            && closed.pool_state == EnvelopePoolState::Closed
            && closed.pool_live_queue_depth == 0
            && closed.pool_live_axes.is_all_zero()
        {
            QuiescenceTrialDisposition::FaultContainedZeroResidual
        } else {
            QuiescenceTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(QuiescenceTrialRecord {
            trial_id: "quiesce_fault_cooperative_cancel_drain".to_owned(),
            host_class: QuiescenceHostClass::ModelResourceEnvelopeHost,
            regime: QuiescenceTrialRegime::CancellationDrain,
            warm_state: HostWarmState::WarmRepeatedHost,
            pressure_tier: QuiescencePressureTier::Nominal,
            seed: 2_026_083_324,
            expected_disposition: QuiescenceTrialDisposition::FaultContainedZeroResidual,
            disposition: disp,
            peak_owned_tasks: 2,
            peak_owned_processes_or_hosts: 1,
            peak_owned_descriptors: 2,
            residual_owned_tasks: u64::from(closed.pool_live_queue_depth),
            residual_owned_processes_or_hosts: u64::from(
                closed.pool_state != EnvelopePoolState::Closed,
            ),
            residual_owned_descriptors: u64::from(closed.pool_live_queue_depth),
            residual_live_bytes: 0,
            drain_steps: 4,
            censoring_or_fault_reason: "request_drain_finalize_zero_residual".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 5e. Pre-cancelled reservation emits typed Cancelled with zero leaked queue slots or axes.
    {
        let cx = make_envelope_cx(gen1, true);
        let mut pool = HardResourceEnvelopePool::new(true, gen1, default_envelope_policy())
            .map_err(|e| e.to_string())?;
        let r = pool
            .reserve(
                &cx,
                &make_envelope_req(owner1, 907, JobPriorityClass::StandardDerived),
                || gen1,
                || true,
            )
            .map_err(|e| e.to_string())?;
        let cancelled_ok = matches!(r.outcome, EnvelopeOutcome::Cancelled { .. });
        let closed = pool.close(&cx, || gen1).map_err(|e| e.to_string())?;
        let disp = if cancelled_ok
            && closed.pool_state == EnvelopePoolState::Closed
            && closed.pool_live_queue_depth == 0
            && closed.pool_live_axes.is_all_zero()
        {
            QuiescenceTrialDisposition::FaultContainedZeroResidual
        } else {
            QuiescenceTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(QuiescenceTrialRecord {
            trial_id: "quiesce_fault_pre_cancelled_reserve_zero_leak".to_owned(),
            host_class: QuiescenceHostClass::ModelResourceEnvelopeHost,
            regime: QuiescenceTrialRegime::CancellationDrain,
            warm_state: HostWarmState::ColdFreshHost,
            pressure_tier: QuiescencePressureTier::Nominal,
            seed: 2_026_083_325,
            expected_disposition: QuiescenceTrialDisposition::FaultContainedZeroResidual,
            disposition: disp,
            peak_owned_tasks: 0,
            peak_owned_processes_or_hosts: 1,
            peak_owned_descriptors: 0,
            residual_owned_tasks: u64::from(closed.pool_live_queue_depth),
            residual_owned_processes_or_hosts: u64::from(
                closed.pool_state != EnvelopePoolState::Closed,
            ),
            residual_owned_descriptors: 0,
            residual_live_bytes: 0,
            drain_steps: 2,
            censoring_or_fault_reason: "pre_cancelled_reservation_zero_leak".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 5f. Runtime overrun triggers fail-closed Quarantine while STILL releasing 100% of live capacity.
    {
        let cx = make_envelope_cx(gen1, true);
        let mut pool = HardResourceEnvelopePool::new(true, gen1, default_envelope_policy())
            .map_err(|e| e.to_string())?;
        let req = make_envelope_req(owner1, 908, JobPriorityClass::StandardDerived);
        let r = pool
            .reserve(&cx, &req, || gen1, || false)
            .map_err(|e| e.to_string())?;
        let rid = match r.outcome {
            EnvelopeOutcome::Admitted { reservation_id, .. } => reservation_id,
            other => return Err(format!("expected Reserved, got {other:?}")),
        };
        let mut overrun = req.requested;
        overrun.output_bytes = req.requested.output_bytes + 1;
        let overrun_refused = matches!(
            pool.commit_completion(&cx, rid, owner1, overrun, || gen1),
            Err(EnvelopeError::RuntimeEnvelopeOverrun { .. })
        );
        let res_tasks = u64::from(pool.live_queue_depth());
        let live_axes = pool.live_axes();
        let res_bytes = live_axes
            .activation_bytes
            .saturating_add(live_axes.scratch_bytes)
            .saturating_add(live_axes.input_bytes)
            .saturating_add(live_axes.output_bytes);
        let quarantined_refuses_new = matches!(
            pool.reserve(
                &cx,
                &make_envelope_req(owner1, 909, JobPriorityClass::StandardDerived),
                || gen1,
                || false
            ),
            Err(EnvelopeError::Quarantined)
        );
        let disp = if overrun_refused
            && quarantined_refuses_new
            && pool.state() == EnvelopePoolState::Quarantined
            && res_tasks == 0
            && live_axes.is_all_zero()
        {
            QuiescenceTrialDisposition::FaultContainedZeroResidual
        } else {
            QuiescenceTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(QuiescenceTrialRecord {
            trial_id: "quiesce_fault_runtime_overrun_quarantine_zero_residual".to_owned(),
            host_class: QuiescenceHostClass::ModelResourceEnvelopeHost,
            regime: QuiescenceTrialRegime::CrashQuarantineAndReconcile,
            warm_state: HostWarmState::WarmRepeatedHost,
            pressure_tier: QuiescencePressureTier::AdversarialFault,
            seed: 2_026_083_326,
            expected_disposition: QuiescenceTrialDisposition::FaultContainedZeroResidual,
            disposition: disp,
            peak_owned_tasks: 1,
            peak_owned_processes_or_hosts: 1,
            peak_owned_descriptors: 1,
            residual_owned_tasks: res_tasks,
            residual_owned_processes_or_hosts: u64::from(
                pool.state() != EnvelopePoolState::Quarantined,
            ),
            residual_owned_descriptors: res_tasks,
            residual_live_bytes: res_bytes,
            drain_steps: 2,
            censoring_or_fault_reason: "runtime_overrun_quarantined_zero_residual".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 5g. Indeterminate state blocks close until reconciled, then closes quiescently.
    {
        let cx = make_envelope_cx(gen1, true);
        let mut pool = HardResourceEnvelopePool::new(true, gen1, default_envelope_policy())
            .map_err(|e| e.to_string())?;
        pool.mark_indeterminate();
        let blocked = matches!(pool.close(&cx, || gen1), Err(EnvelopeError::Indeterminate));
        pool.reconcile_indeterminate(true, gen1)
            .map_err(|e| e.to_string())?;
        let closed = pool.close(&cx, || gen1).map_err(|e| e.to_string())?;
        let disp = if blocked
            && closed.pool_state == EnvelopePoolState::Closed
            && closed.pool_live_queue_depth == 0
        {
            QuiescenceTrialDisposition::FaultContainedZeroResidual
        } else {
            QuiescenceTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(QuiescenceTrialRecord {
            trial_id: "quiesce_fault_indeterminate_reconcile_then_close".to_owned(),
            host_class: QuiescenceHostClass::ModelResourceEnvelopeHost,
            regime: QuiescenceTrialRegime::CrashQuarantineAndReconcile,
            warm_state: HostWarmState::WarmRepeatedHost,
            pressure_tier: QuiescencePressureTier::AdversarialFault,
            seed: 2_026_083_327,
            expected_disposition: QuiescenceTrialDisposition::FaultContainedZeroResidual,
            disposition: disp,
            peak_owned_tasks: 0,
            peak_owned_processes_or_hosts: 1,
            peak_owned_descriptors: 0,
            residual_owned_tasks: u64::from(closed.pool_live_queue_depth),
            residual_owned_processes_or_hosts: u64::from(
                closed.pool_state != EnvelopePoolState::Closed,
            ),
            residual_owned_descriptors: 0,
            residual_live_bytes: 0,
            drain_steps: 3,
            censoring_or_fault_reason: "indeterminate_reconciled_then_quiesced".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 5h. Stale generation refuses close fail-closed; valid generation closes cleanly.
    {
        let cx = make_envelope_cx(gen1, true);
        let mut pool = HardResourceEnvelopePool::new(true, gen1, default_envelope_policy())
            .map_err(|e| e.to_string())?;
        let gen2 = Generation::from_u64(2);
        let stale_refused = matches!(
            pool.close(&cx, || gen2),
            Err(EnvelopeError::StaleGeneration { .. })
        );
        let closed = pool.close(&cx, || gen1).map_err(|e| e.to_string())?;
        let disp = if stale_refused
            && closed.pool_state == EnvelopePoolState::Closed
            && closed.pool_live_queue_depth == 0
        {
            QuiescenceTrialDisposition::FaultContainedZeroResidual
        } else {
            QuiescenceTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(QuiescenceTrialRecord {
            trial_id: "quiesce_fault_stale_generation_close_refused".to_owned(),
            host_class: QuiescenceHostClass::ModelResourceEnvelopeHost,
            regime: QuiescenceTrialRegime::StaleGenerationAndAuthority,
            warm_state: HostWarmState::ColdFreshHost,
            pressure_tier: QuiescencePressureTier::AdversarialFault,
            seed: 2_026_083_328,
            expected_disposition: QuiescenceTrialDisposition::FaultContainedZeroResidual,
            disposition: disp,
            peak_owned_tasks: 0,
            peak_owned_processes_or_hosts: 1,
            peak_owned_descriptors: 0,
            residual_owned_tasks: 0,
            residual_owned_processes_or_hosts: u64::from(
                closed.pool_state != EnvelopePoolState::Closed,
            ),
            residual_owned_descriptors: 0,
            residual_live_bytes: 0,
            drain_steps: 2,
            censoring_or_fault_reason: "stale_generation_refused_close".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 5i. Unauthorized close refused fail-closed on both accounting ledger & envelope pool.
    {
        let cx_ok = make_envelope_cx(gen1, true);
        let cx_unauth = make_envelope_cx(gen1, false);
        let mut ledger = BufferAccountingLedger::new(true, gen1, BufferAccountingPolicy::default())
            .map_err(|e| e.to_string())?;
        let mut pool = HardResourceEnvelopePool::new(true, gen1, default_envelope_policy())
            .map_err(|e| e.to_string())?;
        let l_unauth = matches!(
            ledger.close(false, || gen1),
            Err(AccountingError::Unauthorized)
        );
        let p_unauth = matches!(
            pool.close(&cx_unauth, || gen1),
            Err(EnvelopeError::Unauthorized)
        );
        let lc = ledger.close(true, || gen1).map_err(|e| e.to_string())?;
        let pc = pool.close(&cx_ok, || gen1).map_err(|e| e.to_string())?;
        let disp = if l_unauth
            && p_unauth
            && lc.state == AccountingState::Closed
            && pc.pool_state == EnvelopePoolState::Closed
        {
            QuiescenceTrialDisposition::FaultContainedZeroResidual
        } else {
            QuiescenceTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(QuiescenceTrialRecord {
            trial_id: "quiesce_fault_unauthorized_close_refused".to_owned(),
            host_class: QuiescenceHostClass::CoordinatedMultiHost,
            regime: QuiescenceTrialRegime::StaleGenerationAndAuthority,
            warm_state: HostWarmState::ColdFreshHost,
            pressure_tier: QuiescencePressureTier::AdversarialFault,
            seed: 2_026_083_329,
            expected_disposition: QuiescenceTrialDisposition::FaultContainedZeroResidual,
            disposition: disp,
            peak_owned_tasks: 0,
            peak_owned_processes_or_hosts: 2,
            peak_owned_descriptors: 0,
            residual_owned_tasks: 0,
            residual_owned_processes_or_hosts: u64::from(lc.state != AccountingState::Closed)
                + u64::from(pc.pool_state != EnvelopePoolState::Closed),
            residual_owned_descriptors: 0,
            residual_live_bytes: 0,
            drain_steps: 2,
            censoring_or_fault_reason: "unauthorized_close_refused_fail_closed".to_owned(),
            trial_digest: String::new(),
        }));
    }

    // 5j. Critical pressure forces typed AbstainedPressure with zero leaked tasks/descriptors.
    {
        let mut cx_crit = make_envelope_cx(gen1, true);
        cx_crit.memory_pressure = BufferPressureBand::Critical;
        cx_crit.thermal_pressure = ThermalPressureState::Critical;
        let mut pool = HardResourceEnvelopePool::new(true, gen1, default_envelope_policy())
            .map_err(|e| e.to_string())?;
        let r = pool
            .reserve(
                &cx_crit,
                &make_envelope_req(owner1, 910, JobPriorityClass::StandardDerived),
                || gen1,
                || false,
            )
            .map_err(|e| e.to_string())?;
        let abstained = matches!(r.outcome, EnvelopeOutcome::AbstainedUnderPressure { .. });
        let closed = pool.close(&cx_crit, || gen1).map_err(|e| e.to_string())?;
        let disp = if abstained
            && closed.pool_state == EnvelopePoolState::Closed
            && closed.pool_live_queue_depth == 0
            && closed.pool_live_axes.is_all_zero()
        {
            QuiescenceTrialDisposition::FaultContainedZeroResidual
        } else {
            QuiescenceTrialDisposition::ContainmentViolation
        };
        trials.push(finalize_trial(QuiescenceTrialRecord {
            trial_id: "quiesce_fault_critical_pressure_abstention_zero_residual".to_owned(),
            host_class: QuiescenceHostClass::ModelResourceEnvelopeHost,
            regime: QuiescenceTrialRegime::ResourcePressureAbstention,
            warm_state: HostWarmState::WarmRepeatedHost,
            pressure_tier: QuiescencePressureTier::CriticalPressure,
            seed: 2_026_083_330,
            expected_disposition: QuiescenceTrialDisposition::FaultContainedZeroResidual,
            disposition: disp,
            peak_owned_tasks: 0,
            peak_owned_processes_or_hosts: 1,
            peak_owned_descriptors: 0,
            residual_owned_tasks: u64::from(closed.pool_live_queue_depth),
            residual_owned_processes_or_hosts: u64::from(
                closed.pool_state != EnvelopePoolState::Closed,
            ),
            residual_owned_descriptors: 0,
            residual_live_bytes: 0,
            drain_steps: 2,
            censoring_or_fault_reason: "critical_pressure_abstained_zero_residual".to_owned(),
            trial_digest: String::new(),
        }));
    }

    SloQuiescence001QualificationManifest::seal(
        spec,
        trials,
        SloQuiescence001PublicStatus::QualifiedScopedModelAndCodecHosts,
    )
    .map_err(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiescence_campaign_is_deterministic_and_passes_gate_010() -> Result<(), String> {
        let spec = QuiescenceGateFixtureSpec::reference_default(
            1_795_400_000_000_000_000,
            sha256_prefixed_hex(b"src"),
            sha256_prefixed_hex(b"tc"),
            sha256_prefixed_hex(b"lock"),
            sha256_prefixed_hex(b"slos"),
            sha256_prefixed_hex(b"costs"),
        );
        let expected = Gate010ExpectedScope::from_fixture(&spec);
        let a = run_reference_slo_quiescence_001_campaign(spec.clone())?;
        let b = run_reference_slo_quiescence_001_campaign(spec)?;
        assert_eq!(a.manifest_digest, b.manifest_digest);
        assert_eq!(a.raw_trials.len(), 20);
        assert_eq!(a.statistics.nominal_total_trials, 10);
        assert_eq!(a.statistics.nominal_quiescent_trials, 10);
        assert_eq!(a.statistics.fault_total_trials, 10);
        assert_eq!(a.statistics.fault_contained_trials, 10);
        assert_eq!(a.statistics.total_residual_tasks, 0);
        assert_eq!(a.statistics.total_residual_processes_or_hosts, 0);
        assert_eq!(a.statistics.total_residual_descriptors, 0);
        assert_eq!(a.statistics.total_residual_live_bytes, 0);
        let v = verify_gate_010(&a, &expected, 1_795_400_000_000_000_000 + 1_000);
        assert!(v.is_qualified(), "rejections: {:?}", v.rejections);
        Ok(())
    }
}
