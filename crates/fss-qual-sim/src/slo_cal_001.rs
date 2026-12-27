#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-CAL-001` calibration qualification and standalone `GATE-070`
//! verifier (`fss-x4a.30.63`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-CAL-001`
//! - Target: `"accepted certificate meets registered reprojection/time residual bounds"`
//! - Measurement surface: `"declared camera/session class; numbers set by gate fixture"`
//! - Owning gate: `GATE-070` (`fss-x4a.2.8`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
//! - Operation cost row: `COST-CALIBRATE-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! This module executes the real first-party pure-Rust calibration solvers
//! ([`bundle_adjust_anchored`], [`BundleAdjustment::validity`],
//! [`BundleAdjustment::project_camera_uncertainty`], and
//! [`fss_geometry::temporal_alignment::scan_clock_offsets`]) across declared synthetic/reference
//! camera/session gate fixtures and mandatory fault/adversarial regimes, retains every raw
//! per-trial record without discarding failures, computes independent nearest-rank percentiles
//! and Wilson 95% lower confidence bounds, and verifies all digests, bounds, validity windows,
//! and semantic non-regression invariants in [`verify_gate_070`].
//!
//! **No-Claim boundary:** Passing the synthetic/reference gate fixture certifies only the
//! pure-Rust spatial bundle-adjustment, linearized covariance, generation-invalidation,
//! temporal clock-alignment, statistical accounting, and `GATE-070` verifier contracts within
//! the declared fixture class. It does **not** certify optical calibration accuracy on
//! physical cameras, lens hardware, or unmeasured field environments, and [`verify_gate_070`]
//! actively rejects any manifest that claims global `achieved` or field hardware qualification
//! from synthetic/reference evidence alone.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::atomic::AtomicBool;

use fss_geometry::temporal_alignment::{
    ClockAlignmentError, ClockAlignmentPair, scan_clock_offsets,
};
use fss_geometry::temporal_triangulation::{
    TemporalTriangulationError, TemporalTriangulationOptions, TimedCalibratedView,
};
use fss_geometry::temporal_validation::{
    IntervalCalibratedView, TemporalCompatibility, TemporalValidationError,
    TemporalValidationOutcome,
};
use fss_geometry::triangulation::CalibratedView;
use fss_geometry::{
    AnchoredBundleProblem, BundleAdjustmentError, BundleCamera, BundleControlPoint,
    BundleGaugeChoice, BundleLandmark, BundleObservation, BundleOptions, BundleValidity,
    CameraGeneration, Convergence, FocalRefinement, GeometryBasis, GeometryError,
    IntrinsicsRefinement, PinholeIntrinsics, ProjectionUncertaintyError, RadialDistortion,
    RigidPose, WorkBudget, bundle_adjust_anchored,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_CAL_001_ID: &str = "SLO-CAL-001";
/// Owning qualification gate (`registries/GATES.md`).
pub const SLO_CAL_001_GATE_ID: &str = "GATE-070";
/// Owning operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_CAL_001_COST_ID: &str = "COST-CALIBRATE-001";
/// Tracking bead ID.
pub const SLO_CAL_001_BEAD_ID: &str = "fss-x4a.30.63";
/// Exact normative target string from `registries/SLOS.md`.
pub const SLO_CAL_001_TARGET_STATEMENT: &str =
    "accepted certificate meets registered reprojection/time residual bounds";
/// Exact measurement surface from `registries/SLOS.md`.
pub const SLO_CAL_001_MEASUREMENT_SURFACE: &str =
    "declared camera/session class; numbers set by gate fixture";
/// Manifest schema identifier.
pub const SLO_CAL_001_MANIFEST_SCHEMA: &str = "fss.slo_cal_001_qualification_manifest.v1";
/// Domain separation tag for sealed qualification manifest digests.
pub const SLO_CAL_001_DIGEST_DOMAIN: &str = "fss.slo.cal_001.manifest.v1";
/// Domain separation tag for sealed `GATE-070` verdict digests.
pub const GATE_070_VERDICT_DIGEST_DOMAIN: &str = "fss.gate_070.slo_cal_001.verdict.v1";
/// Minimum nominal trial sample size required for statistical qualification.
pub const MIN_NOMINAL_SAMPLES: usize = 8;
/// Registered upper ceiling on fixture `max_reprojection_rms_px` admitted by `GATE-070`.
pub const MAX_ADMITTED_REPROJECTION_RMS_PX: f64 = 10.0;
/// Registered upper ceiling on fixture `max_holdout_reprojection_px` admitted by `GATE-070`.
pub const MAX_ADMITTED_HOLDOUT_REPROJECTION_PX: f64 = 25.0;
/// Registered upper ceiling on fixture `max_time_residual_ns` admitted by `GATE-070` (100 ms).
pub const MAX_ADMITTED_TIME_RESIDUAL_NS: u64 = 100_000_000;
/// Registered upper ceiling on fixture `max_time_residual_reprojection_px` admitted by `GATE-070`.
pub const MAX_ADMITTED_TIME_RESIDUAL_REPROJECTION_PX: f64 = 10.0;
/// Registered floor on fixture `min_wilson_lcb_95` admitted by `GATE-070`.
pub const MIN_REQUIRED_WILSON_LCB_95: f64 = 0.70;
/// Hard ceiling on total trials admitted in a single qualification campaign.
pub const MAX_QUALIFICATION_TRIALS: usize = 256;
/// Standard normal 97.5% quantile (`z_{0.975}`) used for Wilson 95% lower confidence bounds.
pub const WILSON_Z_95: f64 = 1.959_963_984_540_054;
/// Default declared validity window for one calibration qualification bundle (7 days in ns).
pub const DEFAULT_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;

/// Minimal zero-dependency pure-Rust FIPS 180-4 SHA-256 implementation.
///
/// Keeps `fss-geometry` completely dependency-free while providing authentic cryptographic
/// content addressing for gate fixtures, raw trial logs, statistics, and manifests.
#[derive(Clone, Debug)]
struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u128,
}

impl Sha256State {
    const H0: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    fn new() -> Self {
        Self {
            h: Self::H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.total_bits = self.total_bits.saturating_add((data.len() as u128) * 8);
        let mut idx = 0usize;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            idx += take;
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while idx + 64 <= data.len() {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[idx..idx + 64]);
            self.compress(&block);
            idx += 64;
        }
        if idx < data.len() {
            let rem = data.len() - idx;
            self.buf[..rem].copy_from_slice(&data[idx..]);
            self.buf_len = rem;
        }
    }

    fn update_len_prefixed(&mut self, bytes: &[u8]) {
        self.update(&(bytes.len() as u64).to_be_bytes());
        self.update(bytes);
    }

    fn update_str(&mut self, s: &str) {
        self.update_len_prefixed(s.as_bytes());
    }

    fn update_u64(&mut self, v: u64) {
        self.update(&v.to_be_bytes());
    }

    fn update_f64(&mut self, v: f64) {
        let canonical = if v == 0.0 {
            0.0_f64.to_bits()
        } else {
            v.to_bits()
        };
        self.update(&canonical.to_be_bytes());
    }

    fn update_opt_f64(&mut self, v: Option<f64>) {
        match v {
            None => self.update(&[0]),
            Some(x) => {
                self.update(&[1]);
                self.update_f64(x);
            }
        }
    }

    fn update_opt_u64(&mut self, v: Option<u64>) {
        match v {
            None => self.update(&[0]),
            Some(x) => {
                self.update(&[1]);
                self.update_u64(x);
            }
        }
    }

    fn update_bool(&mut self, b: bool) {
        self.update(&[u8::from(b)]);
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let b = i * 4;
            *word = u32::from_be_bytes([block[b], block[b + 1], block[b + 2], block[b + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for (k_i, w_i) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*k_i)
                .wrapping_add(*w_i);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(h);
    }

    fn finalize_bytes(mut self) -> [u8; 32] {
        let bit_len = self.total_bits as u64;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf = [0u8; 64];
            self.buf_len = 0;
        } else {
            for b in &mut self.buf[self.buf_len..56] {
                *b = 0;
            }
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn finalize_prefixed_hex(self) -> String {
        let bytes = self.finalize_bytes();
        let mut out = String::with_capacity(7 + 64);
        out.push_str("sha256:");
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }
}

/// Compute a canonical `"sha256:<64-hex>"` digest over raw bytes.
#[must_use]
pub fn sha256_prefixed_hex(bytes: &[u8]) -> String {
    let mut h = Sha256State::new();
    h.update(bytes);
    h.finalize_prefixed_hex()
}

/// Solver warm/cold execution state declared by the measurement contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WarmColdState {
    /// Fresh solver invocation with no warm cache or prior iterate reuse.
    ColdFresh,
    /// Repeated solver invocation under warm process memory.
    WarmRepeated,
}

impl WarmColdState {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ColdFresh => "cold_fresh",
            Self::WarmRepeated => "warm_repeated",
        }
    }
}

/// Resource pressure tier under which a trial or campaign ran.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PressureTier {
    /// Standard calibration work-unit budget (`COST-CALIBRATE-001`).
    Nominal,
    /// Tightly constrained work-unit budget exercising fail-closed exhaustion.
    ConstrainedBudget,
    /// Adversarial/fault-injected stress regime.
    AdversarialFault,
}

impl PressureTier {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::ConstrainedBudget => "constrained_budget",
            Self::AdversarialFault => "adversarial_fault",
        }
    }
}

/// Measurement regime of one calibration trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TrialRegime {
    /// Nominal within-spec session expected to produce a qualified certificate.
    Nominal,
    /// Out-of-bounds noise, residual, or clock-error fault expected to reject cleanly.
    FaultBoundBreach,
    /// Post-solve camera movement or crop/zoom generation drift expected to invalidate.
    StaleGeneration,
    /// Degenerate geometry, holdout leak, or malformed non-finite input.
    AdversarialMalformed,
    /// Static-feature or under-constrained timing ambiguity that must not collapse to a winner.
    AdversarialAmbiguity,
    /// Cooperative cancellation observed mid-solve via `WorkBudget`.
    Cancellation,
    /// Deliberate tight `WorkBudget` resource exhaustion.
    ResourcePressure,
}

impl TrialRegime {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::FaultBoundBreach => "fault_bound_breach",
            Self::StaleGeneration => "stale_generation",
            Self::AdversarialMalformed => "adversarial_malformed",
            Self::AdversarialAmbiguity => "adversarial_ambiguity",
            Self::Cancellation => "cancellation",
            Self::ResourcePressure => "resource_pressure",
        }
    }

    /// Returns `true` when this trial is part of the nominal qualification denominator.
    #[must_use]
    pub const fn is_nominal(self) -> bool {
        matches!(self, Self::Nominal)
    }
}

/// Calibration measurement axis covered by one trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CalibrationTrialKind {
    /// Multi-view bundle adjustment + generation validity + covariance + held-out reprojection.
    SpatialBundleHoldout,
    /// Multi-camera moving-feature clock-offset scan + complete capture-interval validation.
    TemporalClockAlignment,
}

impl CalibrationTrialKind {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SpatialBundleHoldout => "spatial_bundle_holdout",
            Self::TemporalClockAlignment => "temporal_clock_alignment",
        }
    }
}

/// Typed certificate admission verdict for one calibration trial.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CertificateDisposition {
    /// Converged, current generations, finite PSD covariance, and within registered residual bounds.
    Accepted,
    /// Converged & current, but reprojection, holdout, or time residual exceeded registered gate bounds.
    RejectedBoundBreach,
    /// Camera intrinsics/extrinsics generation drifted after solve (`BundleValidity::Invalidated`).
    RejectedStaleGeneration,
    /// Degenerate gauge, singular covariance, holdout leak, malformed input, or numerical failure.
    RejectedSemanticFailure,
    /// Stopped cleanly due to cooperative cancellation before certificate admission.
    Cancelled,
    /// Stopped cleanly due to caller `WorkBudget` or iteration cap exhaustion.
    BudgetExhausted,
}

impl CertificateDisposition {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::RejectedBoundBreach => "rejected_bound_breach",
            Self::RejectedStaleGeneration => "rejected_stale_generation",
            Self::RejectedSemanticFailure => "rejected_semantic_failure",
            Self::Cancelled => "cancelled",
            Self::BudgetExhausted => "budget_exhausted",
        }
    }
}

/// Public readiness status emitted for `SLO-CAL-001` — strictly bounded to proven scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloCal001PublicStatus {
    /// Qualified strictly within the declared synthetic/reference gate fixture scope.
    /// Does NOT claim physical hardware or global `achieved` status.
    QualifiedScopedFixture,
    /// Target breached, statistically insufficient, expired, tampered, or scope-drifted.
    NotQualified,
    /// Forbidden overclaim label (e.g., globally `achieved` on synthetic-only evidence);
    /// retained as a typed variant so `verify_gate_070` can explicitly test and refuse it.
    GlobalAchievedOverclaim,
}

impl SloCal001PublicStatus {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedScopedFixture => "qualified_scoped_fixture",
            Self::NotQualified => "not_qualified",
            Self::GlobalAchievedOverclaim => "global_achieved_overclaim",
        }
    }
}

/// Frozen gate-fixture specification for `SLO-CAL-001`.
///
/// Every threshold, denominator floor, clock assumption, generation, and closure digest is
/// frozen before evaluation begins and hashed into [`CalGateFixtureSpec::fixture_digest`].
#[derive(Clone, Debug, PartialEq)]
pub struct CalGateFixtureSpec {
    /// Stable gate-fixture identifier.
    pub fixture_id: String,
    /// Declared camera/session class covered by this fixture.
    pub camera_session_class: String,
    /// Deployment profile identifier.
    pub deployment_profile: String,
    /// Declared clock source identity.
    pub clock_source: String,
    /// Declared clock measurement uncertainty (nanoseconds).
    pub clock_uncertainty_ns: u64,
    /// Minimum nominal sample size required before qualification can pass.
    pub min_nominal_samples: usize,
    /// Registered upper bound on spatial bundle training RMS reprojection residual (pixels).
    pub max_reprojection_rms_px: f64,
    /// Registered upper bound on held-out landmark max reprojection residual (pixels).
    pub max_holdout_reprojection_px: f64,
    /// Registered upper bound on clock-offset residual / half-span uncertainty (nanoseconds).
    pub max_time_residual_ns: u64,
    /// Registered upper bound on full-interval temporal reprojection residual (pixels).
    pub max_time_residual_reprojection_px: f64,
    /// Minimum Wilson 95% lower confidence bound required on nominal acceptance rate.
    pub min_wilson_lcb_95: f64,
    /// Validity duration of a sealed qualification proof (nanoseconds).
    pub validity_window_ns: u64,
    /// Proof issuance timestamp on the monotonic reference timeline (nanoseconds).
    pub issued_at_ns: u64,
    /// Source tree / commit closure digest.
    pub source_closure_digest: String,
    /// Pinned Rust toolchain digest (`rust-toolchain.toml`).
    pub toolchain_digest: String,
    /// Pinned workspace dependency graph digest (`Cargo.lock`).
    pub lockfile_digest: String,
    /// Normative `registries/SLOS.md` digest.
    pub slos_registry_digest: String,
    /// Normative `architecture/operation_cost_registry.toml` digest.
    pub cost_registry_digest: String,
    /// Policy generation under which bounds are frozen.
    pub policy_generation: u64,
    /// Configuration generation under which fixtures are frozen.
    pub config_generation: u64,
    /// Calibration certificate schema generation.
    pub calibration_schema_generation: u64,
    /// Explicitly declares whether physical field camera footage was measured (`false` for synthetic reference).
    pub claims_field_hardware_qualification: bool,
}

impl CalGateFixtureSpec {
    /// Construct the canonical reference gate fixture specification with caller-supplied closure digests.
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
            fixture_id: "slo-cal-001.reference-gate-fixture.v1".to_owned(),
            camera_session_class:
                "fixed_pinhole_and_radial_multi_view_rig_with_moving_feature_clock_sync".to_owned(),
            deployment_profile: "pure-rust-deterministic-reference-x86_64".to_owned(),
            clock_source: "deterministic_integer_ns_reference_clock".to_owned(),
            clock_uncertainty_ns: 1_000_000, // 1 ms reference bound
            min_nominal_samples: MIN_NOMINAL_SAMPLES,
            max_reprojection_rms_px: 1.0,
            max_holdout_reprojection_px: 2.5,
            max_time_residual_ns: 5_000_000, // 5 ms clock-offset residual bound
            max_time_residual_reprojection_px: 0.75,
            min_wilson_lcb_95: 0.75,
            validity_window_ns: DEFAULT_VALIDITY_WINDOW_NS,
            issued_at_ns,
            source_closure_digest,
            toolchain_digest,
            lockfile_digest,
            slos_registry_digest,
            cost_registry_digest,
            policy_generation: 1,
            config_generation: 1,
            calibration_schema_generation: 1,
            claims_field_hardware_qualification: false,
        }
    }

    /// Compute the deterministic content-addressed SHA-256 digest of this frozen fixture spec.
    #[must_use]
    pub fn fixture_digest(&self) -> String {
        let mut h = Sha256State::new();
        h.update_str("fss.slo_cal_001.fixture_spec.v1");
        h.update_str(SLO_CAL_001_ID);
        h.update_str(SLO_CAL_001_GATE_ID);
        h.update_str(SLO_CAL_001_COST_ID);
        h.update_str(&self.fixture_id);
        h.update_str(&self.camera_session_class);
        h.update_str(&self.deployment_profile);
        h.update_str(&self.clock_source);
        h.update_u64(self.clock_uncertainty_ns);
        h.update_u64(self.min_nominal_samples as u64);
        h.update_f64(self.max_reprojection_rms_px);
        h.update_f64(self.max_holdout_reprojection_px);
        h.update_u64(self.max_time_residual_ns);
        h.update_f64(self.max_time_residual_reprojection_px);
        h.update_f64(self.min_wilson_lcb_95);
        h.update_u64(self.validity_window_ns);
        h.update_u64(self.issued_at_ns);
        h.update_str(&self.source_closure_digest);
        h.update_str(&self.toolchain_digest);
        h.update_str(&self.lockfile_digest);
        h.update_str(&self.slos_registry_digest);
        h.update_str(&self.cost_registry_digest);
        h.update_u64(self.policy_generation);
        h.update_u64(self.config_generation);
        h.update_u64(self.calibration_schema_generation);
        h.update_bool(self.claims_field_hardware_qualification);
        h.finalize_prefixed_hex()
    }
}

/// Expected closure/scope fence supplied independently by `GATE-070` at verification time.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gate070ExpectedScope {
    /// Expected gate fixture ID.
    pub fixture_id: String,
    /// Expected camera/session class.
    pub camera_session_class: String,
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
    /// Expected calibration schema generation.
    pub calibration_schema_generation: u64,
}

impl Gate070ExpectedScope {
    /// Derive the expected scope fence from an authoritative fixture spec.
    #[must_use]
    pub fn from_fixture(spec: &CalGateFixtureSpec) -> Self {
        Self {
            fixture_id: spec.fixture_id.clone(),
            camera_session_class: spec.camera_session_class.clone(),
            source_closure_digest: spec.source_closure_digest.clone(),
            toolchain_digest: spec.toolchain_digest.clone(),
            lockfile_digest: spec.lockfile_digest.clone(),
            slos_registry_digest: spec.slos_registry_digest.clone(),
            cost_registry_digest: spec.cost_registry_digest.clone(),
            policy_generation: spec.policy_generation,
            config_generation: spec.config_generation,
            calibration_schema_generation: spec.calibration_schema_generation,
        }
    }
}

/// One held-out landmark observation reserved strictly for post-solve validation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpatialHoldoutObservation {
    /// Landmark handle — must NOT appear in the fitting problem's landmarks or control points.
    pub landmark: u64,
    /// Camera handle observing this held-out landmark.
    pub camera: u64,
    /// Ground-truth or surveyed world position of the held-out landmark.
    pub world_point: [f64; 3],
    /// Observed pixel coordinates in the camera's raw declared radial-model domain.
    pub observed_pixel: [f64; 2],
}

/// Input to one real pure-Rust spatial bundle + holdout calibration trial.
#[derive(Clone, Debug)]
pub struct SpatialCalibrationTrialInput {
    /// Stable trial identifier.
    pub trial_id: String,
    /// Deterministic RNG seed that generated this fixture.
    pub seed: u64,
    /// Regime (`Nominal`, `FaultBoundBreach`, `StaleGeneration`, etc.).
    pub regime: TrialRegime,
    /// Warm/cold execution state.
    pub warm_cold: WarmColdState,
    /// Resource pressure tier.
    pub pressure_tier: PressureTier,
    /// Expected certificate disposition for negative/fault trials (`Accepted` for nominal).
    pub expected_disposition: CertificateDisposition,
    /// Real anchored bundle-adjustment problem fed to [`bundle_adjust_anchored`].
    pub problem: AnchoredBundleProblem,
    /// Independent held-out observations evaluated only after solve without refitting.
    pub holdouts: Vec<SpatialHoldoutObservation>,
    /// Live camera generations checked after solve via [`BundleAdjustment::validity`].
    pub current_generations: Vec<CameraGeneration>,
    /// Solver options.
    pub options: BundleOptions,
    /// Work-unit budget limit.
    pub work_budget_limit: u64,
    /// Optional pre-triggered cooperative cancellation signal.
    pub pre_cancelled: bool,
}

/// Input to one real pure-Rust temporal clock-alignment trial.
#[derive(Clone, Debug)]
pub struct TemporalCalibrationTrialInput {
    /// Stable trial identifier.
    pub trial_id: String,
    /// Deterministic RNG seed that generated this fixture.
    pub seed: u64,
    /// Regime (`Nominal`, `FaultBoundBreach`, `AdversarialAmbiguity`, etc.).
    pub regime: TrialRegime,
    /// Warm/cold execution state.
    pub warm_cold: WarmColdState,
    /// Resource pressure tier.
    pub pressure_tier: PressureTier,
    /// Expected certificate disposition.
    pub expected_disposition: CertificateDisposition,
    /// Camera/clock gauge pair.
    pub pair: ClockAlignmentPair,
    /// Training views used for native moving-feature fit.
    pub training: Vec<TimedCalibratedView>,
    /// Held-out capture-time interval observations.
    pub validation: Vec<IntervalCalibratedView>,
    /// Complete finite candidate clock-offset inventory (nanoseconds).
    pub candidate_offsets_ns: Vec<i128>,
    /// Reference ground-truth offset for residual error accounting (nanoseconds).
    pub reference_true_offset_ns: i128,
    /// Temporal solver options.
    pub options: TemporalTriangulationOptions,
    /// Work-unit budget limit.
    pub work_budget_limit: u64,
    /// Optional pre-triggered cooperative cancellation signal.
    pub pre_cancelled: bool,
}

/// Immutable, complete raw record for one calibration qualification trial.
///
/// Failures, cancellations, budget exhaustions, and stale-generation rejections are retained
/// verbatim here and NEVER stripped from the qualification manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct CalTrialRecord {
    /// Stable trial identifier.
    pub trial_id: String,
    /// Spatial bundle vs temporal clock alignment.
    pub kind: CalibrationTrialKind,
    /// Regime (`Nominal` vs fault/adversarial/cancel/pressure).
    pub regime: TrialRegime,
    /// Warm or cold execution state.
    pub warm_cold: WarmColdState,
    /// Resource pressure tier.
    pub pressure_tier: PressureTier,
    /// Deterministic fixture seed.
    pub seed: u64,
    /// Expected disposition for this scenario.
    pub expected_disposition: CertificateDisposition,
    /// Actual observed certificate disposition.
    pub disposition: CertificateDisposition,
    /// Training RMS reprojection residual (pixels), if spatial solve converged.
    pub train_rms_px: Option<f64>,
    /// Held-out RMS reprojection residual (pixels), if evaluated.
    pub holdout_rms_px: Option<f64>,
    /// Held-out maximum reprojection residual (pixels), if evaluated.
    pub holdout_max_px: Option<f64>,
    /// Worst linearized 1-sigma projected pixel standard deviation across held-out points.
    pub max_covariance_sigma_px: Option<f64>,
    /// Absolute clock-offset residual vs declared reference offset (nanoseconds), if temporal.
    pub time_offset_error_ns: Option<u64>,
    /// Width of surviving consistent clock-offset interval (nanoseconds), if temporal.
    pub time_ambiguity_span_ns: Option<u64>,
    /// Worst full-interval upper-bound reprojection residual across held-out checks (pixels).
    pub max_interval_reprojection_px: Option<f64>,
    /// Number of surviving consistent clock hypotheses (`0` for spatial trials).
    pub supported_clock_hypotheses: usize,
    /// Total solver + uncertainty work units charged to [`WorkBudget`].
    pub work_units_charged: u64,
    /// Solver iterations executed (`0` when stopped before iteration or temporal).
    pub iterations: usize,
    /// Explicit convergence status if spatial solve converged.
    pub convergence_label: String,
    /// Explicit censoring, exclusion, or refusal reason (`"none"` for accepted trials).
    pub censoring_or_exclusion_reason: String,
    /// True if every camera generation remained valid (`BundleValidity::Current`).
    pub generation_valid: bool,
    /// True if linearized covariance factorization passed PSD validation.
    pub covariance_psd_verified: bool,
    /// Exact content-addressed digest of this raw trial record.
    pub trial_digest: String,
}

impl CalTrialRecord {
    /// Recompute the deterministic SHA-256 digest of all semantic fields of this trial record.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        let mut h = Sha256State::new();
        h.update_str("fss.slo_cal_001.trial.v1");
        h.update_str(&self.trial_id);
        h.update_str(self.kind.as_str());
        h.update_str(self.regime.as_str());
        h.update_str(self.warm_cold.as_str());
        h.update_str(self.pressure_tier.as_str());
        h.update_u64(self.seed);
        h.update_str(self.expected_disposition.as_str());
        h.update_str(self.disposition.as_str());
        h.update_opt_f64(self.train_rms_px);
        h.update_opt_f64(self.holdout_rms_px);
        h.update_opt_f64(self.holdout_max_px);
        h.update_opt_f64(self.max_covariance_sigma_px);
        h.update_opt_u64(self.time_offset_error_ns);
        h.update_opt_u64(self.time_ambiguity_span_ns);
        h.update_opt_f64(self.max_interval_reprojection_px);
        h.update_u64(self.supported_clock_hypotheses as u64);
        h.update_u64(self.work_units_charged);
        h.update_u64(self.iterations as u64);
        h.update_str(&self.convergence_label);
        h.update_str(&self.censoring_or_exclusion_reason);
        h.update_bool(self.generation_valid);
        h.update_bool(self.covariance_psd_verified);
        h.finalize_prefixed_hex()
    }
}

/// Nearest-rank percentile summary (`p50`, `p95`, `p99`, `max`) computed without discarding values.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PercentileSummary {
    /// Number of finite samples included.
    pub count: usize,
    /// Minimum observed value.
    pub min: f64,
    /// 50th percentile (nearest-rank).
    pub p50: f64,
    /// 95th percentile (nearest-rank).
    pub p95: f64,
    /// 99th percentile (nearest-rank).
    pub p99: f64,
    /// Maximum (worst-case) observed value.
    pub max: f64,
}

impl PercentileSummary {
    /// Compute nearest-rank percentiles over a non-empty slice of finite values.
    #[must_use]
    pub fn from_samples(samples: &[f64]) -> Option<Self> {
        if samples.is_empty() || samples.iter().any(|x| !x.is_finite()) {
            return None;
        }
        let mut sorted = samples.to_vec();
        sorted.sort_by(f64::total_cmp);
        let min = sorted[0];
        let max = sorted[sorted.len() - 1];
        Some(Self {
            count: sorted.len(),
            min,
            p50: nearest_rank(&sorted, 50),
            p95: nearest_rank(&sorted, 95),
            p99: nearest_rank(&sorted, 99),
            max,
        })
    }

    fn hash_into(&self, h: &mut Sha256State) {
        h.update_u64(self.count as u64);
        h.update_f64(self.min);
        h.update_f64(self.p50);
        h.update_f64(self.p95);
        h.update_f64(self.p99);
        h.update_f64(self.max);
    }
}

/// Exact nearest-rank percentile (`ceil(p/100 * n) - 1`, clamped to `[0, n - 1]`).
#[must_use]
pub fn nearest_rank(sorted: &[f64], percentile: usize) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let n = sorted.len();
    let rank = (percentile.saturating_mul(n)).div_ceil(100);
    let idx = rank.saturating_sub(1).min(n - 1);
    sorted[idx]
}

/// Exact Wilson score 95% lower confidence bound for `successes / total`.
///
/// Returns `0.0` when `total == 0` or `successes > total`.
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

/// Full operation-cost vector aggregated across the qualification campaign (`COST-CALIBRATE-001`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CalibrationCampaignCostVector {
    /// Owning operation-cost ID (`COST-CALIBRATE-001`).
    pub total_work_units: u64,
    /// Worst single-trial work units charged.
    pub max_trial_work_units: u64,
    /// Total Levenberg-Marquardt iterations across all spatial trials.
    pub total_iterations: u64,
    /// Declared model invocations (always `0` for pure geometric calibration).
    pub model_calls: u64,
    /// Declared token count (always `0` for pure geometric calibration).
    pub tokens: u64,
    /// Declared privacy exposure (always `0.0` for synthetic/reference geometry).
    pub privacy_exposure: f64,
}

impl CalibrationCampaignCostVector {
    fn hash_into(&self, h: &mut Sha256State) {
        h.update_u64(self.total_work_units);
        h.update_u64(self.max_trial_work_units);
        h.update_u64(self.total_iterations);
        h.update_u64(self.model_calls);
        h.update_u64(self.tokens);
        h.update_f64(self.privacy_exposure);
    }
}

/// Independently recomputable statistical summary over [`CalTrialRecord`] rows.
#[derive(Clone, Debug, PartialEq)]
pub struct SloCal001Statistics {
    /// Total trials recorded across nominal and fault regimes.
    pub total_trials: usize,
    /// Total nominal trials (failures/cancellations included in denominator).
    pub nominal_total_trials: usize,
    /// Nominal trials accepted within every spatial/temporal bound.
    pub nominal_accepted_trials: usize,
    /// Nominal spatial bundle trials executed.
    pub nominal_spatial_trials: usize,
    /// Nominal temporal clock-alignment trials executed.
    pub nominal_temporal_trials: usize,
    /// Total fault/adversarial/cancellation/pressure/stale trials executed.
    pub fault_total_trials: usize,
    /// Fault trials properly refused/contained with expected disposition.
    pub fault_contained_trials: usize,
    /// Count of ANY fault/adversarial/stale/cancel/pressure trial erroneously accepted (`MUST == 0`).
    pub false_accept_count: usize,
    /// Count of ANY non-accepted trial lacking a non-empty typed exclusion/refusal reason (`MUST == 0`).
    pub unclassified_failure_count: usize,
    /// Wilson 95% lower confidence bound on nominal acceptance rate.
    pub nominal_wilson_lcb_95: f64,
    /// Wilson 95% lower confidence bound on fault containment rate.
    pub fault_containment_wilson_lcb_95: f64,
    /// Spatial training RMS reprojection residual distribution across nominal spatial trials (px).
    pub spatial_train_rms_px: Option<PercentileSummary>,
    /// Spatial held-out max reprojection residual distribution across nominal spatial trials (px).
    pub spatial_holdout_max_px: Option<PercentileSummary>,
    /// Temporal clock-offset error distribution across nominal temporal trials (ns, as `f64`).
    pub temporal_offset_error_ns: Option<PercentileSummary>,
    /// Temporal full-interval upper-bound reprojection residual distribution across nominal temporal trials (px).
    pub temporal_interval_reprojection_px: Option<PercentileSummary>,
    /// Worst observed nominal spatial training RMS (px).
    pub worst_nominal_train_rms_px: f64,
    /// Worst observed nominal spatial held-out max residual (px).
    pub worst_nominal_holdout_max_px: f64,
    /// Worst observed nominal temporal offset error (ns).
    pub worst_nominal_time_error_ns: u64,
    /// Worst observed nominal temporal full-interval reprojection residual (px).
    pub worst_nominal_interval_reprojection_px: f64,
    /// Distinct fault regimes exercised in this campaign.
    pub covered_fault_regimes: Vec<TrialRegime>,
    /// Aggregated full cost vector.
    pub cost_vector: CalibrationCampaignCostVector,
    /// Deterministic SHA-256 digest of this statistical summary.
    pub statistics_digest: String,
}

impl SloCal001Statistics {
    /// Recompute the canonical SHA-256 digest of this summary.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        let mut h = Sha256State::new();
        h.update_str("fss.slo_cal_001.statistics.v1");
        h.update_u64(self.total_trials as u64);
        h.update_u64(self.nominal_total_trials as u64);
        h.update_u64(self.nominal_accepted_trials as u64);
        h.update_u64(self.nominal_spatial_trials as u64);
        h.update_u64(self.nominal_temporal_trials as u64);
        h.update_u64(self.fault_total_trials as u64);
        h.update_u64(self.fault_contained_trials as u64);
        h.update_u64(self.false_accept_count as u64);
        h.update_u64(self.unclassified_failure_count as u64);
        h.update_f64(self.nominal_wilson_lcb_95);
        h.update_f64(self.fault_containment_wilson_lcb_95);
        for opt in [
            self.spatial_train_rms_px,
            self.spatial_holdout_max_px,
            self.temporal_offset_error_ns,
            self.temporal_interval_reprojection_px,
        ] {
            match opt {
                None => h.update(&[0]),
                Some(s) => {
                    h.update(&[1]);
                    s.hash_into(&mut h);
                }
            }
        }
        h.update_f64(self.worst_nominal_train_rms_px);
        h.update_f64(self.worst_nominal_holdout_max_px);
        h.update_u64(self.worst_nominal_time_error_ns);
        h.update_f64(self.worst_nominal_interval_reprojection_px);
        h.update_u64(self.covered_fault_regimes.len() as u64);
        for r in &self.covered_fault_regimes {
            h.update_str(r.as_str());
        }
        self.cost_vector.hash_into(&mut h);
        h.finalize_prefixed_hex()
    }
}

/// Independently compute [`SloCal001Statistics`] from raw trial records without dropping failures.
#[must_use]
pub fn compute_slo_cal_statistics(
    trials: &[CalTrialRecord],
    spec: &CalGateFixtureSpec,
) -> SloCal001Statistics {
    let mut nominal_total = 0usize;
    let mut nominal_accepted = 0usize;
    let mut nominal_spatial = 0usize;
    let mut nominal_temporal = 0usize;
    let mut fault_total = 0usize;
    let mut fault_contained = 0usize;
    let mut false_accepts = 0usize;
    let mut unclassified = 0usize;

    let mut train_rms_vals = Vec::new();
    let mut holdout_max_vals = Vec::new();
    let mut time_err_vals = Vec::new();
    let mut interval_rep_vals = Vec::new();

    let mut worst_train_rms = 0.0_f64;
    let mut worst_holdout_max = 0.0_f64;
    let mut worst_time_err = 0_u64;
    let mut worst_interval_rep = 0.0_f64;

    let mut fault_regimes = BTreeSet::new();
    let mut total_work_units = 0_u64;
    let mut max_trial_work_units = 0_u64;
    let mut total_iterations = 0_u64;

    for t in trials {
        total_work_units = total_work_units.saturating_add(t.work_units_charged);
        max_trial_work_units = max_trial_work_units.max(t.work_units_charged);
        total_iterations = total_iterations.saturating_add(t.iterations as u64);

        if t.disposition != CertificateDisposition::Accepted
            && (t.censoring_or_exclusion_reason.is_empty()
                || t.censoring_or_exclusion_reason == "none")
        {
            unclassified += 1;
        }

        if t.regime.is_nominal() {
            nominal_total += 1;
            match t.kind {
                CalibrationTrialKind::SpatialBundleHoldout => {
                    nominal_spatial += 1;
                    if let Some(rms) = t.train_rms_px {
                        train_rms_vals.push(rms);
                        if !rms.is_finite()
                            || (worst_train_rms.is_finite() && rms > worst_train_rms)
                        {
                            worst_train_rms = rms;
                        }
                    }
                    if let Some(hmax) = t.holdout_max_px {
                        holdout_max_vals.push(hmax);
                        if !hmax.is_finite()
                            || (worst_holdout_max.is_finite() && hmax > worst_holdout_max)
                        {
                            worst_holdout_max = hmax;
                        }
                    }
                    let spatial_within_bounds = t.disposition == CertificateDisposition::Accepted
                        && t.generation_valid
                        && t.covariance_psd_verified
                        && spec.max_reprojection_rms_px.is_finite()
                        && spec.max_holdout_reprojection_px.is_finite()
                        && t.train_rms_px
                            .is_some_and(|v| v.is_finite() && v <= spec.max_reprojection_rms_px)
                        && t.holdout_max_px.is_some_and(|v| {
                            v.is_finite() && v <= spec.max_holdout_reprojection_px
                        });
                    if spatial_within_bounds {
                        nominal_accepted += 1;
                    }
                }
                CalibrationTrialKind::TemporalClockAlignment => {
                    nominal_temporal += 1;
                    if let Some(err) = t.time_offset_error_ns {
                        time_err_vals.push(err as f64);
                        worst_time_err = worst_time_err.max(err);
                    }
                    if let Some(rep) = t.max_interval_reprojection_px {
                        interval_rep_vals.push(rep);
                        if !rep.is_finite()
                            || (worst_interval_rep.is_finite() && rep > worst_interval_rep)
                        {
                            worst_interval_rep = rep;
                        }
                    }
                    let temporal_within_bounds = t.disposition == CertificateDisposition::Accepted
                        && t.supported_clock_hypotheses >= 1
                        && spec.max_time_residual_reprojection_px.is_finite()
                        && t.time_offset_error_ns
                            .is_some_and(|v| v <= spec.max_time_residual_ns)
                        && t.time_ambiguity_span_ns
                            .is_some_and(|v| v <= spec.max_time_residual_ns.saturating_mul(2))
                        && t.max_interval_reprojection_px.is_some_and(|v| {
                            v.is_finite() && v <= spec.max_time_residual_reprojection_px
                        });
                    if temporal_within_bounds {
                        nominal_accepted += 1;
                    }
                }
            }
        } else {
            fault_total += 1;
            fault_regimes.insert(t.regime);
            if t.disposition == CertificateDisposition::Accepted {
                false_accepts += 1;
            } else if t.disposition == t.expected_disposition {
                fault_contained += 1;
            }
        }
    }

    let mut stats = SloCal001Statistics {
        total_trials: trials.len(),
        nominal_total_trials: nominal_total,
        nominal_accepted_trials: nominal_accepted,
        nominal_spatial_trials: nominal_spatial,
        nominal_temporal_trials: nominal_temporal,
        fault_total_trials: fault_total,
        fault_contained_trials: fault_contained,
        false_accept_count: false_accepts,
        unclassified_failure_count: unclassified,
        nominal_wilson_lcb_95: wilson_lower_bound_95(nominal_accepted, nominal_total),
        fault_containment_wilson_lcb_95: wilson_lower_bound_95(fault_contained, fault_total),
        spatial_train_rms_px: PercentileSummary::from_samples(&train_rms_vals),
        spatial_holdout_max_px: PercentileSummary::from_samples(&holdout_max_vals),
        temporal_offset_error_ns: PercentileSummary::from_samples(&time_err_vals),
        temporal_interval_reprojection_px: PercentileSummary::from_samples(&interval_rep_vals),
        worst_nominal_train_rms_px: worst_train_rms,
        worst_nominal_holdout_max_px: worst_holdout_max,
        worst_nominal_time_error_ns: worst_time_err,
        worst_nominal_interval_reprojection_px: worst_interval_rep,
        covered_fault_regimes: fault_regimes.into_iter().collect(),
        cost_vector: CalibrationCampaignCostVector {
            total_work_units,
            max_trial_work_units,
            total_iterations,
            model_calls: 0,
            tokens: 0,
            privacy_exposure: 0.0,
        },
        statistics_digest: String::new(),
    };
    stats.statistics_digest = stats.compute_digest();
    stats
}

/// Sealed, content-addressed `SLO-CAL-001` qualification proof manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct SloCal001QualificationManifest {
    /// Schema ID (`SLO_CAL_001_MANIFEST_SCHEMA`).
    pub schema: String,
    /// Normative SLO ID (`SLO-CAL-001`).
    pub slo_id: String,
    /// Owning gate ID (`GATE-070`).
    pub gate_id: String,
    /// Owning cost row ID (`COST-CALIBRATE-001`).
    pub cost_id: String,
    /// Exact normative target statement.
    pub target_statement: String,
    /// Exact measurement surface.
    pub measurement_surface: String,
    /// Statistical method description.
    pub statistical_method: String,
    /// Frozen gate-fixture spec (thresholds, generations, closure digests, validity window).
    pub fixture: CalGateFixtureSpec,
    /// Public status label declared by the producer (independently audited by `verify_gate_070`).
    pub declared_public_status: SloCal001PublicStatus,
    /// Explicit claim-scope caveats and non-claims.
    pub claim_scope_caveats: Vec<String>,
    /// Complete raw per-trial records (failures, cancellations, pressure included).
    pub raw_trials: Vec<CalTrialRecord>,
    /// Statistical summary over `raw_trials`.
    pub statistics: SloCal001Statistics,
    /// SHA-256 digest of `fixture`.
    pub fixture_digest: String,
    /// SHA-256 digest over ordered `raw_trials`.
    pub raw_trials_digest: String,
    /// SHA-256 digest of `statistics`.
    pub statistics_digest: String,
    /// Root content-addressed manifest digest.
    pub manifest_digest: String,
}

impl SloCal001QualificationManifest {
    /// Seal a manifest from a frozen fixture spec and complete raw trial inventory.
    ///
    /// Fails closed if `raw_trials.len() > MAX_QUALIFICATION_TRIALS`.
    pub fn seal(
        fixture: CalGateFixtureSpec,
        raw_trials: Vec<CalTrialRecord>,
        declared_public_status: SloCal001PublicStatus,
    ) -> Result<Self, GeometryError> {
        if raw_trials.len() > MAX_QUALIFICATION_TRIALS {
            return Err(GeometryError::LimitExceeded);
        }
        let statistics = compute_slo_cal_statistics(&raw_trials, &fixture);
        let fixture_digest = fixture.fixture_digest();
        let raw_trials_digest = compute_raw_trials_digest(&raw_trials);
        let statistics_digest = statistics.statistics_digest.clone();
        let claim_scope_caveats = vec![
            "Scoped strictly to declared synthetic/reference multi-view bundle + moving-feature clock-alignment gate fixture.".to_owned(),
            "Does NOT certify physical camera optics, hardware rolling shutter, or field environmental calibration accuracy.".to_owned(),
            "registries/SLOS.md status remains `target` until physical reference-camera corpus evidence is separately retained.".to_owned(),
        ];
        let mut manifest = Self {
            schema: SLO_CAL_001_MANIFEST_SCHEMA.to_owned(),
            slo_id: SLO_CAL_001_ID.to_owned(),
            gate_id: SLO_CAL_001_GATE_ID.to_owned(),
            cost_id: SLO_CAL_001_COST_ID.to_owned(),
            target_statement: SLO_CAL_001_TARGET_STATEMENT.to_owned(),
            measurement_surface: SLO_CAL_001_MEASUREMENT_SURFACE.to_owned(),
            statistical_method:
                "nearest_rank_percentiles_p50_p95_p99_max_plus_wilson_score_95_lcb_no_failure_dropping"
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
        let mut h = Sha256State::new();
        h.update_str(SLO_CAL_001_DIGEST_DOMAIN);
        h.update_str(&self.schema);
        h.update_str(&self.slo_id);
        h.update_str(&self.gate_id);
        h.update_str(&self.cost_id);
        h.update_str(&self.target_statement);
        h.update_str(&self.measurement_surface);
        h.update_str(&self.statistical_method);
        h.update_str(self.declared_public_status.as_str());
        h.update_u64(self.claim_scope_caveats.len() as u64);
        for c in &self.claim_scope_caveats {
            h.update_str(c);
        }
        h.update_str(&self.fixture_digest);
        h.update_str(&self.raw_trials_digest);
        h.update_str(&self.statistics_digest);
        h.finalize_prefixed_hex()
    }
}

/// Compute the canonical SHA-256 digest over an ordered sequence of raw trial records.
#[must_use]
pub fn compute_raw_trials_digest(trials: &[CalTrialRecord]) -> String {
    let mut h = Sha256State::new();
    h.update_str("fss.slo_cal_001.raw_trials.v1");
    h.update_u64(trials.len() as u64);
    for t in trials {
        h.update_str(&t.compute_digest());
    }
    h.finalize_prefixed_hex()
}

/// Specific rejection classes enforced by standalone [`verify_gate_070`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate070Rejection {
    /// Schema, SLO ID, gate ID, target, or measurement surface string drift.
    MetadataMismatch(String),
    /// Fixture, trial, statistics, or root manifest digest mismatch (tamper or corruption).
    DigestMismatch(String),
    /// Reported summary statistics disagree with independent recomputation from raw trials.
    StatisticsMismatch(String),
    /// Nominal sample size below registered minimum floor or missing spatial/temporal coverage.
    InsufficientSamples {
        /// Observed nominal trials.
        observed: usize,
        /// Minimum required nominal trials.
        required: usize,
    },
    /// Nominal reprojection or held-out residual exceeded registered gate threshold.
    ReprojectionBoundExceeded,
    /// Nominal clock-offset or full-interval temporal residual exceeded registered gate threshold.
    TimeResidualBoundExceeded,
    /// Nominal Wilson 95% lower confidence bound fell below the declared floor.
    WilsonLowerBoundBelowFloor,
    /// One or more fault/adversarial/stale/cancelled trials were erroneously accepted.
    SemanticRegressionFalseAccept {
        /// Number of erroneously accepted non-nominal trials.
        count: usize,
    },
    /// One or more fault trials did not match their expected refusal class.
    FaultContainmentIncomplete {
        /// Contained fault trials.
        contained: usize,
        /// Total fault trials.
        total: usize,
    },
    /// One or more non-accepted trials lacked a typed exclusion/refusal reason.
    UnclassifiedFailurePresent {
        /// Number of unclassified failures.
        count: usize,
    },
    /// Required fault/adversarial/cancellation/pressure/stale regime missing from campaign.
    MissingRequiredFaultRegime(TrialRegime),
    /// Proof expired or timestamped in the future relative to verification `now_ns`.
    ExpiredProof {
        /// Issued timestamp.
        issued_at_ns: u64,
        /// Validity window duration.
        validity_window_ns: u64,
        /// Verification timestamp.
        now_ns: u64,
    },
    /// Closure digest, fixture ID, camera class, or generation drifted from expected gate fence.
    ScopeOrGenerationDrift(String),
    /// Manifest overclaimed physical hardware qualification or global `achieved` status.
    UnqualifiedScopeOverclaim(String),
}

impl fmt::Display for Gate070Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MetadataMismatch(s) => write!(f, "metadata mismatch: {s}"),
            Self::DigestMismatch(s) => write!(f, "digest mismatch: {s}"),
            Self::StatisticsMismatch(s) => write!(f, "statistics recomputation mismatch: {s}"),
            Self::InsufficientSamples { observed, required } => {
                write!(f, "insufficient nominal samples: {observed} < {required}")
            }
            Self::ReprojectionBoundExceeded => {
                f.write_str("reprojection or holdout residual exceeded registered gate bound")
            }
            Self::TimeResidualBoundExceeded => {
                f.write_str("temporal clock or interval residual exceeded registered gate bound")
            }
            Self::WilsonLowerBoundBelowFloor => {
                f.write_str("nominal Wilson 95% lower confidence bound below required floor")
            }
            Self::SemanticRegressionFalseAccept { count } => {
                write!(
                    f,
                    "semantic regression: {count} fault/stale/cancel trial(s) falsely accepted"
                )
            }
            Self::FaultContainmentIncomplete { contained, total } => {
                write!(f, "fault containment incomplete: {contained}/{total}")
            }
            Self::UnclassifiedFailurePresent { count } => {
                write!(
                    f,
                    "{count} non-accepted trial(s) missing classification/exclusion reason"
                )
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
                "proof expired or invalid timestamp: issued={issued_at_ns}, window={validity_window_ns}, now={now_ns}"
            ),
            Self::ScopeOrGenerationDrift(s) => write!(f, "scope or generation drift: {s}"),
            Self::UnqualifiedScopeOverclaim(s) => write!(f, "unqualified scope overclaim: {s}"),
        }
    }
}

/// Standalone `GATE-070` qualification verification verdict.
#[derive(Clone, Debug, PartialEq)]
pub struct Gate070Verdict {
    /// Resulting bounded status (`QualifiedScopedFixture` or `NotQualified`).
    pub status: SloCal001PublicStatus,
    /// Exact rejection list (empty iff `status == QualifiedScopedFixture`).
    pub rejections: Vec<Gate070Rejection>,
    /// Independently recomputed statistics from `manifest.raw_trials`.
    pub recomputed_statistics: SloCal001Statistics,
    /// Content-addressed digest of this verdict.
    pub verdict_digest: String,
}

impl Gate070Verdict {
    /// Returns `true` iff `GATE-070` admitted the scoped qualification manifest with zero rejections.
    #[must_use]
    pub fn is_qualified(&self) -> bool {
        self.status == SloCal001PublicStatus::QualifiedScopedFixture && self.rejections.is_empty()
    }
}

/// Required fault regimes that every `SLO-CAL-001` qualification campaign must exercise.
pub const REQUIRED_FAULT_REGIMES: &[TrialRegime] = &[
    TrialRegime::FaultBoundBreach,
    TrialRegime::StaleGeneration,
    TrialRegime::AdversarialMalformed,
    TrialRegime::AdversarialAmbiguity,
    TrialRegime::Cancellation,
    TrialRegime::ResourcePressure,
];

/// Standalone fail-closed `GATE-070` verifier for a sealed [`SloCal001QualificationManifest`].
#[must_use]
pub fn verify_gate_070(
    manifest: &SloCal001QualificationManifest,
    expected_scope: &Gate070ExpectedScope,
    now_ns: u64,
) -> Gate070Verdict {
    let mut rejections = Vec::new();

    // 1. Metadata & normative identity checks.
    if manifest.schema != SLO_CAL_001_MANIFEST_SCHEMA {
        rejections.push(Gate070Rejection::MetadataMismatch("schema".to_owned()));
    }
    if manifest.slo_id != SLO_CAL_001_ID {
        rejections.push(Gate070Rejection::MetadataMismatch("slo_id".to_owned()));
    }
    if manifest.gate_id != SLO_CAL_001_GATE_ID {
        rejections.push(Gate070Rejection::MetadataMismatch("gate_id".to_owned()));
    }
    if manifest.cost_id != SLO_CAL_001_COST_ID {
        rejections.push(Gate070Rejection::MetadataMismatch("cost_id".to_owned()));
    }
    if manifest.target_statement != SLO_CAL_001_TARGET_STATEMENT {
        rejections.push(Gate070Rejection::MetadataMismatch(
            "target_statement".to_owned(),
        ));
    }
    if manifest.measurement_surface != SLO_CAL_001_MEASUREMENT_SURFACE {
        rejections.push(Gate070Rejection::MetadataMismatch(
            "measurement_surface".to_owned(),
        ));
    }

    // 2. Anti-overclaim enforcement.
    if manifest.declared_public_status == SloCal001PublicStatus::GlobalAchievedOverclaim {
        rejections.push(Gate070Rejection::UnqualifiedScopeOverclaim(
            "declared_public_status cannot claim global achieved from scoped fixture".to_owned(),
        ));
    }
    if manifest.fixture.claims_field_hardware_qualification {
        rejections.push(Gate070Rejection::UnqualifiedScopeOverclaim(
            "synthetic/reference fixture cannot claim field hardware qualification".to_owned(),
        ));
    }
    if manifest.claim_scope_caveats.is_empty() {
        rejections.push(Gate070Rejection::UnqualifiedScopeOverclaim(
            "claim_scope_caveats must be non-empty".to_owned(),
        ));
    }

    // 3. Scope, closure, and generation fence checks.
    if manifest.fixture.fixture_id != expected_scope.fixture_id {
        rejections.push(Gate070Rejection::ScopeOrGenerationDrift(
            "fixture_id".to_owned(),
        ));
    }
    if manifest.fixture.camera_session_class != expected_scope.camera_session_class {
        rejections.push(Gate070Rejection::ScopeOrGenerationDrift(
            "camera_session_class".to_owned(),
        ));
    }
    if manifest.fixture.source_closure_digest != expected_scope.source_closure_digest {
        rejections.push(Gate070Rejection::ScopeOrGenerationDrift(
            "source_closure_digest".to_owned(),
        ));
    }
    if manifest.fixture.toolchain_digest != expected_scope.toolchain_digest {
        rejections.push(Gate070Rejection::ScopeOrGenerationDrift(
            "toolchain_digest".to_owned(),
        ));
    }
    if manifest.fixture.lockfile_digest != expected_scope.lockfile_digest {
        rejections.push(Gate070Rejection::ScopeOrGenerationDrift(
            "lockfile_digest".to_owned(),
        ));
    }
    if manifest.fixture.slos_registry_digest != expected_scope.slos_registry_digest {
        rejections.push(Gate070Rejection::ScopeOrGenerationDrift(
            "slos_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.cost_registry_digest != expected_scope.cost_registry_digest {
        rejections.push(Gate070Rejection::ScopeOrGenerationDrift(
            "cost_registry_digest".to_owned(),
        ));
    }
    if manifest.fixture.policy_generation != expected_scope.policy_generation
        || manifest.fixture.config_generation != expected_scope.config_generation
        || manifest.fixture.calibration_schema_generation
            != expected_scope.calibration_schema_generation
    {
        rejections.push(Gate070Rejection::ScopeOrGenerationDrift(
            "generations".to_owned(),
        ));
    }

    // 4. Validity window enforcement.
    let expires_at = manifest
        .fixture
        .issued_at_ns
        .saturating_add(manifest.fixture.validity_window_ns);
    if manifest.fixture.validity_window_ns == 0
        || now_ns < manifest.fixture.issued_at_ns
        || now_ns > expires_at
    {
        rejections.push(Gate070Rejection::ExpiredProof {
            issued_at_ns: manifest.fixture.issued_at_ns,
            validity_window_ns: manifest.fixture.validity_window_ns,
            now_ns,
        });
    }

    // 5. Cryptographic digest & raw-trial integrity verification.
    let expected_fixture_digest = manifest.fixture.fixture_digest();
    if manifest.fixture_digest != expected_fixture_digest {
        rejections.push(Gate070Rejection::DigestMismatch(
            "fixture_digest".to_owned(),
        ));
    }
    for t in &manifest.raw_trials {
        if t.trial_digest != t.compute_digest() {
            rejections.push(Gate070Rejection::DigestMismatch(format!(
                "trial_digest:{}",
                t.trial_id
            )));
        }
    }
    let expected_raw_digest = compute_raw_trials_digest(&manifest.raw_trials);
    if manifest.raw_trials_digest != expected_raw_digest {
        rejections.push(Gate070Rejection::DigestMismatch(
            "raw_trials_digest".to_owned(),
        ));
    }

    // 6. Independent statistics recomputation from raw trials.
    let recomputed = compute_slo_cal_statistics(&manifest.raw_trials, &manifest.fixture);
    if manifest.statistics != recomputed {
        rejections.push(Gate070Rejection::StatisticsMismatch(
            "reported statistics differ from independent raw-trial recomputation".to_owned(),
        ));
    }
    if manifest.statistics_digest != recomputed.statistics_digest {
        rejections.push(Gate070Rejection::DigestMismatch(
            "statistics_digest".to_owned(),
        ));
    }
    let expected_manifest_digest = manifest.compute_manifest_digest();
    if manifest.manifest_digest != expected_manifest_digest {
        rejections.push(Gate070Rejection::DigestMismatch(
            "manifest_digest".to_owned(),
        ));
    }

    // 7. Denominator, sample size, and both-axes coverage checks.
    let required_samples = manifest
        .fixture
        .min_nominal_samples
        .max(MIN_NOMINAL_SAMPLES);
    if recomputed.nominal_total_trials < required_samples
        || recomputed.nominal_spatial_trials == 0
        || recomputed.nominal_temporal_trials == 0
    {
        rejections.push(Gate070Rejection::InsufficientSamples {
            observed: recomputed.nominal_total_trials,
            required: required_samples,
        });
    }

    // 8. Reprojection and time residual bound enforcement (plus fixture threshold policy bounds).
    let rms_cap = manifest.fixture.max_reprojection_rms_px;
    let holdout_cap = manifest.fixture.max_holdout_reprojection_px;
    let time_cap = manifest.fixture.max_time_residual_ns;
    let time_rep_cap = manifest.fixture.max_time_residual_reprojection_px;
    if !rms_cap.is_finite() || rms_cap <= 0.0 || rms_cap > MAX_ADMITTED_REPROJECTION_RMS_PX {
        rejections.push(Gate070Rejection::MetadataMismatch(
            "max_reprojection_rms_px_out_of_bounds".to_owned(),
        ));
    }
    if !holdout_cap.is_finite()
        || holdout_cap <= 0.0
        || holdout_cap > MAX_ADMITTED_HOLDOUT_REPROJECTION_PX
    {
        rejections.push(Gate070Rejection::MetadataMismatch(
            "max_holdout_reprojection_px_out_of_bounds".to_owned(),
        ));
    }
    if time_cap == 0 || time_cap > MAX_ADMITTED_TIME_RESIDUAL_NS {
        rejections.push(Gate070Rejection::MetadataMismatch(
            "max_time_residual_ns_out_of_bounds".to_owned(),
        ));
    }
    if !time_rep_cap.is_finite()
        || time_rep_cap <= 0.0
        || time_rep_cap > MAX_ADMITTED_TIME_RESIDUAL_REPROJECTION_PX
    {
        rejections.push(Gate070Rejection::MetadataMismatch(
            "max_time_residual_reprojection_px_out_of_bounds".to_owned(),
        ));
    }
    let eff_rms_cap = if rms_cap.is_finite() && rms_cap > 0.0 {
        rms_cap.min(MAX_ADMITTED_REPROJECTION_RMS_PX)
    } else {
        0.0
    };
    let eff_holdout_cap = if holdout_cap.is_finite() && holdout_cap > 0.0 {
        holdout_cap.min(MAX_ADMITTED_HOLDOUT_REPROJECTION_PX)
    } else {
        0.0
    };
    let eff_time_cap = time_cap.min(MAX_ADMITTED_TIME_RESIDUAL_NS);
    let eff_time_rep_cap = if time_rep_cap.is_finite() && time_rep_cap > 0.0 {
        time_rep_cap.min(MAX_ADMITTED_TIME_RESIDUAL_REPROJECTION_PX)
    } else {
        0.0
    };
    if !(recomputed.worst_nominal_train_rms_px.is_finite()
        && recomputed.worst_nominal_train_rms_px <= eff_rms_cap)
        || !(recomputed.worst_nominal_holdout_max_px.is_finite()
            && recomputed.worst_nominal_holdout_max_px <= eff_holdout_cap)
    {
        rejections.push(Gate070Rejection::ReprojectionBoundExceeded);
    }
    if recomputed.worst_nominal_time_error_ns > eff_time_cap
        || !(recomputed
            .worst_nominal_interval_reprojection_px
            .is_finite()
            && recomputed.worst_nominal_interval_reprojection_px <= eff_time_rep_cap)
    {
        rejections.push(Gate070Rejection::TimeResidualBoundExceeded);
    }

    // 9. Statistical confidence floor (Wilson 95% LCB).
    let wilson_floor = manifest.fixture.min_wilson_lcb_95;
    if !wilson_floor.is_finite() || !(MIN_REQUIRED_WILSON_LCB_95..=1.0).contains(&wilson_floor) {
        rejections.push(Gate070Rejection::MetadataMismatch(
            "min_wilson_lcb_95_out_of_bounds".to_owned(),
        ));
    }
    let eff_wilson_floor = if wilson_floor.is_finite() {
        wilson_floor.max(MIN_REQUIRED_WILSON_LCB_95)
    } else {
        1.0
    };
    if !(recomputed.nominal_wilson_lcb_95.is_finite()
        && recomputed.nominal_wilson_lcb_95 >= eff_wilson_floor)
        || recomputed.nominal_accepted_trials < recomputed.nominal_total_trials
    {
        rejections.push(Gate070Rejection::WilsonLowerBoundBelowFloor);
    }

    // 10. Semantic non-regression, fault containment, and complete regime coverage.
    if recomputed.false_accept_count > 0 {
        rejections.push(Gate070Rejection::SemanticRegressionFalseAccept {
            count: recomputed.false_accept_count,
        });
    }
    if recomputed.fault_contained_trials < recomputed.fault_total_trials {
        rejections.push(Gate070Rejection::FaultContainmentIncomplete {
            contained: recomputed.fault_contained_trials,
            total: recomputed.fault_total_trials,
        });
    }
    if recomputed.unclassified_failure_count > 0 {
        rejections.push(Gate070Rejection::UnclassifiedFailurePresent {
            count: recomputed.unclassified_failure_count,
        });
    }
    for &req in REQUIRED_FAULT_REGIMES {
        if !recomputed.covered_fault_regimes.contains(&req) {
            rejections.push(Gate070Rejection::MissingRequiredFaultRegime(req));
        }
    }

    let status = if rejections.is_empty() {
        SloCal001PublicStatus::QualifiedScopedFixture
    } else {
        SloCal001PublicStatus::NotQualified
    };

    let mut vh = Sha256State::new();
    vh.update_str(GATE_070_VERDICT_DIGEST_DOMAIN);
    vh.update_str(status.as_str());
    vh.update_str(&manifest.manifest_digest);
    vh.update_str(&recomputed.statistics_digest);
    vh.update_u64(now_ns);
    vh.update_u64(rejections.len() as u64);
    for rej in &rejections {
        vh.update_str(&rej.to_string());
    }
    let verdict_digest = vh.finalize_prefixed_hex();

    Gate070Verdict {
        status,
        rejections,
        recomputed_statistics: recomputed,
        verdict_digest,
    }
}

/// Execute one real pure-Rust spatial bundle-adjustment + generation-validity + covariance +
/// held-out reprojection trial and return a sealed [`CalTrialRecord`].
#[must_use]
pub fn execute_spatial_bundle_trial(
    input: &SpatialCalibrationTrialInput,
    spec: &CalGateFixtureSpec,
) -> CalTrialRecord {
    // Enforce strict disjointness between fitting landmarks/control points and holdouts.
    let fit_landmarks: BTreeSet<u64> = input
        .problem
        .landmarks
        .iter()
        .map(|l| l.landmark)
        .chain(input.problem.control_points.iter().map(|c| c.landmark))
        .collect();
    if input
        .holdouts
        .iter()
        .any(|h| fit_landmarks.contains(&h.landmark))
    {
        return finalize_trial_record(CalTrialRecord {
            trial_id: input.trial_id.clone(),
            kind: CalibrationTrialKind::SpatialBundleHoldout,
            regime: input.regime,
            warm_cold: input.warm_cold,
            pressure_tier: input.pressure_tier,
            seed: input.seed,
            expected_disposition: input.expected_disposition,
            disposition: CertificateDisposition::RejectedSemanticFailure,
            train_rms_px: None,
            holdout_rms_px: None,
            holdout_max_px: None,
            max_covariance_sigma_px: None,
            time_offset_error_ns: None,
            time_ambiguity_span_ns: None,
            max_interval_reprojection_px: None,
            supported_clock_hypotheses: 0,
            work_units_charged: 0,
            iterations: 0,
            convergence_label: "not_run".to_owned(),
            censoring_or_exclusion_reason: "holdout_leak_overlaps_fitting_landmark".to_owned(),
            generation_valid: false,
            covariance_psd_verified: false,
            trial_digest: String::new(),
        });
    }

    let cancel_flag = AtomicBool::new(input.pre_cancelled);
    let mut budget = WorkBudget::cancellable(input.work_budget_limit, &cancel_flag);
    let solve = bundle_adjust_anchored(&input.problem, input.options, &mut budget);

    match solve {
        Err(err) => {
            let (disposition, reason, iterations) = match err {
                BundleAdjustmentError::Cancelled => (
                    CertificateDisposition::Cancelled,
                    "cooperative_cancellation_observed".to_owned(),
                    0,
                ),
                BundleAdjustmentError::BudgetExhausted { kind, report } => (
                    CertificateDisposition::BudgetExhausted,
                    format!("budget_exhausted:{kind:?}"),
                    report.iterations,
                ),
                BundleAdjustmentError::Stalled(report) => (
                    CertificateDisposition::RejectedSemanticFailure,
                    "bundle_damping_stalled".to_owned(),
                    report.iterations,
                ),
                other => (
                    CertificateDisposition::RejectedSemanticFailure,
                    format!("bundle_error:{other}"),
                    0,
                ),
            };
            finalize_trial_record(CalTrialRecord {
                trial_id: input.trial_id.clone(),
                kind: CalibrationTrialKind::SpatialBundleHoldout,
                regime: input.regime,
                warm_cold: input.warm_cold,
                pressure_tier: input.pressure_tier,
                seed: input.seed,
                expected_disposition: input.expected_disposition,
                disposition,
                train_rms_px: None,
                holdout_rms_px: None,
                holdout_max_px: None,
                max_covariance_sigma_px: None,
                time_offset_error_ns: None,
                time_ambiguity_span_ns: None,
                max_interval_reprojection_px: None,
                supported_clock_hypotheses: 0,
                work_units_charged: budget.used(),
                iterations,
                convergence_label: "refused".to_owned(),
                censoring_or_exclusion_reason: reason,
                generation_valid: false,
                covariance_psd_verified: false,
                trial_digest: String::new(),
            })
        }
        Ok(adjustment) => {
            let report = adjustment.report();
            let conv_label = match report.convergence {
                Some(Convergence::Gradient) => "gradient",
                Some(Convergence::CostStalled) => "cost_stalled",
                Some(Convergence::StepTolerance) => "step_tolerance",
                Some(Convergence::ZeroResidual) => "zero_residual",
                None => "none",
            }
            .to_owned();

            // Check live camera generation validity before any certificate admission.
            match adjustment.validity(&input.current_generations) {
                BundleValidity::Invalidated(changes) => {
                    return finalize_trial_record(CalTrialRecord {
                        trial_id: input.trial_id.clone(),
                        kind: CalibrationTrialKind::SpatialBundleHoldout,
                        regime: input.regime,
                        warm_cold: input.warm_cold,
                        pressure_tier: input.pressure_tier,
                        seed: input.seed,
                        expected_disposition: input.expected_disposition,
                        disposition: CertificateDisposition::RejectedStaleGeneration,
                        train_rms_px: Some(report.final_rms_px),
                        holdout_rms_px: None,
                        holdout_max_px: None,
                        max_covariance_sigma_px: None,
                        time_offset_error_ns: None,
                        time_ambiguity_span_ns: None,
                        max_interval_reprojection_px: None,
                        supported_clock_hypotheses: 0,
                        work_units_charged: budget.used(),
                        iterations: report.iterations,
                        convergence_label: conv_label,
                        censoring_or_exclusion_reason: format!(
                            "stale_camera_generation:{} change(s)",
                            changes.len()
                        ),
                        generation_valid: false,
                        covariance_psd_verified: false,
                        trial_digest: String::new(),
                    });
                }
                BundleValidity::Current => {}
            }

            if input.holdouts.is_empty() {
                return finalize_trial_record(CalTrialRecord {
                    trial_id: input.trial_id.clone(),
                    kind: CalibrationTrialKind::SpatialBundleHoldout,
                    regime: input.regime,
                    warm_cold: input.warm_cold,
                    pressure_tier: input.pressure_tier,
                    seed: input.seed,
                    expected_disposition: input.expected_disposition,
                    disposition: CertificateDisposition::RejectedSemanticFailure,
                    train_rms_px: Some(report.final_rms_px),
                    holdout_rms_px: None,
                    holdout_max_px: None,
                    max_covariance_sigma_px: None,
                    time_offset_error_ns: None,
                    time_ambiguity_span_ns: None,
                    max_interval_reprojection_px: None,
                    supported_clock_hypotheses: 0,
                    work_units_charged: budget.used(),
                    iterations: report.iterations,
                    convergence_label: conv_label,
                    censoring_or_exclusion_reason: "empty_holdout_set".to_owned(),
                    generation_valid: true,
                    covariance_psd_verified: false,
                    trial_digest: String::new(),
                });
            }

            // Evaluate every held-out landmark via real BundleAdjustment::project_camera_uncertainty,
            // simultaneously certifying covariance PSD factorization and distorted projection residual.
            let mut sq_sum = 0.0_f64;
            let mut max_err = 0.0_f64;
            let mut max_sigma = 0.0_f64;

            for h in &input.holdouts {
                if !h.observed_pixel[0].is_finite() || !h.observed_pixel[1].is_finite() {
                    return finalize_trial_record(CalTrialRecord {
                        trial_id: input.trial_id.clone(),
                        kind: CalibrationTrialKind::SpatialBundleHoldout,
                        regime: input.regime,
                        warm_cold: input.warm_cold,
                        pressure_tier: input.pressure_tier,
                        seed: input.seed,
                        expected_disposition: input.expected_disposition,
                        disposition: CertificateDisposition::RejectedSemanticFailure,
                        train_rms_px: Some(report.final_rms_px),
                        holdout_rms_px: None,
                        holdout_max_px: None,
                        max_covariance_sigma_px: None,
                        time_offset_error_ns: None,
                        time_ambiguity_span_ns: None,
                        max_interval_reprojection_px: None,
                        supported_clock_hypotheses: 0,
                        work_units_charged: budget.used(),
                        iterations: report.iterations,
                        convergence_label: conv_label,
                        censoring_or_exclusion_reason: "non_finite_holdout_pixel".to_owned(),
                        generation_valid: true,
                        covariance_psd_verified: false,
                        trial_digest: String::new(),
                    });
                }
                match adjustment.project_camera_uncertainty(
                    h.camera,
                    input.problem.basis,
                    &input.current_generations,
                    h.world_point,
                    &mut budget,
                ) {
                    Ok(unc) => {
                        let proj = unc.projection().pixel();
                        let dx = proj[0] - h.observed_pixel[0];
                        let dy = proj[1] - h.observed_pixel[1];
                        let err = dx.hypot(dy);
                        if !err.is_finite() {
                            return finalize_trial_record(CalTrialRecord {
                                trial_id: input.trial_id.clone(),
                                kind: CalibrationTrialKind::SpatialBundleHoldout,
                                regime: input.regime,
                                warm_cold: input.warm_cold,
                                pressure_tier: input.pressure_tier,
                                seed: input.seed,
                                expected_disposition: input.expected_disposition,
                                disposition: CertificateDisposition::RejectedSemanticFailure,
                                train_rms_px: Some(report.final_rms_px),
                                holdout_rms_px: None,
                                holdout_max_px: None,
                                max_covariance_sigma_px: None,
                                time_offset_error_ns: None,
                                time_ambiguity_span_ns: None,
                                max_interval_reprojection_px: None,
                                supported_clock_hypotheses: 0,
                                work_units_charged: budget.used(),
                                iterations: report.iterations,
                                convergence_label: conv_label,
                                censoring_or_exclusion_reason: "non_finite_holdout_residual"
                                    .to_owned(),
                                generation_valid: true,
                                covariance_psd_verified: false,
                                trial_digest: String::new(),
                            });
                        }
                        sq_sum += err * err;
                        max_err = max_err.max(err);
                        let cov = unc.projection().covariance_px2();
                        let sigma = cov[0][0].max(cov[1][1]).max(0.0).sqrt();
                        max_sigma = max_sigma.max(sigma);
                    }
                    Err(ProjectionUncertaintyError::Geometry(GeometryError::Cancelled)) => {
                        return finalize_trial_record(CalTrialRecord {
                            trial_id: input.trial_id.clone(),
                            kind: CalibrationTrialKind::SpatialBundleHoldout,
                            regime: input.regime,
                            warm_cold: input.warm_cold,
                            pressure_tier: input.pressure_tier,
                            seed: input.seed,
                            expected_disposition: input.expected_disposition,
                            disposition: CertificateDisposition::Cancelled,
                            train_rms_px: Some(report.final_rms_px),
                            holdout_rms_px: None,
                            holdout_max_px: None,
                            max_covariance_sigma_px: None,
                            time_offset_error_ns: None,
                            time_ambiguity_span_ns: None,
                            max_interval_reprojection_px: None,
                            supported_clock_hypotheses: 0,
                            work_units_charged: budget.used(),
                            iterations: report.iterations,
                            convergence_label: conv_label,
                            censoring_or_exclusion_reason: "cancelled_during_uncertainty_eval"
                                .to_owned(),
                            generation_valid: true,
                            covariance_psd_verified: false,
                            trial_digest: String::new(),
                        });
                    }
                    Err(ProjectionUncertaintyError::Geometry(GeometryError::BudgetExhausted)) => {
                        return finalize_trial_record(CalTrialRecord {
                            trial_id: input.trial_id.clone(),
                            kind: CalibrationTrialKind::SpatialBundleHoldout,
                            regime: input.regime,
                            warm_cold: input.warm_cold,
                            pressure_tier: input.pressure_tier,
                            seed: input.seed,
                            expected_disposition: input.expected_disposition,
                            disposition: CertificateDisposition::BudgetExhausted,
                            train_rms_px: Some(report.final_rms_px),
                            holdout_rms_px: None,
                            holdout_max_px: None,
                            max_covariance_sigma_px: None,
                            time_offset_error_ns: None,
                            time_ambiguity_span_ns: None,
                            max_interval_reprojection_px: None,
                            supported_clock_hypotheses: 0,
                            work_units_charged: budget.used(),
                            iterations: report.iterations,
                            convergence_label: conv_label,
                            censoring_or_exclusion_reason:
                                "budget_exhausted_during_uncertainty_eval".to_owned(),
                            generation_valid: true,
                            covariance_psd_verified: false,
                            trial_digest: String::new(),
                        });
                    }
                    Err(other) => {
                        return finalize_trial_record(CalTrialRecord {
                            trial_id: input.trial_id.clone(),
                            kind: CalibrationTrialKind::SpatialBundleHoldout,
                            regime: input.regime,
                            warm_cold: input.warm_cold,
                            pressure_tier: input.pressure_tier,
                            seed: input.seed,
                            expected_disposition: input.expected_disposition,
                            disposition: CertificateDisposition::RejectedSemanticFailure,
                            train_rms_px: Some(report.final_rms_px),
                            holdout_rms_px: None,
                            holdout_max_px: None,
                            max_covariance_sigma_px: None,
                            time_offset_error_ns: None,
                            time_ambiguity_span_ns: None,
                            max_interval_reprojection_px: None,
                            supported_clock_hypotheses: 0,
                            work_units_charged: budget.used(),
                            iterations: report.iterations,
                            convergence_label: conv_label,
                            censoring_or_exclusion_reason: format!(
                                "uncertainty_verification_refused:{other}"
                            ),
                            generation_valid: true,
                            covariance_psd_verified: false,
                            trial_digest: String::new(),
                        });
                    }
                }
            }

            let holdout_rms = (sq_sum / input.holdouts.len() as f64).sqrt();
            let (disposition, reason) = if !(report.final_rms_px.is_finite()
                && spec.max_reprojection_rms_px.is_finite()
                && report.final_rms_px <= spec.max_reprojection_rms_px)
            {
                (
                    CertificateDisposition::RejectedBoundBreach,
                    format!(
                        "train_rms_exceeded:{:.6}>{:.6}",
                        report.final_rms_px, spec.max_reprojection_rms_px
                    ),
                )
            } else if !(max_err.is_finite()
                && spec.max_holdout_reprojection_px.is_finite()
                && max_err <= spec.max_holdout_reprojection_px)
            {
                (
                    CertificateDisposition::RejectedBoundBreach,
                    format!(
                        "holdout_max_exceeded:{:.6}>{:.6}",
                        max_err, spec.max_holdout_reprojection_px
                    ),
                )
            } else {
                (CertificateDisposition::Accepted, "none".to_owned())
            };

            finalize_trial_record(CalTrialRecord {
                trial_id: input.trial_id.clone(),
                kind: CalibrationTrialKind::SpatialBundleHoldout,
                regime: input.regime,
                warm_cold: input.warm_cold,
                pressure_tier: input.pressure_tier,
                seed: input.seed,
                expected_disposition: input.expected_disposition,
                disposition,
                train_rms_px: Some(report.final_rms_px),
                holdout_rms_px: Some(holdout_rms),
                holdout_max_px: Some(max_err),
                max_covariance_sigma_px: Some(max_sigma),
                time_offset_error_ns: None,
                time_ambiguity_span_ns: None,
                max_interval_reprojection_px: None,
                supported_clock_hypotheses: 0,
                work_units_charged: budget.used(),
                iterations: report.iterations,
                convergence_label: conv_label,
                censoring_or_exclusion_reason: reason,
                generation_valid: true,
                covariance_psd_verified: true,
                trial_digest: String::new(),
            })
        }
    }
}

/// Execute one real pure-Rust temporal clock-alignment + full-interval reprojection trial.
#[must_use]
pub fn execute_temporal_clock_trial(
    input: &TemporalCalibrationTrialInput,
    spec: &CalGateFixtureSpec,
) -> CalTrialRecord {
    let cancel_flag = AtomicBool::new(input.pre_cancelled);
    let mut budget = WorkBudget::cancellable(input.work_budget_limit, &cancel_flag);
    let scan = scan_clock_offsets(
        input.pair,
        &input.training,
        &input.validation,
        &input.candidate_offsets_ns,
        input.options,
        &mut budget,
    );

    match scan {
        Err(
            ClockAlignmentError::Geometry(GeometryError::Cancelled)
            | ClockAlignmentError::Native(
                TemporalValidationError::Geometry(GeometryError::Cancelled)
                | TemporalValidationError::Fit(TemporalTriangulationError::Geometry(
                    GeometryError::Cancelled,
                )),
            ),
        ) => finalize_trial_record(CalTrialRecord {
            trial_id: input.trial_id.clone(),
            kind: CalibrationTrialKind::TemporalClockAlignment,
            regime: input.regime,
            warm_cold: input.warm_cold,
            pressure_tier: input.pressure_tier,
            seed: input.seed,
            expected_disposition: input.expected_disposition,
            disposition: CertificateDisposition::Cancelled,
            train_rms_px: None,
            holdout_rms_px: None,
            holdout_max_px: None,
            max_covariance_sigma_px: None,
            time_offset_error_ns: None,
            time_ambiguity_span_ns: None,
            max_interval_reprojection_px: None,
            supported_clock_hypotheses: 0,
            work_units_charged: budget.used(),
            iterations: 0,
            convergence_label: "cancelled".to_owned(),
            censoring_or_exclusion_reason: "temporal_scan_cancelled".to_owned(),
            generation_valid: false,
            covariance_psd_verified: false,
            trial_digest: String::new(),
        }),
        Err(
            ClockAlignmentError::Geometry(GeometryError::BudgetExhausted)
            | ClockAlignmentError::Native(
                TemporalValidationError::Geometry(GeometryError::BudgetExhausted)
                | TemporalValidationError::Fit(TemporalTriangulationError::Geometry(
                    GeometryError::BudgetExhausted,
                )),
            ),
        ) => finalize_trial_record(CalTrialRecord {
            trial_id: input.trial_id.clone(),
            kind: CalibrationTrialKind::TemporalClockAlignment,
            regime: input.regime,
            warm_cold: input.warm_cold,
            pressure_tier: input.pressure_tier,
            seed: input.seed,
            expected_disposition: input.expected_disposition,
            disposition: CertificateDisposition::BudgetExhausted,
            train_rms_px: None,
            holdout_rms_px: None,
            holdout_max_px: None,
            max_covariance_sigma_px: None,
            time_offset_error_ns: None,
            time_ambiguity_span_ns: None,
            max_interval_reprojection_px: None,
            supported_clock_hypotheses: 0,
            work_units_charged: budget.used(),
            iterations: 0,
            convergence_label: "budget_exhausted".to_owned(),
            censoring_or_exclusion_reason: "temporal_scan_budget_exhausted".to_owned(),
            generation_valid: false,
            covariance_psd_verified: false,
            trial_digest: String::new(),
        }),
        Err(other) => finalize_trial_record(CalTrialRecord {
            trial_id: input.trial_id.clone(),
            kind: CalibrationTrialKind::TemporalClockAlignment,
            regime: input.regime,
            warm_cold: input.warm_cold,
            pressure_tier: input.pressure_tier,
            seed: input.seed,
            expected_disposition: input.expected_disposition,
            disposition: CertificateDisposition::RejectedSemanticFailure,
            train_rms_px: None,
            holdout_rms_px: None,
            holdout_max_px: None,
            max_covariance_sigma_px: None,
            time_offset_error_ns: None,
            time_ambiguity_span_ns: None,
            max_interval_reprojection_px: None,
            supported_clock_hypotheses: 0,
            work_units_charged: budget.used(),
            iterations: 0,
            convergence_label: "refused".to_owned(),
            censoring_or_exclusion_reason: format!("clock_alignment_error:{other}"),
            generation_valid: false,
            covariance_psd_verified: false,
            trial_digest: String::new(),
        }),
        Ok(result) => {
            let mut supported_offsets = Vec::new();
            let mut worst_supported_rep = 0.0_f64;

            for trial in &result.trials {
                if trial.consistent_for_all_capture_times() {
                    supported_offsets.push(trial.target_minus_reference_ns);
                    if let Ok(mv) = &trial.result {
                        for check in &mv.checks {
                            if let TemporalValidationOutcome::Observable {
                                residual_bounds_pixels,
                                compatibility: TemporalCompatibility::ConsistentForAllTimes,
                                ..
                            } = check.outcome
                            {
                                worst_supported_rep =
                                    worst_supported_rep.max(residual_bounds_pixels[1]);
                            }
                        }
                    }
                }
            }

            if supported_offsets.is_empty() {
                return finalize_trial_record(CalTrialRecord {
                    trial_id: input.trial_id.clone(),
                    kind: CalibrationTrialKind::TemporalClockAlignment,
                    regime: input.regime,
                    warm_cold: input.warm_cold,
                    pressure_tier: input.pressure_tier,
                    seed: input.seed,
                    expected_disposition: input.expected_disposition,
                    disposition: CertificateDisposition::RejectedBoundBreach,
                    train_rms_px: None,
                    holdout_rms_px: None,
                    holdout_max_px: None,
                    max_covariance_sigma_px: None,
                    time_offset_error_ns: None,
                    time_ambiguity_span_ns: None,
                    max_interval_reprojection_px: None,
                    supported_clock_hypotheses: 0,
                    work_units_charged: result.work_units,
                    iterations: result.trials.len(),
                    convergence_label: "no_consistent_clock_hypothesis".to_owned(),
                    censoring_or_exclusion_reason: "no_consistent_clock_offset_survived".to_owned(),
                    generation_valid: true,
                    covariance_psd_verified: true,
                    trial_digest: String::new(),
                });
            }

            // Preserve the entire surviving interval without silently choosing one hypothesis.
            let min_off = supported_offsets[0];
            let max_off = supported_offsets[supported_offsets.len() - 1];
            let span_u128 = max_off.abs_diff(min_off);
            let span_ns = u64::try_from(span_u128).unwrap_or(u64::MAX);
            // Worst-case offset residual across all surviving consistent hypotheses vs reference truth.
            let worst_err_u128 = supported_offsets
                .iter()
                .map(|&off| off.abs_diff(input.reference_true_offset_ns))
                .max()
                .unwrap_or(u128::MAX);
            let worst_err_ns = u64::try_from(worst_err_u128).unwrap_or(u64::MAX);

            let (disposition, reason) = if span_ns > spec.max_time_residual_ns.saturating_mul(2) {
                (
                    CertificateDisposition::RejectedBoundBreach,
                    format!(
                        "clock_ambiguity_span_exceeded:{span_ns}>{}",
                        spec.max_time_residual_ns.saturating_mul(2)
                    ),
                )
            } else if worst_err_ns > spec.max_time_residual_ns {
                (
                    CertificateDisposition::RejectedBoundBreach,
                    format!(
                        "clock_offset_residual_exceeded:{worst_err_ns}>{}",
                        spec.max_time_residual_ns
                    ),
                )
            } else if !(worst_supported_rep.is_finite()
                && spec.max_time_residual_reprojection_px.is_finite()
                && worst_supported_rep <= spec.max_time_residual_reprojection_px)
            {
                (
                    CertificateDisposition::RejectedBoundBreach,
                    format!(
                        "temporal_interval_reprojection_exceeded:{worst_supported_rep:.6}>{:.6}",
                        spec.max_time_residual_reprojection_px
                    ),
                )
            } else {
                (CertificateDisposition::Accepted, "none".to_owned())
            };

            finalize_trial_record(CalTrialRecord {
                trial_id: input.trial_id.clone(),
                kind: CalibrationTrialKind::TemporalClockAlignment,
                regime: input.regime,
                warm_cold: input.warm_cold,
                pressure_tier: input.pressure_tier,
                seed: input.seed,
                expected_disposition: input.expected_disposition,
                disposition,
                train_rms_px: None,
                holdout_rms_px: None,
                holdout_max_px: None,
                max_covariance_sigma_px: None,
                time_offset_error_ns: Some(worst_err_ns),
                time_ambiguity_span_ns: Some(span_ns),
                max_interval_reprojection_px: Some(worst_supported_rep),
                supported_clock_hypotheses: supported_offsets.len(),
                work_units_charged: result.work_units,
                iterations: result.trials.len(),
                convergence_label: "complete_finite_scan".to_owned(),
                censoring_or_exclusion_reason: reason,
                generation_valid: true,
                covariance_psd_verified: true,
                trial_digest: String::new(),
            })
        }
    }
}

fn finalize_trial_record(mut record: CalTrialRecord) -> CalTrialRecord {
    record.trial_digest = record.compute_digest();
    record
}

// ============================================================================
// Deterministic reference gate-fixture corpus builder (27 real solver trials)
// ============================================================================

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn uniform(&mut self, low: f64, high: f64) -> f64 {
        low + (high - low) * ((self.next_u64() >> 11) as f64 / ((1_u64 << 53) as f64))
    }

    fn gaussian(&mut self) -> f64 {
        let u1 = self.uniform(f64::MIN_POSITIVE, 1.0);
        let u2 = self.uniform(0.0, 1.0);
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    }
}

type M3 = [[f64; 3]; 3];

fn v3_cross(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    ]
}

fn v3_norm(a: [f64; 3]) -> f64 {
    (a[0] * a[0] + a[1] * a[1] + a[2] * a[2]).sqrt()
}

fn v3_unit(a: [f64; 3]) -> [f64; 3] {
    let n = v3_norm(a);
    [a[0] / n, a[1] / n, a[2] / n]
}

fn m3_vec(m: M3, v: [f64; 3]) -> [f64; 3] {
    std::array::from_fn(|i| m[i][0] * v[0] + m[i][1] * v[1] + m[i][2] * v[2])
}

fn m3_mul(a: M3, b: M3) -> M3 {
    std::array::from_fn(|i| std::array::from_fn(|j| (0..3).map(|k| a[i][k] * b[k][j]).sum()))
}

fn rodrigues(w: [f64; 3]) -> M3 {
    let angle = v3_norm(w);
    if angle == 0.0 {
        return [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];
    }
    let k = [w[0] / angle, w[1] / angle, w[2] / angle];
    let (s, c) = angle.sin_cos();
    let skew = [[0.0, -k[2], k[1]], [k[2], 0.0, -k[0]], [-k[1], k[0], 0.0]];
    let sq = m3_mul(skew, skew);
    std::array::from_fn(|i| {
        std::array::from_fn(|j| {
            let id = if i == j { 1.0 } else { 0.0 };
            id + s * skew[i][j] + (1.0 - c) * sq[i][j]
        })
    })
}

fn look_at(center: [f64; 3], target: [f64; 3]) -> Result<RigidPose, GeometryError> {
    let z = v3_unit([
        target[0] - center[0],
        target[1] - center[1],
        target[2] - center[2],
    ]);
    let x = v3_unit(v3_cross(z, [0.0, 0.0, 1.0]));
    let y = v3_cross(z, x);
    RigidPose::from_center([x, y, z], center)
}

fn project_distorted(
    pose: RigidPose,
    intrinsics: PinholeIntrinsics,
    distortion: RadialDistortion,
    world: [f64; 3],
) -> Result<[f64; 2], GeometryError> {
    let p = pose.transform(world)?;
    if p[2] <= 1e-9 {
        return Err(GeometryError::BehindCamera);
    }
    let xn = p[0] / p[2];
    let yn = p[1] / p[2];
    let r2 = xn * xn + yn * yn;
    let d = 1.0 + distortion.k1 * r2 + distortion.k2 * r2 * r2;
    let [fx, fy] = intrinsics.focal_lengths();
    let [cx, cy] = intrinsics.principal_point();
    Ok([fx * d * xn + cx, fy * d * yn + cy])
}

struct SpatialFixtureBuildParams {
    trial_id: String,
    seed: u64,
    regime: TrialRegime,
    warm_cold: WarmColdState,
    pressure_tier: PressureTier,
    expected_disposition: CertificateDisposition,
    cameras: usize,
    landmarks: usize,
    holdout_landmarks: usize,
    train_noise_px: f64,
    holdout_noise_px: f64,
    distortion: RadialDistortion,
    refinement: IntrinsicsRefinement,
    use_control_points: bool,
    collinear_control_points: bool,
    bump_extrinsics_gen: bool,
    bump_intrinsics_gen: bool,
    inject_holdout_leak: bool,
    inject_nonfinite_pixel: bool,
    work_budget_limit: u64,
    pre_cancelled: bool,
}

fn build_spatial_trial_input(
    params: &SpatialFixtureBuildParams,
) -> Result<SpatialCalibrationTrialInput, GeometryError> {
    let mut rng = SplitMix64(params.seed);
    let basis = GeometryBasis::new(77, 1)?;

    struct TruthCam {
        identity: CameraGeneration,
        pose: RigidPose,
        intrinsics: PinholeIntrinsics,
        distortion: RadialDistortion,
    }

    let mut truth_cams = Vec::with_capacity(params.cameras);
    for i in 0..params.cameras {
        let angle = std::f64::consts::TAU * (i as f64) / (params.cameras as f64) + 0.35;
        let radius = 6.5 + 1.2 * (i % 3) as f64;
        let height = [1.4, 4.2, 2.7, 5.4, 1.9, 3.5][i % 6];
        let center = [radius * angle.cos(), radius * angle.sin(), height];
        let aim = 1.9 * (i as f64);
        let target = [aim.cos() * 0.4, aim.sin() * 0.4, 0.3 * (i % 3) as f64 - 0.1];
        let fx = 820.0 + 25.0 * (i as f64);
        truth_cams.push(TruthCam {
            identity: CameraGeneration {
                camera: 100 + i as u64,
                intrinsics: 10,
                extrinsics: 20,
            },
            pose: look_at(center, target)?,
            intrinsics: PinholeIntrinsics::new(
                1920,
                1080,
                fx,
                fx * 1.003,
                960.0 + 5.0 * (i as f64),
                540.0 - 4.0 * (i as f64),
            )?,
            distortion: params.distortion,
        });
    }

    let mut truth_landmarks = Vec::with_capacity(params.landmarks);
    for i in 0..params.landmarks {
        truth_landmarks.push((
            1_000 + i as u64,
            [
                rng.uniform(-2.2, 2.2),
                rng.uniform(-2.2, 2.2),
                rng.uniform(-0.8, 1.8),
            ],
        ));
    }

    let mut control_points = Vec::new();
    if params.use_control_points {
        let cp_coords = if params.collinear_control_points {
            vec![[-2.0, 0.0, 0.5], [0.0, 0.0, 0.5], [2.0, 0.0, 0.5]]
        } else {
            vec![
                [-2.0, -1.5, 0.2],
                [2.1, -1.2, 1.4],
                [0.2, 2.0, 0.6],
                [-1.3, 1.6, 1.5],
            ]
        };
        for (idx, pos) in cp_coords.into_iter().enumerate() {
            control_points.push(BundleControlPoint {
                landmark: 5_000 + idx as u64,
                position: pos,
            });
        }
    }

    let mut observations = Vec::new();
    for cam in &truth_cams {
        for &(lm, world) in &truth_landmarks {
            let clean = project_distorted(cam.pose, cam.intrinsics, cam.distortion, world)?;
            let pixel = [
                clean[0] + params.train_noise_px * rng.gaussian(),
                clean[1] + params.train_noise_px * rng.gaussian(),
            ];
            observations.push(BundleObservation {
                camera: cam.identity.camera,
                landmark: lm,
                pixel,
            });
        }
        for cp in &control_points {
            let clean = project_distorted(cam.pose, cam.intrinsics, cam.distortion, cp.position)?;
            let pixel = [
                clean[0] + params.train_noise_px * rng.gaussian(),
                clean[1] + params.train_noise_px * rng.gaussian(),
            ];
            observations.push(BundleObservation {
                camera: cam.identity.camera,
                landmark: cp.landmark,
                pixel,
            });
        }
    }

    if params.inject_nonfinite_pixel
        && let Some(first) = observations.first_mut()
    {
        first.pixel[0] = f64::NAN;
    }

    // Build initial perturbed guesses for cameras & landmarks.
    let c0 = truth_cams[0].pose.center();
    let c1 = truth_cams[1].pose.center();
    let lever = m3_vec(
        truth_cams[1].pose.rotation(),
        [c0[0] - c1[0], c0[1] - c1[1], c0[2] - c1[2]],
    );
    let mut scale_axis = 0usize;
    let mut best_abs = lever[0].abs();
    for (axis, &val) in lever.iter().enumerate().skip(1) {
        if val.abs() > best_abs {
            best_abs = val.abs();
            scale_axis = axis;
        }
    }

    let mut cameras = Vec::with_capacity(truth_cams.len());
    for (i, truth) in truth_cams.iter().enumerate() {
        let [fx, fy] = truth.intrinsics.focal_lengths();
        let [cx, cy] = truth.intrinsics.principal_point();
        let calibrated_ref = i == 0 && params.refinement.focal != FocalRefinement::Fixed;
        let intrinsics = if calibrated_ref || params.refinement == IntrinsicsRefinement::FIXED {
            truth.intrinsics
        } else {
            let ff = 1.0 + rng.uniform(-0.025, 0.025);
            PinholeIntrinsics::new(
                1920,
                1080,
                fx * ff,
                fy * ff,
                cx + rng.uniform(-8.0, 8.0),
                cy + rng.uniform(-8.0, 8.0),
            )?
        };
        let distortion = if calibrated_ref || !params.refinement.radial {
            truth.distortion
        } else {
            RadialDistortion {
                k1: truth.distortion.k1 * 0.85,
                k2: truth.distortion.k2 * 0.85,
            }
        };
        let pose = if !params.use_control_points && i == 0 {
            truth.pose
        } else {
            let w = [
                rng.uniform(-0.025, 0.025),
                rng.uniform(-0.025, 0.025),
                rng.uniform(-0.025, 0.025),
            ];
            let rot = m3_mul(rodrigues(w), truth.pose.rotation());
            let c = truth.pose.center();
            let moved = [
                c[0] + rng.uniform(-0.18, 0.18),
                c[1] + rng.uniform(-0.18, 0.18),
                c[2] + rng.uniform(-0.18, 0.18),
            ];
            let mut tr = m3_vec(rot, moved).map(|x| -x);
            if !params.use_control_points && i == 1 {
                tr[scale_axis] = truth.pose.translation()[scale_axis];
            }
            RigidPose::new(rot, tr)?
        };
        let refinement = if calibrated_ref {
            IntrinsicsRefinement::FIXED
        } else {
            params.refinement
        };
        cameras.push(BundleCamera {
            identity: truth.identity,
            intrinsics,
            distortion,
            pose,
            refinement,
        });
    }

    let landmarks: Vec<BundleLandmark> = truth_landmarks
        .iter()
        .map(|&(lm, pos)| BundleLandmark {
            landmark: lm,
            position: [
                pos[0] + rng.uniform(-0.12, 0.12),
                pos[1] + rng.uniform(-0.12, 0.12),
                pos[2] + rng.uniform(-0.12, 0.12),
            ],
        })
        .collect();

    let gauge = if params.use_control_points {
        BundleGaugeChoice::ControlPoints
    } else {
        BundleGaugeChoice::ReferencePose(fss_geometry::BundleGauge {
            reference_camera: truth_cams[0].identity.camera,
            scale_camera: truth_cams[1].identity.camera,
            scale_axis,
        })
    };

    // Build independent held-out landmarks (IDs 9_000+ unless injecting HoldoutLeak).
    let mut holdouts = Vec::with_capacity(params.holdout_landmarks * truth_cams.len());
    for h_idx in 0..params.holdout_landmarks {
        let world = [
            rng.uniform(-1.8, 1.8),
            rng.uniform(-1.8, 1.8),
            rng.uniform(-0.5, 1.5),
        ];
        let lm_id = if params.inject_holdout_leak && h_idx == 0 {
            1_000 // collides with training landmark 1_000
        } else {
            9_000 + h_idx as u64
        };
        for cam in &truth_cams {
            let clean = project_distorted(cam.pose, cam.intrinsics, cam.distortion, world)?;
            let observed_pixel = [
                clean[0] + params.holdout_noise_px * rng.gaussian(),
                clean[1] + params.holdout_noise_px * rng.gaussian(),
            ];
            holdouts.push(SpatialHoldoutObservation {
                landmark: lm_id,
                camera: cam.identity.camera,
                world_point: world,
                observed_pixel,
            });
        }
    }

    let mut current_generations: Vec<CameraGeneration> =
        truth_cams.iter().map(|c| c.identity).collect();
    if params.bump_extrinsics_gen
        && let Some(last) = current_generations.last_mut()
    {
        last.extrinsics += 1;
    }
    if params.bump_intrinsics_gen
        && let Some(first) = current_generations.first_mut()
    {
        first.intrinsics += 1;
    }

    Ok(SpatialCalibrationTrialInput {
        trial_id: params.trial_id.clone(),
        seed: params.seed,
        regime: params.regime,
        warm_cold: params.warm_cold,
        pressure_tier: params.pressure_tier,
        expected_disposition: params.expected_disposition,
        problem: AnchoredBundleProblem {
            basis,
            cameras,
            landmarks,
            control_points,
            observations,
            gauge,
        },
        holdouts,
        current_generations,
        options: BundleOptions::default(),
        work_budget_limit: params.work_budget_limit,
        pre_cancelled: params.pre_cancelled,
    })
}

struct TemporalFixtureBuildParams {
    trial_id: String,
    seed: u64,
    regime: TrialRegime,
    warm_cold: WarmColdState,
    pressure_tier: PressureTier,
    expected_disposition: CertificateDisposition,
    epoch_ns: i128,
    true_offset_ns: i128,
    candidate_offsets_ns: Vec<i128>,
    moving: bool,
    validation_half_width_ns: i128,
    max_reprojection_pixels: f64,
    work_budget_limit: u64,
    pre_cancelled: bool,
}

fn build_temporal_trial_input(
    params: &TemporalFixtureBuildParams,
) -> Result<TemporalCalibrationTrialInput, GeometryError> {
    let rotation = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];
    let intrinsics = PinholeIntrinsics::new(1280, 960, 640.0, 640.0, 640.0, 480.0)?;
    let pair = ClockAlignmentPair {
        reference_camera: 1,
        target_camera: 2,
        reference_clock: 10,
        target_clock: 20,
    };

    let obs = |camera: u64, time_ns: i128| -> Result<CalibratedView, GeometryError> {
        let center = if camera == 1 {
            [-2.0, 0.0, 0.0]
        } else {
            [2.0, 1.0, 0.0]
        };
        let pose = RigidPose::from_center(rotation, center)?;
        let secs = if params.moving {
            (time_ns as f64) * 1e-9
        } else {
            0.0
        };
        let pt = [0.3 + 0.7 * secs, 0.2 - 0.15 * secs, 7.0 + 0.25 * secs];
        Ok(CalibratedView {
            camera,
            pose,
            intrinsics,
            pixel: pose.project(intrinsics, pt)?,
            sigma_pixels: 1.0,
        })
    };

    let mut training = Vec::new();
    let mut validation = Vec::new();
    for camera in [1_u64, 2_u64] {
        let shift = if camera == 2 {
            params.true_offset_ns
        } else {
            0
        };
        for t in [-200_000_000_i128, -100_000_000, 0, 100_000_000, 200_000_000] {
            training.push(TimedCalibratedView {
                view: obs(camera, t)?,
                capture_time_ns: params.epoch_ns + t + shift,
            });
        }
        for t in [-150_000_000_i128, 150_000_000] {
            let local = params.epoch_ns + t + shift;
            validation.push(IntervalCalibratedView {
                view: obs(camera, t)?,
                capture_interval_ns: [
                    local - params.validation_half_width_ns,
                    local + params.validation_half_width_ns,
                ],
            });
        }
    }

    Ok(TemporalCalibrationTrialInput {
        trial_id: params.trial_id.clone(),
        seed: params.seed,
        regime: params.regime,
        warm_cold: params.warm_cold,
        pressure_tier: params.pressure_tier,
        expected_disposition: params.expected_disposition,
        pair,
        training,
        validation,
        candidate_offsets_ns: params.candidate_offsets_ns.clone(),
        reference_true_offset_ns: params.true_offset_ns,
        options: TemporalTriangulationOptions {
            max_reprojection_pixels: params.max_reprojection_pixels,
            ..TemporalTriangulationOptions::default()
        },
        work_budget_limit: params.work_budget_limit,
        pre_cancelled: params.pre_cancelled,
    })
}

/// Run the deterministic 27-trial `SLO-CAL-001` reference qualification campaign
/// (10 nominal spatial + 6 nominal temporal + 11 fault/adversarial/stale/cancel/pressure trials)
/// and return the sealed [`SloCal001QualificationManifest`].
pub fn run_reference_slo_cal_001_campaign(
    spec: CalGateFixtureSpec,
) -> Result<SloCal001QualificationManifest, GeometryError> {
    let mut trials = Vec::with_capacity(27);

    // 1. 10 nominal spatial multi-camera bundle + holdout sessions (cold & warm, pinhole,
    //    aspect-held focal refinement, radial distortion, and surveyed control-point gauge).
    type SpatialNominalRow = (
        u64,
        usize,
        usize,
        f64,
        RadialDistortion,
        IntrinsicsRefinement,
        bool,
        WarmColdState,
    );
    let spatial_nominal_configs: [SpatialNominalRow; 10] = [
        (
            2_026_083_101,
            3,
            24,
            0.15,
            RadialDistortion::NONE,
            IntrinsicsRefinement::FIXED,
            false,
            WarmColdState::ColdFresh,
        ),
        (
            2_026_083_102,
            4,
            28,
            0.20,
            RadialDistortion::NONE,
            IntrinsicsRefinement::FOCAL_AND_PRINCIPAL_POINT,
            false,
            WarmColdState::WarmRepeated,
        ),
        (
            2_026_083_103,
            6,
            48,
            0.08,
            RadialDistortion {
                k1: -0.08,
                k2: 0.01,
            },
            IntrinsicsRefinement::FULL,
            false,
            WarmColdState::ColdFresh,
        ),
        (
            2_026_083_104,
            3,
            26,
            0.22,
            RadialDistortion::NONE,
            IntrinsicsRefinement::FIXED,
            true,
            WarmColdState::WarmRepeated,
        ),
        (
            2_026_083_105,
            5,
            32,
            0.25,
            RadialDistortion {
                k1: -0.08,
                k2: 0.01,
            },
            IntrinsicsRefinement::FOCAL_AND_PRINCIPAL_POINT,
            true,
            WarmColdState::ColdFresh,
        ),
        (
            2_026_083_106,
            4,
            24,
            0.12,
            RadialDistortion::NONE,
            IntrinsicsRefinement::FOCAL_AND_PRINCIPAL_POINT,
            false,
            WarmColdState::WarmRepeated,
        ),
        (
            2_026_083_107,
            3,
            28,
            0.30,
            RadialDistortion::NONE,
            IntrinsicsRefinement::FIXED,
            true,
            WarmColdState::ColdFresh,
        ),
        (
            2_026_083_108,
            6,
            48,
            0.08,
            RadialDistortion {
                k1: 0.06,
                k2: -0.01,
            },
            IntrinsicsRefinement::FULL,
            false,
            WarmColdState::WarmRepeated,
        ),
        (
            2_026_083_109,
            5,
            28,
            0.16,
            RadialDistortion::NONE,
            IntrinsicsRefinement::FOCAL_AND_PRINCIPAL_POINT,
            true,
            WarmColdState::ColdFresh,
        ),
        (
            2_026_083_110,
            4,
            26,
            0.24,
            RadialDistortion {
                k1: -0.05,
                k2: 0.005,
            },
            IntrinsicsRefinement::FIXED,
            false,
            WarmColdState::WarmRepeated,
        ),
    ];

    for (idx, (seed, cams, lms, noise, dist, refn, use_cp, wc)) in
        spatial_nominal_configs.into_iter().enumerate()
    {
        let input = build_spatial_trial_input(&SpatialFixtureBuildParams {
            trial_id: format!("cal_spatial_nominal_{:02}", idx + 1),
            seed,
            regime: TrialRegime::Nominal,
            warm_cold: wc,
            pressure_tier: PressureTier::Nominal,
            expected_disposition: CertificateDisposition::Accepted,
            cameras: cams,
            landmarks: lms,
            holdout_landmarks: 6,
            train_noise_px: noise,
            holdout_noise_px: noise,
            distortion: dist,
            refinement: refn,
            use_control_points: use_cp,
            collinear_control_points: false,
            bump_extrinsics_gen: false,
            bump_intrinsics_gen: false,
            inject_holdout_leak: false,
            inject_nonfinite_pixel: false,
            work_budget_limit: 200_000_000,
            pre_cancelled: false,
        })?;
        trials.push(execute_spatial_bundle_trial(&input, &spec));
    }

    // 2. 6 nominal moving-feature clock-alignment sessions across distinct epochs & offsets.
    let temporal_nominal_configs: [(u64, i128, i128, WarmColdState); 6] = [
        (2_026_083_121, 0, 50_000_000, WarmColdState::ColdFresh),
        (
            2_026_083_122,
            1_i128 << 80,
            -35_000_000,
            WarmColdState::WarmRepeated,
        ),
        (
            2_026_083_123,
            1_i128 << 100,
            120_000_000,
            WarmColdState::ColdFresh,
        ),
        (
            2_026_083_124,
            1_700_000_000_000_000_000_i128,
            0,
            WarmColdState::WarmRepeated,
        ),
        (
            2_026_083_125,
            1_i128 << 64,
            75_000_000,
            WarmColdState::ColdFresh,
        ),
        (
            2_026_083_126,
            1_i128 << 96,
            -80_000_000,
            WarmColdState::WarmRepeated,
        ),
    ];

    for (idx, (seed, epoch, true_offset, wc)) in temporal_nominal_configs.into_iter().enumerate() {
        let input = build_temporal_trial_input(&TemporalFixtureBuildParams {
            trial_id: format!("cal_temporal_nominal_{:02}", idx + 1),
            seed,
            regime: TrialRegime::Nominal,
            warm_cold: wc,
            pressure_tier: PressureTier::Nominal,
            expected_disposition: CertificateDisposition::Accepted,
            epoch_ns: epoch,
            true_offset_ns: true_offset,
            candidate_offsets_ns: vec![
                true_offset - 50_000_000,
                true_offset,
                true_offset + 50_000_000,
            ],
            moving: true,
            validation_half_width_ns: 0,
            max_reprojection_pixels: 0.25,
            work_budget_limit: 100_000_000,
            pre_cancelled: false,
        })?;
        trials.push(execute_temporal_clock_trial(&input, &spec));
    }

    // 3. 11 mandatory fault / stale-generation / adversarial / cancel / pressure trials.
    // 3a. High-noise spatial training residual breach.
    let f_train_breach = build_spatial_trial_input(&SpatialFixtureBuildParams {
        trial_id: "cal_fault_train_rms_breach".to_owned(),
        seed: 2_026_083_141,
        regime: TrialRegime::FaultBoundBreach,
        warm_cold: WarmColdState::ColdFresh,
        pressure_tier: PressureTier::AdversarialFault,
        expected_disposition: CertificateDisposition::RejectedBoundBreach,
        cameras: 3,
        landmarks: 24,
        holdout_landmarks: 4,
        train_noise_px: 6.5,
        holdout_noise_px: 6.5,
        distortion: RadialDistortion::NONE,
        refinement: IntrinsicsRefinement::FIXED,
        use_control_points: false,
        collinear_control_points: false,
        bump_extrinsics_gen: false,
        bump_intrinsics_gen: false,
        inject_holdout_leak: false,
        inject_nonfinite_pixel: false,
        work_budget_limit: 200_000_000,
        pre_cancelled: false,
    })?;
    trials.push(execute_spatial_bundle_trial(&f_train_breach, &spec));

    // 3b. Clean training fit but held-out landmark residual breach (prevents train-only overfitting).
    let f_holdout_breach = build_spatial_trial_input(&SpatialFixtureBuildParams {
        trial_id: "cal_fault_holdout_residual_breach".to_owned(),
        seed: 2_026_083_142,
        regime: TrialRegime::FaultBoundBreach,
        warm_cold: WarmColdState::WarmRepeated,
        pressure_tier: PressureTier::AdversarialFault,
        expected_disposition: CertificateDisposition::RejectedBoundBreach,
        cameras: 3,
        landmarks: 24,
        holdout_landmarks: 6,
        train_noise_px: 0.10,
        holdout_noise_px: 12.0,
        distortion: RadialDistortion::NONE,
        refinement: IntrinsicsRefinement::FIXED,
        use_control_points: false,
        collinear_control_points: false,
        bump_extrinsics_gen: false,
        bump_intrinsics_gen: false,
        inject_holdout_leak: false,
        inject_nonfinite_pixel: false,
        work_budget_limit: 200_000_000,
        pre_cancelled: false,
    })?;
    trials.push(execute_spatial_bundle_trial(&f_holdout_breach, &spec));

    // 3c. Clock-offset residual breach (none of the candidate offsets matches true clock shift).
    let f_clock_breach = build_temporal_trial_input(&TemporalFixtureBuildParams {
        trial_id: "cal_fault_clock_offset_breach".to_owned(),
        seed: 2_026_083_143,
        regime: TrialRegime::FaultBoundBreach,
        warm_cold: WarmColdState::ColdFresh,
        pressure_tier: PressureTier::AdversarialFault,
        expected_disposition: CertificateDisposition::RejectedBoundBreach,
        epoch_ns: 1_i128 << 80,
        true_offset_ns: 95_000_000,
        candidate_offsets_ns: vec![0, 20_000_000, 40_000_000],
        moving: true,
        validation_half_width_ns: 0,
        max_reprojection_pixels: 0.25,
        work_budget_limit: 100_000_000,
        pre_cancelled: false,
    })?;
    trials.push(execute_temporal_clock_trial(&f_clock_breach, &spec));

    // 3d. Static-feature adversarial ambiguity (all offsets look consistent; must NOT pick a winner).
    let f_static_ambig = build_temporal_trial_input(&TemporalFixtureBuildParams {
        trial_id: "cal_adv_static_clock_ambiguity".to_owned(),
        seed: 2_026_083_144,
        regime: TrialRegime::AdversarialAmbiguity,
        warm_cold: WarmColdState::ColdFresh,
        pressure_tier: PressureTier::AdversarialFault,
        expected_disposition: CertificateDisposition::RejectedBoundBreach,
        epoch_ns: 0,
        true_offset_ns: 50_000_000,
        candidate_offsets_ns: vec![0, 50_000_000, 100_000_000],
        moving: false,
        validation_half_width_ns: 0,
        max_reprojection_pixels: 0.25,
        work_budget_limit: 100_000_000,
        pre_cancelled: false,
    })?;
    trials.push(execute_temporal_clock_trial(&f_static_ambig, &spec));

    // 3e. Moved camera / changed extrinsics generation after solve.
    let f_moved_cam = build_spatial_trial_input(&SpatialFixtureBuildParams {
        trial_id: "cal_stale_moved_camera_extrinsics".to_owned(),
        seed: 2_026_083_145,
        regime: TrialRegime::StaleGeneration,
        warm_cold: WarmColdState::WarmRepeated,
        pressure_tier: PressureTier::AdversarialFault,
        expected_disposition: CertificateDisposition::RejectedStaleGeneration,
        cameras: 3,
        landmarks: 24,
        holdout_landmarks: 4,
        train_noise_px: 0.15,
        holdout_noise_px: 0.15,
        distortion: RadialDistortion::NONE,
        refinement: IntrinsicsRefinement::FIXED,
        use_control_points: false,
        collinear_control_points: false,
        bump_extrinsics_gen: true,
        bump_intrinsics_gen: false,
        inject_holdout_leak: false,
        inject_nonfinite_pixel: false,
        work_budget_limit: 200_000_000,
        pre_cancelled: false,
    })?;
    trials.push(execute_spatial_bundle_trial(&f_moved_cam, &spec));

    // 3f. Cropped/zoomed camera / changed intrinsics generation after solve.
    let f_crop_cam = build_spatial_trial_input(&SpatialFixtureBuildParams {
        trial_id: "cal_stale_cropped_camera_intrinsics".to_owned(),
        seed: 2_026_083_146,
        regime: TrialRegime::StaleGeneration,
        warm_cold: WarmColdState::WarmRepeated,
        pressure_tier: PressureTier::AdversarialFault,
        expected_disposition: CertificateDisposition::RejectedStaleGeneration,
        cameras: 3,
        landmarks: 24,
        holdout_landmarks: 4,
        train_noise_px: 0.15,
        holdout_noise_px: 0.15,
        distortion: RadialDistortion::NONE,
        refinement: IntrinsicsRefinement::FIXED,
        use_control_points: false,
        collinear_control_points: false,
        bump_extrinsics_gen: false,
        bump_intrinsics_gen: true,
        inject_holdout_leak: false,
        inject_nonfinite_pixel: false,
        work_budget_limit: 200_000_000,
        pre_cancelled: false,
    })?;
    trials.push(execute_spatial_bundle_trial(&f_crop_cam, &spec));

    // 3g. Collinear control points (degenerate gauge).
    let f_collinear = build_spatial_trial_input(&SpatialFixtureBuildParams {
        trial_id: "cal_adv_collinear_control_points".to_owned(),
        seed: 2_026_083_147,
        regime: TrialRegime::AdversarialMalformed,
        warm_cold: WarmColdState::ColdFresh,
        pressure_tier: PressureTier::AdversarialFault,
        expected_disposition: CertificateDisposition::RejectedSemanticFailure,
        cameras: 3,
        landmarks: 20,
        holdout_landmarks: 4,
        train_noise_px: 0.15,
        holdout_noise_px: 0.15,
        distortion: RadialDistortion::NONE,
        refinement: IntrinsicsRefinement::FIXED,
        use_control_points: true,
        collinear_control_points: true,
        bump_extrinsics_gen: false,
        bump_intrinsics_gen: false,
        inject_holdout_leak: false,
        inject_nonfinite_pixel: false,
        work_budget_limit: 200_000_000,
        pre_cancelled: false,
    })?;
    trials.push(execute_spatial_bundle_trial(&f_collinear, &spec));

    // 3h. Holdout leak (validation landmark overlaps training set).
    let f_holdout_leak = build_spatial_trial_input(&SpatialFixtureBuildParams {
        trial_id: "cal_adv_holdout_leak_refused".to_owned(),
        seed: 2_026_083_148,
        regime: TrialRegime::AdversarialMalformed,
        warm_cold: WarmColdState::ColdFresh,
        pressure_tier: PressureTier::AdversarialFault,
        expected_disposition: CertificateDisposition::RejectedSemanticFailure,
        cameras: 3,
        landmarks: 20,
        holdout_landmarks: 4,
        train_noise_px: 0.15,
        holdout_noise_px: 0.15,
        distortion: RadialDistortion::NONE,
        refinement: IntrinsicsRefinement::FIXED,
        use_control_points: false,
        collinear_control_points: false,
        bump_extrinsics_gen: false,
        bump_intrinsics_gen: false,
        inject_holdout_leak: true,
        inject_nonfinite_pixel: false,
        work_budget_limit: 200_000_000,
        pre_cancelled: false,
    })?;
    trials.push(execute_spatial_bundle_trial(&f_holdout_leak, &spec));

    // 3i. Corrupt non-finite pixel observation.
    let f_nonfinite = build_spatial_trial_input(&SpatialFixtureBuildParams {
        trial_id: "cal_adv_nonfinite_observation".to_owned(),
        seed: 2_026_083_149,
        regime: TrialRegime::AdversarialMalformed,
        warm_cold: WarmColdState::ColdFresh,
        pressure_tier: PressureTier::AdversarialFault,
        expected_disposition: CertificateDisposition::RejectedSemanticFailure,
        cameras: 3,
        landmarks: 20,
        holdout_landmarks: 4,
        train_noise_px: 0.15,
        holdout_noise_px: 0.15,
        distortion: RadialDistortion::NONE,
        refinement: IntrinsicsRefinement::FIXED,
        use_control_points: false,
        collinear_control_points: false,
        bump_extrinsics_gen: false,
        bump_intrinsics_gen: false,
        inject_holdout_leak: false,
        inject_nonfinite_pixel: true,
        work_budget_limit: 200_000_000,
        pre_cancelled: false,
    })?;
    trials.push(execute_spatial_bundle_trial(&f_nonfinite, &spec));

    // 3j. Cooperative cancellation.
    let f_cancel = build_spatial_trial_input(&SpatialFixtureBuildParams {
        trial_id: "cal_fault_cooperative_cancellation".to_owned(),
        seed: 2_026_083_150,
        regime: TrialRegime::Cancellation,
        warm_cold: WarmColdState::ColdFresh,
        pressure_tier: PressureTier::Nominal,
        expected_disposition: CertificateDisposition::Cancelled,
        cameras: 3,
        landmarks: 20,
        holdout_landmarks: 4,
        train_noise_px: 0.15,
        holdout_noise_px: 0.15,
        distortion: RadialDistortion::NONE,
        refinement: IntrinsicsRefinement::FIXED,
        use_control_points: false,
        collinear_control_points: false,
        bump_extrinsics_gen: false,
        bump_intrinsics_gen: false,
        inject_holdout_leak: false,
        inject_nonfinite_pixel: false,
        work_budget_limit: 200_000_000,
        pre_cancelled: true,
    })?;
    trials.push(execute_spatial_bundle_trial(&f_cancel, &spec));

    // 3k. Tight WorkBudget resource pressure exhaustion.
    let f_pressure = build_spatial_trial_input(&SpatialFixtureBuildParams {
        trial_id: "cal_fault_work_budget_pressure".to_owned(),
        seed: 2_026_083_151,
        regime: TrialRegime::ResourcePressure,
        warm_cold: WarmColdState::ColdFresh,
        pressure_tier: PressureTier::ConstrainedBudget,
        expected_disposition: CertificateDisposition::BudgetExhausted,
        cameras: 4,
        landmarks: 24,
        holdout_landmarks: 4,
        train_noise_px: 0.15,
        holdout_noise_px: 0.15,
        distortion: RadialDistortion::NONE,
        refinement: IntrinsicsRefinement::FOCAL_AND_PRINCIPAL_POINT,
        use_control_points: false,
        collinear_control_points: false,
        bump_extrinsics_gen: false,
        bump_intrinsics_gen: false,
        inject_holdout_leak: false,
        inject_nonfinite_pixel: false,
        work_budget_limit: 500, // deliberately tiny work-unit ceiling
        pre_cancelled: false,
    })?;
    trials.push(execute_spatial_bundle_trial(&f_pressure, &spec));

    SloCal001QualificationManifest::seal(
        spec,
        trials,
        SloCal001PublicStatus::QualifiedScopedFixture,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_prefixed_hex(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_prefixed_hex(b"abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_prefixed_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "sha256:248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn nearest_rank_and_wilson_lcb_math_are_exact() {
        let samples = [10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0, 90.0, 100.0];
        let summary = PercentileSummary::from_samples(&samples);
        assert!(summary.is_some());
        if let Some(s) = summary {
            assert_eq!(s.count, 10);
            assert_eq!(s.min, 10.0);
            assert_eq!(s.p50, 50.0);
            assert_eq!(s.p95, 100.0);
            assert_eq!(s.p99, 100.0);
            assert_eq!(s.max, 100.0);
        }
        assert!(PercentileSummary::from_samples(&[]).is_none());
        assert!(PercentileSummary::from_samples(&[1.0, f64::NAN]).is_none());

        assert_eq!(wilson_lower_bound_95(0, 0), 0.0);
        assert_eq!(wilson_lower_bound_95(5, 3), 0.0);
        let w16 = wilson_lower_bound_95(16, 16);
        assert!(w16 > 0.80 && w16 < 0.82, "expected ~0.8064, got {w16}");
        let w8 = wilson_lower_bound_95(8, 8);
        assert!(w8 > 0.67 && w8 < 0.69, "expected ~0.6756, got {w8}");
        assert!(wilson_lower_bound_95(15, 16) < w16);
    }

    #[test]
    fn reference_campaign_seals_and_passes_gate_070_deterministically() {
        let spec = CalGateFixtureSpec::reference_default(
            1_700_000_000_000_000_000,
            sha256_prefixed_hex(b"source-test"),
            sha256_prefixed_hex(b"toolchain-test"),
            sha256_prefixed_hex(b"lock-test"),
            sha256_prefixed_hex(b"slos-test"),
            sha256_prefixed_hex(b"costs-test"),
        );
        let expected = Gate070ExpectedScope::from_fixture(&spec);
        let manifest_a = run_reference_slo_cal_001_campaign(spec.clone());
        assert!(manifest_a.is_ok());
        let manifest_b = run_reference_slo_cal_001_campaign(spec);
        assert!(manifest_b.is_ok());
        if let (Ok(a), Ok(b)) = (manifest_a, manifest_b) {
            assert_eq!(a.manifest_digest, b.manifest_digest);
            assert_eq!(a.raw_trials.len(), 27);
            assert_eq!(a.statistics.nominal_total_trials, 16);
            let non_accepted: Vec<_> = a
                .raw_trials
                .iter()
                .filter(|t| {
                    t.regime.is_nominal() && t.disposition != CertificateDisposition::Accepted
                })
                .map(|t| {
                    (
                        t.trial_id.as_str(),
                        t.disposition,
                        t.censoring_or_exclusion_reason.as_str(),
                        t.train_rms_px,
                        t.holdout_max_px,
                    )
                })
                .collect();
            assert_eq!(
                a.statistics.nominal_accepted_trials, 16,
                "non-accepted nominal trials: {non_accepted:?}"
            );
            assert_eq!(a.statistics.fault_total_trials, 11);
            assert_eq!(a.statistics.fault_contained_trials, 11);
            assert_eq!(a.statistics.false_accept_count, 0);
            let verdict = verify_gate_070(&a, &expected, 1_700_000_000_000_000_000 + 1_000);
            assert!(
                verdict.is_qualified(),
                "rejections: {:?}",
                verdict.rejections
            );

            // Regression: self-weakened INFINITY/NaN/u64::MAX fixture thresholds must be rejected.
            let mut weak_spec = a.fixture.clone();
            weak_spec.max_reprojection_rms_px = f64::INFINITY;
            weak_spec.max_holdout_reprojection_px = f64::INFINITY;
            weak_spec.max_time_residual_ns = u64::MAX;
            weak_spec.max_time_residual_reprojection_px = f64::INFINITY;
            weak_spec.min_wilson_lcb_95 = f64::NAN;
            let weak_scope = Gate070ExpectedScope::from_fixture(&weak_spec);
            if let Ok(weak_manifest) = SloCal001QualificationManifest::seal(
                weak_spec,
                a.raw_trials.clone(),
                SloCal001PublicStatus::QualifiedScopedFixture,
            ) {
                let weak_verdict = verify_gate_070(
                    &weak_manifest,
                    &weak_scope,
                    1_700_000_000_000_000_000 + 1_000,
                );
                assert!(!weak_verdict.is_qualified());
                assert!(weak_verdict.rejections.iter().any(|r| {
                    matches!(r, Gate070Rejection::MetadataMismatch(m) if m.contains("out_of_bounds"))
                }));
            }

            // Regression: NaN train_rms_px must propagate into worst_nominal_train_rms_px and fail.
            let mut nan_trials = a.raw_trials.clone();
            if let Some(t) = nan_trials.iter_mut().find(|t| {
                t.regime.is_nominal() && t.kind == CalibrationTrialKind::SpatialBundleHoldout
            }) {
                t.train_rms_px = Some(f64::NAN);
                t.trial_digest = t.compute_digest();
            }
            if let Ok(nan_manifest) = SloCal001QualificationManifest::seal(
                a.fixture.clone(),
                nan_trials,
                SloCal001PublicStatus::QualifiedScopedFixture,
            ) {
                let nan_verdict =
                    verify_gate_070(&nan_manifest, &expected, 1_700_000_000_000_000_000 + 1_000);
                assert!(!nan_verdict.is_qualified());
                assert!(
                    nan_verdict
                        .rejections
                        .contains(&Gate070Rejection::ReprojectionBoundExceeded)
                );
            }
        }
    }
}
