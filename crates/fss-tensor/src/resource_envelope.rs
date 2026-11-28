#![forbid(unsafe_code)]
//! Normative model-runtime invariant `MODEL-INV-008` (`fss-x4a.14.23.14`):
//! **resource envelopes are hard**.
//!
//! Authoritative mirrors (byte-identical at SHA-256
//! `12290ad6c104a642f6c7ef8f9e2f142a7815e923481b0932d3999dba648a609d`):
//! - `PURE_RUST_MODEL_RUNTIME.md`
//! - `docs/PURE_RUST_MODEL_RUNTIME.md`
//!
//! Exact source contract:
//! *"Every job reserves bounded input bytes, decoded pixels, tokens, activation memory, scratch
//! memory, operator work, deadline, and output bytes. A bound violation yields typed failure or
//! abstention, never host-wide OOM or unbounded queueing."*
//!
//! ## Architectural guarantees
//!
//! - **Atomic 8-axis pre-execution reservation:** every admitted job reserves ALL 8 normative
//!   axes (`input_bytes`, `decoded_pixels`, `tokens`, `activation_bytes`, `scratch_bytes`,
//!   `operator_work_units`, `deadline_ns`, `output_bytes`) plus a bounded queue slot atomically.
//!   A breach on any single axis rolls back every axis with zero leaked capacity.
//! - **Non-collapsing typed outcomes:** distinguishes `Admitted`, `Committed`,
//!   `AbstainedUnderPressure`, `FailedBoundViolation`, `QueueFullRefused`, `UnsupportedCapability`,
//!   `StaleGeneration`, `Cancelled`, `Indeterminate`, and `Quarantined` without flattening.
//! - **Explicit `Cx` authority and generation pinning:** every boundary checks explicit
//!   authorization, capability/privacy digests, immutable generation tuple (`source`/`model`/
//!   `preprocess`/`operator_registry`/`calibration`/`runtime`), pure-Rust closure
//!   (`foreign_runtime_absent == true`, `runtime_download_disabled == true`), and non-laboratory
//!   digests.
//! - **Cooperative cancellation (`request -> drain -> finalize`) and quiescence:** cancelling any
//!   pending or active reservation releases all 8 reserved axes immediately and enables
//!   [`HardResourceEnvelopePool::close`] quiescence proof (`0` live jobs, `0` live reserved units
//!   across all 8 axes, `0` queue depth).

use core::fmt;
use std::collections::BTreeMap;
use std::error::Error;

use fss_core::{CanonicalEncoder, ContentDigest, DigestAlgorithm, Generation};

use crate::accounting::{BufferOwnerId, BufferPressureBand};
use crate::mechanical_sympathy::OperationCostVector;
use crate::pyramid_accel::{CacheTilePlan, ThermalPressureState};

/// Exact normative invariant identity (`fss-x4a.14.23.14`).
pub const MODEL_INV_008_ID: &str = "MODEL-INV-008";

/// Exact normative invariant title.
pub const MODEL_INV_008_TITLE: &str = "resource envelopes are hard";

/// Exact normative contract sentence extracted from both authoritative mirrors.
pub const MODEL_INV_008_SOURCE_CONTRACT: &str = "Every job reserves bounded input bytes, decoded pixels, tokens, activation memory, scratch memory, operator work, deadline, and output bytes. A bound violation yields typed failure or abstention, never host-wide OOM or unbounded queueing.";

/// Pinned SHA-256 digest shared by both byte-identical authoritative source mirrors.
pub const MODEL_INV_008_PROVENANCE_SHA256: &str =
    "12290ad6c104a642f6c7ef8f9e2f142a7815e923481b0932d3999dba648a609d";

/// Relative paths of both byte-identical authoritative mirrors.
pub const MODEL_INV_008_AUTHORITATIVE_MIRRORS: [&str; 2] = [
    "PURE_RUST_MODEL_RUNTIME.md",
    "docs/PURE_RUST_MODEL_RUNTIME.md",
];

/// Canonical digest domain for sealed [`ModelResourceEnvelopeReceipt`] commitments.
pub const MODEL_RESOURCE_ENVELOPE_RECEIPT_DOMAIN: &str = "fss.model_resource_envelope_receipt.v1";

/// Canonical digest domain for hard envelope pool policies.
pub const MODEL_RESOURCE_ENVELOPE_POLICY_DOMAIN: &str = "fss.model_resource_envelope_policy.v1";

/// Hard absolute ceiling on bounded queue depth per envelope pool.
pub const MAX_HARD_ENVELOPE_QUEUE_DEPTH: u32 = 1_024;

/// Every single normative resource axis named in `MODEL-INV-008`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum EnvelopeResourceAxis {
    /// Serialized input tensor / media bytes.
    InputBytes,
    /// Decoded frame pixels (`width * height * frames`).
    DecodedPixels,
    /// Model / VLM / tokenizer token count.
    Tokens,
    /// Resident intermediate activation memory bytes.
    ActivationBytes,
    /// Worst-case kernel/packing scratch memory bytes.
    ScratchBytes,
    /// Deterministic operator work units (MACs / pixel ops).
    OperatorWorkUnits,
    /// Bounded execution wall-time deadline in nanoseconds.
    DeadlineNs,
    /// Serialized output tensor / structured-result bytes.
    OutputBytes,
    /// Bounded concurrent / queued job slot count.
    QueueDepth,
}

impl EnvelopeResourceAxis {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InputBytes => "input_bytes",
            Self::DecodedPixels => "decoded_pixels",
            Self::Tokens => "tokens",
            Self::ActivationBytes => "activation_bytes",
            Self::ScratchBytes => "scratch_bytes",
            Self::OperatorWorkUnits => "operator_work_units",
            Self::DeadlineNs => "deadline_ns",
            Self::OutputBytes => "output_bytes",
            Self::QueueDepth => "queue_depth",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::InputBytes => 1,
            Self::DecodedPixels => 2,
            Self::Tokens => 3,
            Self::ActivationBytes => 4,
            Self::ScratchBytes => 5,
            Self::OperatorWorkUnits => 6,
            Self::DeadlineNs => 7,
            Self::OutputBytes => 8,
            Self::QueueDepth => 9,
        }
    }
}

/// Complete 8-axis resource vector matching `MODEL-INV-008` verbatim.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ModelResourceAxes {
    /// Bounded input bytes.
    pub input_bytes: u64,
    /// Bounded decoded pixels.
    pub decoded_pixels: u64,
    /// Bounded tokens (`0` permitted for pure vision/non-token jobs when policy allows).
    pub tokens: u64,
    /// Bounded activation memory bytes.
    pub activation_bytes: u64,
    /// Bounded scratch memory bytes.
    pub scratch_bytes: u64,
    /// Bounded operator work units.
    pub operator_work_units: u64,
    /// Bounded wall-time deadline in nanoseconds (per-job ceiling, not summed across independent slots).
    pub deadline_ns: u64,
    /// Bounded output bytes.
    pub output_bytes: u64,
}

impl ModelResourceAxes {
    /// Checks every axis of `self` is `<= ceiling`, naming the exact first violated axis.
    ///
    /// # Errors
    /// Returns the first violated `(axis, required, limit)`.
    pub const fn check_within(
        &self,
        ceiling: &Self,
    ) -> Result<(), (EnvelopeResourceAxis, u64, u64)> {
        let pairs = [
            (
                EnvelopeResourceAxis::InputBytes,
                self.input_bytes,
                ceiling.input_bytes,
            ),
            (
                EnvelopeResourceAxis::DecodedPixels,
                self.decoded_pixels,
                ceiling.decoded_pixels,
            ),
            (EnvelopeResourceAxis::Tokens, self.tokens, ceiling.tokens),
            (
                EnvelopeResourceAxis::ActivationBytes,
                self.activation_bytes,
                ceiling.activation_bytes,
            ),
            (
                EnvelopeResourceAxis::ScratchBytes,
                self.scratch_bytes,
                ceiling.scratch_bytes,
            ),
            (
                EnvelopeResourceAxis::OperatorWorkUnits,
                self.operator_work_units,
                ceiling.operator_work_units,
            ),
            (
                EnvelopeResourceAxis::DeadlineNs,
                self.deadline_ns,
                ceiling.deadline_ns,
            ),
            (
                EnvelopeResourceAxis::OutputBytes,
                self.output_bytes,
                ceiling.output_bytes,
            ),
        ];
        let mut i = 0;
        while i < pairs.len() {
            let (axis, req, lim) = pairs[i];
            if req > lim {
                return Err((axis, req, lim));
            }
            i += 1;
        }
        Ok(())
    }

    /// Checked addition of additive pool-wide axes (taking max for `deadline_ns`).
    ///
    /// # Errors
    /// Returns [`EnvelopeError::ArithmeticOverflow`] on overflow.
    pub fn checked_add_pool(&self, delta: &Self) -> Result<Self, EnvelopeError> {
        Ok(Self {
            input_bytes: self
                .input_bytes
                .checked_add(delta.input_bytes)
                .ok_or(EnvelopeError::ArithmeticOverflow)?,
            decoded_pixels: self
                .decoded_pixels
                .checked_add(delta.decoded_pixels)
                .ok_or(EnvelopeError::ArithmeticOverflow)?,
            tokens: self
                .tokens
                .checked_add(delta.tokens)
                .ok_or(EnvelopeError::ArithmeticOverflow)?,
            activation_bytes: self
                .activation_bytes
                .checked_add(delta.activation_bytes)
                .ok_or(EnvelopeError::ArithmeticOverflow)?,
            scratch_bytes: self
                .scratch_bytes
                .checked_add(delta.scratch_bytes)
                .ok_or(EnvelopeError::ArithmeticOverflow)?,
            operator_work_units: self
                .operator_work_units
                .checked_add(delta.operator_work_units)
                .ok_or(EnvelopeError::ArithmeticOverflow)?,
            deadline_ns: self.deadline_ns.max(delta.deadline_ns),
            output_bytes: self
                .output_bytes
                .checked_add(delta.output_bytes)
                .ok_or(EnvelopeError::ArithmeticOverflow)?,
        })
    }

    /// Checked subtraction of additive pool-wide axes on release/cancellation.
    ///
    /// # Errors
    /// Returns [`EnvelopeError::ArithmeticOverflow`] on underflow.
    pub fn checked_sub_pool(&self, delta: &Self) -> Result<Self, EnvelopeError> {
        Ok(Self {
            input_bytes: self
                .input_bytes
                .checked_sub(delta.input_bytes)
                .ok_or(EnvelopeError::ArithmeticOverflow)?,
            decoded_pixels: self
                .decoded_pixels
                .checked_sub(delta.decoded_pixels)
                .ok_or(EnvelopeError::ArithmeticOverflow)?,
            tokens: self
                .tokens
                .checked_sub(delta.tokens)
                .ok_or(EnvelopeError::ArithmeticOverflow)?,
            activation_bytes: self
                .activation_bytes
                .checked_sub(delta.activation_bytes)
                .ok_or(EnvelopeError::ArithmeticOverflow)?,
            scratch_bytes: self
                .scratch_bytes
                .checked_sub(delta.scratch_bytes)
                .ok_or(EnvelopeError::ArithmeticOverflow)?,
            operator_work_units: self
                .operator_work_units
                .checked_sub(delta.operator_work_units)
                .ok_or(EnvelopeError::ArithmeticOverflow)?,
            deadline_ns: 0,
            output_bytes: self
                .output_bytes
                .checked_sub(delta.output_bytes)
                .ok_or(EnvelopeError::ArithmeticOverflow)?,
        })
    }

    /// Returns `true` iff every additive axis is zero (quiescence proof).
    #[must_use]
    pub const fn is_all_zero(&self) -> bool {
        self.input_bytes == 0
            && self.decoded_pixels == 0
            && self.tokens == 0
            && self.activation_bytes == 0
            && self.scratch_bytes == 0
            && self.operator_work_units == 0
            && self.output_bytes == 0
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.input_bytes);
        enc.u64(self.decoded_pixels);
        enc.u64(self.tokens);
        enc.u64(self.activation_bytes);
        enc.u64(self.scratch_bytes);
        enc.u64(self.operator_work_units);
        enc.u64(self.deadline_ns);
        enc.u64(self.output_bytes);
    }
}

/// Hard policy governing pool-wide ceilings, per-job ceilings, and bounded queue depth.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HardEnvelopePolicy {
    /// Aggregate ceiling across all concurrently reserved/queued jobs.
    pub pool_limits: ModelResourceAxes,
    /// Maximum allowed for any single job.
    pub per_job_limits: ModelResourceAxes,
    /// Hard bounded queue/active slot count (`1..=MAX_HARD_ENVELOPE_QUEUE_DEPTH`).
    pub max_queue_depth: u32,
    /// Reserve a minimum number of safety-critical floor slots under elevated/critical pressure.
    pub safety_floor_slots: u32,
}

impl HardEnvelopePolicy {
    /// Validates positive ceilings, per-job <= pool limits, and bounded queue depth.
    ///
    /// # Errors
    /// Returns [`EnvelopeError::InvalidPolicy`].
    pub const fn validate(&self) -> Result<(), EnvelopeError> {
        if self.max_queue_depth == 0
            || self.max_queue_depth > MAX_HARD_ENVELOPE_QUEUE_DEPTH
            || self.safety_floor_slots > self.max_queue_depth
        {
            return Err(EnvelopeError::InvalidPolicy);
        }
        if self.pool_limits.input_bytes == 0
            || self.pool_limits.decoded_pixels == 0
            || self.pool_limits.activation_bytes == 0
            || self.pool_limits.scratch_bytes == 0
            || self.pool_limits.operator_work_units == 0
            || self.pool_limits.deadline_ns == 0
            || self.pool_limits.output_bytes == 0
        {
            return Err(EnvelopeError::InvalidPolicy);
        }
        if self.per_job_limits.check_within(&self.pool_limits).is_err() {
            return Err(EnvelopeError::InvalidPolicy);
        }
        Ok(())
    }

    /// Canonical SHA-256 commitment of this hard resource policy.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(MODEL_RESOURCE_ENVELOPE_POLICY_DOMAIN);
        self.pool_limits.encode_canonical(&mut enc);
        self.per_job_limits.encode_canonical(&mut enc);
        enc.u32(self.max_queue_depth);
        enc.u32(self.safety_floor_slots);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Priority class allowing safety-floor jobs while optional/speculative work abstains under pressure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobPriorityClass {
    /// Safety-critical live perception floor (protected up to `safety_floor_slots`).
    SafetyFloor,
    /// Standard derived cognition job; yields typed abstention under critical pressure.
    StandardDerived,
    /// Speculative / advisory enrichment; yields typed abstention under elevated or critical pressure.
    SpeculativeAdvisory,
}

impl JobPriorityClass {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SafetyFloor => "safety_floor",
            Self::StandardDerived => "standard_derived",
            Self::SpeculativeAdvisory => "speculative_advisory",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::SafetyFloor => 1,
            Self::StandardDerived => 2,
            Self::SpeculativeAdvisory => 3,
        }
    }
}

/// Explicit `Cx` authority, generation tuple, pressure regime, and pure-Rust closure check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnvelopeCx {
    /// Explicit caller authorization.
    pub authorized: bool,
    /// Non-laboratory capability digest.
    pub capability_digest: ContentDigest,
    /// Non-laboratory privacy policy digest.
    pub privacy_policy_digest: ContentDigest,
    /// Active pinned pool generation.
    pub leased_generation: Generation,
    /// Pinned model generation.
    pub model_generation: Generation,
    /// Pinned preprocess generation.
    pub preprocess_generation: Generation,
    /// Pinned operator registry generation.
    pub operator_registry_generation: Generation,
    /// Pinned calibration generation.
    pub calibration_generation: Generation,
    /// Pinned runtime generation.
    pub runtime_generation: Generation,
    /// Current memory pressure band.
    pub memory_pressure: BufferPressureBand,
    /// Current thermal pressure state.
    pub thermal_pressure: ThermalPressureState,
    /// MUST be `true`: no foreign ML runtime in production closure.
    pub foreign_runtime_absent: bool,
    /// MUST be `true`: no runtime "latest" model/weight download path.
    pub runtime_download_disabled: bool,
}

impl EnvelopeCx {
    /// Validates authority, pure-Rust closure, non-laboratory digests, and positive generations.
    ///
    /// # Errors
    /// Fails closed on authorization denial, forbidden runtime/download, lab digest, or zero gen.
    pub fn validate(&self) -> Result<(), EnvelopeError> {
        if !self.authorized {
            return Err(EnvelopeError::Unauthorized);
        }
        if !self.foreign_runtime_absent {
            return Err(EnvelopeError::ForeignRuntimeProhibited);
        }
        if !self.runtime_download_disabled {
            return Err(EnvelopeError::RuntimeDownloadProhibited);
        }
        if is_bad_digest(self.capability_digest) || is_bad_digest(self.privacy_policy_digest) {
            return Err(EnvelopeError::LaboratoryDigestRefused);
        }
        if self.leased_generation.get() == 0
            || self.model_generation.get() == 0
            || self.preprocess_generation.get() == 0
            || self.operator_registry_generation.get() == 0
            || self.calibration_generation.get() == 0
            || self.runtime_generation.get() == 0
        {
            return Err(EnvelopeError::InvalidRequest("zero generation forbidden"));
        }
        Ok(())
    }
}

/// Request to reserve a hard 8-axis resource envelope for one model job.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JobEnvelopeRequest {
    /// Stable job identifier.
    pub job_id: String,
    /// Owning region/stream coordinate.
    pub owner: BufferOwnerId,
    /// Positive idempotency key unique per `(owner, generation)`.
    pub idempotency_key: u64,
    /// Priority class governing pressure abstention vs safety floor.
    pub priority: JobPriorityClass,
    /// Exact requested 8-axis hard resource bounds.
    pub requested: ModelResourceAxes,
    /// Required capability label (`"pure_rust_scalar"` / `"pure_rust_tiled"` / unsupported label).
    pub required_capability: String,
    /// Non-laboratory SHA-256 digest of input root/evidence anchor.
    pub input_root: ContentDigest,
}

/// Stable monotonic reservation identifier (never renumbered).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EnvelopeReservationId(pub u64);

/// Explicit lifecycle state of a [`HardResourceEnvelopePool`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnvelopePoolState {
    /// Active and enforcing hard 8-axis resource envelopes.
    Active,
    /// Cooperatively draining (rejecting new reservations while releasing existing ones).
    Draining,
    /// Quiescently closed with zero live jobs and zero reserved resources across all 8 axes.
    Closed,
    /// Ambiguous state pending explicit operator/agent reconciliation.
    Indeterminate,
    /// Permanently fenced fail-closed after invariant breach or tamper detection.
    Quarantined,
}

impl EnvelopePoolState {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Draining => "draining",
            Self::Closed => "closed",
            Self::Indeterminate => "indeterminate",
            Self::Quarantined => "quarantined",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Draining => 2,
            Self::Closed => 3,
            Self::Indeterminate => 4,
            Self::Quarantined => 5,
        }
    }
}

/// Non-collapsing typed outcome emitted for every reservation/execution decision (`MODEL-INV-008`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EnvelopeOutcome {
    /// All 8 axes + bounded queue slot atomically reserved.
    Admitted {
        /// Stable reservation ID.
        reservation_id: EnvelopeReservationId,
        /// `true` iff satisfied via idempotent replay without double-charging capacity.
        idempotent_replay: bool,
    },
    /// Execution completed within ALL 8 reserved axes and released cleanly.
    Committed {
        /// Stable reservation ID.
        reservation_id: EnvelopeReservationId,
    },
    /// Typed abstention under memory/thermal pressure (never silent drop or host OOM!).
    AbstainedUnderPressure {
        /// Priority class that abstained.
        priority: JobPriorityClass,
        /// Triggering pressure reason.
        reason: &'static str,
    },
    /// Typed hard bound violation on one of the 8 axes (zero capacity leaked!).
    FailedBoundViolation {
        /// Exact violated axis.
        axis: EnvelopeResourceAxis,
        /// Requested or observed usage.
        required: u64,
        /// Hard ceiling or remaining capacity.
        available: u64,
    },
    /// Bounded queue ceiling reached (never unbounded queueing!).
    QueueFullRefused {
        /// Current live queued/active jobs.
        current_depth: u32,
        /// Hard maximum queue depth.
        max_depth: u32,
    },
    /// Requested capability is unsupported; degraded explicitly without foreign runtime fallback.
    UnsupportedCapability {
        /// Unsupported capability name.
        capability: String,
    },
    /// Cooperative cancellation drained cleanly and released all 8 reserved axes.
    Cancelled {
        /// Reservation ID if cancelled after admission.
        reservation_id: Option<EnvelopeReservationId>,
    },
}

impl EnvelopeOutcome {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Admitted { .. } => "admitted",
            Self::Committed { .. } => "committed",
            Self::AbstainedUnderPressure { .. } => "abstained_under_pressure",
            Self::FailedBoundViolation { .. } => "failed_bound_violation",
            Self::QueueFullRefused { .. } => "queue_full_refused",
            Self::UnsupportedCapability { .. } => "unsupported_capability",
            Self::Cancelled { .. } => "cancelled",
        }
    }

    const fn tag(&self) -> u8 {
        match self {
            Self::Admitted { .. } => 1,
            Self::Committed { .. } => 2,
            Self::AbstainedUnderPressure { .. } => 3,
            Self::FailedBoundViolation { .. } => 4,
            Self::QueueFullRefused { .. } => 5,
            Self::UnsupportedCapability { .. } => 6,
            Self::Cancelled { .. } => 7,
        }
    }
}

/// Safe recovery guidance paired with every [`EnvelopeError`] and refusal receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnvelopeRecoveryGuidance {
    /// Obtain or refresh explicit model-invocation capability.
    ObtainAuthority,
    /// Rebase onto the active immutable generation tuple.
    RebaseGeneration,
    /// Reduce input resolution/tokens/work or wait for active slots to drain, then retry.
    ShrinkEnvelopeOrWait,
    /// Reconcile ambiguous indeterminate state before admitting new work.
    ReconcileIndeterminate,
    /// Inspect quarantine record; never bypass hard resource envelopes.
    InspectQuarantine,
    /// Retry cleanly after cooperative cancellation drained.
    RetryCleanly,
    /// Contract or closure violation; do not retry unchanged.
    PermanentRefusal,
}

impl EnvelopeRecoveryGuidance {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ObtainAuthority => "obtain_authority",
            Self::RebaseGeneration => "rebase_generation",
            Self::ShrinkEnvelopeOrWait => "shrink_envelope_or_wait",
            Self::ReconcileIndeterminate => "reconcile_indeterminate",
            Self::InspectQuarantine => "inspect_quarantine",
            Self::RetryCleanly => "retry_cleanly",
            Self::PermanentRefusal => "permanent_refusal",
        }
    }
}

/// Typed fail-closed error for hard contract, authority, lifecycle, or tamper violations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EnvelopeError {
    /// Policy bounds invalid.
    InvalidPolicy,
    /// Request parameters invalid (zero deadline/bytes, empty job ID).
    InvalidRequest(&'static str),
    /// Caller lacked authorization.
    Unauthorized,
    /// Foreign ML runtime prohibited in production closure.
    ForeignRuntimeProhibited,
    /// Runtime "latest" weight download prohibited.
    RuntimeDownloadProhibited,
    /// Laboratory digest refused in production receipt/context.
    LaboratoryDigestRefused,
    /// Observed generation drifted from pinned generation.
    StaleGeneration {
        /// Pinned generation.
        leased: Generation,
        /// Observed current generation.
        current: Generation,
    },
    /// Same idempotency key reused with conflicting job/axis parameters.
    IdempotencyConflict,
    /// Unknown or already-released reservation ID.
    UnknownReservation(EnvelopeReservationId),
    /// Caller owner mismatch on commit/cancel.
    OwnerMismatch,
    /// Pool is draining and refuses new admissions.
    Draining,
    /// Pool is terminally closed.
    Closed,
    /// Pool is indeterminate pending reconciliation.
    Indeterminate,
    /// Pool is permanently quarantined fail-closed.
    Quarantined,
    /// Cannot close pool while active reservations remain (`live_jobs > 0`).
    ActiveReservationsOnClose {
        /// Active reservation count blocking close.
        live_jobs: u32,
    },
    /// Observed runtime execution usage exceeded pre-reserved hard axis ceiling!
    RuntimeEnvelopeOverrun {
        /// Exact axis that overran its reservation.
        axis: EnvelopeResourceAxis,
        /// Reserved ceiling.
        reserved: u64,
        /// Observed usage.
        observed: u64,
    },
    /// Checked arithmetic overflow or underflow.
    ArithmeticOverflow,
    /// Receipt digest verification failed (tamper detection).
    ReceiptTampered,
}

impl EnvelopeError {
    /// Stable machine-readable error code.
    #[must_use]
    pub const fn stable_code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy => "ERR-MINV008-POLICY-001",
            Self::InvalidRequest(_) => "ERR-MINV008-REQ-001",
            Self::Unauthorized => "ERR-AUTH-DENIED-001",
            Self::ForeignRuntimeProhibited => "ERR-MINV008-FOREIGN-RUNTIME-001",
            Self::RuntimeDownloadProhibited => "ERR-MINV008-RUNTIME-DOWNLOAD-001",
            Self::LaboratoryDigestRefused => "ERR-MINV008-LAB-DIGEST-001",
            Self::StaleGeneration { .. } => "ERR-MINV008-STALE-GEN-001",
            Self::IdempotencyConflict => "ERR-MINV008-IDEM-CONFLICT-001",
            Self::UnknownReservation(_) => "ERR-MINV008-UNKNOWN-RES-001",
            Self::OwnerMismatch => "ERR-MINV008-OWNER-001",
            Self::Draining => "ERR-MINV008-DRAINING-001",
            Self::Closed => "ERR-MINV008-CLOSED-001",
            Self::Indeterminate => "ERR-MINV008-INDETERMINATE-001",
            Self::Quarantined => "ERR-MINV008-QUARANTINED-001",
            Self::ActiveReservationsOnClose { .. } => "ERR-MINV008-ACTIVE-ON-CLOSE-001",
            Self::RuntimeEnvelopeOverrun { .. } => "ERR-MINV008-OVERRUN-001",
            Self::ArithmeticOverflow => "ERR-MINV008-OVERFLOW-001",
            Self::ReceiptTampered => "ERR-MINV008-TAMPER-001",
        }
    }

    /// Safe caller recovery guidance.
    #[must_use]
    pub const fn recovery_guidance(&self) -> EnvelopeRecoveryGuidance {
        match self {
            Self::Unauthorized => EnvelopeRecoveryGuidance::ObtainAuthority,
            Self::StaleGeneration { .. } => EnvelopeRecoveryGuidance::RebaseGeneration,
            Self::Draining | Self::ActiveReservationsOnClose { .. } => {
                EnvelopeRecoveryGuidance::ShrinkEnvelopeOrWait
            }
            Self::Indeterminate => EnvelopeRecoveryGuidance::ReconcileIndeterminate,
            Self::Quarantined | Self::RuntimeEnvelopeOverrun { .. } | Self::ReceiptTampered => {
                EnvelopeRecoveryGuidance::InspectQuarantine
            }
            Self::InvalidPolicy
            | Self::InvalidRequest(_)
            | Self::ForeignRuntimeProhibited
            | Self::RuntimeDownloadProhibited
            | Self::LaboratoryDigestRefused
            | Self::IdempotencyConflict
            | Self::UnknownReservation(_)
            | Self::OwnerMismatch
            | Self::Closed
            | Self::ArithmeticOverflow => EnvelopeRecoveryGuidance::PermanentRefusal,
        }
    }
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({self:?})", self.stable_code())
    }
}

impl Error for EnvelopeError {}

/// Immutable, tamper-evident receipt sealing every hard-envelope admission, refusal, abstention,
/// commit, cancellation, or close decision (`MODEL-INV-008`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelResourceEnvelopeReceipt {
    /// Normative invariant identity (`"MODEL-INV-008"`).
    pub invariant_id: &'static str,
    /// Stable job identifier.
    pub job_id: String,
    /// Policy digest bound to this decision.
    pub policy_digest: ContentDigest,
    /// Pinned pool generation.
    pub leased_generation: Generation,
    /// Pinned model generation.
    pub model_generation: Generation,
    /// Pinned preprocess generation.
    pub preprocess_generation: Generation,
    /// Pinned operator registry generation.
    pub operator_registry_generation: Generation,
    /// Pinned calibration generation.
    pub calibration_generation: Generation,
    /// Pinned runtime generation.
    pub runtime_generation: Generation,
    /// Capability authority digest.
    pub capability_digest: ContentDigest,
    /// Privacy policy digest.
    pub privacy_policy_digest: ContentDigest,
    /// Non-collapsing typed outcome.
    pub outcome: EnvelopeOutcome,
    /// Requested or reserved 8-axis resource envelope.
    pub reserved_axes: ModelResourceAxes,
    /// Observed 8-axis resource usage (zero on refusal/abstention/cancel).
    pub observed_axes: ModelResourceAxes,
    /// Remaining live pool reserved totals after this transition.
    pub pool_live_axes: ModelResourceAxes,
    /// Remaining live queue/active job count after this transition.
    pub pool_live_queue_depth: u32,
    /// Pool lifecycle state after this transition.
    pub pool_state: EnvelopePoolState,
    /// Safe recovery guidance.
    pub recovery_guidance: EnvelopeRecoveryGuidance,
    /// Full 15-dimension `DOC-039` cost projection.
    pub operation_cost: OperationCostVector,
    /// Confirmed pure-Rust closure (`true`).
    pub foreign_runtime_absent: bool,
    /// Confirmed zero effect authority (`false`).
    pub grants_effect_authority: bool,
    /// Canonical domain-separated SHA-256 digest.
    pub receipt_digest: ContentDigest,
}

impl ModelResourceEnvelopeReceipt {
    /// `INV-010`: resource-envelope receipts NEVER claim source-evidence custody.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Recomputes canonical domain-separated SHA-256 digest.
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(MODEL_RESOURCE_ENVELOPE_RECEIPT_DOMAIN);
        enc.text(self.invariant_id);
        enc.text(&self.job_id);
        enc.digest(self.policy_digest);
        enc.u64(self.leased_generation.get());
        enc.u64(self.model_generation.get());
        enc.u64(self.preprocess_generation.get());
        enc.u64(self.operator_registry_generation.get());
        enc.u64(self.calibration_generation.get());
        enc.u64(self.runtime_generation.get());
        enc.digest(self.capability_digest);
        enc.digest(self.privacy_policy_digest);
        enc.u8(self.outcome.tag());
        match &self.outcome {
            EnvelopeOutcome::Admitted {
                reservation_id,
                idempotent_replay,
            } => {
                enc.u64(reservation_id.0);
                enc.bool(*idempotent_replay);
            }
            EnvelopeOutcome::Committed { reservation_id } => enc.u64(reservation_id.0),
            EnvelopeOutcome::AbstainedUnderPressure { priority, reason } => {
                enc.u8(priority.tag());
                enc.text(reason);
            }
            EnvelopeOutcome::FailedBoundViolation {
                axis,
                required,
                available,
            } => {
                enc.u8(axis.tag());
                enc.u64(*required);
                enc.u64(*available);
            }
            EnvelopeOutcome::QueueFullRefused {
                current_depth,
                max_depth,
            } => {
                enc.u32(*current_depth);
                enc.u32(*max_depth);
            }
            EnvelopeOutcome::UnsupportedCapability { capability } => enc.text(capability),
            EnvelopeOutcome::Cancelled { reservation_id } => match reservation_id {
                Some(id) => {
                    enc.bool(true);
                    enc.u64(id.0);
                }
                None => enc.bool(false),
            },
        }
        self.reserved_axes.encode_canonical(&mut enc);
        self.observed_axes.encode_canonical(&mut enc);
        self.pool_live_axes.encode_canonical(&mut enc);
        enc.u32(self.pool_live_queue_depth);
        enc.u8(self.pool_state.tag());
        enc.text(self.recovery_guidance.as_str());
        self.operation_cost.encode_canonical(&mut enc);
        enc.bool(self.foreign_runtime_absent);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.may_claim_source_evidence());
        ContentDigest::sha256(&enc.finish())
    }

    /// Verifies receipt digest integrity, pure-Rust closure, and zero effect authority.
    ///
    /// # Errors
    /// Fails closed on tamper, foreign runtime, or effect-authority smuggling.
    pub fn verify(&self) -> Result<(), EnvelopeError> {
        if !self.foreign_runtime_absent || self.grants_effect_authority {
            return Err(EnvelopeError::ForeignRuntimeProhibited);
        }
        if self.compute_digest() != self.receipt_digest {
            return Err(EnvelopeError::ReceiptTampered);
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct LiveReservation {
    job_id: String,
    owner: BufferOwnerId,
    idempotency_key: u64,
    priority: JobPriorityClass,
    reserved: ModelResourceAxes,
    input_root: ContentDigest,
}

/// Deterministic, atomic 8-axis hard resource envelope enforcer (`MODEL-INV-008`).
#[derive(Debug)]
pub struct HardResourceEnvelopePool {
    policy: HardEnvelopePolicy,
    policy_digest: ContentDigest,
    pinned_generation: Generation,
    state: EnvelopePoolState,
    live_axes: ModelResourceAxes,
    live_reservations: BTreeMap<EnvelopeReservationId, LiveReservation>,
    idempotency_index: BTreeMap<(BufferOwnerId, u64), EnvelopeReservationId>,
    next_reservation_id: u64,
    total_admitted: u64,
    total_committed: u64,
    total_abstained: u64,
    total_bound_refusals: u64,
    total_queue_refusals: u64,
    total_cancelled: u64,
}

impl HardResourceEnvelopePool {
    /// Constructs a validated hard 8-axis resource envelope pool pinned to `generation`.
    ///
    /// # Errors
    /// Fails closed on unauthorized caller, zero generation, or invalid policy bounds.
    pub fn new(
        authorized: bool,
        generation: Generation,
        policy: HardEnvelopePolicy,
    ) -> Result<Self, EnvelopeError> {
        if !authorized {
            return Err(EnvelopeError::Unauthorized);
        }
        if generation.get() == 0 {
            return Err(EnvelopeError::InvalidRequest("generation must be >= 1"));
        }
        policy.validate()?;
        Ok(Self {
            policy,
            policy_digest: policy.digest(),
            pinned_generation: generation,
            state: EnvelopePoolState::Active,
            live_axes: ModelResourceAxes::default(),
            live_reservations: BTreeMap::new(),
            idempotency_index: BTreeMap::new(),
            next_reservation_id: 1,
            total_admitted: 0,
            total_committed: 0,
            total_abstained: 0,
            total_bound_refusals: 0,
            total_queue_refusals: 0,
            total_cancelled: 0,
        })
    }

    /// Current pool lifecycle state.
    #[must_use]
    pub const fn state(&self) -> EnvelopePoolState {
        self.state
    }

    /// Current aggregate reserved 8-axis totals across all live jobs.
    #[must_use]
    pub const fn live_axes(&self) -> ModelResourceAxes {
        self.live_axes
    }

    /// Current active/queued job count.
    #[must_use]
    pub fn live_queue_depth(&self) -> u32 {
        u32::try_from(self.live_reservations.len()).unwrap_or(u32::MAX)
    }

    /// Cumulative admitted, committed, abstained, bound-refused, queue-refused, and cancelled counts.
    #[must_use]
    pub const fn counters(&self) -> (u64, u64, u64, u64, u64, u64) {
        (
            self.total_admitted,
            self.total_committed,
            self.total_abstained,
            self.total_bound_refusals,
            self.total_queue_refusals,
            self.total_cancelled,
        )
    }

    /// Enters draining state (refusing new admissions while allowing active reservations to finish/cancel).
    pub fn begin_drain(&mut self) {
        if self.state == EnvelopePoolState::Active {
            self.state = EnvelopePoolState::Draining;
        }
    }

    /// Marks the pool indeterminate pending explicit reconciliation.
    pub fn mark_indeterminate(&mut self) {
        if self.state != EnvelopePoolState::Quarantined && self.state != EnvelopePoolState::Closed {
            self.state = EnvelopePoolState::Indeterminate;
        }
    }

    /// Explicitly reconciles an indeterminate pool back to active ONLY when caller has authority
    /// and generation matches.
    ///
    /// # Errors
    /// Refuses unauthorized callers, stale generations, or non-indeterminate/quarantined pools.
    pub fn reconcile_indeterminate(
        &mut self,
        authorized: bool,
        current_generation: Generation,
    ) -> Result<(), EnvelopeError> {
        if !authorized {
            return Err(EnvelopeError::Unauthorized);
        }
        if current_generation != self.pinned_generation {
            return Err(EnvelopeError::StaleGeneration {
                leased: self.pinned_generation,
                current: current_generation,
            });
        }
        if self.state != EnvelopePoolState::Indeterminate {
            return Err(EnvelopeError::InvalidRequest("pool is not indeterminate"));
        }
        self.state = EnvelopePoolState::Active;
        Ok(())
    }

    /// Permanently quarantines the pool fail-closed.
    pub fn quarantine(&mut self) {
        self.state = EnvelopePoolState::Quarantined;
    }

    /// Atomically rotates the pool to a strictly newer generation ONLY when zero live reservations
    /// remain (`FORMAL-007` atomic generation fence).
    ///
    /// # Errors
    /// Fails closed if reservations remain live or generation does not advance.
    pub fn rotate_generation(
        &mut self,
        authorized: bool,
        new_generation: Generation,
    ) -> Result<(), EnvelopeError> {
        if !authorized {
            return Err(EnvelopeError::Unauthorized);
        }
        self.ensure_active()?;
        if !self.live_reservations.is_empty() {
            return Err(EnvelopeError::ActiveReservationsOnClose {
                live_jobs: self.live_queue_depth(),
            });
        }
        if new_generation.get() <= self.pinned_generation.get() {
            return Err(EnvelopeError::InvalidRequest(
                "new_generation must strictly advance",
            ));
        }
        self.pinned_generation = new_generation;
        self.idempotency_index.clear();
        Ok(())
    }

    /// Verifies a [`CacheTilePlan`] fits cleanly inside `reservation_id`'s reserved `scratch_bytes`.
    ///
    /// # Errors
    /// Fails closed if the tile plan's scratch exceeds the job's hard reservation!
    pub fn check_tile_plan_against_reservation(
        &self,
        reservation_id: EnvelopeReservationId,
        plan: &CacheTilePlan,
    ) -> Result<(), EnvelopeError> {
        let res = self
            .live_reservations
            .get(&reservation_id)
            .ok_or(EnvelopeError::UnknownReservation(reservation_id))?;
        let req = plan.required_scratch_bytes as u64;
        if req > res.reserved.scratch_bytes {
            return Err(EnvelopeError::RuntimeEnvelopeOverrun {
                axis: EnvelopeResourceAxis::ScratchBytes,
                reserved: res.reserved.scratch_bytes,
                observed: req,
            });
        }
        Ok(())
    }

    /// Atomically reserves all 8 resource axes + 1 bounded queue slot for `req`, or emits a
    /// non-collapsing typed refusal/abstention/unsupported/cancelled receipt with ZERO leaked state!
    ///
    /// # Errors
    /// Fails closed on authority denial, foreign runtime/download smuggling, lab digest, stale
    /// generation, idempotency conflict, or invalid request metadata.
    pub fn reserve(
        &mut self,
        cx: &EnvelopeCx,
        req: &JobEnvelopeRequest,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<ModelResourceEnvelopeReceipt, EnvelopeError> {
        self.ensure_active()?;
        cx.validate()?;
        let observed_gen = current_generation();
        if observed_gen != self.pinned_generation || cx.leased_generation != self.pinned_generation
        {
            return Err(EnvelopeError::StaleGeneration {
                leased: self.pinned_generation,
                current: observed_gen,
            });
        }
        if req.job_id.trim().is_empty()
            || req.idempotency_key == 0
            || req.owner.region_slot == 0
            || req.owner.stream_id == 0
            || req.requested.deadline_ns == 0
            || req.requested.input_bytes == 0
            || req.requested.output_bytes == 0
        {
            return Err(EnvelopeError::InvalidRequest(
                "job_id, idempotency_key, owner, input_bytes, output_bytes, and deadline_ns must be positive",
            ));
        }
        if is_bad_digest(req.input_root) {
            return Err(EnvelopeError::LaboratoryDigestRefused);
        }

        // 1. Cooperative cancellation before reservation touches zero capacity!
        if is_cancelled() {
            self.total_cancelled = self.total_cancelled.saturating_add(1);
            return Ok(self.seal_receipt(
                cx,
                &req.job_id,
                EnvelopeOutcome::Cancelled {
                    reservation_id: None,
                },
                req.requested,
                ModelResourceAxes::default(),
                EnvelopeRecoveryGuidance::RetryCleanly,
            ));
        }

        // 2. Unsupported capability degrades explicitly without invoking any foreign runtime!
        if !matches!(
            req.required_capability.as_str(),
            "pure_rust_scalar" | "pure_rust_tiled" | "isolated_accel_bounded_job"
        ) {
            return Ok(self.seal_receipt(
                cx,
                &req.job_id,
                EnvelopeOutcome::UnsupportedCapability {
                    capability: req.required_capability.clone(),
                },
                req.requested,
                ModelResourceAxes::default(),
                EnvelopeRecoveryGuidance::PermanentRefusal,
            ));
        }

        // 3. Idempotent replay vs IdempotencyConflict!
        let idem_key = (req.owner, req.idempotency_key);
        if let Some(&existing_id) = self.idempotency_index.get(&idem_key)
            && let Some(existing) = self.live_reservations.get(&existing_id)
        {
            if existing.job_id == req.job_id
                && existing.reserved == req.requested
                && existing.priority == req.priority
                && existing.input_root == req.input_root
            {
                return Ok(self.seal_receipt(
                    cx,
                    &req.job_id,
                    EnvelopeOutcome::Admitted {
                        reservation_id: existing_id,
                        idempotent_replay: true,
                    },
                    req.requested,
                    ModelResourceAxes::default(),
                    EnvelopeRecoveryGuidance::RetryCleanly,
                ));
            }
            return Err(EnvelopeError::IdempotencyConflict);
        }

        // 4. Typed abstention under memory/thermal pressure (preserving SafetyFloor)!
        let pressure_abstain_reason = match req.priority {
            JobPriorityClass::SpeculativeAdvisory
                if cx.memory_pressure != BufferPressureBand::Nominal
                    || cx.thermal_pressure != ThermalPressureState::Nominal =>
            {
                Some("speculative_abstained_under_pressure")
            }
            JobPriorityClass::StandardDerived
                if cx.memory_pressure == BufferPressureBand::Critical
                    || cx.thermal_pressure == ThermalPressureState::Critical =>
            {
                Some("standard_abstained_under_critical_pressure")
            }
            _ => None,
        };
        if let Some(reason) = pressure_abstain_reason {
            self.total_abstained = self.total_abstained.saturating_add(1);
            return Ok(self.seal_receipt(
                cx,
                &req.job_id,
                EnvelopeOutcome::AbstainedUnderPressure {
                    priority: req.priority,
                    reason,
                },
                req.requested,
                ModelResourceAxes::default(),
                EnvelopeRecoveryGuidance::ShrinkEnvelopeOrWait,
            ));
        }

        // 5. Hard bounded queue depth check (protecting safety_floor_slots from non-floor saturation)!
        let current_depth = self.live_queue_depth();
        let effective_queue_limit = match req.priority {
            JobPriorityClass::SafetyFloor => self.policy.max_queue_depth,
            JobPriorityClass::StandardDerived | JobPriorityClass::SpeculativeAdvisory => self
                .policy
                .max_queue_depth
                .saturating_sub(self.policy.safety_floor_slots),
        };
        if current_depth >= effective_queue_limit {
            self.total_queue_refusals = self.total_queue_refusals.saturating_add(1);
            return Ok(self.seal_receipt(
                cx,
                &req.job_id,
                EnvelopeOutcome::QueueFullRefused {
                    current_depth,
                    max_depth: effective_queue_limit,
                },
                req.requested,
                ModelResourceAxes::default(),
                EnvelopeRecoveryGuidance::ShrinkEnvelopeOrWait,
            ));
        }

        // 6. Per-job hard 8-axis check!
        if let Err((axis, required, available)) =
            req.requested.check_within(&self.policy.per_job_limits)
        {
            self.total_bound_refusals = self.total_bound_refusals.saturating_add(1);
            return Ok(self.seal_receipt(
                cx,
                &req.job_id,
                EnvelopeOutcome::FailedBoundViolation {
                    axis,
                    required,
                    available,
                },
                req.requested,
                ModelResourceAxes::default(),
                EnvelopeRecoveryGuidance::ShrinkEnvelopeOrWait,
            ));
        }

        // 7. Pool-wide atomic 8-axis check (handles checked overflow -> FailedBoundViolation without host OOM!).
        let next_live = match self.live_axes.checked_add_pool(&req.requested) {
            Ok(v) => v,
            Err(_) => {
                self.total_bound_refusals = self.total_bound_refusals.saturating_add(1);
                return Ok(self.seal_receipt(
                    cx,
                    &req.job_id,
                    EnvelopeOutcome::FailedBoundViolation {
                        axis: EnvelopeResourceAxis::OperatorWorkUnits,
                        required: u64::MAX,
                        available: self.policy.pool_limits.operator_work_units,
                    },
                    req.requested,
                    ModelResourceAxes::default(),
                    EnvelopeRecoveryGuidance::ShrinkEnvelopeOrWait,
                ));
            }
        };
        if let Err((axis, _required_total, pool_limit)) =
            next_live.check_within(&self.policy.pool_limits)
        {
            let remaining = remaining_for_axis(&self.policy.pool_limits, &self.live_axes, axis);
            let req_val = axis_value(&req.requested, axis);
            self.total_bound_refusals = self.total_bound_refusals.saturating_add(1);
            let _ = pool_limit;
            return Ok(self.seal_receipt(
                cx,
                &req.job_id,
                EnvelopeOutcome::FailedBoundViolation {
                    axis,
                    required: req_val,
                    available: remaining,
                },
                req.requested,
                ModelResourceAxes::default(),
                EnvelopeRecoveryGuidance::ShrinkEnvelopeOrWait,
            ));
        }

        // 8. Revalidate generation + cancellation right before atomic commit of reservation!
        let post_gen = current_generation();
        if post_gen != self.pinned_generation {
            return Err(EnvelopeError::StaleGeneration {
                leased: self.pinned_generation,
                current: post_gen,
            });
        }
        if is_cancelled() {
            self.total_cancelled = self.total_cancelled.saturating_add(1);
            return Ok(self.seal_receipt(
                cx,
                &req.job_id,
                EnvelopeOutcome::Cancelled {
                    reservation_id: None,
                },
                req.requested,
                ModelResourceAxes::default(),
                EnvelopeRecoveryGuidance::RetryCleanly,
            ));
        }

        // Commit all 8 axes + queue slot atomically!
        let res_id = EnvelopeReservationId(self.next_reservation_id);
        self.next_reservation_id = self
            .next_reservation_id
            .checked_add(1)
            .ok_or(EnvelopeError::ArithmeticOverflow)?;
        self.live_axes = next_live;
        self.live_reservations.insert(
            res_id,
            LiveReservation {
                job_id: req.job_id.clone(),
                owner: req.owner,
                idempotency_key: req.idempotency_key,
                priority: req.priority,
                reserved: req.requested,
                input_root: req.input_root,
            },
        );
        self.idempotency_index.insert(idem_key, res_id);
        self.total_admitted = self.total_admitted.saturating_add(1);

        Ok(self.seal_receipt(
            cx,
            &req.job_id,
            EnvelopeOutcome::Admitted {
                reservation_id: res_id,
                idempotent_replay: false,
            },
            req.requested,
            ModelResourceAxes::default(),
            EnvelopeRecoveryGuidance::RetryCleanly,
        ))
    }

    /// Commits a completed job AFTER proving observed usage stayed `<= reserved` on ALL 8 axes,
    /// releasing all reserved resources cleanly.
    ///
    /// If ANY observed axis exceeded its pre-reservation ceiling, releases resources cleanly,
    /// quarantines the pool fail-closed, and returns [`EnvelopeError::RuntimeEnvelopeOverrun`].
    ///
    /// # Errors
    /// Fails closed on authority denial, unknown reservation, owner mismatch, stale gen, or overrun.
    pub fn commit_completion(
        &mut self,
        cx: &EnvelopeCx,
        reservation_id: EnvelopeReservationId,
        owner: BufferOwnerId,
        observed: ModelResourceAxes,
        mut current_generation: impl FnMut() -> Generation,
    ) -> Result<ModelResourceEnvelopeReceipt, EnvelopeError> {
        self.ensure_mutable_for_cleanup()?;
        cx.validate()?;
        let observed_gen = current_generation();
        if observed_gen != self.pinned_generation {
            return Err(EnvelopeError::StaleGeneration {
                leased: self.pinned_generation,
                current: observed_gen,
            });
        }
        let Some(entry) = self.live_reservations.get(&reservation_id) else {
            return Err(EnvelopeError::UnknownReservation(reservation_id));
        };
        if entry.owner != owner {
            return Err(EnvelopeError::OwnerMismatch);
        }
        let reserved = entry.reserved;
        let job_id = entry.job_id.clone();
        let idem_key = (entry.owner, entry.idempotency_key);

        // Always release reserved capacity cleanly even if observed usage overran!
        self.live_reservations.remove(&reservation_id);
        self.idempotency_index.remove(&idem_key);
        self.live_axes = self.live_axes.checked_sub_pool(&reserved)?;

        if let Err((axis, obs, lim)) = observed.check_within(&reserved) {
            self.state = EnvelopePoolState::Quarantined;
            return Err(EnvelopeError::RuntimeEnvelopeOverrun {
                axis,
                reserved: lim,
                observed: obs,
            });
        }

        self.total_committed = self.total_committed.saturating_add(1);
        Ok(self.seal_receipt(
            cx,
            &job_id,
            EnvelopeOutcome::Committed { reservation_id },
            reserved,
            observed,
            EnvelopeRecoveryGuidance::RetryCleanly,
        ))
    }

    /// Cooperatively cancels a live reservation (`request -> drain -> finalize`), releasing all 8
    /// reserved axes and its bounded queue slot cleanly with zero leaked capacity.
    ///
    /// # Errors
    /// Fails closed on authority denial, unknown reservation, owner mismatch, or stale generation.
    pub fn cancel_reservation(
        &mut self,
        cx: &EnvelopeCx,
        reservation_id: EnvelopeReservationId,
        owner: BufferOwnerId,
        mut current_generation: impl FnMut() -> Generation,
    ) -> Result<ModelResourceEnvelopeReceipt, EnvelopeError> {
        self.ensure_mutable_for_cleanup()?;
        cx.validate()?;
        let observed_gen = current_generation();
        if observed_gen != self.pinned_generation {
            return Err(EnvelopeError::StaleGeneration {
                leased: self.pinned_generation,
                current: observed_gen,
            });
        }
        let Some(entry) = self.live_reservations.get(&reservation_id) else {
            return Err(EnvelopeError::UnknownReservation(reservation_id));
        };
        if entry.owner != owner {
            return Err(EnvelopeError::OwnerMismatch);
        }
        let reserved = entry.reserved;
        let job_id = entry.job_id.clone();
        let idem_key = (entry.owner, entry.idempotency_key);

        self.live_reservations.remove(&reservation_id);
        self.idempotency_index.remove(&idem_key);
        self.live_axes = self.live_axes.checked_sub_pool(&reserved)?;
        self.total_cancelled = self.total_cancelled.saturating_add(1);

        Ok(self.seal_receipt(
            cx,
            &job_id,
            EnvelopeOutcome::Cancelled {
                reservation_id: Some(reservation_id),
            },
            reserved,
            ModelResourceAxes::default(),
            EnvelopeRecoveryGuidance::RetryCleanly,
        ))
    }

    /// Closes the pool terminally ONLY when zero live jobs and zero reserved units across all 8
    /// axes remain (quiescence proof).
    ///
    /// # Errors
    /// Refuses with [`EnvelopeError::ActiveReservationsOnClose`] if any job remains active.
    pub fn close(
        &mut self,
        cx: &EnvelopeCx,
        mut current_generation: impl FnMut() -> Generation,
    ) -> Result<ModelResourceEnvelopeReceipt, EnvelopeError> {
        self.ensure_mutable_for_cleanup()?;
        cx.validate()?;
        let observed_gen = current_generation();
        if observed_gen != self.pinned_generation {
            return Err(EnvelopeError::StaleGeneration {
                leased: self.pinned_generation,
                current: observed_gen,
            });
        }
        if !self.live_reservations.is_empty() || !self.live_axes.is_all_zero() {
            return Err(EnvelopeError::ActiveReservationsOnClose {
                live_jobs: self.live_queue_depth(),
            });
        }
        self.state = EnvelopePoolState::Closed;
        Ok(self.seal_receipt(
            cx,
            "envelope-pool-quiescence-close",
            EnvelopeOutcome::Committed {
                reservation_id: EnvelopeReservationId(0),
            },
            ModelResourceAxes::default(),
            ModelResourceAxes::default(),
            EnvelopeRecoveryGuidance::RetryCleanly,
        ))
    }

    fn ensure_active(&self) -> Result<(), EnvelopeError> {
        match self.state {
            EnvelopePoolState::Active => Ok(()),
            EnvelopePoolState::Draining => Err(EnvelopeError::Draining),
            EnvelopePoolState::Closed => Err(EnvelopeError::Closed),
            EnvelopePoolState::Indeterminate => Err(EnvelopeError::Indeterminate),
            EnvelopePoolState::Quarantined => Err(EnvelopeError::Quarantined),
        }
    }

    fn ensure_mutable_for_cleanup(&self) -> Result<(), EnvelopeError> {
        match self.state {
            EnvelopePoolState::Active | EnvelopePoolState::Draining => Ok(()),
            EnvelopePoolState::Closed => Err(EnvelopeError::Closed),
            EnvelopePoolState::Indeterminate => Err(EnvelopeError::Indeterminate),
            EnvelopePoolState::Quarantined => Err(EnvelopeError::Quarantined),
        }
    }

    fn seal_receipt(
        &self,
        cx: &EnvelopeCx,
        job_id: &str,
        outcome: EnvelopeOutcome,
        reserved_axes: ModelResourceAxes,
        observed_axes: ModelResourceAxes,
        recovery_guidance: EnvelopeRecoveryGuidance,
    ) -> ModelResourceEnvelopeReceipt {
        let operation_cost = OperationCostVector {
            bytes_read: observed_axes.input_bytes,
            bytes_written: observed_axes.output_bytes,
            copies: 0,
            allocations: u64::from(observed_axes.activation_bytes > 0),
            peak_resident_bytes: observed_axes
                .activation_bytes
                .saturating_add(observed_axes.scratch_bytes),
            max_queue_depth: u64::from(self.live_queue_depth()),
            lock_acquisitions: 0,
            io_syscalls: 0,
            cpu_micros: observed_axes.deadline_ns / 1_000,
            accelerator_micros: 0,
            energy_millijoules: 0,
            model_graph_work_units: observed_axes.operator_work_units,
            tokens: observed_axes.tokens,
            privacy_exposure_bps: 0,
            operator_burden_ms: 0,
        };
        let mut receipt = ModelResourceEnvelopeReceipt {
            invariant_id: MODEL_INV_008_ID,
            job_id: job_id.to_owned(),
            policy_digest: self.policy_digest,
            leased_generation: self.pinned_generation,
            model_generation: cx.model_generation,
            preprocess_generation: cx.preprocess_generation,
            operator_registry_generation: cx.operator_registry_generation,
            calibration_generation: cx.calibration_generation,
            runtime_generation: cx.runtime_generation,
            capability_digest: cx.capability_digest,
            privacy_policy_digest: cx.privacy_policy_digest,
            outcome,
            reserved_axes,
            observed_axes,
            pool_live_axes: self.live_axes,
            pool_live_queue_depth: self.live_queue_depth(),
            pool_state: self.state,
            recovery_guidance,
            operation_cost,
            foreign_runtime_absent: cx.foreign_runtime_absent,
            grants_effect_authority: false,
            receipt_digest: ContentDigest::sha256(b"pending"),
        };
        receipt.receipt_digest = receipt.compute_digest();
        receipt
    }
}

const fn axis_value(axes: &ModelResourceAxes, axis: EnvelopeResourceAxis) -> u64 {
    match axis {
        EnvelopeResourceAxis::InputBytes => axes.input_bytes,
        EnvelopeResourceAxis::DecodedPixels => axes.decoded_pixels,
        EnvelopeResourceAxis::Tokens => axes.tokens,
        EnvelopeResourceAxis::ActivationBytes => axes.activation_bytes,
        EnvelopeResourceAxis::ScratchBytes => axes.scratch_bytes,
        EnvelopeResourceAxis::OperatorWorkUnits => axes.operator_work_units,
        EnvelopeResourceAxis::DeadlineNs => axes.deadline_ns,
        EnvelopeResourceAxis::OutputBytes => axes.output_bytes,
        EnvelopeResourceAxis::QueueDepth => 1,
    }
}

const fn remaining_for_axis(
    limit: &ModelResourceAxes,
    live: &ModelResourceAxes,
    axis: EnvelopeResourceAxis,
) -> u64 {
    match axis {
        EnvelopeResourceAxis::DeadlineNs => limit.deadline_ns,
        _ => axis_value(limit, axis).saturating_sub(axis_value(live, axis)),
    }
}

fn is_bad_digest(d: ContentDigest) -> bool {
    d.is_laboratory() || d.algorithm() != DigestAlgorithm::Sha256 || d.bytes() == [0u8; 32]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_8_axis_reserve_commit_and_close_reach_zero_quiescence() -> Result<(), EnvelopeError> {
        let gen_id = Generation::from_u64(1);
        let lim = ModelResourceAxes {
            input_bytes: 1024,
            decoded_pixels: 4096,
            tokens: 512,
            activation_bytes: 2048,
            scratch_bytes: 1024,
            operator_work_units: 10_000,
            deadline_ns: 5_000_000,
            output_bytes: 1024,
        };
        let mut pool = HardResourceEnvelopePool::new(
            true,
            gen_id,
            HardEnvelopePolicy {
                pool_limits: lim,
                per_job_limits: lim,
                max_queue_depth: 2,
                safety_floor_slots: 1,
            },
        )?;
        let cx = EnvelopeCx {
            authorized: true,
            capability_digest: ContentDigest::sha256(b"cap-unit"),
            privacy_policy_digest: ContentDigest::sha256(b"priv-unit"),
            leased_generation: gen_id,
            model_generation: Generation::from_u64(2),
            preprocess_generation: Generation::from_u64(3),
            operator_registry_generation: Generation::from_u64(4),
            calibration_generation: Generation::from_u64(5),
            runtime_generation: Generation::from_u64(6),
            memory_pressure: BufferPressureBand::Nominal,
            thermal_pressure: ThermalPressureState::Nominal,
            foreign_runtime_absent: true,
            runtime_download_disabled: true,
        };
        let owner = BufferOwnerId {
            region_slot: 1,
            stream_id: 1,
        };
        let req = JobEnvelopeRequest {
            job_id: "unit-job-1".to_owned(),
            owner,
            idempotency_key: 1,
            priority: JobPriorityClass::SafetyFloor,
            requested: lim,
            required_capability: "pure_rust_scalar".to_owned(),
            input_root: ContentDigest::sha256(b"input-unit"),
        };
        let admit = pool.reserve(&cx, &req, || gen_id, || false)?;
        admit.verify()?;
        let EnvelopeOutcome::Admitted { reservation_id, .. } = admit.outcome else {
            return Err(EnvelopeError::InvalidRequest("expected admission"));
        };
        let committed = pool.commit_completion(&cx, reservation_id, owner, lim, || gen_id)?;
        committed.verify()?;
        let closed = pool.close(&cx, || gen_id)?;
        closed.verify()?;
        let mut tampered_cost = committed;
        tampered_cost.operation_cost.operator_burden_ms = tampered_cost
            .operation_cost
            .operator_burden_ms
            .saturating_add(1);
        assert_eq!(tampered_cost.verify(), Err(EnvelopeError::ReceiptTampered));
        assert!(closed.pool_live_axes.is_all_zero());
        assert_eq!(closed.pool_live_queue_depth, 0);
        assert_eq!(closed.pool_state, EnvelopePoolState::Closed);
        Ok(())
    }
}
