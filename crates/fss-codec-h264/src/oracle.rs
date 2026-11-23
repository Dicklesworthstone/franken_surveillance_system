#![forbid(unsafe_code)]
//! H.264 decode and RTP/RTCP timestamp differential oracle (`FSS-060` / `fss-x4a.12.9`).
//!
//! Compares pure-Rust scalar [`BoundedH264Engine`](crate::engine::BoundedH264Engine) output and
//! `fss-packet` RTP/RTCP timing (`ReorderedRtpClock`, `SenderReportClock`) against sealed offline
//! FFmpeg reference manifests (`*.sha256` with pinned oracle identity):
//! - Strictly parses and validates sealed `.sha256` oracle manifests (pinned oracle identity,
//!   contiguous `0..N` output indices, exact byte lengths, lowercase 64-hex SHA-256 digests, and
//!   optional expected presentation timestamp ticks);
//! - Preserves exact differential classification (`Agree`, `Diverged`, `ErrorOnly`, `Unexercised`)
//!   without ever flattening an error, divergence, or skipped fixture into a pass;
//! - Verifies bit-exact I420 digests in display order, bounded work/frame limits, B-frame
//!   reordering via `ReorderedRtpClock` (including 32-bit 90 kHz wrap-around), and conservative
//!   `SenderReportClock` drift bounds;
//! - Enforces explicit authorization, pre-/post-execution generation fencing, cooperative
//!   cancellation, laboratory-digest refusal, indeterminate fencing, permanent fail-closed
//!   quarantine, `INV-010` (`may_claim_source_evidence() == false`), and secret-free JSONL.
//!
//! No foreign runtime invocation, no ambient I/O, no wall clocks, and no floats.

use core::fmt;
use std::error::Error;

use fss_core::media_kernel::{
    DecodeEngineError, DecodeGenerationLease, H264_CONTRACT, MediaKernelId,
};
use fss_core::{CanonicalEncoder, ContentDigest, DigestAlgorithm, Generation};
use fss_packet::cadence::{CadenceError, ReorderedRtpClock};
use fss_packet::{SenderReportClock, StreamKey};

use crate::decoder::DecoderLimits;
use crate::engine::{BoundedH264Engine, H264_SCALAR_DECODER_GENERATION};

/// Canonical digest domain for sealed offline FFmpeg oracle manifests.
pub const ORACLE_MANIFEST_DOMAIN: &str = "fss.h264_oracle_manifest.v1";

/// Canonical digest domain for H.264 decode & timestamp differential oracle receipts.
pub const DIFFERENTIAL_ORACLE_RECEIPT_DOMAIN: &str = "fss.decode_timestamp_oracle_receipt.v1";

/// Hard ceiling on oracle frame records admitted from a single sealed manifest.
pub const MAX_ORACLE_FRAMES: usize = 4_096;

/// Hard ceiling on raw oracle manifest bytes parsed in one call (4 MiB).
pub const MAX_ORACLE_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// One expected display-order frame record from a sealed offline FFmpeg `.sha256` manifest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OracleFrameRecord {
    /// Zero-based display-order frame index.
    pub output_index: u32,
    /// Exact expected I420 byte count.
    pub i420_bytes: usize,
    /// Exact expected SHA-256 digest of packed I420 planes.
    pub i420_sha256: [u8; 32],
    /// Optional expected relative presentation timestamp in 90 kHz ticks.
    pub expected_pts_ticks: Option<u64>,
}

/// Parsed and validated sealed offline FFmpeg reference manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OracleManifest {
    /// Fixture identifier parsed from the manifest header.
    pub fixture_name: String,
    /// Exact pinned offline oracle toolchain string (e.g. `ffmpeg version 8.0.1-...`).
    pub oracle_identity: String,
    /// Contiguous display-order frame expectations (`0..frames.len()`).
    pub frames: Vec<OracleFrameRecord>,
    /// Canonical SHA-256 digest of the parsed manifest.
    pub manifest_digest: ContentDigest,
}

impl OracleManifest {
    /// Parses a committed sealed offline `.sha256` oracle manifest.
    ///
    /// Expects a provenance header line `# <fixture>; oracle: <toolchain>` followed by contiguous
    /// `<index> <bytes> <64-hex-sha256> [optional-pts-ticks]` records.
    ///
    /// # Errors
    /// Returns [`OracleError::MalformedManifest`] on missing oracle identity, empty frame list,
    /// non-contiguous indices, invalid hex digest, or over-ceiling size/count.
    pub fn parse(text: &str) -> Result<Self, OracleError> {
        if text.is_empty() || text.len() > MAX_ORACLE_MANIFEST_BYTES {
            return Err(OracleError::MalformedManifest);
        }
        let mut fixture_name: Option<String> = None;
        let mut oracle_identity: Option<String> = None;
        let mut frames = Vec::new();

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(comment) = line.strip_prefix('#') {
                let comment = comment.trim();
                if let Some((left, right)) = comment.split_once("oracle:") {
                    let fix = left.trim().trim_end_matches(';').trim();
                    let tool = right.trim();
                    if !fix.is_empty() && !tool.is_empty() {
                        fixture_name = Some(fix.to_owned());
                        oracle_identity = Some(tool.to_owned());
                    }
                }
                continue;
            }
            if frames.len() >= MAX_ORACLE_FRAMES {
                return Err(OracleError::MalformedManifest);
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() != 3 && fields.len() != 4 {
                return Err(OracleError::MalformedManifest);
            }
            let idx = fields[0]
                .parse::<usize>()
                .map_err(|_| OracleError::MalformedManifest)?;
            if idx != frames.len() {
                return Err(OracleError::MalformedManifest);
            }
            let i420_bytes = fields[1]
                .parse::<usize>()
                .map_err(|_| OracleError::MalformedManifest)?;
            if i420_bytes == 0 {
                return Err(OracleError::MalformedManifest);
            }
            let i420_sha256 = parse_hex32(fields[2]).ok_or(OracleError::MalformedManifest)?;
            let expected_pts_ticks = if fields.len() == 4 {
                Some(
                    fields[3]
                        .parse::<u64>()
                        .map_err(|_| OracleError::MalformedManifest)?,
                )
            } else {
                None
            };
            frames.push(OracleFrameRecord {
                output_index: u32::try_from(idx).map_err(|_| OracleError::MalformedManifest)?,
                i420_bytes,
                i420_sha256,
                expected_pts_ticks,
            });
        }

        let Some(fixture_name) = fixture_name else {
            return Err(OracleError::MalformedManifest);
        };
        let Some(oracle_identity) = oracle_identity else {
            return Err(OracleError::MalformedManifest);
        };
        if frames.is_empty() {
            return Err(OracleError::MalformedManifest);
        }

        let manifest_digest = compute_manifest_digest(&fixture_name, &oracle_identity, &frames);
        Ok(Self {
            fixture_name,
            oracle_identity,
            frames,
            manifest_digest,
        })
    }
}

/// Caller-declared expectation for a differential fixture case.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExpectedOracleOutcome {
    /// Stream must decode bit-exact against the sealed oracle manifest and pass timestamp checks.
    Agree,
    /// Stream is outside the admitted tool set or malformed and MUST fail closed with an error.
    Refuse,
}

/// Optional RTP/RTCP timestamp differential specification paired with a decoded stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimestampOracleSpec {
    /// Source stream identity pinning `ReorderedRtpClock` and `SenderReportClock`.
    pub stream_key: StreamKey,
    /// Declared fixed picture duration in 90 kHz RTP clock ticks (e.g. `3000` for 30fps).
    pub frame_duration_ticks: u32,
    /// Maximum admitted B-frame reorder depth (`1..=16`).
    pub max_reorder_pictures: u8,
    /// Wire decode-order `(rtp_timestamp_32bit, is_idr)` observations (supports 32-bit wrap).
    pub decode_order_rtp: Vec<(u32, bool)>,
    /// Optional RTCP sender-report clock bound to `stream_key` for conservative drift checking.
    pub sender_report_clock: Option<SenderReportClock>,
    /// Maximum tolerated gap in nanoseconds between consecutive display-order sender estimates
    /// and the declared frame duration (accounting for sender uncertainty).
    pub max_sender_drift_ns: u64,
}

/// Specific differential divergence class pinpointing the first mismatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DivergenceKind {
    /// Decoded frame count differed from the sealed oracle frame count.
    FrameCount,
    /// Reconstructed I420 byte size differed at `frame_index`.
    FrameSize,
    /// Reconstructed I420 SHA-256 digest differed at `frame_index`.
    PixelDigest,
    /// Unexpected decode refusal occurred on a case declared `ExpectedOracleOutcome::Agree`.
    UnexpectedDecodeError,
    /// Stream expected to fail closed (`ExpectedOracleOutcome::Refuse`) decoded without error.
    UnexpectedDecodeSuccess,
    /// `ReorderedRtpClock` refused decode-order RTP timestamps (off-cadence, duplicate, wrap, gap).
    RtpCadenceRefusal,
    /// Reordered presentation timestamp count or lattice disagreed with decoded display frames.
    TimestampLatticeMismatch,
    /// Conservative RTCP `SenderReportClock` estimate failed or exceeded `max_sender_drift_ns`.
    SenderClockDriftExceeded,
}

impl DivergenceKind {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FrameCount => "frame_count",
            Self::FrameSize => "frame_size",
            Self::PixelDigest => "pixel_digest",
            Self::UnexpectedDecodeError => "unexpected_decode_error",
            Self::UnexpectedDecodeSuccess => "unexpected_decode_success",
            Self::RtpCadenceRefusal => "rtp_cadence_refusal",
            Self::TimestampLatticeMismatch => "timestamp_lattice_mismatch",
            Self::SenderClockDriftExceeded => "sender_clock_drift_exceeded",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::FrameCount => 1,
            Self::FrameSize => 2,
            Self::PixelDigest => 3,
            Self::UnexpectedDecodeError => 4,
            Self::UnexpectedDecodeSuccess => 5,
            Self::RtpCadenceRefusal => 6,
            Self::TimestampLatticeMismatch => 7,
            Self::SenderClockDriftExceeded => 8,
        }
    }
}

/// Minimized first-divergence evidence preserved in a [`DifferentialVerdict::Diverged`] receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DifferentialDivergence {
    /// Exact divergence category.
    pub kind: DivergenceKind,
    /// First output or decode frame index where divergence occurred.
    pub frame_index: u32,
    /// Concise, secret-free diagnostic summary.
    pub detail: String,
}

/// Explicit four-way differential classification (`FSS-060` / `FSS-145` aligned).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DifferentialVerdict {
    /// Every decoded frame size, display-order SHA-256 digest, and timestamp invariant agreed.
    Agree,
    /// A concrete divergence was detected and localized.
    Diverged(DifferentialDivergence),
    /// An expected refusal (`ExpectedOracleOutcome::Refuse`) failed closed with a typed error.
    ErrorOnly {
        /// Stable error code of the refusal.
        error_code: &'static str,
    },
    /// Case was explicitly unexercised / excluded; never misreported as pass.
    Unexercised {
        /// Explicit machine-readable exclusion reason.
        reason: &'static str,
    },
}

impl DifferentialVerdict {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Agree => "agree",
            Self::Diverged(_) => "diverged",
            Self::ErrorOnly { .. } => "error_only",
            Self::Unexercised { .. } => "unexercised",
        }
    }

    const fn tag(&self) -> u8 {
        match self {
            Self::Agree => 1,
            Self::Diverged(_) => 2,
            Self::ErrorOnly { .. } => 3,
            Self::Unexercised { .. } => 4,
        }
    }
}

/// Explicit lifecycle state of an [`H264DifferentialOracle`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OracleRunnerState {
    /// Ready to evaluate differential cases.
    Active,
    /// Cooperatively cancelled.
    Cancelled,
    /// Ambiguous verification state pending explicit reconciliation.
    Indeterminate,
    /// Permanently quarantined fail-closed.
    Quarantined,
}

impl OracleRunnerState {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Cancelled => "cancelled",
            Self::Indeterminate => "indeterminate",
            Self::Quarantined => "quarantined",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Cancelled => 2,
            Self::Indeterminate => 3,
            Self::Quarantined => 4,
        }
    }
}

/// Safe caller recovery guidance paired with every [`OracleError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OracleRecoveryGuidance {
    /// Obtain or refresh explicit oracle execution authority.
    ObtainAuthority,
    /// Refresh generation anchor and re-create the oracle runner.
    RebaseGeneration,
    /// Fix malformed sealed manifest or configuration before retrying.
    RepairManifestOrSpec,
    /// Shed load or raise explicit work budget under controlled test policy.
    DegradeUnderPressure,
    /// Retry cleanly after cooperative cancellation.
    RetryCleanly,
    /// Reconcile ambiguous state before trusting differential verdicts.
    ReconcileIndeterminate,
    /// Inspect quarantine cause; create a fresh oracle runner only after remediation.
    InspectQuarantine,
}

/// Typed refusal emitted by [`H264DifferentialOracle`] or [`OracleManifest::parse`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OracleError {
    /// Caller lacked explicit authority.
    Unauthorized,
    /// Observed generation drifted from the pinned lease generation.
    StaleGeneration {
        /// Pinned generation.
        leased: Generation,
        /// Observed generation.
        current: Generation,
    },
    /// Sealed oracle manifest violated syntax, ordering, or bounds.
    MalformedManifest,
    /// Laboratory-domain digest attempted to enter a production-pinned oracle claim.
    LaboratoryDigestRefused,
    /// Cooperative cancellation was observed.
    Cancelled,
    /// Runner is indeterminate pending reconciliation.
    Indeterminate,
    /// Runner is permanently quarantined fail-closed.
    Quarantined,
    /// Underlying bounded decode engine infrastructure refusal (budget/contract/auth).
    Engine(DecodeEngineError),
}

impl OracleError {
    /// Safe recovery guidance paired with this refusal.
    #[must_use]
    pub const fn recovery_guidance(&self) -> OracleRecoveryGuidance {
        match self {
            Self::Unauthorized => OracleRecoveryGuidance::ObtainAuthority,
            Self::StaleGeneration { .. } => OracleRecoveryGuidance::RebaseGeneration,
            Self::MalformedManifest | Self::LaboratoryDigestRefused => {
                OracleRecoveryGuidance::RepairManifestOrSpec
            }
            Self::Cancelled => OracleRecoveryGuidance::RetryCleanly,
            Self::Indeterminate => OracleRecoveryGuidance::ReconcileIndeterminate,
            Self::Quarantined => OracleRecoveryGuidance::InspectQuarantine,
            Self::Engine(DecodeEngineError::BudgetExhausted { .. }) => {
                OracleRecoveryGuidance::DegradeUnderPressure
            }
            Self::Engine(DecodeEngineError::Unauthorized) => {
                OracleRecoveryGuidance::ObtainAuthority
            }
            Self::Engine(DecodeEngineError::StaleGeneration { .. }) => {
                OracleRecoveryGuidance::RebaseGeneration
            }
            Self::Engine(DecodeEngineError::Cancelled) => OracleRecoveryGuidance::RetryCleanly,
            Self::Engine(DecodeEngineError::Indeterminate) => {
                OracleRecoveryGuidance::ReconcileIndeterminate
            }
            Self::Engine(DecodeEngineError::Quarantined) => {
                OracleRecoveryGuidance::InspectQuarantine
            }
            Self::Engine(_) => OracleRecoveryGuidance::RepairManifestOrSpec,
        }
    }
}

impl fmt::Display for OracleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => write!(f, "differential oracle authorization refused"),
            Self::StaleGeneration { leased, current } => write!(
                f,
                "differential oracle generation stale: leased {}, observed {}",
                leased.get(),
                current.get()
            ),
            Self::MalformedManifest => write!(f, "malformed sealed offline oracle manifest"),
            Self::LaboratoryDigestRefused => {
                write!(f, "laboratory digest refused in oracle source commitment")
            }
            Self::Cancelled => write!(f, "differential oracle execution cancelled"),
            Self::Indeterminate => write!(f, "differential oracle state indeterminate"),
            Self::Quarantined => write!(f, "differential oracle permanently quarantined"),
            Self::Engine(err) => write!(f, "decode engine refusal: {err}"),
        }
    }
}

impl Error for OracleError {}

/// Canonical differential verification receipt (`FSS-060`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DifferentialOracleReceipt {
    /// Media kernel evaluated (`H264`).
    pub kernel: MediaKernelId,
    /// Exact pure-Rust scalar decoder generation identity.
    pub decoder_generation: &'static str,
    /// Exact frozen media kernel contract digest.
    pub contract_digest: ContentDigest,
    /// Fixture identifier evaluated.
    pub fixture_name: String,
    /// Exact pinned offline oracle toolchain string.
    pub oracle_identity: String,
    /// Sealed oracle manifest digest (`ContentDigest::sha256(b"unexercised")` if none).
    pub manifest_digest: ContentDigest,
    /// Non-laboratory SHA-256 digest of the input Annex-B stream.
    pub source_digest: ContentDigest,
    /// Pinned generation under which evaluation ran.
    pub leased_generation: Generation,
    /// Number of decoded display-order frames compared against the oracle.
    pub frames_compared: u32,
    /// Number of RTP/RTCP timestamp observations verified.
    pub timestamps_compared: u32,
    /// Total decode work units charged.
    pub work_units_charged: u64,
    /// Explicit four-way differential verdict.
    pub verdict: DifferentialVerdict,
    /// Runner lifecycle state at emission.
    pub runner_state: OracleRunnerState,
}

impl DifferentialOracleReceipt {
    /// `INV-010`: differential oracle receipts NEVER claim source-evidence custody.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Canonical domain-separated SHA-256 digest of this differential receipt.
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(DIFFERENTIAL_ORACLE_RECEIPT_DOMAIN);
        enc.text(self.kernel.as_str());
        enc.text(self.decoder_generation);
        enc.digest(self.contract_digest);
        enc.text(&self.fixture_name);
        enc.text(&self.oracle_identity);
        enc.digest(self.manifest_digest);
        enc.digest(self.source_digest);
        enc.u64(self.leased_generation.get());
        enc.u32(self.frames_compared);
        enc.u32(self.timestamps_compared);
        enc.u64(self.work_units_charged);
        enc.u8(self.verdict.tag());
        match &self.verdict {
            DifferentialVerdict::Agree => {}
            DifferentialVerdict::Diverged(div) => {
                enc.u8(div.kind.tag());
                enc.u32(div.frame_index);
                enc.text(&div.detail);
            }
            DifferentialVerdict::ErrorOnly { error_code } => {
                enc.text(error_code);
            }
            DifferentialVerdict::Unexercised { reason } => {
                enc.text(reason);
            }
        }
        enc.u8(self.runner_state.tag());
        enc.bool(self.may_claim_source_evidence());
        ContentDigest::sha256(&enc.finish())
    }

    /// Secret-free single-line JSONL record for structured E2E and qualification proof bundles.
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro: &str) -> String {
        format!(
            "{{\"schema\":\"{}\",\"scenario\":{},\"kernel\":\"{}\",\"decoderGeneration\":\"{}\",\"fixture\":{},\"oracleIdentity\":{},\"manifestDigest\":\"{}\",\"sourceDigest\":\"{}\",\"leasedGeneration\":{},\"framesCompared\":{},\"timestampsCompared\":{},\"workUnitsCharged\":{},\"verdict\":\"{}\",\"mayClaimSourceEvidence\":false,\"receiptDigest\":\"{}\",\"repro\":{}}}",
            DIFFERENTIAL_ORACLE_RECEIPT_DOMAIN,
            json_escape(scenario),
            self.kernel.as_str(),
            self.decoder_generation,
            json_escape(&self.fixture_name),
            json_escape(&self.oracle_identity),
            self.manifest_digest.to_text(),
            self.source_digest.to_text(),
            self.leased_generation.get(),
            self.frames_compared,
            self.timestamps_compared,
            self.work_units_charged,
            self.verdict.as_str(),
            self.receipt_digest().to_text(),
            json_escape(repro),
        )
    }
}

/// Stateful, generation-fenced H.264 decode & timestamp differential oracle runner (`FSS-060`).
#[derive(Debug)]
pub struct H264DifferentialOracle {
    leased_generation: Generation,
    limits: DecoderLimits,
    max_work_units: u64,
    max_output_pictures: u64,
    state: OracleRunnerState,
}

impl H264DifferentialOracle {
    /// Constructs a bounded H.264 differential oracle runner.
    ///
    /// # Errors
    /// Returns [`OracleError::Unauthorized`] or [`OracleError::MalformedManifest`].
    pub fn new(
        authorized: bool,
        leased_generation: Generation,
        limits: DecoderLimits,
        max_work_units: u64,
        max_output_pictures: u64,
    ) -> Result<Self, OracleError> {
        if !authorized {
            return Err(OracleError::Unauthorized);
        }
        if leased_generation.get() == 0 || max_work_units == 0 || max_output_pictures == 0 {
            return Err(OracleError::MalformedManifest);
        }
        Ok(Self {
            leased_generation,
            limits,
            max_work_units,
            max_output_pictures,
            state: OracleRunnerState::Active,
        })
    }

    /// Current runner lifecycle state.
    #[must_use]
    pub const fn state(&self) -> OracleRunnerState {
        self.state
    }

    /// Marks the runner indeterminate pending explicit reconciliation.
    pub fn mark_indeterminate(&mut self) {
        if self.state != OracleRunnerState::Quarantined {
            self.state = OracleRunnerState::Indeterminate;
        }
    }

    /// Permanently quarantines the runner fail-closed.
    pub fn quarantine(&mut self) {
        self.state = OracleRunnerState::Quarantined;
    }

    /// Records an explicit [`DifferentialVerdict::Unexercised`] receipt so excluded cases remain
    /// permanently visible in proof bundles rather than silently omitted.
    ///
    /// # Errors
    /// Refuses unauthorized callers or non-active runner states.
    pub fn record_unexercised(
        &self,
        authorized: bool,
        fixture_name: &str,
        oracle_identity: &str,
        source_digest: ContentDigest,
        reason: &'static str,
    ) -> Result<DifferentialOracleReceipt, OracleError> {
        self.ensure_active()?;
        if !authorized {
            return Err(OracleError::Unauthorized);
        }
        if source_digest.is_laboratory() {
            return Err(OracleError::LaboratoryDigestRefused);
        }
        Ok(DifferentialOracleReceipt {
            kernel: MediaKernelId::H264,
            decoder_generation: H264_SCALAR_DECODER_GENERATION,
            contract_digest: H264_CONTRACT.digest(),
            fixture_name: fixture_name.to_owned(),
            oracle_identity: oracle_identity.to_owned(),
            manifest_digest: ContentDigest::sha256(b"fss.oracle.unexercised.v1"),
            source_digest,
            leased_generation: self.leased_generation,
            frames_compared: 0,
            timestamps_compared: 0,
            work_units_charged: 0,
            verdict: DifferentialVerdict::Unexercised { reason },
            runner_state: self.state,
        })
    }

    /// Evaluates one H.264 Annex-B fixture against its sealed offline FFmpeg [`OracleManifest`]
    /// and optional [`TimestampOracleSpec`] (`ReorderedRtpClock` + `SenderReportClock`).
    ///
    /// # Errors
    /// Returns [`OracleError`] on infrastructure refusals (unauthorized, stale generation,
    /// cancellation, lab digest, budget overflow, indeterminate, quarantine). Semantic codec or
    /// timestamp mismatches are returned inside `Ok(receipt)` with `DifferentialVerdict::Diverged`
    /// or `DifferentialVerdict::ErrorOnly`.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_fixture(
        &mut self,
        authorized: bool,
        stream_id: u64,
        annex_b: &[u8],
        source_digest: ContentDigest,
        expected: ExpectedOracleOutcome,
        manifest: Option<&OracleManifest>,
        timestamp_spec: Option<&TimestampOracleSpec>,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<DifferentialOracleReceipt, OracleError> {
        self.ensure_active()?;
        if !authorized {
            return Err(OracleError::Unauthorized);
        }
        let observed = current_generation();
        if observed != self.leased_generation {
            return Err(OracleError::StaleGeneration {
                leased: self.leased_generation,
                current: observed,
            });
        }
        if is_cancelled() {
            self.state = OracleRunnerState::Cancelled;
            return Err(OracleError::Cancelled);
        }
        if source_digest.is_laboratory() || source_digest.algorithm() != DigestAlgorithm::Sha256 {
            return Err(OracleError::LaboratoryDigestRefused);
        }
        if expected == ExpectedOracleOutcome::Agree && manifest.is_none() {
            return Err(OracleError::MalformedManifest);
        }

        let fixture_name = manifest.map_or_else(
            || format!("refusal-stream-{stream_id}"),
            |m| m.fixture_name.clone(),
        );
        let oracle_identity = manifest.map_or_else(
            || String::from("sealed-refusal-contract"),
            |m| m.oracle_identity.clone(),
        );
        let manifest_digest = manifest.map_or_else(
            || ContentDigest::sha256(b"fss.oracle.refusal_only.v1"),
            |m| m.manifest_digest,
        );

        let lease = DecodeGenerationLease::for_contract(
            &H264_CONTRACT,
            stream_id,
            self.leased_generation,
            100_000,
            self.max_work_units,
            self.max_output_pictures,
        )
        .map_err(OracleError::Engine)?;
        let mut engine =
            BoundedH264Engine::new(true, self.limits, lease).map_err(OracleError::Engine)?;

        let outcome = engine.decode_annex_b_bounded(
            true,
            annex_b,
            source_digest,
            &mut current_generation,
            &mut is_cancelled,
        );
        let mut pictures = outcome.pictures;
        let decode_err = if let Some(err) = outcome.stopped_by {
            Some(err)
        } else {
            match engine.finish(true, &mut current_generation, &mut is_cancelled) {
                Ok((mut tail, _drain)) => {
                    pictures.append(&mut tail);
                    None
                }
                Err(err) => Some(err),
            }
        };

        // Infrastructure interruptions propagate as OracleError rather than misclassifying as codec bugs.
        if let Some(ref err) = decode_err {
            match err {
                DecodeEngineError::Unauthorized => return Err(OracleError::Unauthorized),
                DecodeEngineError::StaleGeneration { leased, current } => {
                    return Err(OracleError::StaleGeneration {
                        leased: *leased,
                        current: *current,
                    });
                }
                DecodeEngineError::Cancelled => {
                    self.state = OracleRunnerState::Cancelled;
                    return Err(OracleError::Cancelled);
                }
                DecodeEngineError::BudgetExhausted { .. }
                | DecodeEngineError::Quarantined
                | DecodeEngineError::Indeterminate => {
                    return Err(OracleError::Engine(*err));
                }
                _ => {}
            }
        }

        let work_units = pictures.iter().fold(0u64, |acc, p| {
            acc.saturating_add(p.lineage().work_units_charged)
        });

        match expected {
            ExpectedOracleOutcome::Refuse => {
                let verdict = if let Some(err) = decode_err {
                    DifferentialVerdict::ErrorOnly {
                        error_code: err.stable_code(),
                    }
                } else {
                    DifferentialVerdict::Diverged(DifferentialDivergence {
                        kind: DivergenceKind::UnexpectedDecodeSuccess,
                        frame_index: 0,
                        detail: format!(
                            "expected refusal but decoded {} pictures cleanly",
                            pictures.len()
                        ),
                    })
                };
                Ok(DifferentialOracleReceipt {
                    kernel: MediaKernelId::H264,
                    decoder_generation: H264_SCALAR_DECODER_GENERATION,
                    contract_digest: H264_CONTRACT.digest(),
                    fixture_name,
                    oracle_identity,
                    manifest_digest,
                    source_digest,
                    leased_generation: self.leased_generation,
                    frames_compared: u32::try_from(pictures.len()).unwrap_or(u32::MAX),
                    timestamps_compared: 0,
                    work_units_charged: work_units,
                    verdict,
                    runner_state: self.state,
                })
            }
            ExpectedOracleOutcome::Agree => {
                let Some(manifest) = manifest else {
                    return Err(OracleError::MalformedManifest);
                };
                if let Some(err) = decode_err {
                    return Ok(DifferentialOracleReceipt {
                        kernel: MediaKernelId::H264,
                        decoder_generation: H264_SCALAR_DECODER_GENERATION,
                        contract_digest: H264_CONTRACT.digest(),
                        fixture_name,
                        oracle_identity,
                        manifest_digest,
                        source_digest,
                        leased_generation: self.leased_generation,
                        frames_compared: u32::try_from(pictures.len()).unwrap_or(u32::MAX),
                        timestamps_compared: 0,
                        work_units_charged: work_units,
                        verdict: DifferentialVerdict::Diverged(DifferentialDivergence {
                            kind: DivergenceKind::UnexpectedDecodeError,
                            frame_index: u32::try_from(pictures.len()).unwrap_or(u32::MAX),
                            detail: format!("unexpected decode error: {}", err.stable_code()),
                        }),
                        runner_state: self.state,
                    });
                }

                // 1. Compare display-order frame count, byte sizes, and bit-exact I420 SHA-256.
                let mut frames_compared = 0u32;
                let mut divergence = None;
                if pictures.len() != manifest.frames.len() {
                    divergence = Some(DifferentialDivergence {
                        kind: DivergenceKind::FrameCount,
                        frame_index: u32::try_from(pictures.len().min(manifest.frames.len()))
                            .unwrap_or(u32::MAX),
                        detail: format!(
                            "decoded {} frames vs oracle {}",
                            pictures.len(),
                            manifest.frames.len()
                        ),
                    });
                } else {
                    for (idx, (leased_pic, oracle_frame)) in
                        pictures.iter().zip(&manifest.frames).enumerate()
                    {
                        let frame_idx = u32::try_from(idx).unwrap_or(u32::MAX);
                        let i420 = leased_pic.picture().to_i420();
                        if i420.len() != oracle_frame.i420_bytes {
                            divergence = Some(DifferentialDivergence {
                                kind: DivergenceKind::FrameSize,
                                frame_index: frame_idx,
                                detail: format!(
                                    "i420 len {} != oracle {}",
                                    i420.len(),
                                    oracle_frame.i420_bytes
                                ),
                            });
                            break;
                        }
                        if leased_pic.picture().i420_sha256() != oracle_frame.i420_sha256 {
                            divergence = Some(DifferentialDivergence {
                                kind: DivergenceKind::PixelDigest,
                                frame_index: frame_idx,
                                detail: format!(
                                    "i420 sha256 mismatch at display frame {frame_idx} (poc {})",
                                    leased_pic.picture().poc()
                                ),
                            });
                            break;
                        }
                        frames_compared = frames_compared.saturating_add(1);
                    }
                }

                // 2. Compare RTP/RTCP timestamp cadence, B-frame reorder closure, and drift bounds.
                let mut timestamps_compared = 0u32;
                if divergence.is_none()
                    && let Some(ts_spec) = timestamp_spec
                {
                    match verify_timestamp_oracle(ts_spec, manifest) {
                        Ok(count) => timestamps_compared = count,
                        Err(div) => divergence = Some(div),
                    }
                }

                let verdict = match divergence {
                    None => DifferentialVerdict::Agree,
                    Some(div) => DifferentialVerdict::Diverged(div),
                };

                Ok(DifferentialOracleReceipt {
                    kernel: MediaKernelId::H264,
                    decoder_generation: H264_SCALAR_DECODER_GENERATION,
                    contract_digest: H264_CONTRACT.digest(),
                    fixture_name,
                    oracle_identity,
                    manifest_digest,
                    source_digest,
                    leased_generation: self.leased_generation,
                    frames_compared,
                    timestamps_compared,
                    work_units_charged: work_units,
                    verdict,
                    runner_state: self.state,
                })
            }
        }
    }

    fn ensure_active(&self) -> Result<(), OracleError> {
        match self.state {
            OracleRunnerState::Active => Ok(()),
            OracleRunnerState::Cancelled => Err(OracleError::Cancelled),
            OracleRunnerState::Indeterminate => Err(OracleError::Indeterminate),
            OracleRunnerState::Quarantined => Err(OracleError::Quarantined),
        }
    }
}

fn verify_timestamp_oracle(
    spec: &TimestampOracleSpec,
    manifest: &OracleManifest,
) -> Result<u32, DifferentialDivergence> {
    if spec.decode_order_rtp.len() != manifest.frames.len() {
        return Err(DifferentialDivergence {
            kind: DivergenceKind::TimestampLatticeMismatch,
            frame_index: u32::try_from(spec.decode_order_rtp.len().min(manifest.frames.len()))
                .unwrap_or(u32::MAX),
            detail: format!(
                "timestamp count {} != oracle frame count {}",
                spec.decode_order_rtp.len(),
                manifest.frames.len()
            ),
        });
    }
    let mut clock = ReorderedRtpClock::new(spec.frame_duration_ticks, spec.max_reorder_pictures)
        .map_err(|err| cadence_div(0, err))?;

    let mut presentation_entries: Vec<(u64, u32)> = Vec::with_capacity(spec.decode_order_rtp.len());
    for (idx, &(rtp_ts, is_idr)) in spec.decode_order_rtp.iter().enumerate() {
        let frame_idx = u32::try_from(idx).unwrap_or(u32::MAX);
        let timing = clock
            .observe(spec.stream_key, rtp_ts, is_idr)
            .map_err(|err| cadence_div(frame_idx, err))?;
        if !timing.anchored {
            return Err(DifferentialDivergence {
                kind: DivergenceKind::RtpCadenceRefusal,
                frame_index: frame_idx,
                detail: String::from("picture arrived before initial IDR timestamp anchor"),
            });
        }
        let pts_ticks = timing
            .decode_time
            .checked_add_signed(i64::from(timing.composition_offset))
            .ok_or_else(|| DifferentialDivergence {
                kind: DivergenceKind::TimestampLatticeMismatch,
                frame_index: frame_idx,
                detail: String::from("negative or overflowing reordered PTS"),
            })?;
        presentation_entries.push((pts_ticks, rtp_ts));
    }
    clock
        .finish()
        .map_err(|err| cadence_div(u32::try_from(presentation_entries.len()).unwrap_or(0), err))?;

    // Sort by presentation timestamp to align with display-order frames and check strict spacing.
    presentation_entries.sort_by_key(|&(pts, _)| pts);
    let dur = u64::from(spec.frame_duration_ticks);
    for (idx, (&(pts, rtp_ts), oracle_frame)) in presentation_entries
        .iter()
        .zip(&manifest.frames)
        .enumerate()
    {
        let frame_idx = u32::try_from(idx).unwrap_or(u32::MAX);
        let expected_pts = oracle_frame
            .expected_pts_ticks
            .unwrap_or_else(|| (idx as u64).saturating_mul(dur));
        if pts != expected_pts {
            return Err(DifferentialDivergence {
                kind: DivergenceKind::TimestampLatticeMismatch,
                frame_index: frame_idx,
                detail: format!("display pts {pts} != expected {expected_pts}"),
            });
        }
        if let Some(ref sr_clock) = spec.sender_report_clock {
            let est = sr_clock.estimate(spec.stream_key, rtp_ts).map_err(|err| {
                DifferentialDivergence {
                    kind: DivergenceKind::SenderClockDriftExceeded,
                    frame_index: frame_idx,
                    detail: format!("sender clock estimate refused: {err:?}"),
                }
            })?;
            if est.earliest_ntp_ns > est.latest_ntp_ns {
                return Err(DifferentialDivergence {
                    kind: DivergenceKind::SenderClockDriftExceeded,
                    frame_index: frame_idx,
                    detail: String::from("inverted sender NTP estimate interval"),
                });
            }
            if idx > 0 {
                let prev_rtp = presentation_entries[idx - 1].1;
                let prev_est = sr_clock
                    .estimate(spec.stream_key, prev_rtp)
                    .map_err(|err| DifferentialDivergence {
                        kind: DivergenceKind::SenderClockDriftExceeded,
                        frame_index: frame_idx,
                        detail: format!("previous sender estimate refused: {err:?}"),
                    })?;
                let midpoint_curr =
                    est.earliest_ntp_ns + (est.latest_ntp_ns - est.earliest_ntp_ns) / 2;
                let midpoint_prev = prev_est.earliest_ntp_ns
                    + (prev_est.latest_ntp_ns - prev_est.earliest_ntp_ns) / 2;
                let observed_step_ns = midpoint_curr - midpoint_prev;
                let expected_step_ns =
                    i128::from(spec.frame_duration_ticks) * 1_000_000_000 / 90_000;
                let drift = (observed_step_ns - expected_step_ns).unsigned_abs();
                if drift > u128::from(spec.max_sender_drift_ns) {
                    return Err(DifferentialDivergence {
                        kind: DivergenceKind::SenderClockDriftExceeded,
                        frame_index: frame_idx,
                        detail: format!(
                            "sender interval step drift {drift} ns exceeded ceiling {} ns",
                            spec.max_sender_drift_ns
                        ),
                    });
                }
            }
        }
    }

    Ok(u32::try_from(presentation_entries.len()).unwrap_or(u32::MAX))
}

fn cadence_div(frame_index: u32, err: CadenceError) -> DifferentialDivergence {
    DifferentialDivergence {
        kind: DivergenceKind::RtpCadenceRefusal,
        frame_index,
        detail: format!("ReorderedRtpClock refused: {err:?}"),
    }
}

fn parse_hex32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn compute_manifest_digest(
    fixture_name: &str,
    oracle_identity: &str,
    frames: &[OracleFrameRecord],
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(ORACLE_MANIFEST_DOMAIN);
    enc.text(fixture_name);
    enc.text(oracle_identity);
    enc.u64(frames.len() as u64);
    for f in frames {
        enc.u32(f.output_index);
        enc.u64(f.i420_bytes as u64);
        enc.bytes(&f.i420_sha256);
        enc.bool(f.expected_pts_ticks.is_some());
        if let Some(pts) = f.expected_pts_ticks {
            enc.u64(pts);
        }
    }
    ContentDigest::sha256(&enc.finish())
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let code = u32::from(c);
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_parser_enforces_provenance_contiguity_and_hex() -> Result<(), OracleError> {
        let valid = "# demo; oracle: ffmpeg version 8.0.1\n0 38016 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff 0\n1 38016 ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100 3000\n";
        let parsed = OracleManifest::parse(valid)?;
        assert_eq!(parsed.fixture_name, "demo");
        assert_eq!(parsed.frames.len(), 2);
        assert_eq!(parsed.frames[1].expected_pts_ticks, Some(3000));

        // Missing oracle header refused.
        assert_eq!(
            OracleManifest::parse(
                "0 38016 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n"
            ),
            Err(OracleError::MalformedManifest)
        );
        // Non-contiguous index refused.
        assert_eq!(
            OracleManifest::parse(
                "# demo; oracle: ffmpeg\n1 38016 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n"
            ),
            Err(OracleError::MalformedManifest)
        );
        Ok(())
    }
}
