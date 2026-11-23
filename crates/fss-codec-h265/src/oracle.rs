#![forbid(unsafe_code)]
//! H.265/HEVC decode and display-order timestamp differential oracle (`FSS-060` / `fss-x4a.12.9`).
//!
//! Compares pure-Rust scalar [`BoundedH265Engine`](crate::engine::BoundedH265Engine) (`v1-untiled`
//! and `v2-tiled`) output and display-order presentation timestamp schedules against sealed offline
//! FFmpeg reference manifests (`*.sha256` with pinned oracle identity):
//! - Strictly parses and validates sealed `.sha256` oracle manifests;
//! - Preserves exact four-way differential classification (`Agree`, `Diverged`, `ErrorOnly`,
//!   `Unexercised`) without flattening refusals or exclusions into pass;
//! - Verifies bit-exact I420 digests in display order, immutable `v1-untiled` vs `v2-tiled` tile
//!   generation pinning, wrap-safe 32-bit 90 kHz timestamp cadence, and display-order PTS alignment;
//! - Enforces authorization, generation fencing, cooperative cancellation, laboratory-digest
//!   refusal, indeterminate fencing, permanent quarantine, `INV-010`, and secret-free JSONL.
//!
//! No foreign runtime invocation, no ambient I/O, no wall clocks, and no floats.

use core::fmt;
use std::error::Error;

use fss_core::media_kernel::{
    DecodeEngineError, DecodeGenerationLease, H265_CONTRACT, MediaKernelId,
};
use fss_core::{CanonicalEncoder, ContentDigest, DigestAlgorithm, Generation};

use crate::decoder::DecoderLimits;
use crate::engine::{
    BoundedH265Engine, H265_SCALAR_DECODER_GENERATION_V1, H265_SCALAR_DECODER_GENERATION_V2,
};

/// Canonical digest domain for sealed offline H.265 FFmpeg oracle manifests.
pub const H265_ORACLE_MANIFEST_DOMAIN: &str = "fss.h265_oracle_manifest.v1";

/// Canonical digest domain for H.265 decode & timestamp differential oracle receipts.
pub const H265_DIFFERENTIAL_ORACLE_RECEIPT_DOMAIN: &str =
    "fss.h265_decode_timestamp_oracle_receipt.v1";

/// Hard ceiling on oracle frame records admitted from a single sealed manifest.
pub const MAX_H265_ORACLE_FRAMES: usize = 4_096;

/// Hard ceiling on raw oracle manifest bytes parsed in one call (4 MiB).
pub const MAX_H265_ORACLE_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// One expected display-order H.265 frame record from a sealed offline FFmpeg `.sha256` manifest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H265OracleFrameRecord {
    /// Zero-based display-order frame index.
    pub output_index: u32,
    /// Exact expected I420 byte count.
    pub i420_bytes: usize,
    /// Exact expected SHA-256 digest of packed I420 planes.
    pub i420_sha256: [u8; 32],
    /// Optional expected relative presentation timestamp in 90 kHz ticks.
    pub expected_pts_ticks: Option<u64>,
}

/// Parsed and validated sealed offline H.265 FFmpeg reference manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H265OracleManifest {
    /// Fixture identifier parsed from the manifest header.
    pub fixture_name: String,
    /// Exact pinned offline oracle toolchain string.
    pub oracle_identity: String,
    /// Contiguous display-order frame expectations (`0..frames.len()`).
    pub frames: Vec<H265OracleFrameRecord>,
    /// Canonical SHA-256 digest of the parsed manifest.
    pub manifest_digest: ContentDigest,
}

impl H265OracleManifest {
    /// Parses a committed sealed offline `.sha256` H.265 oracle manifest.
    ///
    /// # Errors
    /// Returns [`H265OracleError::MalformedManifest`] on missing header, non-contiguous indices,
    /// invalid hex digest, or over-ceiling size/count.
    pub fn parse(text: &str) -> Result<Self, H265OracleError> {
        if text.is_empty() || text.len() > MAX_H265_ORACLE_MANIFEST_BYTES {
            return Err(H265OracleError::MalformedManifest);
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
            if frames.len() >= MAX_H265_ORACLE_FRAMES {
                return Err(H265OracleError::MalformedManifest);
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() != 3 && fields.len() != 4 {
                return Err(H265OracleError::MalformedManifest);
            }
            let idx = fields[0]
                .parse::<usize>()
                .map_err(|_| H265OracleError::MalformedManifest)?;
            if idx != frames.len() {
                return Err(H265OracleError::MalformedManifest);
            }
            let i420_bytes = fields[1]
                .parse::<usize>()
                .map_err(|_| H265OracleError::MalformedManifest)?;
            if i420_bytes == 0 {
                return Err(H265OracleError::MalformedManifest);
            }
            let i420_sha256 = parse_hex32(fields[2]).ok_or(H265OracleError::MalformedManifest)?;
            let expected_pts_ticks = if fields.len() == 4 {
                Some(
                    fields[3]
                        .parse::<u64>()
                        .map_err(|_| H265OracleError::MalformedManifest)?,
                )
            } else {
                None
            };
            frames.push(H265OracleFrameRecord {
                output_index: u32::try_from(idx).map_err(|_| H265OracleError::MalformedManifest)?,
                i420_bytes,
                i420_sha256,
                expected_pts_ticks,
            });
        }

        let Some(fixture_name) = fixture_name else {
            return Err(H265OracleError::MalformedManifest);
        };
        let Some(oracle_identity) = oracle_identity else {
            return Err(H265OracleError::MalformedManifest);
        };
        if frames.is_empty() {
            return Err(H265OracleError::MalformedManifest);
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

/// Caller-declared expectation for an H.265 differential fixture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H265ExpectedOutcome {
    /// Must decode bit-exact against the sealed oracle and satisfy timestamp cadence checks.
    Agree,
    /// Must fail closed with a typed refusal (e.g. `v1-untiled` on tiled stream or Main10).
    Refuse,
}

/// Wrap-safe 90 kHz display-order timestamp cadence check paired with an H.265 fixture.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H265TimestampCadenceSpec {
    /// Declared fixed positive frame duration in 90 kHz ticks.
    pub frame_duration_ticks: u32,
    /// Display-order 32-bit 90 kHz RTP presentation timestamps (supports 32-bit wrap across `u32::MAX`).
    pub display_order_rtp_timestamps: Vec<u32>,
}

/// Specific H.265 differential divergence class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H265DivergenceKind {
    /// Decoded frame count differed from sealed oracle count.
    FrameCount,
    /// Decoded I420 byte size differed.
    FrameSize,
    /// Decoded I420 SHA-256 digest differed.
    PixelDigest,
    /// Unexpected decode error on an `Agree` fixture.
    UnexpectedDecodeError,
    /// Unexpected decode success on a `Refuse` fixture.
    UnexpectedDecodeSuccess,
    /// Display-order RTP timestamp cadence violated declared duration or wrap monotonicity.
    TimestampCadenceMismatch,
}

impl H265DivergenceKind {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FrameCount => "frame_count",
            Self::FrameSize => "frame_size",
            Self::PixelDigest => "pixel_digest",
            Self::UnexpectedDecodeError => "unexpected_decode_error",
            Self::UnexpectedDecodeSuccess => "unexpected_decode_success",
            Self::TimestampCadenceMismatch => "timestamp_cadence_mismatch",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::FrameCount => 1,
            Self::FrameSize => 2,
            Self::PixelDigest => 3,
            Self::UnexpectedDecodeError => 4,
            Self::UnexpectedDecodeSuccess => 5,
            Self::TimestampCadenceMismatch => 6,
        }
    }
}

/// Localized first-divergence diagnostic for H.265 differential evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H265DifferentialDivergence {
    /// Exact divergence category.
    pub kind: H265DivergenceKind,
    /// First output frame index where divergence occurred.
    pub frame_index: u32,
    /// Concise, secret-free diagnostic summary.
    pub detail: String,
}

/// Explicit four-way H.265 differential verdict.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum H265DifferentialVerdict {
    /// Bit-exact display-order frames and timestamp cadence agreed with sealed oracle.
    Agree,
    /// Concrete divergence detected and localized.
    Diverged(H265DifferentialDivergence),
    /// Expected refusal failed closed with typed error.
    ErrorOnly {
        /// Stable error code of the refusal.
        error_code: &'static str,
    },
    /// Case explicitly excluded/unexercised; never misreported as pass.
    Unexercised {
        /// Machine-readable exclusion reason.
        reason: &'static str,
    },
}

impl H265DifferentialVerdict {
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

/// Explicit runner lifecycle state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H265OracleRunnerState {
    /// Ready to evaluate fixtures.
    Active,
    /// Cooperatively cancelled.
    Cancelled,
    /// Indeterminate pending reconciliation.
    Indeterminate,
    /// Permanently quarantined fail-closed.
    Quarantined,
}

impl H265OracleRunnerState {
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

/// Typed infrastructure refusal emitted by [`H265DifferentialOracle`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum H265OracleError {
    /// Caller lacked explicit authority.
    Unauthorized,
    /// Observed generation drifted from the pinned lease generation.
    StaleGeneration {
        /// Pinned generation.
        leased: Generation,
        /// Observed generation.
        current: Generation,
    },
    /// Sealed manifest violated syntax or bounds.
    MalformedManifest,
    /// Laboratory-domain digest refused in production commitment.
    LaboratoryDigestRefused,
    /// Cooperative cancellation observed.
    Cancelled,
    /// Indeterminate state pending reconciliation.
    Indeterminate,
    /// Permanently quarantined fail-closed.
    Quarantined,
    /// Underlying decode engine refusal.
    Engine(DecodeEngineError),
}

impl fmt::Display for H265OracleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => write!(f, "h265 differential oracle authorization refused"),
            Self::StaleGeneration { leased, current } => write!(
                f,
                "h265 differential oracle generation stale: leased {}, observed {}",
                leased.get(),
                current.get()
            ),
            Self::MalformedManifest => write!(f, "malformed h265 sealed offline oracle manifest"),
            Self::LaboratoryDigestRefused => {
                write!(f, "laboratory digest refused in h265 oracle commitment")
            }
            Self::Cancelled => write!(f, "h265 differential oracle cancelled"),
            Self::Indeterminate => write!(f, "h265 differential oracle indeterminate"),
            Self::Quarantined => write!(f, "h265 differential oracle quarantined"),
            Self::Engine(err) => write!(f, "h265 decode engine refusal: {err}"),
        }
    }
}

impl Error for H265OracleError {}

/// Canonical H.265 decode & timestamp differential receipt (`FSS-060`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H265DifferentialOracleReceipt {
    /// Media kernel evaluated (`H265`).
    pub kernel: MediaKernelId,
    /// Exact pure-Rust scalar decoder generation (`v1-untiled` or `v2-tiled`).
    pub decoder_generation: &'static str,
    /// Frozen H.265 contract digest.
    pub contract_digest: ContentDigest,
    /// Fixture identifier.
    pub fixture_name: String,
    /// Pinned offline oracle toolchain identity.
    pub oracle_identity: String,
    /// Sealed manifest digest.
    pub manifest_digest: ContentDigest,
    /// Non-laboratory SHA-256 source digest.
    pub source_digest: ContentDigest,
    /// Pinned generation.
    pub leased_generation: Generation,
    /// Display-order frames compared.
    pub frames_compared: u32,
    /// Display-order timestamps verified.
    pub timestamps_compared: u32,
    /// Total decode work units charged.
    pub work_units_charged: u64,
    /// Explicit four-way differential verdict.
    pub verdict: H265DifferentialVerdict,
    /// Runner lifecycle state.
    pub runner_state: H265OracleRunnerState,
}

impl H265DifferentialOracleReceipt {
    /// `INV-010`: differential oracle receipts NEVER claim source-evidence custody.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// Canonical domain-separated SHA-256 digest of this receipt.
    #[must_use]
    pub fn receipt_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(H265_DIFFERENTIAL_ORACLE_RECEIPT_DOMAIN);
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
            H265DifferentialVerdict::Agree => {}
            H265DifferentialVerdict::Diverged(div) => {
                enc.u8(div.kind.tag());
                enc.u32(div.frame_index);
                enc.text(&div.detail);
            }
            H265DifferentialVerdict::ErrorOnly { error_code } => {
                enc.text(error_code);
            }
            H265DifferentialVerdict::Unexercised { reason } => {
                enc.text(reason);
            }
        }
        enc.u8(self.runner_state.tag());
        enc.bool(self.may_claim_source_evidence());
        ContentDigest::sha256(&enc.finish())
    }

    /// Secret-free single-line JSONL record for structured E2E and audit bundles.
    #[must_use]
    pub fn to_jsonl_line(&self, scenario: &str, repro: &str) -> String {
        format!(
            "{{\"schema\":\"{}\",\"scenario\":{},\"kernel\":\"{}\",\"decoderGeneration\":\"{}\",\"fixture\":{},\"oracleIdentity\":{},\"manifestDigest\":\"{}\",\"sourceDigest\":\"{}\",\"leasedGeneration\":{},\"framesCompared\":{},\"timestampsCompared\":{},\"workUnitsCharged\":{},\"verdict\":\"{}\",\"mayClaimSourceEvidence\":false,\"receiptDigest\":\"{}\",\"repro\":{}}}",
            H265_DIFFERENTIAL_ORACLE_RECEIPT_DOMAIN,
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

/// Stateful, generation-fenced H.265 decode & timestamp differential oracle runner (`FSS-060`).
#[derive(Debug)]
pub struct H265DifferentialOracle {
    leased_generation: Generation,
    limits: DecoderLimits,
    max_work_units: u64,
    max_output_pictures: u64,
    admit_tiles: bool,
    state: H265OracleRunnerState,
}

impl H265DifferentialOracle {
    /// Constructs a bounded H.265 differential oracle runner (`admit_tiles == false` pins `v1-untiled`).
    ///
    /// # Errors
    /// Returns [`H265OracleError::Unauthorized`] or [`H265OracleError::MalformedManifest`].
    pub fn new(
        authorized: bool,
        leased_generation: Generation,
        limits: DecoderLimits,
        max_work_units: u64,
        max_output_pictures: u64,
        admit_tiles: bool,
    ) -> Result<Self, H265OracleError> {
        if !authorized {
            return Err(H265OracleError::Unauthorized);
        }
        if leased_generation.get() == 0 || max_work_units == 0 || max_output_pictures == 0 {
            return Err(H265OracleError::MalformedManifest);
        }
        Ok(Self {
            leased_generation,
            limits,
            max_work_units,
            max_output_pictures,
            admit_tiles,
            state: H265OracleRunnerState::Active,
        })
    }

    /// Current runner lifecycle state.
    #[must_use]
    pub const fn state(&self) -> H265OracleRunnerState {
        self.state
    }

    /// Marks the runner indeterminate pending reconciliation.
    pub fn mark_indeterminate(&mut self) {
        if self.state != H265OracleRunnerState::Quarantined {
            self.state = H265OracleRunnerState::Indeterminate;
        }
    }

    /// Permanently quarantines the runner fail-closed.
    pub fn quarantine(&mut self) {
        self.state = H265OracleRunnerState::Quarantined;
    }

    /// Records an explicit [`H265DifferentialVerdict::Unexercised`] receipt.
    ///
    /// # Errors
    /// Refuses unauthorized callers, lab digests, or non-active runner states.
    pub fn record_unexercised(
        &self,
        authorized: bool,
        fixture_name: &str,
        oracle_identity: &str,
        source_digest: ContentDigest,
        reason: &'static str,
    ) -> Result<H265DifferentialOracleReceipt, H265OracleError> {
        self.ensure_active()?;
        if !authorized {
            return Err(H265OracleError::Unauthorized);
        }
        if source_digest.is_laboratory() {
            return Err(H265OracleError::LaboratoryDigestRefused);
        }
        let gen_id = if self.admit_tiles {
            H265_SCALAR_DECODER_GENERATION_V2
        } else {
            H265_SCALAR_DECODER_GENERATION_V1
        };
        Ok(H265DifferentialOracleReceipt {
            kernel: MediaKernelId::H265,
            decoder_generation: gen_id,
            contract_digest: H265_CONTRACT.digest(),
            fixture_name: fixture_name.to_owned(),
            oracle_identity: oracle_identity.to_owned(),
            manifest_digest: ContentDigest::sha256(b"fss.h265_oracle.unexercised.v1"),
            source_digest,
            leased_generation: self.leased_generation,
            frames_compared: 0,
            timestamps_compared: 0,
            work_units_charged: 0,
            verdict: H265DifferentialVerdict::Unexercised { reason },
            runner_state: self.state,
        })
    }

    /// Evaluates one H.265 Annex-B fixture against its sealed offline FFmpeg manifest and
    /// optional wrap-safe 90 kHz display-order timestamp cadence specification.
    ///
    /// # Errors
    /// Returns [`H265OracleError`] on infrastructure refusals (auth, stale generation, cancel,
    /// lab digest, work budget, indeterminate, quarantine).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_fixture(
        &mut self,
        authorized: bool,
        stream_id: u64,
        annex_b: &[u8],
        source_digest: ContentDigest,
        expected: H265ExpectedOutcome,
        manifest: Option<&H265OracleManifest>,
        timestamp_spec: Option<&H265TimestampCadenceSpec>,
        mut current_generation: impl FnMut() -> Generation,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<H265DifferentialOracleReceipt, H265OracleError> {
        self.ensure_active()?;
        if !authorized {
            return Err(H265OracleError::Unauthorized);
        }
        let observed = current_generation();
        if observed != self.leased_generation {
            return Err(H265OracleError::StaleGeneration {
                leased: self.leased_generation,
                current: observed,
            });
        }
        if is_cancelled() {
            self.state = H265OracleRunnerState::Cancelled;
            return Err(H265OracleError::Cancelled);
        }
        if source_digest.is_laboratory() || source_digest.algorithm() != DigestAlgorithm::Sha256 {
            return Err(H265OracleError::LaboratoryDigestRefused);
        }
        if expected == H265ExpectedOutcome::Agree && manifest.is_none() {
            return Err(H265OracleError::MalformedManifest);
        }

        let fixture_name = manifest.map_or_else(
            || format!("h265-refusal-stream-{stream_id}"),
            |m| m.fixture_name.clone(),
        );
        let oracle_identity = manifest.map_or_else(
            || String::from("sealed-refusal-contract"),
            |m| m.oracle_identity.clone(),
        );
        let manifest_digest = manifest.map_or_else(
            || ContentDigest::sha256(b"fss.h265_oracle.refusal_only.v1"),
            |m| m.manifest_digest,
        );

        let lease = DecodeGenerationLease::for_contract(
            &H265_CONTRACT,
            stream_id,
            self.leased_generation,
            100_000,
            self.max_work_units,
            self.max_output_pictures,
        )
        .map_err(H265OracleError::Engine)?;
        let mut engine = if self.admit_tiles {
            BoundedH265Engine::new(true, self.limits, lease)
        } else {
            BoundedH265Engine::new_v1(true, self.limits, lease)
        }
        .map_err(H265OracleError::Engine)?;

        let outcome = engine.decode_annex_b_bounded(
            true,
            annex_b,
            source_digest,
            &mut current_generation,
            &mut is_cancelled,
        );
        let mut pictures = outcome.pictures;
        let mut decoder_gen = engine.active_decoder_generation();
        let decode_err = if let Some(err) = outcome.stopped_by {
            Some(err)
        } else {
            match engine.finish(true, &mut current_generation, &mut is_cancelled) {
                Ok((mut tail, drain)) => {
                    pictures.append(&mut tail);
                    decoder_gen = drain.decoder_generation;
                    None
                }
                Err(err) => Some(err),
            }
        };

        if let Some(ref err) = decode_err {
            match err {
                DecodeEngineError::Unauthorized => return Err(H265OracleError::Unauthorized),
                DecodeEngineError::StaleGeneration { leased, current } => {
                    return Err(H265OracleError::StaleGeneration {
                        leased: *leased,
                        current: *current,
                    });
                }
                DecodeEngineError::Cancelled => {
                    self.state = H265OracleRunnerState::Cancelled;
                    return Err(H265OracleError::Cancelled);
                }
                DecodeEngineError::BudgetExhausted { .. }
                | DecodeEngineError::Quarantined
                | DecodeEngineError::Indeterminate => {
                    return Err(H265OracleError::Engine(*err));
                }
                _ => {}
            }
        }

        let work_units = pictures.iter().fold(0u64, |acc, p| {
            acc.saturating_add(p.lineage().work_units_charged)
        });

        match expected {
            H265ExpectedOutcome::Refuse => {
                let verdict = if let Some(err) = decode_err {
                    H265DifferentialVerdict::ErrorOnly {
                        error_code: err.stable_code(),
                    }
                } else {
                    H265DifferentialVerdict::Diverged(H265DifferentialDivergence {
                        kind: H265DivergenceKind::UnexpectedDecodeSuccess,
                        frame_index: 0,
                        detail: format!(
                            "expected refusal but decoded {} H.265 pictures",
                            pictures.len()
                        ),
                    })
                };
                Ok(H265DifferentialOracleReceipt {
                    kernel: MediaKernelId::H265,
                    decoder_generation: decoder_gen,
                    contract_digest: H265_CONTRACT.digest(),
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
            H265ExpectedOutcome::Agree => {
                let Some(manifest) = manifest else {
                    return Err(H265OracleError::MalformedManifest);
                };
                if let Some(err) = decode_err {
                    return Ok(H265DifferentialOracleReceipt {
                        kernel: MediaKernelId::H265,
                        decoder_generation: decoder_gen,
                        contract_digest: H265_CONTRACT.digest(),
                        fixture_name,
                        oracle_identity,
                        manifest_digest,
                        source_digest,
                        leased_generation: self.leased_generation,
                        frames_compared: u32::try_from(pictures.len()).unwrap_or(u32::MAX),
                        timestamps_compared: 0,
                        work_units_charged: work_units,
                        verdict: H265DifferentialVerdict::Diverged(H265DifferentialDivergence {
                            kind: H265DivergenceKind::UnexpectedDecodeError,
                            frame_index: u32::try_from(pictures.len()).unwrap_or(u32::MAX),
                            detail: format!("unexpected decode error: {}", err.stable_code()),
                        }),
                        runner_state: self.state,
                    });
                }

                let mut frames_compared = 0u32;
                let mut divergence = None;
                if pictures.len() != manifest.frames.len() {
                    divergence = Some(H265DifferentialDivergence {
                        kind: H265DivergenceKind::FrameCount,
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
                            divergence = Some(H265DifferentialDivergence {
                                kind: H265DivergenceKind::FrameSize,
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
                            divergence = Some(H265DifferentialDivergence {
                                kind: H265DivergenceKind::PixelDigest,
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

                let mut timestamps_compared = 0u32;
                if divergence.is_none()
                    && let Some(ts_spec) = timestamp_spec
                {
                    match verify_h265_display_cadence(ts_spec, manifest) {
                        Ok(count) => timestamps_compared = count,
                        Err(div) => divergence = Some(div),
                    }
                }

                let verdict = match divergence {
                    None => H265DifferentialVerdict::Agree,
                    Some(div) => H265DifferentialVerdict::Diverged(div),
                };

                Ok(H265DifferentialOracleReceipt {
                    kernel: MediaKernelId::H265,
                    decoder_generation: decoder_gen,
                    contract_digest: H265_CONTRACT.digest(),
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

    fn ensure_active(&self) -> Result<(), H265OracleError> {
        match self.state {
            H265OracleRunnerState::Active => Ok(()),
            H265OracleRunnerState::Cancelled => Err(H265OracleError::Cancelled),
            H265OracleRunnerState::Indeterminate => Err(H265OracleError::Indeterminate),
            H265OracleRunnerState::Quarantined => Err(H265OracleError::Quarantined),
        }
    }
}

fn verify_h265_display_cadence(
    spec: &H265TimestampCadenceSpec,
    manifest: &H265OracleManifest,
) -> Result<u32, H265DifferentialDivergence> {
    if spec.frame_duration_ticks == 0
        || spec.display_order_rtp_timestamps.len() != manifest.frames.len()
    {
        return Err(H265DifferentialDivergence {
            kind: H265DivergenceKind::TimestampCadenceMismatch,
            frame_index: 0,
            detail: String::from("invalid H.265 timestamp duration or frame count"),
        });
    }
    let Some(&base_ts) = spec.display_order_rtp_timestamps.first() else {
        return Err(H265DifferentialDivergence {
            kind: H265DivergenceKind::TimestampCadenceMismatch,
            frame_index: 0,
            detail: String::from("empty H.265 timestamp schedule"),
        });
    };
    let mut elapsed_ticks = 0u64;
    for (idx, (&ts, oracle_frame)) in spec
        .display_order_rtp_timestamps
        .iter()
        .zip(&manifest.frames)
        .enumerate()
    {
        let frame_idx = u32::try_from(idx).unwrap_or(u32::MAX);
        if idx > 0 {
            let prev = spec.display_order_rtp_timestamps[idx - 1];
            let step = ts.wrapping_sub(prev);
            if step != spec.frame_duration_ticks {
                return Err(H265DifferentialDivergence {
                    kind: H265DivergenceKind::TimestampCadenceMismatch,
                    frame_index: frame_idx,
                    detail: format!(
                        "wrap-safe RTP step {step} != expected duration {}",
                        spec.frame_duration_ticks
                    ),
                });
            }
            elapsed_ticks = elapsed_ticks.saturating_add(u64::from(step));
        } else if ts != base_ts {
            return Err(H265DifferentialDivergence {
                kind: H265DivergenceKind::TimestampCadenceMismatch,
                frame_index: 0,
                detail: String::from("base timestamp mismatch"),
            });
        }
        if let Some(expected_pts) = oracle_frame.expected_pts_ticks
            && elapsed_ticks != expected_pts
        {
            return Err(H265DifferentialDivergence {
                kind: H265DivergenceKind::TimestampCadenceMismatch,
                frame_index: frame_idx,
                detail: format!("elapsed pts {elapsed_ticks} != oracle {expected_pts}"),
            });
        }
    }
    Ok(u32::try_from(spec.display_order_rtp_timestamps.len()).unwrap_or(u32::MAX))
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
    frames: &[H265OracleFrameRecord],
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(H265_ORACLE_MANIFEST_DOMAIN);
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
    fn h265_manifest_parser_rejects_malformed_and_accepts_valid() -> Result<(), H265OracleError> {
        let valid = "# hevc_demo; oracle: ffmpeg version 8.0.1\n0 38016 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n";
        let m = H265OracleManifest::parse(valid)?;
        assert_eq!(m.fixture_name, "hevc_demo");
        assert_eq!(m.frames.len(), 1);
        assert_eq!(
            H265OracleManifest::parse("# missing frames; oracle: ffmpeg\n"),
            Err(H265OracleError::MalformedManifest)
        );
        Ok(())
    }
}
