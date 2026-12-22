#![forbid(unsafe_code)]
//! Deterministic RTSP/ONVIF/HTTP transport fallback, bounded exponential-backoff reconnect,
//! monotone generation fencing, coverage-gap witness emission, and fail-closed quarantine
//! (`FSS-049` / `fss-x4a.11.7`; `INV-005`, `INV-007`, `INV-016`, `INV-024`, `INV-062`).
//!
//! ## Architectural guarantees
//!
//! - **Owner-frozen transport ladder:** Transport fallback moves strictly along an immutable,
//!   owner-approved ordered ladder (`TransportLadderSpec`). A remote device can NEVER redirect,
//!   silently switch codecs, downgrade TLS to plaintext without explicit local-plaintext approval,
//!   or enlarge resource budgets.
//! - **Monotone generation & clock fencing:** Every reconnect retry AND every transport-mode switch
//!   strictly increments `stream_generation` and requires fresh receive/decode clocks; generations
//!   are never merged into a fake continuous stream.
//! - **Honest coverage-gap witnesses (`INV-005`, `INV-016`):** Any interval between the last
//!   durable frame of generation `g` and the first durable frame of generation `g + 1` is recorded
//!   as an explicit [`TransportCoverageGapWitness`] (`absence_certifiable = false`).
//! - **Fail-closed non-retryable quarantine:** Authentication failures (401/403), capability
//!   revocation, codec/policy mismatches, unresolved storage/custody work, budget exhaustion,
//!   critical resource pressure, and cancellation immediately halt retries without erasing prior
//!   sealed prefix evidence.

use std::collections::BTreeSet;
use std::fmt;

use fss_core::{CanonicalEncoder, ContentDigest, ResourcePressure, TimestampNs};

/// Registered digest domain for transport fallback & reconnect audit receipts
/// (`SCHEMA-DOMAIN-RTSP-TRANSPORT-FALLBACK-001`).
pub const TRANSPORT_FALLBACK_RECEIPT_DOMAIN: &str = "fss.rtsp.transport_fallback_receipt.v1";

/// Hard upper bound on ordered candidate transport modes in one owner-approved ladder.
pub const MAX_LADDER_CANDIDATES: usize = 6;

/// Hard upper bound on total reconnect + fallback attempts across one bounded campaign.
pub const MAX_FALLBACK_ATTEMPTS: u32 = 16;

/// Maximum bounded backoff ceiling (60 seconds).
pub const MAX_BACKOFF_DELAY_MS: u64 = 60_000;

/// Maximum UTF-8 bytes for stable identifiers inside a ladder/receipt.
pub const MAX_TRANSPORT_LABEL_BYTES: usize = 128;

/// Owner-approved acquisition transport modes permitted in an explicit fallback ladder.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TransportMode {
    /// RTSP over TLS (`rtsps://`) with interleaved RTP/RTCP framing.
    RtspsInterleavedTls,
    /// RTSP over local LAN TCP with interleaved `$` RTP/RTCP framing (RFC 2326 §10.12).
    RtspInterleavedTcp,
    /// RTSP with RTP-over-UDP media and paired RTCP SR/RR control port (RFC 3550).
    RtspRtpUdp,
    /// Lower-bitrate RTSP substream on the same authorized peer and codec family.
    RtspSubstreamTcp,
    /// Bounded local HTTP MJPEG stream fallback.
    HttpMjpegPoll,
    /// Bounded local ONVIF `GetSnapshotUri` still-image poll fallback.
    OnvifSnapshotPoll,
}

impl TransportMode {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::RtspsInterleavedTls => "transport.rtsps_interleaved_tls",
            Self::RtspInterleavedTcp => "transport.rtsp_interleaved_tcp",
            Self::RtspRtpUdp => "transport.rtsp_rtp_udp",
            Self::RtspSubstreamTcp => "transport.rtsp_substream_tcp",
            Self::HttpMjpegPoll => "transport.http_mjpeg_poll",
            Self::OnvifSnapshotPoll => "transport.onvif_snapshot_poll",
        }
    }

    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::RtspsInterleavedTls => 1,
            Self::RtspInterleavedTcp => 2,
            Self::RtspSubstreamTcp => 3,
            Self::HttpMjpegPoll => 4,
            Self::OnvifSnapshotPoll => 5,
            Self::RtspRtpUdp => 6,
        }
    }

    /// True iff this transport uses encrypted TLS transport.
    #[must_use]
    pub const fn is_encrypted(self) -> bool {
        matches!(self, Self::RtspsInterleavedTls)
    }
}

/// One immutable owner-approved candidate entry in a [`TransportLadderSpec`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportCandidate {
    /// Wire transport mode.
    pub mode: TransportMode,
    /// Exact pinned codec family (e.g. `"H264"`, `"H265"`, `"MJPEG"`).
    pub pinned_codec: String,
    /// Exact credential-free endpoint label (e.g. `"192.168.10.42:554/stream1"`).
    pub endpoint_label: String,
    /// Maximum consecutive retry attempts allowed on this specific mode before falling back
    /// (`1..=MAX_FALLBACK_ATTEMPTS`).
    pub max_attempts_in_mode: u32,
}

impl TransportCandidate {
    /// Validates candidate label bounds and credential cleanliness.
    pub fn validate(&self) -> Result<(), TransportFallbackError> {
        validate_label("pinned_codec", &self.pinned_codec)?;
        validate_label("endpoint_label", &self.endpoint_label)?;
        if self.endpoint_label.contains('@') {
            return Err(TransportFallbackError::InvalidConfiguration(
                "endpoint_label must never contain embedded credentials (@)",
            ));
        }
        if self.max_attempts_in_mode == 0 || self.max_attempts_in_mode > MAX_FALLBACK_ATTEMPTS {
            return Err(TransportFallbackError::InvalidConfiguration(
                "max_attempts_in_mode must be in 1..=16",
            ));
        }
        Ok(())
    }
}

/// Immutable owner-approved transport fallback and bounded reconnect policy (`FSS-049`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportLadderSpec {
    /// Stable source camera identifier.
    pub source_id: String,
    /// Acting owner/service principal label.
    pub principal: String,
    /// Exact ordered transport ladder (index 0 is primary).
    pub candidates: Vec<TransportCandidate>,
    /// Hard ceiling on aggregate attempts across ALL modes (`1..=MAX_FALLBACK_ATTEMPTS`).
    pub max_total_attempts: u32,
    /// Initial deterministic reconnect delay in milliseconds (`1..=MAX_BACKOFF_DELAY_MS`).
    pub initial_backoff_ms: u64,
    /// Capped maximum reconnect delay in milliseconds (`initial_backoff_ms..=MAX_BACKOFF_DELAY_MS`).
    pub max_backoff_ms: u64,
    /// Explicit owner approval required to permit falling back from an encrypted TLS candidate
    /// to an unencrypted local-LAN plaintext candidate.
    pub plaintext_downgrade_approval: Option<ContentDigest>,
    /// Exact approval digest authorizing retry after sealed abrupt read interruptions.
    pub interrupted_prefix_retry_approval: Option<ContentDigest>,
    /// Starting monotone stream generation (`>= 1`).
    pub initial_generation: u64,
    /// Canonical digest sealing this immutable ladder specification.
    pub ladder_digest: ContentDigest,
}

impl TransportLadderSpec {
    /// Validates and seals an immutable [`TransportLadderSpec`].
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        source_id: impl Into<String>,
        principal: impl Into<String>,
        candidates: Vec<TransportCandidate>,
        max_total_attempts: u32,
        initial_backoff_ms: u64,
        max_backoff_ms: u64,
        plaintext_downgrade_approval: Option<ContentDigest>,
        interrupted_prefix_retry_approval: Option<ContentDigest>,
        initial_generation: u64,
    ) -> Result<Self, TransportFallbackError> {
        let source_id = source_id.into();
        let principal = principal.into();
        validate_label("source_id", &source_id)?;
        validate_label("principal", &principal)?;
        if candidates.is_empty() || candidates.len() > MAX_LADDER_CANDIDATES {
            return Err(TransportFallbackError::InvalidConfiguration(
                "ladder must contain 1..=6 candidates",
            ));
        }
        if max_total_attempts == 0 || max_total_attempts > MAX_FALLBACK_ATTEMPTS {
            return Err(TransportFallbackError::InvalidConfiguration(
                "max_total_attempts must be in 1..=16",
            ));
        }
        if initial_backoff_ms == 0
            || max_backoff_ms < initial_backoff_ms
            || max_backoff_ms > MAX_BACKOFF_DELAY_MS
        {
            return Err(TransportFallbackError::InvalidConfiguration(
                "backoff bounds must satisfy 1 <= initial_backoff_ms <= max_backoff_ms <= 60000",
            ));
        }
        if initial_generation == 0 {
            return Err(TransportFallbackError::InvalidConfiguration(
                "initial_generation must be >= 1",
            ));
        }

        let mut seen_modes = BTreeSet::new();
        let mut saw_encrypted = false;
        for c in &candidates {
            c.validate()?;
            if !seen_modes.insert(c.mode) {
                return Err(TransportFallbackError::InvalidConfiguration(
                    "duplicate TransportMode in ladder",
                ));
            }
            if c.mode.is_encrypted() {
                saw_encrypted = true;
            } else if saw_encrypted && plaintext_downgrade_approval.is_none() {
                return Err(TransportFallbackError::UnapprovedTlsDowngrade);
            }
        }

        let mut spec = Self {
            source_id,
            principal,
            candidates,
            max_total_attempts,
            initial_backoff_ms,
            max_backoff_ms,
            plaintext_downgrade_approval,
            interrupted_prefix_retry_approval,
            initial_generation,
            ladder_digest: ContentDigest::sha256(b""),
        };
        spec.ladder_digest = compute_ladder_digest(&spec);
        Ok(spec)
    }

    /// Computes deterministic, jitter-free capped exponential backoff in milliseconds for the
    /// 1-based retry ordinal `retry_ordinal` (`1` -> `initial`, `2` -> `2*initial`, capped).
    #[must_use]
    pub fn backoff_delay_ms(&self, retry_ordinal: u32) -> u64 {
        let shift = retry_ordinal.saturating_sub(1).min(20);
        let mult = 1_u64.checked_shl(shift).unwrap_or(u64::MAX);
        self.initial_backoff_ms
            .saturating_mul(mult)
            .min(self.max_backoff_ms)
    }
}

/// Typed classification of an attempt failure governing retry, fallback, or fail-closed halt.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TransportFailureClass {
    /// Transient TCP connect error (refused, timeout, reset before PLAY).
    ConnectTransient,
    /// Peer rejected the offered transport mode (e.g. RTSP 461 Unsupported Transport) -> advance ladder!
    TransportModeRejectedByPeer,
    /// Active PLAY stream stalled with zero durable pictures past supervision deadline.
    ProgressStalled,
    /// Abrupt read reset/EOF AFTER the native owner sealed and verified a nonempty prefix.
    /// Retryable ONLY when `interrupted_prefix_retry_approval` is explicitly present.
    ReadInterruptedAfterSealedPrefix,
    /// Clean source EOF after settled work.
    SourceEndedCleanly,
    /// NON-RETRYABLE: Authentication failure (401/403) or credential lockout risk.
    AuthenticationDenied,
    /// NON-RETRYABLE: Capability or lease revoked by owner.
    AuthorityOrCapabilityRevoked,
    /// NON-RETRYABLE: Peer offered an undeclared codec or attempted unauthorized redirect.
    PolicyOrCodecMismatch,
    /// NON-RETRYABLE: Incomplete archive/custody state requiring explicit offline recovery.
    StorageOrCustodyIncomplete,
    /// NON-RETRYABLE: Non-replenishing campaign work/storage budget exhausted.
    BudgetExhausted,
}

impl TransportFailureClass {
    /// Stable canonical error/classification ID.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::ConnectTransient => "ERR-RTSP-CONNECT-TRANSIENT-001",
            Self::TransportModeRejectedByPeer => "ERR-RTSP-TRANSPORT-UNSUPPORTED-001",
            Self::ProgressStalled => "ERR-RTSP-PROGRESS-STALLED-001",
            Self::ReadInterruptedAfterSealedPrefix => "ERR-RTSP-READ-INTERRUPTED-SEALED-001",
            Self::SourceEndedCleanly => "ERR-RTSP-SOURCE-ENDED-001",
            Self::AuthenticationDenied => "ERR-AUTH-DENIED-001",
            Self::AuthorityOrCapabilityRevoked => "ERR-CAPABILITY-REVOKED-001",
            Self::PolicyOrCodecMismatch => "ERR-RTSP-POLICY-MISMATCH-001",
            Self::StorageOrCustodyIncomplete => "ERR-CUSTODY-RECOVERY-REQUIRED-001",
            Self::BudgetExhausted => "ERR-BUDGET-EXHAUSTED-001",
        }
    }

    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ConnectTransient => 1,
            Self::TransportModeRejectedByPeer => 2,
            Self::ProgressStalled => 3,
            Self::ReadInterruptedAfterSealedPrefix => 4,
            Self::SourceEndedCleanly => 5,
            Self::AuthenticationDenied => 6,
            Self::AuthorityOrCapabilityRevoked => 7,
            Self::PolicyOrCodecMismatch => 8,
            Self::StorageOrCustodyIncomplete => 9,
            Self::BudgetExhausted => 10,
        }
    }

    /// True iff this failure class ALWAYS halts reconnect/fallback fail-closed immediately.
    #[must_use]
    pub const fn is_fatal_non_retryable(self) -> bool {
        matches!(
            self,
            Self::AuthenticationDenied
                | Self::AuthorityOrCapabilityRevoked
                | Self::PolicyOrCodecMismatch
                | Self::StorageOrCustodyIncomplete
                | Self::BudgetExhausted
        )
    }
}

/// Explicit state of the deterministic transport fallback & reconnect state machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FallbackControllerState {
    /// Ready to open attempt 1 on candidate 0.
    Idle,
    /// An acquisition attempt is currently active under a pinned generation.
    ActiveAttempt,
    /// Waiting deterministic backoff before retrying or advancing the ladder.
    BackoffWaiting,
    /// Cooperative cancellation drain in progress.
    Draining,
    /// Terminal: settled cleanly with durable evidence.
    TerminalSettled,
    /// Terminal: quarantined fail-closed on a non-retryable fault or critical pressure.
    TerminalQuarantined,
    /// Terminal: finite attempt or ladder budget exhausted.
    TerminalExhausted,
    /// Terminal: cooperatively cancelled cleanly (`request -> drain -> finalize`).
    TerminalCancelled,
}

impl FallbackControllerState {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Idle => 1,
            Self::ActiveAttempt => 2,
            Self::BackoffWaiting => 3,
            Self::Draining => 4,
            Self::TerminalSettled => 5,
            Self::TerminalQuarantined => 6,
            Self::TerminalExhausted => 7,
            Self::TerminalCancelled => 8,
        }
    }

    /// True iff no further attempts may start from this state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::TerminalSettled
                | Self::TerminalQuarantined
                | Self::TerminalExhausted
                | Self::TerminalCancelled
        )
    }
}

/// Explicit coverage-gap witness emitted between a retired stream generation and a replacement
/// generation (`INV-005`, `INV-016`). Never certifies physical absence!
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportCoverageGapWitness {
    /// Retired generation preceding the gap.
    pub prior_generation: u64,
    /// Replacement generation following the gap.
    pub next_generation: u64,
    /// Transport mode active before the gap.
    pub prior_mode: TransportMode,
    /// Transport mode active after the gap.
    pub next_mode: TransportMode,
    /// Last durable observation timestamp before disconnect (or disconnect timestamp).
    pub gap_start_ns: TimestampNs,
    /// First durable observation timestamp after reconnect.
    pub gap_end_ns: TimestampNs,
    /// Typed cause that broke continuity.
    pub cause: TransportFailureClass,
    /// Always `false`: a coverage gap can NEVER be upgraded into evidence of absence!
    pub absence_certifiable: bool,
}

/// One ordered transition record inside the deterministic fallback/reconnect journal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportTransitionRecord {
    /// One-based attempt ordinal across the campaign.
    pub attempt_ordinal: u32,
    /// Monotone stream generation assigned to this attempt (strictly increasing!).
    pub stream_generation: u64,
    /// Ladder candidate index used for this attempt.
    pub candidate_index: usize,
    /// Active wire transport mode.
    pub mode: TransportMode,
    /// Timestamp when the attempt concluded.
    pub recorded_at: TimestampNs,
    /// Durable pictures sealed by this attempt (partial prefixes preserved on failure!).
    pub durable_pictures: u64,
    /// Optional failure classification (`None` iff settled cleanly).
    pub failure: Option<TransportFailureClass>,
    /// Deterministic backoff delay scheduled before any successor (`0` if terminal).
    pub scheduled_backoff_ms: u64,
    /// Resulting controller state after this step.
    pub resulting_state: FallbackControllerState,
}

/// Immutable, tamper-evident transport fallback & reconnect campaign receipt
/// (`SCHEMA-DOMAIN-RTSP-TRANSPORT-FALLBACK-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportFallbackReceipt {
    /// Governing immutable ladder digest.
    pub ladder_digest: ContentDigest,
    /// Target source camera ID.
    pub source_id: String,
    /// Acting principal label.
    pub principal: String,
    /// Final terminal state.
    pub terminal_state: FallbackControllerState,
    /// Optional terminal non-retryable or exhaustion error code.
    pub terminal_error_id: Option<String>,
    /// Total attempts executed.
    pub total_attempts: u32,
    /// Total durable pictures sealed across all generations (reported honestly per generation).
    pub total_durable_pictures: u64,
    /// Ordered transition ledger.
    pub transitions: Vec<TransportTransitionRecord>,
    /// Explicit coverage-gap witnesses across every reconnect/fallback boundary.
    pub coverage_gaps: Vec<TransportCoverageGapWitness>,
    /// Always `false`: reconnect/fallback NEVER certifies continuous scene absence.
    pub absence_certifiable: bool,
    /// Canonical SHA-256 digest under [`TRANSPORT_FALLBACK_RECEIPT_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl TransportFallbackReceipt {
    /// Independently verifies receipt digest integrity and anti-laundering invariants.
    pub fn verify(&self) -> Result<(), TransportFallbackError> {
        if self.absence_certifiable {
            return Err(TransportFallbackError::ReceiptTampered);
        }
        for gap in &self.coverage_gaps {
            if gap.absence_certifiable || gap.next_generation <= gap.prior_generation {
                return Err(TransportFallbackError::ReceiptTampered);
            }
        }
        if compute_receipt_digest(self) != self.receipt_digest {
            return Err(TransportFallbackError::ReceiptTampered);
        }
        Ok(())
    }
}

/// Admission grant returned when the controller permits starting one bounded attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptGrant {
    /// One-based attempt ordinal.
    pub attempt_ordinal: u32,
    /// Fresh strictly monotone stream generation (fresh clocks + fresh archive directory required).
    pub stream_generation: u64,
    /// Index in `spec.candidates`.
    pub candidate_index: usize,
    /// Selected owner-approved transport candidate.
    pub candidate: TransportCandidate,
}

/// Typed fail-closed errors emitted by [`TransportLadderSpec`] and [`TransportFallbackController`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransportFallbackError {
    /// Ladder configuration failed bounds or credential hygiene checks.
    InvalidConfiguration(&'static str),
    /// Ladder attempted to fall back from TLS to plaintext without explicit owner approval.
    UnapprovedTlsDowngrade,
    /// Controller is in an invalid state for the requested transition.
    InvalidState(FallbackControllerState),
    /// Caller attempted to start next attempt before deterministic backoff deadline elapsed.
    BackoffNotElapsed {
        /// Earliest permitted timestamp in nanoseconds.
        earliest_ns: TimestampNs,
        /// Observed caller timestamp.
        observed_ns: TimestampNs,
    },
    /// Monotonic clock regressed.
    ClockRegressed {
        /// Previous timestamp.
        previous: TimestampNs,
        /// Regressed timestamp.
        observed: TimestampNs,
    },
    /// Receipt digest verification or invariant check failed.
    ReceiptTampered,
}

impl TransportFallbackError {
    /// Stable registered error ID.
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::UnapprovedTlsDowngrade => "ERR-AUTH-DENIED-001",
            Self::BackoffNotElapsed { .. } => "ERR-OP-TIMEOUT-001",
            Self::InvalidConfiguration(_)
            | Self::InvalidState(_)
            | Self::ClockRegressed { .. }
            | Self::ReceiptTampered => "ERR-OP-EXECUTION-FAILED-001",
        }
    }
}

impl fmt::Display for TransportFallbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.stable_id(), self)
    }
}

impl std::error::Error for TransportFallbackError {}

/// Deterministic sans-IO controller driving bounded transport fallback, exponential-backoff
/// reconnects, monotone stream-generation fencing, and coverage-gap witness emission (`FSS-049`).
#[derive(Clone, Debug)]
pub struct TransportFallbackController {
    spec: TransportLadderSpec,
    state: FallbackControllerState,
    candidate_index: usize,
    attempts_in_current_mode: u32,
    total_attempts: u32,
    next_generation: u64,
    active_attempt: Option<AttemptGrant>,
    backoff_until_ns: Option<TimestampNs>,
    last_timestamp: Option<TimestampNs>,
    pending_gap_anchor: Option<(u64, TransportMode, TimestampNs, TransportFailureClass)>,
    transitions: Vec<TransportTransitionRecord>,
    coverage_gaps: Vec<TransportCoverageGapWitness>,
    terminal_error_id: Option<String>,
}

impl TransportFallbackController {
    /// Creates a new deterministic fallback & reconnect controller from a sealed ladder spec.
    #[must_use]
    pub fn new(spec: TransportLadderSpec) -> Self {
        let initial_generation = spec.initial_generation;
        Self {
            spec,
            state: FallbackControllerState::Idle,
            candidate_index: 0,
            attempts_in_current_mode: 0,
            total_attempts: 0,
            next_generation: initial_generation,
            active_attempt: None,
            backoff_until_ns: None,
            last_timestamp: None,
            pending_gap_anchor: None,
            transitions: Vec::new(),
            coverage_gaps: Vec::new(),
            terminal_error_id: None,
        }
    }

    /// Current controller state.
    #[must_use]
    pub const fn state(&self) -> FallbackControllerState {
        self.state
    }

    /// Immutable governing ladder specification.
    #[must_use]
    pub const fn spec(&self) -> &TransportLadderSpec {
        &self.spec
    }

    /// Begins the next bounded acquisition attempt after checking monotonic time, backoff deadline,
    /// cancellation, critical resource pressure, and finite attempt limits.
    pub fn begin_next_attempt(
        &mut self,
        now: TimestampNs,
        pressure: ResourcePressure,
        cancelled: bool,
    ) -> Result<AttemptGrant, TransportFallbackError> {
        self.check_clock(now)?;
        if self.state.is_terminal() || self.state == FallbackControllerState::ActiveAttempt {
            return Err(TransportFallbackError::InvalidState(self.state));
        }
        if cancelled {
            self.state = FallbackControllerState::TerminalCancelled;
            self.terminal_error_id = Some("ERR-QUIESCENCE-001".to_owned());
            return Err(TransportFallbackError::InvalidState(self.state));
        }
        if pressure == ResourcePressure::Critical {
            self.state = FallbackControllerState::TerminalQuarantined;
            self.terminal_error_id = Some("ERR-BUDGET-EXHAUSTED-001".to_owned());
            return Err(TransportFallbackError::InvalidState(self.state));
        }
        if let Some(earliest) = self.backoff_until_ns
            && now < earliest
        {
            return Err(TransportFallbackError::BackoffNotElapsed {
                earliest_ns: earliest,
                observed_ns: now,
            });
        }
        if self.total_attempts >= self.spec.max_total_attempts
            || self.candidate_index >= self.spec.candidates.len()
        {
            self.state = FallbackControllerState::TerminalExhausted;
            self.terminal_error_id = Some("ERR-BUDGET-EXHAUSTED-001".to_owned());
            return Err(TransportFallbackError::InvalidState(self.state));
        }

        let attempt_ordinal = self.total_attempts + 1;
        let stream_generation = self.next_generation;
        self.total_attempts = attempt_ordinal;
        self.attempts_in_current_mode = self.attempts_in_current_mode.saturating_add(1);
        self.next_generation = self.next_generation.saturating_add(1);
        self.backoff_until_ns = None;
        self.state = FallbackControllerState::ActiveAttempt;

        let grant = AttemptGrant {
            attempt_ordinal,
            stream_generation,
            candidate_index: self.candidate_index,
            candidate: self.spec.candidates[self.candidate_index].clone(),
        };
        self.active_attempt = Some(grant.clone());
        Ok(grant)
    }

    /// Records clean settled completion of the active attempt, emitting a coverage-gap witness if
    /// this attempt recovered from an earlier failed generation.
    pub fn record_settled_success(
        &mut self,
        first_durable_frame_ns: TimestampNs,
        settled_at: TimestampNs,
        durable_pictures: u64,
    ) -> Result<(), TransportFallbackError> {
        self.check_clock(settled_at)?;
        let grant = self
            .active_attempt
            .take()
            .ok_or(TransportFallbackError::InvalidState(self.state))?;
        if let Some((prior_gen, prior_mode, gap_start_ns, cause)) = self.pending_gap_anchor.take() {
            let gap_end = if first_durable_frame_ns < gap_start_ns {
                gap_start_ns
            } else {
                first_durable_frame_ns
            };
            self.coverage_gaps.push(TransportCoverageGapWitness {
                prior_generation: prior_gen,
                next_generation: grant.stream_generation,
                prior_mode,
                next_mode: grant.candidate.mode,
                gap_start_ns,
                gap_end_ns: gap_end,
                cause,
                absence_certifiable: false,
            });
        }
        self.state = FallbackControllerState::TerminalSettled;
        self.transitions.push(TransportTransitionRecord {
            attempt_ordinal: grant.attempt_ordinal,
            stream_generation: grant.stream_generation,
            candidate_index: grant.candidate_index,
            mode: grant.candidate.mode,
            recorded_at: settled_at,
            durable_pictures,
            failure: None,
            scheduled_backoff_ms: 0,
            resulting_state: self.state,
        });
        Ok(())
    }

    /// Records a typed attempt failure, deciding deterministically between:
    /// - fail-closed quarantine (non-retryable fault, unapproved interrupted retry, critical pressure),
    /// - cooperative cancellation drain,
    /// - advancing to the next owner-approved transport mode in the ladder,
    /// - bounded exponential-backoff retry on the current mode, or
    /// - terminal exhaustion once attempt/ladder limits are reached.
    pub fn record_attempt_failure(
        &mut self,
        failure: TransportFailureClass,
        failed_at: TimestampNs,
        last_durable_frame_ns: Option<TimestampNs>,
        durable_pictures: u64,
        pressure: ResourcePressure,
        cancelled: bool,
    ) -> Result<FallbackControllerState, TransportFallbackError> {
        self.check_clock(failed_at)?;
        let grant = self
            .active_attempt
            .take()
            .ok_or(TransportFallbackError::InvalidState(self.state))?;

        let gap_anchor_ts = last_durable_frame_ns.unwrap_or(failed_at);
        if self.pending_gap_anchor.is_none() {
            self.pending_gap_anchor = Some((
                grant.stream_generation,
                grant.candidate.mode,
                gap_anchor_ts,
                failure,
            ));
        }

        let mut scheduled_backoff_ms = 0_u64;
        if cancelled {
            self.state = FallbackControllerState::TerminalCancelled;
            self.terminal_error_id = Some("ERR-QUIESCENCE-001".to_owned());
        } else if failure.is_fatal_non_retryable() || pressure == ResourcePressure::Critical {
            self.state = FallbackControllerState::TerminalQuarantined;
            self.terminal_error_id = Some(failure.stable_id().to_owned());
        } else if failure == TransportFailureClass::ReadInterruptedAfterSealedPrefix
            && self.spec.interrupted_prefix_retry_approval.is_none()
        {
            // Explicit separate approval required for interrupted-prefix retry!
            self.state = FallbackControllerState::TerminalQuarantined;
            self.terminal_error_id = Some(failure.stable_id().to_owned());
        } else if self.total_attempts >= self.spec.max_total_attempts {
            self.state = FallbackControllerState::TerminalExhausted;
            self.terminal_error_id = Some(failure.stable_id().to_owned());
        } else {
            let current_limit = self.spec.candidates[self.candidate_index].max_attempts_in_mode;
            let must_advance_mode = failure == TransportFailureClass::TransportModeRejectedByPeer
                || self.attempts_in_current_mode >= current_limit;

            if must_advance_mode {
                if self.candidate_index + 1 < self.spec.candidates.len() {
                    self.candidate_index += 1;
                    self.attempts_in_current_mode = 0;
                    scheduled_backoff_ms = self.spec.backoff_delay_ms(self.total_attempts);
                    let delay_ns = i128::from(scheduled_backoff_ms) * 1_000_000;
                    self.backoff_until_ns = Some(TimestampNs(failed_at.0.saturating_add(delay_ns)));
                    self.state = FallbackControllerState::BackoffWaiting;
                } else {
                    self.state = FallbackControllerState::TerminalExhausted;
                    self.terminal_error_id = Some(failure.stable_id().to_owned());
                }
            } else {
                scheduled_backoff_ms = self.spec.backoff_delay_ms(self.attempts_in_current_mode);
                let delay_ns = i128::from(scheduled_backoff_ms) * 1_000_000;
                self.backoff_until_ns = Some(TimestampNs(failed_at.0.saturating_add(delay_ns)));
                self.state = FallbackControllerState::BackoffWaiting;
            }
        }

        self.transitions.push(TransportTransitionRecord {
            attempt_ordinal: grant.attempt_ordinal,
            stream_generation: grant.stream_generation,
            candidate_index: grant.candidate_index,
            mode: grant.candidate.mode,
            recorded_at: failed_at,
            durable_pictures,
            failure: Some(failure),
            scheduled_backoff_ms,
            resulting_state: self.state,
        });
        Ok(self.state)
    }

    /// Requests cooperative cancellation (`request -> drain -> finalize`), transitioning cleanly
    /// to `TerminalCancelled` with zero further reconnect attempts.
    pub fn cancel_and_drain(&mut self, now: TimestampNs) -> Result<(), TransportFallbackError> {
        self.check_clock(now)?;
        if self.state.is_terminal() {
            return Ok(());
        }
        self.state = FallbackControllerState::Draining;
        self.active_attempt = None;
        self.backoff_until_ns = None;
        self.state = FallbackControllerState::TerminalCancelled;
        self.terminal_error_id = Some("ERR-QUIESCENCE-001".to_owned());
        Ok(())
    }

    /// Seals the tamper-evident [`TransportFallbackReceipt`] summarizing all transitions,
    /// monotone generations, durable picture counts, and coverage-gap witnesses.
    #[must_use]
    pub fn finalize_receipt(&self) -> TransportFallbackReceipt {
        let total_durable_pictures: u64 = self
            .transitions
            .iter()
            .fold(0_u64, |acc, t| acc.saturating_add(t.durable_pictures));
        let mut receipt = TransportFallbackReceipt {
            ladder_digest: self.spec.ladder_digest,
            source_id: self.spec.source_id.clone(),
            principal: self.spec.principal.clone(),
            terminal_state: self.state,
            terminal_error_id: self.terminal_error_id.clone(),
            total_attempts: self.total_attempts,
            total_durable_pictures,
            transitions: self.transitions.clone(),
            coverage_gaps: self.coverage_gaps.clone(),
            absence_certifiable: false,
            receipt_digest: ContentDigest::sha256(b""),
        };
        receipt.receipt_digest = compute_receipt_digest(&receipt);
        receipt
    }

    fn check_clock(&mut self, now: TimestampNs) -> Result<(), TransportFallbackError> {
        if let Some(prev) = self.last_timestamp
            && now < prev
        {
            return Err(TransportFallbackError::ClockRegressed {
                previous: prev,
                observed: now,
            });
        }
        self.last_timestamp = Some(now);
        Ok(())
    }
}

fn validate_label(field: &'static str, text: &str) -> Result<(), TransportFallbackError> {
    if text.is_empty()
        || text.len() > MAX_TRANSPORT_LABEL_BYTES
        || text.chars().any(char::is_control)
    {
        return Err(TransportFallbackError::InvalidConfiguration(field));
    }
    Ok(())
}

fn compute_ladder_digest(spec: &TransportLadderSpec) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(TRANSPORT_FALLBACK_RECEIPT_DOMAIN);
    e.text("ladder");
    e.text(&spec.source_id);
    e.text(&spec.principal);
    e.u64(spec.candidates.len() as u64);
    for c in &spec.candidates {
        e.u8(c.mode.tag());
        e.text(&c.pinned_codec);
        e.text(&c.endpoint_label);
        e.u32(c.max_attempts_in_mode);
    }
    e.u32(spec.max_total_attempts);
    e.u64(spec.initial_backoff_ms);
    e.u64(spec.max_backoff_ms);
    encode_opt_digest(&mut e, spec.plaintext_downgrade_approval);
    encode_opt_digest(&mut e, spec.interrupted_prefix_retry_approval);
    e.u64(spec.initial_generation);
    ContentDigest::sha256(&e.finish())
}

fn compute_receipt_digest(r: &TransportFallbackReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(TRANSPORT_FALLBACK_RECEIPT_DOMAIN);
    e.digest(r.ladder_digest);
    e.text(&r.source_id);
    e.text(&r.principal);
    e.u8(r.terminal_state.tag());
    match &r.terminal_error_id {
        Some(id) => {
            e.bool(true);
            e.text(id);
        }
        None => e.bool(false),
    }
    e.u32(r.total_attempts);
    e.u64(r.total_durable_pictures);
    e.u64(r.transitions.len() as u64);
    for t in &r.transitions {
        e.u32(t.attempt_ordinal);
        e.u64(t.stream_generation);
        e.u64(t.candidate_index as u64);
        e.u8(t.mode.tag());
        e.i128(t.recorded_at.0);
        e.u64(t.durable_pictures);
        match t.failure {
            Some(f) => {
                e.bool(true);
                e.u8(f.tag());
            }
            None => e.bool(false),
        }
        e.u64(t.scheduled_backoff_ms);
        e.u8(t.resulting_state.tag());
    }
    e.u64(r.coverage_gaps.len() as u64);
    for g in &r.coverage_gaps {
        e.u64(g.prior_generation);
        e.u64(g.next_generation);
        e.u8(g.prior_mode.tag());
        e.u8(g.next_mode.tag());
        e.i128(g.gap_start_ns.0);
        e.i128(g.gap_end_ns.0);
        e.u8(g.cause.tag());
        e.bool(g.absence_certifiable);
    }
    e.bool(r.absence_certifiable);
    ContentDigest::sha256(&e.finish())
}

fn encode_opt_digest(e: &mut CanonicalEncoder, d: Option<ContentDigest>) {
    match d {
        Some(v) => {
            e.bool(true);
            e.digest(v);
        }
        None => e.bool(false),
    }
}
