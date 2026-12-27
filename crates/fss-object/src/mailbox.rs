#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Adaptive RaptorQ redundancy economics and store-and-forward immutable ATP mailbox
//! (`DOC-056`, `fss-x4a.5.56`).
//!
//! ATP transfers immutable verified object graphs, never effect authority. Every mailbox
//! envelope and receipt carries `grants_effect_authority == false` and strictly separates
//! acceptance into durable offline custody, in-flight resumed delivery, unverified receiver
//! acknowledgement, root-last receiver publication, and independent retrievability proof.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fss_core::{CanonicalDecoder, CanonicalEncoder, ContentDigest};

/// Parts-per-million denominator (`1_000_000 == 100%`).
pub const MAILBOX_PPM_SCALE: u64 = 1_000_000;
/// Maximum byte length of identifier/reason fields.
pub const MAX_MAILBOX_TEXT: usize = 256;
/// Binary checkpoint header magic bytes (`FSSMBX01`).
pub const MAILBOX_CHECKPOINT_MAGIC: [u8; 8] = *b"FSSMBX01";
/// Binary checkpoint format version.
pub const MAILBOX_CHECKPOINT_VERSION: u32 = 1;

/// Typed refusal emitted by adaptive RaptorQ planning or store-and-forward mailbox operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MailboxError {
    /// Invalid field, empty text, or out-of-range configuration.
    InvalidInput(String),
    /// Envelope count or byte quota exceeded (no partial mutation).
    QuotaExceeded {
        /// Human-readable quota axis.
        axis: &'static str,
    },
    /// Same `idempotency_key` presented with a different envelope content digest.
    IdempotencyConflict {
        /// Conflicting idempotency key.
        idempotency_key: String,
    },
    /// Capability was revoked; envelope cannot advance and stays fenced.
    CapabilityRevoked {
        /// Revoked capability identifier.
        capability_id: String,
    },
    /// Envelope deadline elapsed before completion.
    Expired {
        /// Envelope identifier.
        envelope_id: String,
    },
    /// Illegal custody state transition (e.g., claiming retrievability before publication).
    InvalidTransition {
        /// Envelope identifier.
        envelope_id: String,
        /// Explanation of forbidden transition.
        reason: &'static str,
    },
    /// Envelope identifier not found in mailbox custody.
    UnknownEnvelope(String),
    /// Cooperative cancellation flag was observed.
    Cancelled,
    /// Checkpoint encoding/decoding or digest verification failed.
    CorruptCheckpoint(String),
}

impl fmt::Display for MailboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid mailbox input: {msg}"),
            Self::QuotaExceeded { axis } => write!(f, "mailbox quota exceeded on {axis}"),
            Self::IdempotencyConflict { idempotency_key } => {
                write!(f, "mailbox idempotency conflict for key {idempotency_key}")
            }
            Self::CapabilityRevoked { capability_id } => {
                write!(f, "mailbox capability revoked: {capability_id}")
            }
            Self::Expired { envelope_id } => write!(f, "mailbox envelope expired: {envelope_id}"),
            Self::InvalidTransition {
                envelope_id,
                reason,
            } => write!(f, "invalid mailbox transition on {envelope_id}: {reason}"),
            Self::UnknownEnvelope(id) => write!(f, "unknown mailbox envelope: {id}"),
            Self::Cancelled => write!(f, "mailbox operation cancelled"),
            Self::CorruptCheckpoint(msg) => write!(f, "corrupt mailbox checkpoint: {msg}"),
        }
    }
}

impl std::error::Error for MailboxError {}

fn check_text(value: &str, field: &str) -> Result<(), MailboxError> {
    if value.is_empty() || value.len() > MAX_MAILBOX_TEXT || value.chars().any(char::is_control) {
        return Err(MailboxError::InvalidInput(format!(
            "{field} must be non-empty, <= {MAX_MAILBOX_TEXT} bytes, and control-free"
        )));
    }
    Ok(())
}

/// Object importance tier governing adaptive RaptorQ redundancy floors and multipliers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectImportance {
    /// Highest-stakes legal/custody root evidence.
    CriticalEvidence,
    /// Incident media clips and keyframes.
    IncidentMedia,
    /// Immutable model packages activated via ATP (`FSS-147`).
    ModelPackage,
    /// Routine telemetry or low-priority background projections.
    RoutineTelemetry,
}

impl ObjectImportance {
    /// Importance safety multiplier in parts-per-million (`1_000_000 == 1.0x`).
    #[must_use]
    pub const fn safety_multiplier_ppm(self) -> u64 {
        match self {
            Self::CriticalEvidence => 2_000_000, // 2.0x loss margin
            Self::IncidentMedia => 1_500_000,    // 1.5x loss margin
            Self::ModelPackage => 1_400_000,     // 1.4x loss margin
            Self::RoutineTelemetry => 1_100_000, // 1.1x loss margin
        }
    }

    /// Stable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CriticalEvidence => "critical_evidence",
            Self::IncidentMedia => "incident_media",
            Self::ModelPackage => "model_package",
            Self::RoutineTelemetry => "routine_telemetry",
        }
    }
}

/// Observed path loss, correlation, and cost profile for adaptive RaptorQ selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdaptiveRaptorQInput {
    /// Number of systematic source symbols (`>= 1`).
    pub source_symbols: u32,
    /// Bytes per symbol (`>= 1`).
    pub symbol_bytes: u32,
    /// Importance tier of the transferred object graph.
    pub importance: ObjectImportance,
    /// Recorded packet/chunk loss rate in parts-per-million (`0..=900_000`).
    pub path_loss_ppm: u64,
    /// Whether available transfer paths share a failure domain (adds correlation penalty).
    pub correlated_paths: bool,
    /// Fixed static baseline repair ratio in ppm (for transparent adaptive-vs-fixed economics).
    pub fixed_baseline_overhead_ppm: u64,
    /// Hard minimum repair symbols (integrity floor; adaptive count NEVER drops below this).
    pub min_repair_symbols: u32,
    /// Hard maximum repair symbols (bounded memory/egress ceiling).
    pub max_repair_symbols: u32,
    /// Provider egress + storage cost per symbol in micro-cents.
    pub cost_per_symbol_microcents: u64,
    /// Deterministic GF(256) compute work units per repair symbol.
    pub encode_work_per_repair_symbol: u64,
}

/// Deterministic adaptive RaptorQ redundancy and cost-comparison decision receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdaptiveRaptorQDecision {
    /// Source symbol count.
    pub source_symbols: u32,
    /// Selected adaptive repair symbol count (`min_repair_symbols..=max_repair_symbols`).
    pub adaptive_repair_symbols: u32,
    /// Static fixed-overhead baseline repair symbol count for economic comparison.
    pub fixed_baseline_repair_symbols: u32,
    /// Total wire bytes under adaptive selection.
    pub adaptive_total_bytes: u64,
    /// Total wire bytes under fixed baseline.
    pub fixed_baseline_total_bytes: u64,
    /// Signed byte delta (`fixed - adaptive`; positive means adaptive saved bytes).
    pub bytes_saved_vs_fixed: i64,
    /// Total provider cost under adaptive selection (micro-cents).
    pub adaptive_cost_microcents: u64,
    /// Total provider cost under fixed baseline (micro-cents).
    pub fixed_baseline_cost_microcents: u64,
    /// Total deterministic GF(256) encode work units for adaptive repair symbols.
    pub adaptive_encode_work: u64,
    /// Whether hard integrity floor clamped the selected repair count.
    pub floor_clamped: bool,
    /// Whether correlation penalty applied.
    pub correlation_penalty_applied: bool,
    /// Canonical SHA-256 digest binding all inputs and economic outputs.
    pub decision_digest: ContentDigest,
}

/// Selects adaptive RaptorQ repair symbol count from loss, path correlation, object importance,
/// and provider cost under hard integrity floors, comparing against a fixed redundancy baseline.
///
/// # Errors
///
/// Returns [`MailboxError::InvalidInput`] on zero symbols/bytes, excessive loss (`> 900_000 ppm`),
/// or inverted `min_repair_symbols > max_repair_symbols`.
pub fn select_adaptive_raptorq_redundancy(
    input: &AdaptiveRaptorQInput,
) -> Result<AdaptiveRaptorQDecision, MailboxError> {
    if input.source_symbols == 0 || input.symbol_bytes == 0 {
        return Err(MailboxError::InvalidInput(
            "source_symbols and symbol_bytes must be >= 1".to_owned(),
        ));
    }
    if input.path_loss_ppm > 900_000 {
        return Err(MailboxError::InvalidInput(
            "path_loss_ppm must be <= 900_000".to_owned(),
        ));
    }
    if input.min_repair_symbols > input.max_repair_symbols {
        return Err(MailboxError::InvalidInput(
            "min_repair_symbols cannot exceed max_repair_symbols".to_owned(),
        ));
    }

    // Effective loss-driven overhead ratio (ppm):
    //   base_loss * importance_multiplier + correlation_penalty (100_000 ppm = +10% if correlated).
    let mult = u128::from(input.importance.safety_multiplier_ppm());
    let scaled_loss_ppm =
        (u128::from(input.path_loss_ppm) * mult).div_ceil(u128::from(MAILBOX_PPM_SCALE));
    let corr_penalty_ppm: u128 = if input.correlated_paths { 100_000 } else { 0 };
    let effective_overhead_ppm = scaled_loss_ppm.saturating_add(corr_penalty_ppm);

    let raw_adaptive = (u128::from(input.source_symbols) * effective_overhead_ppm)
        .div_ceil(u128::from(MAILBOX_PPM_SCALE));
    let raw_adaptive_u32 = u32::try_from(raw_adaptive).unwrap_or(u32::MAX);

    let floor_clamped = raw_adaptive_u32 < input.min_repair_symbols;
    let adaptive_repair_symbols = raw_adaptive_u32
        .max(input.min_repair_symbols)
        .min(input.max_repair_symbols);

    let raw_fixed = (u128::from(input.source_symbols)
        * u128::from(input.fixed_baseline_overhead_ppm))
    .div_ceil(u128::from(MAILBOX_PPM_SCALE));
    let fixed_baseline_repair_symbols = u32::try_from(raw_fixed)
        .unwrap_or(u32::MAX)
        .max(input.min_repair_symbols)
        .min(input.max_repair_symbols);

    let sym_bytes = u64::from(input.symbol_bytes);
    let adaptive_total_syms = u64::from(input.source_symbols) + u64::from(adaptive_repair_symbols);
    let fixed_total_syms =
        u64::from(input.source_symbols) + u64::from(fixed_baseline_repair_symbols);

    let adaptive_total_bytes = adaptive_total_syms.saturating_mul(sym_bytes);
    let fixed_baseline_total_bytes = fixed_total_syms.saturating_mul(sym_bytes);
    let bytes_saved_vs_fixed =
        i64::try_from(i128::from(fixed_baseline_total_bytes) - i128::from(adaptive_total_bytes))
            .unwrap_or(0);

    let adaptive_cost_microcents =
        adaptive_total_syms.saturating_mul(input.cost_per_symbol_microcents);
    let fixed_baseline_cost_microcents =
        fixed_total_syms.saturating_mul(input.cost_per_symbol_microcents);
    let adaptive_encode_work =
        u64::from(adaptive_repair_symbols).saturating_mul(input.encode_work_per_repair_symbol);

    let mut enc = CanonicalEncoder::new();
    enc.text("DOC-056:ADAPTIVE-RAPTORQ-V1");
    enc.u32(input.source_symbols);
    enc.u32(input.symbol_bytes);
    enc.text(input.importance.as_str());
    enc.u64(input.path_loss_ppm);
    enc.bool(input.correlated_paths);
    enc.u32(adaptive_repair_symbols);
    enc.u32(fixed_baseline_repair_symbols);
    enc.u64(adaptive_total_bytes);
    enc.u64(adaptive_cost_microcents);
    let decision_digest = ContentDigest::sha256(&enc.finish());

    Ok(AdaptiveRaptorQDecision {
        source_symbols: input.source_symbols,
        adaptive_repair_symbols,
        fixed_baseline_repair_symbols,
        adaptive_total_bytes,
        fixed_baseline_total_bytes,
        bytes_saved_vs_fixed,
        adaptive_cost_microcents,
        fixed_baseline_cost_microcents,
        adaptive_encode_work,
        floor_clamped,
        correlation_penalty_applied: input.correlated_paths,
        decision_digest,
    })
}

/// Hard resource ceilings on one store-and-forward ATP mailbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MailboxLimits {
    /// Maximum envelopes retained concurrently.
    pub max_envelopes: usize,
    /// Maximum aggregate ciphertext payload bytes retained concurrently.
    pub max_total_bytes: u64,
    /// Maximum delivery resume attempts before surfacing indeterminate obligation.
    pub max_resume_attempts: u32,
}

impl Default for MailboxLimits {
    fn default() -> Self {
        Self {
            max_envelopes: 256,
            max_total_bytes: 64 * 1024 * 1024,
            max_resume_attempts: 8,
        }
    }
}

/// Immutable, encrypted, capability-scoped ATP object-graph envelope deposited into a mailbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MailboxEnvelope {
    /// Stable envelope identifier.
    pub envelope_id: String,
    /// Caller-supplied idempotency key for deduplicated retries.
    pub idempotency_key: String,
    /// Destination mailbox/site identifier.
    pub destination_id: String,
    /// Capability identity scoping read/deliver rights (never grants effect authority).
    pub capability_id: String,
    /// Privacy projection scope digest.
    pub privacy_scope_digest: ContentDigest,
    /// Canonical root digest of the immutable object graph.
    pub object_root_digest: ContentDigest,
    /// Transfer manifest digest.
    pub manifest_digest: ContentDigest,
    /// Ciphertext payload digest (envelope stores encrypted bytes only).
    pub ciphertext_digest: ContentDigest,
    /// Ciphertext payload size in bytes (`>= 1`).
    pub payload_bytes: u64,
    /// RaptorQ repair symbol count selected for this transfer.
    pub raptorq_repair_symbols: u32,
    /// Creation timestamp (monotonic/UTC ns).
    pub created_at_ns: u64,
    /// Expiry timestamp (ns); `now_ns >= expires_at_ns` forbids delivery.
    pub expires_at_ns: u64,
}

impl MailboxEnvelope {
    /// Validates fields and bounds.
    ///
    /// # Errors
    ///
    /// Returns [`MailboxError::InvalidInput`] if any identifier is empty/oversized or payload is 0.
    pub fn validate(&self) -> Result<(), MailboxError> {
        check_text(&self.envelope_id, "envelope_id")?;
        check_text(&self.idempotency_key, "idempotency_key")?;
        check_text(&self.destination_id, "destination_id")?;
        check_text(&self.capability_id, "capability_id")?;
        if self.payload_bytes == 0 {
            return Err(MailboxError::InvalidInput(
                "payload_bytes must be >= 1".to_owned(),
            ));
        }
        if self.expires_at_ns <= self.created_at_ns {
            return Err(MailboxError::InvalidInput(
                "expires_at_ns must be > created_at_ns".to_owned(),
            ));
        }
        Ok(())
    }

    /// Canonical SHA-256 content digest across immutable envelope fields (used for idempotency checks).
    #[must_use]
    pub fn content_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("DOC-056:MAILBOX-ENVELOPE-V1");
        enc.text(&self.envelope_id);
        enc.text(&self.destination_id);
        enc.text(&self.capability_id);
        enc.digest(self.privacy_scope_digest);
        enc.digest(self.object_root_digest);
        enc.digest(self.manifest_digest);
        enc.digest(self.ciphertext_digest);
        enc.u64(self.payload_bytes);
        enc.u32(self.raptorq_repair_symbols);
        enc.u64(self.created_at_ns);
        enc.u64(self.expires_at_ns);
        ContentDigest::sha256(&enc.finish())
    }
}

/// Distinct, non-conflatable custody and verification states of a mailbox envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MailboxCustodyState {
    /// Accepted into durable store-and-forward custody while destination is offline.
    AcceptedPendingOffline,
    /// Delivery resumed from journaled checkpoint; bytes are in flight.
    InFlightResumed {
        /// 1-based resume attempt ordinal.
        attempt: u32,
        /// Cumulative bytes acknowledged by transport so far (`<= payload_bytes`).
        bytes_sent: u64,
    },
    /// Receiver acknowledged encrypted payload arrival; NOT yet closure-verified or published.
    DeliveredUnverified {
        /// Receiver acknowledgement digest.
        receiver_ack_digest: ContentDigest,
    },
    /// Receiver verified complete object-graph closure + canonical digest and published root-last.
    ReceiverPublished {
        /// Receiver publication root digest (must bind `object_root_digest`).
        publication_root_digest: ContentDigest,
    },
    /// Receiver passed an independent retrievability challenge after root-last publication.
    RetrievableVerified {
        /// Receiver publication root digest.
        publication_root_digest: ContentDigest,
        /// Independent retrievability challenge proof digest.
        challenge_digest: ContentDigest,
    },
    /// Envelope expired before terminal verification.
    Expired,
    /// Capability revoked; delivery fenced.
    Revoked,
    /// Receiver crash, rollback, corrupt shard, or mid-flight cancel left an explicit obligation.
    Indeterminate {
        /// Typed diagnostic reason (no secrets).
        reason: String,
    },
}

/// Stored mailbox record pairing an immutable envelope with its current custody state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MailboxRecord {
    /// Immutable encrypted envelope.
    pub envelope: MailboxEnvelope,
    /// Canonical content digest of `envelope`.
    pub content_digest: ContentDigest,
    /// Current custody/delivery/publication/retrievability state.
    pub state: MailboxCustodyState,
    /// Number of resume attempts executed.
    pub resume_attempts: u32,
    /// Last state update timestamp (ns).
    pub updated_at_ns: u64,
}

/// Sealed receipt returned by every state-changing mailbox operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MailboxReceipt {
    /// Envelope identifier.
    pub envelope_id: String,
    /// Envelope content digest.
    pub content_digest: ContentDigest,
    /// Resulting custody state.
    pub state: MailboxCustodyState,
    /// Whether this call was a deduplicated idempotent replay.
    pub idempotent_replay: bool,
    /// Constitutional invariant: ATP transfer/mailbox receipts NEVER grant effect authority.
    pub grants_effect_authority: bool,
    /// Receipt digest binding envelope + state + timestamp.
    pub receipt_digest: ContentDigest,
}

impl MailboxReceipt {
    fn new(
        envelope_id: &str,
        content_digest: ContentDigest,
        state: MailboxCustodyState,
        idempotent_replay: bool,
        now_ns: u64,
    ) -> Self {
        let mut enc = CanonicalEncoder::new();
        enc.text("DOC-056:MAILBOX-RECEIPT-V1");
        enc.text(envelope_id);
        enc.digest(content_digest);
        encode_state(&mut enc, &state);
        enc.bool(idempotent_replay);
        enc.u64(now_ns);
        let receipt_digest = ContentDigest::sha256(&enc.finish());
        Self {
            envelope_id: envelope_id.to_owned(),
            content_digest,
            state,
            idempotent_replay,
            grants_effect_authority: false,
            receipt_digest,
        }
    }
}

/// Bounded, deterministic store-and-forward ATP object-graph mailbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AtpMailbox {
    limits: MailboxLimits,
    records: BTreeMap<String, MailboxRecord>,
    idempotency_index: BTreeMap<String, String>,
    revoked_capabilities: BTreeSet<String>,
    used_bytes: u64,
}

impl AtpMailbox {
    /// Creates an empty bounded store-and-forward mailbox.
    ///
    /// # Errors
    ///
    /// Returns [`MailboxError::InvalidInput`] if any limit is zero.
    pub fn new(limits: MailboxLimits) -> Result<Self, MailboxError> {
        if limits.max_envelopes == 0
            || limits.max_total_bytes == 0
            || limits.max_resume_attempts == 0
        {
            return Err(MailboxError::InvalidInput(
                "mailbox limits must all be >= 1".to_owned(),
            ));
        }
        Ok(Self {
            limits,
            records: BTreeMap::new(),
            idempotency_index: BTreeMap::new(),
            revoked_capabilities: BTreeSet::new(),
            used_bytes: 0,
        })
    }

    /// Current aggregate encrypted bytes retained in mailbox custody.
    #[must_use]
    pub const fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    /// Number of envelopes currently tracked.
    #[must_use]
    pub fn envelope_count(&self) -> usize {
        self.records.len()
    }

    /// Looks up one envelope record by ID.
    #[must_use]
    pub fn get(&self, envelope_id: &str) -> Option<&MailboxRecord> {
        self.records.get(envelope_id)
    }

    /// Revokes a capability; all in-flight or pending envelopes scoped to it transition to
    /// [`MailboxCustodyState::Revoked`] and future deposits with that capability fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`MailboxError::InvalidInput`] if `capability_id` is invalid.
    pub fn revoke_capability(
        &mut self,
        capability_id: &str,
        now_ns: u64,
    ) -> Result<usize, MailboxError> {
        check_text(capability_id, "capability_id")?;
        self.revoked_capabilities.insert(capability_id.to_owned());
        let mut transitioned = 0_usize;
        for rec in self.records.values_mut() {
            if rec.envelope.capability_id == capability_id
                && !matches!(
                    rec.state,
                    MailboxCustodyState::RetrievableVerified { .. }
                        | MailboxCustodyState::Expired
                        | MailboxCustodyState::Revoked
                )
            {
                rec.state = MailboxCustodyState::Revoked;
                rec.updated_at_ns = now_ns;
                transitioned += 1;
            }
        }
        Ok(transitioned)
    }

    /// Deposits an encrypted immutable envelope into durable offline store-and-forward custody.
    ///
    /// Deduplicates by `idempotency_key`: identical retry returns an idempotent receipt without
    /// double-charging quota; differing content fails closed with [`MailboxError::IdempotencyConflict`].
    ///
    /// # Errors
    ///
    /// Returns typed [`MailboxError`] on cancel, revocation, expiry, conflict, or quota overrun.
    pub fn deposit(
        &mut self,
        envelope: MailboxEnvelope,
        now_ns: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<MailboxReceipt, MailboxError> {
        if cancelled() {
            return Err(MailboxError::Cancelled);
        }
        envelope.validate()?;
        if self.revoked_capabilities.contains(&envelope.capability_id) {
            return Err(MailboxError::CapabilityRevoked {
                capability_id: envelope.capability_id,
            });
        }
        if now_ns >= envelope.expires_at_ns {
            return Err(MailboxError::Expired {
                envelope_id: envelope.envelope_id,
            });
        }
        let content_digest = envelope.content_digest();
        if let Some(existing_id) = self.idempotency_index.get(&envelope.idempotency_key) {
            let existing = self
                .records
                .get(existing_id)
                .ok_or_else(|| MailboxError::UnknownEnvelope(existing_id.clone()))?;
            if existing.content_digest == content_digest {
                return Ok(MailboxReceipt::new(
                    &existing.envelope.envelope_id,
                    existing.content_digest,
                    existing.state.clone(),
                    true,
                    now_ns,
                ));
            }
            return Err(MailboxError::IdempotencyConflict {
                idempotency_key: envelope.idempotency_key,
            });
        }
        if self.records.contains_key(&envelope.envelope_id) {
            return Err(MailboxError::InvalidInput(format!(
                "duplicate envelope_id {} with distinct idempotency_key",
                envelope.envelope_id
            )));
        }
        if self.records.len() >= self.limits.max_envelopes {
            return Err(MailboxError::QuotaExceeded {
                axis: "max_envelopes",
            });
        }
        let new_bytes = self.used_bytes.checked_add(envelope.payload_bytes).ok_or(
            MailboxError::QuotaExceeded {
                axis: "max_total_bytes",
            },
        )?;
        if new_bytes > self.limits.max_total_bytes {
            return Err(MailboxError::QuotaExceeded {
                axis: "max_total_bytes",
            });
        }

        let env_id = envelope.envelope_id.clone();
        let idem = envelope.idempotency_key.clone();
        let rec = MailboxRecord {
            envelope,
            content_digest,
            state: MailboxCustodyState::AcceptedPendingOffline,
            resume_attempts: 0,
            updated_at_ns: now_ns,
        };
        self.used_bytes = new_bytes;
        self.idempotency_index.insert(idem, env_id.clone());
        self.records.insert(env_id.clone(), rec);
        Ok(MailboxReceipt::new(
            &env_id,
            content_digest,
            MailboxCustodyState::AcceptedPendingOffline,
            false,
            now_ns,
        ))
    }

    /// Resumes journaled delivery of an offline, in-flight, or indeterminate envelope.
    ///
    /// # Errors
    ///
    /// Fails closed on cancellation, revocation, expiry, attempt exhaustion, or terminal state.
    pub fn resume_delivery(
        &mut self,
        envelope_id: &str,
        bytes_sent: u64,
        now_ns: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<MailboxReceipt, MailboxError> {
        if cancelled() {
            return Err(MailboxError::Cancelled);
        }
        let rec = self
            .records
            .get_mut(envelope_id)
            .ok_or_else(|| MailboxError::UnknownEnvelope(envelope_id.to_owned()))?;
        if self
            .revoked_capabilities
            .contains(&rec.envelope.capability_id)
        {
            rec.state = MailboxCustodyState::Revoked;
            rec.updated_at_ns = now_ns;
            return Err(MailboxError::CapabilityRevoked {
                capability_id: rec.envelope.capability_id.clone(),
            });
        }
        if now_ns >= rec.envelope.expires_at_ns {
            rec.state = MailboxCustodyState::Expired;
            rec.updated_at_ns = now_ns;
            return Err(MailboxError::Expired {
                envelope_id: rec.envelope.envelope_id.clone(),
            });
        }
        if bytes_sent > rec.envelope.payload_bytes {
            return Err(MailboxError::InvalidInput(
                "bytes_sent exceeds envelope payload_bytes".to_owned(),
            ));
        }
        if !matches!(
            rec.state,
            MailboxCustodyState::AcceptedPendingOffline
                | MailboxCustodyState::InFlightResumed { .. }
                | MailboxCustodyState::Indeterminate { .. }
        ) {
            return Err(MailboxError::InvalidTransition {
                envelope_id: rec.envelope.envelope_id.clone(),
                reason: "cannot resume from delivered/published/verified/terminal state",
            });
        }
        if rec.resume_attempts >= self.limits.max_resume_attempts {
            rec.state = MailboxCustodyState::Indeterminate {
                reason: "max_resume_attempts_exhausted".to_owned(),
            };
            rec.updated_at_ns = now_ns;
            return Err(MailboxError::QuotaExceeded {
                axis: "max_resume_attempts",
            });
        }
        rec.resume_attempts += 1;
        rec.state = MailboxCustodyState::InFlightResumed {
            attempt: rec.resume_attempts,
            bytes_sent,
        };
        rec.updated_at_ns = now_ns;
        Ok(MailboxReceipt::new(
            &rec.envelope.envelope_id,
            rec.content_digest,
            rec.state.clone(),
            false,
            now_ns,
        ))
    }

    /// Records receiver acknowledgement of encrypted payload arrival (NOT publication or retrievability).
    ///
    /// # Errors
    ///
    /// Fails closed on revocation, expiry, or if the envelope was not in flight.
    pub fn record_receiver_delivered(
        &mut self,
        envelope_id: &str,
        receiver_ack_digest: ContentDigest,
        now_ns: u64,
    ) -> Result<MailboxReceipt, MailboxError> {
        let rec = self
            .records
            .get_mut(envelope_id)
            .ok_or_else(|| MailboxError::UnknownEnvelope(envelope_id.to_owned()))?;
        if self
            .revoked_capabilities
            .contains(&rec.envelope.capability_id)
        {
            rec.state = MailboxCustodyState::Revoked;
            rec.updated_at_ns = now_ns;
            return Err(MailboxError::CapabilityRevoked {
                capability_id: rec.envelope.capability_id.clone(),
            });
        }
        if now_ns >= rec.envelope.expires_at_ns {
            rec.state = MailboxCustodyState::Expired;
            rec.updated_at_ns = now_ns;
            return Err(MailboxError::Expired {
                envelope_id: rec.envelope.envelope_id.clone(),
            });
        }
        if !matches!(rec.state, MailboxCustodyState::InFlightResumed { .. }) {
            return Err(MailboxError::InvalidTransition {
                envelope_id: rec.envelope.envelope_id.clone(),
                reason: "delivery ack requires active InFlightResumed state",
            });
        }
        rec.state = MailboxCustodyState::DeliveredUnverified {
            receiver_ack_digest,
        };
        rec.updated_at_ns = now_ns;
        Ok(MailboxReceipt::new(
            &rec.envelope.envelope_id,
            rec.content_digest,
            rec.state.clone(),
            false,
            now_ns,
        ))
    }

    /// Records receiver crash, rollback, corrupt repair shard, or mid-flight cancel as an explicit
    /// [`MailboxCustodyState::Indeterminate`] obligation (never silently dropped or marked delivered).
    ///
    /// # Errors
    ///
    /// Returns [`MailboxError::UnknownEnvelope`] or [`MailboxError::InvalidInput`].
    pub fn mark_indeterminate(
        &mut self,
        envelope_id: &str,
        reason: &str,
        now_ns: u64,
    ) -> Result<MailboxReceipt, MailboxError> {
        check_text(reason, "reason")?;
        let rec = self
            .records
            .get_mut(envelope_id)
            .ok_or_else(|| MailboxError::UnknownEnvelope(envelope_id.to_owned()))?;
        rec.state = MailboxCustodyState::Indeterminate {
            reason: reason.to_owned(),
        };
        rec.updated_at_ns = now_ns;
        Ok(MailboxReceipt::new(
            &rec.envelope.envelope_id,
            rec.content_digest,
            rec.state.clone(),
            false,
            now_ns,
        ))
    }

    /// Promotes an envelope to [`MailboxCustodyState::ReceiverPublished`] ONLY AFTER complete
    /// object-graph closure and canonical digest verification at the receiver.
    ///
    /// # Errors
    ///
    /// Refuses if not previously delivered or if `verified_object_root != envelope.object_root_digest`.
    pub fn confirm_receiver_published(
        &mut self,
        envelope_id: &str,
        verified_object_root: ContentDigest,
        publication_root_digest: ContentDigest,
        now_ns: u64,
    ) -> Result<MailboxReceipt, MailboxError> {
        let rec = self
            .records
            .get_mut(envelope_id)
            .ok_or_else(|| MailboxError::UnknownEnvelope(envelope_id.to_owned()))?;
        if !matches!(rec.state, MailboxCustodyState::DeliveredUnverified { .. }) {
            return Err(MailboxError::InvalidTransition {
                envelope_id: rec.envelope.envelope_id.clone(),
                reason: "root-last publication requires DeliveredUnverified predecessor",
            });
        }
        if verified_object_root != rec.envelope.object_root_digest {
            rec.state = MailboxCustodyState::Indeterminate {
                reason: "receiver_root_digest_mismatch".to_owned(),
            };
            rec.updated_at_ns = now_ns;
            return Err(MailboxError::InvalidTransition {
                envelope_id: rec.envelope.envelope_id.clone(),
                reason: "verified_object_root does not match envelope object_root_digest",
            });
        }
        rec.state = MailboxCustodyState::ReceiverPublished {
            publication_root_digest,
        };
        rec.updated_at_ns = now_ns;
        Ok(MailboxReceipt::new(
            &rec.envelope.envelope_id,
            rec.content_digest,
            rec.state.clone(),
            false,
            now_ns,
        ))
    }

    /// Promotes an envelope to [`MailboxCustodyState::RetrievableVerified`] ONLY AFTER
    /// [`MailboxCustodyState::ReceiverPublished`] and an independent retrievability challenge.
    ///
    /// # Errors
    ///
    /// Refuses if not yet published at receiver.
    pub fn confirm_retrievable(
        &mut self,
        envelope_id: &str,
        challenge_digest: ContentDigest,
        now_ns: u64,
    ) -> Result<MailboxReceipt, MailboxError> {
        let rec = self
            .records
            .get_mut(envelope_id)
            .ok_or_else(|| MailboxError::UnknownEnvelope(envelope_id.to_owned()))?;
        let publication_root_digest = match rec.state {
            MailboxCustodyState::ReceiverPublished {
                publication_root_digest,
            } => publication_root_digest,
            _ => {
                return Err(MailboxError::InvalidTransition {
                    envelope_id: rec.envelope.envelope_id.clone(),
                    reason: "retrievability requires ReceiverPublished predecessor",
                });
            }
        };
        rec.state = MailboxCustodyState::RetrievableVerified {
            publication_root_digest,
            challenge_digest,
        };
        rec.updated_at_ns = now_ns;
        Ok(MailboxReceipt::new(
            &rec.envelope.envelope_id,
            rec.content_digest,
            rec.state.clone(),
            false,
            now_ns,
        ))
    }

    /// Serializes full mailbox custody state to a self-authenticating canonical binary checkpoint
    /// for deterministic crash/restart recovery.
    #[must_use]
    pub fn checkpoint_bytes(&self) -> Vec<u8> {
        let mut body = CanonicalEncoder::new();
        body.u64(self.limits.max_envelopes as u64);
        body.u64(self.limits.max_total_bytes);
        body.u32(self.limits.max_resume_attempts);
        body.u64(self.revoked_capabilities.len() as u64);
        for cap in &self.revoked_capabilities {
            body.text(cap);
        }
        body.u64(self.records.len() as u64);
        for rec in self.records.values() {
            body.text(&rec.envelope.envelope_id);
            body.text(&rec.envelope.idempotency_key);
            body.text(&rec.envelope.destination_id);
            body.text(&rec.envelope.capability_id);
            body.digest(rec.envelope.privacy_scope_digest);
            body.digest(rec.envelope.object_root_digest);
            body.digest(rec.envelope.manifest_digest);
            body.digest(rec.envelope.ciphertext_digest);
            body.u64(rec.envelope.payload_bytes);
            body.u32(rec.envelope.raptorq_repair_symbols);
            body.u64(rec.envelope.created_at_ns);
            body.u64(rec.envelope.expires_at_ns);
            encode_state(&mut body, &rec.state);
            body.u32(rec.resume_attempts);
            body.u64(rec.updated_at_ns);
        }
        let payload = body.finish();
        let digest = ContentDigest::sha256(&payload);

        let mut frame = Vec::with_capacity(8 + 4 + 32 + payload.len());
        frame.extend_from_slice(&MAILBOX_CHECKPOINT_MAGIC);
        frame.extend_from_slice(&MAILBOX_CHECKPOINT_VERSION.to_le_bytes());
        frame.extend_from_slice(&digest.bytes());
        frame.extend_from_slice(&payload);
        frame
    }

    /// Restores a mailbox from [`Self::checkpoint_bytes`], failing closed on any magic, version,
    /// digest, or invariant corruption.
    ///
    /// # Errors
    ///
    /// Returns [`MailboxError::CorruptCheckpoint`] on any framing or integrity fault.
    pub fn restore_from_checkpoint(bytes: &[u8]) -> Result<Self, MailboxError> {
        if bytes.len() < 44 {
            return Err(MailboxError::CorruptCheckpoint(
                "checkpoint shorter than header".to_owned(),
            ));
        }
        if bytes[0..8] != MAILBOX_CHECKPOINT_MAGIC {
            return Err(MailboxError::CorruptCheckpoint(
                "bad checkpoint magic".to_owned(),
            ));
        }
        let ver = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if ver != MAILBOX_CHECKPOINT_VERSION {
            return Err(MailboxError::CorruptCheckpoint(format!(
                "unsupported checkpoint version {ver}"
            )));
        }
        let mut expected_dig = [0_u8; 32];
        expected_dig.copy_from_slice(&bytes[12..44]);
        let payload = &bytes[44..];
        let actual_dig = ContentDigest::sha256(payload);
        if actual_dig.bytes() != expected_dig {
            return Err(MailboxError::CorruptCheckpoint(
                "checkpoint SHA-256 mismatch".to_owned(),
            ));
        }

        let mut dec = CanonicalDecoder::new(payload);
        let max_envelopes = usize::try_from(
            dec.u64()
                .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?,
        )
        .map_err(|_| MailboxError::CorruptCheckpoint("max_envelopes overflow".to_owned()))?;
        let max_total_bytes = dec
            .u64()
            .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?;
        let max_resume_attempts = dec
            .u32()
            .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?;
        let mut mailbox = Self::new(MailboxLimits {
            max_envelopes,
            max_total_bytes,
            max_resume_attempts,
        })?;

        let rev_count = dec
            .u64()
            .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?;
        for _ in 0..rev_count {
            let cap = dec
                .text()
                .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?
                .to_owned();
            mailbox.revoked_capabilities.insert(cap);
        }

        let rec_count = dec
            .u64()
            .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?;
        if rec_count > mailbox.limits.max_envelopes as u64 {
            return Err(MailboxError::CorruptCheckpoint(
                "record count exceeds max_envelopes".to_owned(),
            ));
        }
        for _ in 0..rec_count {
            let envelope = MailboxEnvelope {
                envelope_id: dec
                    .text()
                    .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?
                    .to_owned(),
                idempotency_key: dec
                    .text()
                    .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?
                    .to_owned(),
                destination_id: dec
                    .text()
                    .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?
                    .to_owned(),
                capability_id: dec
                    .text()
                    .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?
                    .to_owned(),
                privacy_scope_digest: dec
                    .digest()
                    .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?,
                object_root_digest: dec
                    .digest()
                    .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?,
                manifest_digest: dec
                    .digest()
                    .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?,
                ciphertext_digest: dec
                    .digest()
                    .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?,
                payload_bytes: dec
                    .u64()
                    .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?,
                raptorq_repair_symbols: dec
                    .u32()
                    .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?,
                created_at_ns: dec
                    .u64()
                    .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?,
                expires_at_ns: dec
                    .u64()
                    .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?,
            };
            envelope.validate()?;
            let state = decode_state(&mut dec)?;
            let resume_attempts = dec
                .u32()
                .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?;
            let updated_at_ns = dec
                .u64()
                .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?;
            let content_digest = envelope.content_digest();
            let id = envelope.envelope_id.clone();
            let idem = envelope.idempotency_key.clone();
            mailbox.used_bytes = mailbox
                .used_bytes
                .checked_add(envelope.payload_bytes)
                .ok_or_else(|| MailboxError::CorruptCheckpoint("used_bytes overflow".to_owned()))?;
            mailbox.idempotency_index.insert(idem, id.clone());
            mailbox.records.insert(
                id,
                MailboxRecord {
                    envelope,
                    content_digest,
                    state,
                    resume_attempts,
                    updated_at_ns,
                },
            );
        }
        dec.ensure_finished()
            .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?;
        Ok(mailbox)
    }
}

fn encode_state(enc: &mut CanonicalEncoder, state: &MailboxCustodyState) {
    match state {
        MailboxCustodyState::AcceptedPendingOffline => enc.tag(0),
        MailboxCustodyState::InFlightResumed {
            attempt,
            bytes_sent,
        } => {
            enc.tag(1);
            enc.u32(*attempt);
            enc.u64(*bytes_sent);
        }
        MailboxCustodyState::DeliveredUnverified {
            receiver_ack_digest,
        } => {
            enc.tag(2);
            enc.digest(*receiver_ack_digest);
        }
        MailboxCustodyState::ReceiverPublished {
            publication_root_digest,
        } => {
            enc.tag(3);
            enc.digest(*publication_root_digest);
        }
        MailboxCustodyState::RetrievableVerified {
            publication_root_digest,
            challenge_digest,
        } => {
            enc.tag(4);
            enc.digest(*publication_root_digest);
            enc.digest(*challenge_digest);
        }
        MailboxCustodyState::Expired => enc.tag(5),
        MailboxCustodyState::Revoked => enc.tag(6),
        MailboxCustodyState::Indeterminate { reason } => {
            enc.tag(7);
            enc.text(reason);
        }
    }
}

fn decode_state(dec: &mut CanonicalDecoder<'_>) -> Result<MailboxCustodyState, MailboxError> {
    let tag = dec
        .tag()
        .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?;
    match tag {
        0 => Ok(MailboxCustodyState::AcceptedPendingOffline),
        1 => Ok(MailboxCustodyState::InFlightResumed {
            attempt: dec
                .u32()
                .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?,
            bytes_sent: dec
                .u64()
                .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?,
        }),
        2 => Ok(MailboxCustodyState::DeliveredUnverified {
            receiver_ack_digest: dec
                .digest()
                .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?,
        }),
        3 => Ok(MailboxCustodyState::ReceiverPublished {
            publication_root_digest: dec
                .digest()
                .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?,
        }),
        4 => Ok(MailboxCustodyState::RetrievableVerified {
            publication_root_digest: dec
                .digest()
                .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?,
            challenge_digest: dec
                .digest()
                .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?,
        }),
        5 => Ok(MailboxCustodyState::Expired),
        6 => Ok(MailboxCustodyState::Revoked),
        7 => Ok(MailboxCustodyState::Indeterminate {
            reason: dec
                .text()
                .map_err(|e| MailboxError::CorruptCheckpoint(e.to_string()))?
                .to_owned(),
        }),
        other => Err(MailboxError::CorruptCheckpoint(format!(
            "unknown mailbox state tag {other}"
        ))),
    }
}
